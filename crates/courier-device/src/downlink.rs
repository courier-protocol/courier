//! Downlinks: responses to uplinks, requests of the server, and the control resource (Sections
//! 5.1 to 5.6), and the change of server (Section 8.6).

use crate::binding::{Meta, Moving};
use crate::handshake::parse_ctl_down;
use crate::machine::{usable, Core, Io};
use crate::queue::{proto_slot, Content, Kind};
use crate::session::Sent;
use crate::{Application, BindingEvent, BindingId, Freshness, UplinkId, UplinkResult};
use courier_core::cbor::{CtlDown, CtlUp, HomeRecord};
use courier_core::coap::*;
use courier_core::consts::*;
use courier_core::frame::Frame;
use courier_core::io::{BlePeripheral, Storage};
use courier_core::time::Instant;
use courier_security::device::Received;
use courier_security::edhoc::MESSAGE_MAX;
use courier_security::oscore::PROTECT_OVERHEAD;
use courier_security::{transport, ResponseTicket};
use rand_core::{CryptoRng, RngCore};

/// Largest inner options and payload of a response: the message limit minus header, an 8-byte
/// token and the OSCORE overhead.
pub(crate) const RESPONSE_MAX: usize = MSG_MAX - 2 - SERVER_TOKEN_LEN - PROTECT_OVERHEAD;

impl<S: Storage, R: RngCore + CryptoRng> Core<S, R> {
    /// Handles one complete message of the gateway.
    pub fn on_message<B: BlePeripheral, A: Application>(
        &mut self,
        entry: u8,
        num: u8,
        bytes: &[u8],
        io: &mut Io<'_, B, A>,
    ) {
        let now = self.now;
        let Some(s) = self.session.as_mut() else {
            return;
        };
        let binding = s.binding_of(entry);
        // In the claim window the device accepts only messages of the claim (Section 8.7). The
        // device sends no ACK for a message that it does not accept.
        let accepted = if s.claim {
            entry == ENTRY_CLAIM
        } else {
            binding.is_some()
        };
        if !accepted {
            return;
        }
        s.active(now);
        if !s.send_ctrl(now, &Frame::Ack { num }, io.ble) {
            return;
        }
        let claim = s.claim;
        let Ok(msg) = Message::parse(bytes) else {
            return;
        };
        if claim {
            return self.on_claim_message(&msg, io);
        }
        let Some(b) = binding else { return };
        if is_response(msg.code) {
            self.on_response(b, &msg, io);
        } else if is_request(msg.code) && msg.oscore_option().is_some() {
            self.on_request(b, entry, &msg, io);
        }
        // Every other unprotected message is ignored (Section 5.1).
    }

    // --- Responses -------------------------------------------------------------------------

    fn on_response<B: BlePeripheral, A: Application>(
        &mut self,
        b: usize,
        msg: &Message<'_>,
        io: &mut Io<'_, B, A>,
    ) {
        let Some(slot) = self.queue.find_token(b, msg.token) else {
            return;
        };
        let Some(u) = self.queue.get(slot).copied() else {
            return;
        };
        let protected = msg.oscore_option().is_some();
        match u.content {
            Content::Message1 if !protected => {
                if let Ok(m2) = transport::parse_message_2_body(msg.code, &msg.body) {
                    self.on_message_2(b, m2, false, io);
                }
            }
            Content::Combined if protected => self.on_combined_response(b, msg, io),
            Content::Protected { set, .. } if !protected => {
                if msg.code == CODE_UNAUTHORIZED {
                    self.on_unauthorized(b);
                    // The server lost the set, and its keys are gone. The device does not protect
                    // the content again: the server can have processed it before the loss.
                    if self.bindings[b].as_ref().is_some_and(|x| x.is_lost(set)) {
                        self.expire_uplink(slot, io.app);
                        #[cfg(feature = "fw-update")]
                        if u.kind == Kind::Firmware {
                            self.fw_report_lost(b);
                        }
                    }
                }
            }
            Content::Protected { set, index } => {
                let Some(x) = self.bindings[b].as_mut() else {
                    return;
                };
                let (work, plain) = (&mut self.buf.b, &mut self.buf.a);
                let Ok(plain) =
                    x.ctx
                        .verify_response(set, index, msg, work, plain, &mut self.storage)
                else {
                    return;
                };
                // The application or the protocol gets the response before the uplink is
                // deleted. After a power loss between both, the device offers the uplink again
                // and gets the stored response.
                match u.kind {
                    Kind::App => {
                        let result = UplinkResult::Response {
                            code: plain.code,
                            body: plain.body,
                        };
                        io.app.uplink_done(UplinkId(u.uid), result);
                        self.queue.remove(slot, &mut self.storage);
                        self.response_verified(b);
                    }
                    Kind::Firmware => {
                        self.queue.remove(slot, &mut self.storage);
                        self.response_verified(b);
                    }
                    Kind::Control => {
                        let ctl = parse_ctl_down(plain.code, &plain.body);
                        self.queue.remove(slot, &mut self.storage);
                        self.response_verified(b);
                        if let Some(ctl) = ctl {
                            self.apply_ctl_down(b, &ctl, io.app);
                        }
                    }
                    Kind::Release => {
                        self.response_verified(b);
                        // Section 8.6, step 5. If the storage fails, the uplink stays and the
                        // server returns its stored response again.
                        let _ = self.delete_and_report(b, io.app);
                    }
                    Kind::Handshake => {
                        let mut m2 = [0u8; MESSAGE_MAX];
                        let n = transport::parse_message_2_body(plain.code, &plain.body)
                            .ok()
                            .and_then(|p| {
                                m2.get_mut(..p.len())
                                    .map(|d| d.copy_from_slice(p))
                                    .map(|()| p.len())
                            });
                        self.response_verified(b);
                        match n {
                            Some(n) => self.on_message_2(b, &m2[..n], true, io),
                            None => self.key_update_refused(b),
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// An unprotected 4.01 is only a hint for the recovery. It counts if the device verified no
    /// response on this binding for `T_401` (Section 8.5).
    fn on_unauthorized(&mut self, b: usize) {
        let verified = self.bindings[b].as_ref().map(|x| x.meta.last_verified);
        let silent = verified.is_some_and(|v| self.silent_for_401(v));
        if let Some(x) = self.bindings[b].as_mut().filter(|x| x.is_active()) {
            x.recover |= silent;
        }
    }

    // --- Requests --------------------------------------------------------------------------

    fn on_request<B: BlePeripheral, A: Application>(
        &mut self,
        b: usize,
        entry: u8,
        msg: &Message<'_>,
        io: &mut Io<'_, B, A>,
    ) {
        let op = self.op();
        let now = self.now;
        let Some(x) = self.bindings[b].as_mut() else {
            return;
        };
        let (plain, work, out) = (&mut self.buf.a, &mut self.buf.b, &mut self.buf.c);
        let received = x
            .ctx
            .receive_request(op, msg, work, plain, out, &mut self.storage);
        let (mut ticket, request) = match received {
            // Nothing was executed. The server offers the request again.
            Err(_) | Ok(Received::Discard(_)) => return,
            Ok(Received::Answer { len, conflict }) => {
                if let Some(s) = self.session.as_mut() {
                    // A copy is no proof that the server took part.
                    s.verified |= conflict;
                    s.send(now, entry, &self.buf.c[..len], Sent::Other, io.ble);
                }
                return;
            }
            Ok(Received::Execute { ticket, request }) => (ticket, request),
        };
        if let Some(s) = self.session.as_mut() {
            s.verified = true;
        }

        let (code, len) = if request.body.path_is(&CTL_URI_PATH) {
            match check_cbor_post(request.code, &request.body)
                .and_then(|p| CtlDown::decode(p).map_err(|_| CODE_BAD_REQUEST))
            {
                Ok(ctl) => {
                    self.apply_ctl_down(b, &ctl, io.app);
                    let up = self.ctl_up(b);
                    (CODE_CHANGED, ctl_up_response(&up, &mut self.buf.b))
                }
                Err(code) => (code, 0),
            }
        } else {
            #[cfg(feature = "fw-update")]
            let is_fw = request.body.path_is(&FW_URI_PATH);
            #[cfg(not(feature = "fw-update"))]
            let is_fw = false;
            let freshness = if is_fw {
                #[cfg(feature = "fw-update")]
                {
                    crate::fw::freshness(&request.body)
                }
                #[cfg(not(feature = "fw-update"))]
                {
                    Freshness::None
                }
            } else {
                io.app
                    .freshness(BindingId(b as u8), request.code, &request.body)
            };
            let fresh = match freshness {
                Freshness::None => true,
                Freshness::Echo(lifetime) => {
                    x.echo
                        .is_valid(now, request.body.option(OPT_ECHO), lifetime)
                }
            };
            if !fresh {
                let value = x.echo.issue(now, &mut self.rng);
                let n = BodyBuilder::new(&mut self.buf.b)
                    .option(OPT_ECHO, &value)
                    .finish();
                (CODE_UNAUTHORIZED, n.unwrap_or(0))
            } else if is_fw {
                #[cfg(feature = "fw-update")]
                {
                    let (code, len) = (request.code, body_len(&request.body));
                    (self.on_fw_request(b, code, len, op, io.app), 0)
                }
                #[cfg(not(feature = "fw-update"))]
                {
                    (CODE_NOT_FOUND, 0)
                }
            } else {
                let out = &mut self.buf.b[..RESPONSE_MAX];
                let r = io
                    .app
                    .request(BindingId(b as u8), request.code, &request.body, out);
                (r.code, r.len)
            }
        };
        self.respond(b, entry, &mut ticket, code, len, io);
    }

    /// Protects the response in `buf.b[..len]` and sends it in this session. The cache of
    /// Section 5.4 holds it for copies of the request.
    fn respond<B: BlePeripheral, A: Application>(
        &mut self,
        b: usize,
        entry: u8,
        ticket: &mut ResponseTicket,
        code: u8,
        len: usize,
        io: &mut Io<'_, B, A>,
    ) {
        let Some(x) = self.bindings[b].as_mut() else {
            return;
        };
        let inner = self
            .buf
            .b
            .get(..len)
            .filter(|_| len <= RESPONSE_MAX && is_response(code));
        let first = inner.and_then(|i| Body::parse(i).ok()).and_then(|body| {
            x.ctx
                .respond(ticket, code, &body, &mut self.buf.c, &mut self.storage)
                .ok()
        });
        // The application wrote no valid response. The request gets a response in any case.
        let r = match first {
            Some(r) => Some(r),
            None => x
                .ctx
                .respond(
                    ticket,
                    CODE_INTERNAL_ERROR,
                    &Body::EMPTY,
                    &mut self.buf.c,
                    &mut self.storage,
                )
                .ok(),
        };
        if let (Some(r), Some(s)) = (r, self.session.as_mut()) {
            // If 8 messages are open, the response is not sent. The server gets it from the
            // cache when a gateway delivers the request again (Section 5.3).
            s.send(self.now, entry, &self.buf.c[..r.len], Sent::Other, io.ble);
        }
    }

    // --- Control resource and change of server ---------------------------------------------

    /// Applies a `ctl-down` of a request or of a response (Section 5.6). The claim code has no
    /// meaning outside the local claim.
    pub fn apply_ctl_down<A: Application>(&mut self, b: usize, ctl: &CtlDown, app: &mut A) {
        if ctl.rekey {
            if let Some(x) = self.bindings[b].as_mut() {
                // A key update that runs already answers the request.
                if !x.meta.rekey && x.hs.as_ref().is_none_or(|h| h.unprotected) {
                    x.meta.rekey = true;
                    let _ = x.store(b, &mut self.storage);
                }
            }
        }
        if let Some(home) = &ctl.home {
            self.adopt(b, home, app);
        }
    }

    /// Adopts a home record (Section 8.6). If the device does not adopt it, the version in
    /// `ctl-up` stays, and the server sees it.
    fn adopt<A: Application>(&mut self, b: usize, home: &HomeRecord, app: &mut A) {
        let op = self.op();
        let Some(x) = self.bindings[b].as_ref() else {
            return;
        };
        if home.version <= x.home.version || !usable(home) {
            return;
        }
        // A change in progress ends: the device deletes the binding that step 4 created.
        if let Some(m) = x.meta.moving {
            if m.created && self.delete_and_report(m.to as usize, app).is_err() {
                return;
            }
            // The release belongs to the old change.
            self.queue
                .remove(proto_slot(b, Kind::Release, 0), &mut self.storage);
            if let Some(x) = self.bindings[b].as_mut() {
                x.meta.moving = None;
                if x.store(b, &mut self.storage).is_err() {
                    return;
                }
            }
        }

        let target = self.binding_with_name(home);
        let mut created = None;
        let moving = match target {
            // Step 3: new credentials of the same server.
            Some(t) if t == b => None,
            // SPEC-GAP: "the device adopts the record" (Section 8.6) for the name of another
            // binding. The credentials of that binding belong to its server. A record from this
            // server must not change them, because it could then take over the other binding.
            // The device only continues with step 5.
            Some(t) => Some(Moving {
                to: t as u8,
                started: op,
                created: false,
            }),
            // Step 4: a second binding. Without a free one the device does not adopt the record.
            None => {
                let Some(t) = self.free_binding() else { return };
                let meta = Meta {
                    created_by: Some(b as u8),
                    ..Meta::new(op)
                };
                if self.create_binding(t, home.clone(), meta).is_err() {
                    return;
                }
                created = Some(t);
                Some(Moving {
                    to: t as u8,
                    started: op,
                    created: true,
                })
            }
        };
        let Some(x) = self.bindings[b].as_mut() else {
            return;
        };
        let old = (x.home.clone(), x.meta);
        x.home.version = home.version;
        x.meta.moving = moving;
        if moving.is_none() {
            x.home.cred_r = home.cred_r.clone();
            x.meta.rekey = true;
        }
        if x.store(b, &mut self.storage).is_err() {
            (x.home, x.meta) = old;
            if let Some(t) = created {
                let _ = self.delete_binding(t, &mut |_| {});
            }
            return;
        }
        if let Some(t) = created {
            app.binding_event(BindingId(t as u8), BindingEvent::Created);
        }
    }

    /// Steps 5 and 6 of Section 8.6.
    pub fn maintain_change_of_server<A: Application>(
        &mut self,
        b: usize,
        op: Instant,
        app: &mut A,
    ) {
        let Some(x) = self.bindings[b].as_ref() else {
            return;
        };
        let Some(m) = x.meta.moving else { return };
        let old_active = x.is_active();
        let over = op.reached(m.started + SERVER_CHANGE_TIMEOUT);
        let new_active = self.bindings[m.to as usize].as_ref().map(|n| n.is_active());
        match new_active {
            Some(true) if over => {
                let _ = self.delete_and_report(b, app);
            }
            Some(true) => {
                let slot = proto_slot(b, Kind::Release, 0);
                if old_active && self.queue.get(slot).is_none() {
                    self.queue_plain(slot, b, CODE_POST, 0);
                }
            }
            Some(false) if !over => {}
            _ => {
                // The new server did not answer in 14 days, or its binding does not exist.
                if m.created
                    && new_active.is_some()
                    && self.delete_and_report(m.to as usize, app).is_err()
                {
                    return;
                }
                if let Some(x) = self.bindings[b].as_mut() {
                    x.meta.moving = None;
                    let _ = x.store(b, &mut self.storage);
                }
            }
        }
    }
}

/// Checks a request to a resource with method POST and Content-Format 60. Returns the payload or
/// the code of the error response.
pub(crate) fn check_cbor_post<'a>(code: u8, body: &Body<'a>) -> Result<&'a [u8], u8> {
    if code != CODE_POST {
        return Err(CODE_METHOD_NOT_ALLOWED);
    }
    // An unknown critical option (odd number) is an error ([RFC7252] Section 5.4.1). This also
    // rejects Block1 (27), because these resources take one message.
    if body.options().any(|(n, _)| n % 2 == 1 && n != OPT_URI_PATH) {
        return Err(CODE_BAD_OPTION);
    }
    if body.option_uint(OPT_CONTENT_FORMAT) != Some(CF_CBOR as u32) {
        return Err(CODE_UNSUPPORTED_FORMAT);
    }
    Ok(body.payload())
}

/// Length of the encoded body.
#[cfg(feature = "fw-update")]
fn body_len(b: &Body<'_>) -> usize {
    let p = b.payload().len();
    b.options_raw().len() + if p > 0 { 1 + p } else { 0 }
}

/// Writes `ctl-up` as the body of a response.
fn ctl_up_response(up: &CtlUp, out: &mut [u8]) -> usize {
    let mut c = [0u8; CtlUp::MAX_LEN];
    let Ok(n) = up.encode(&mut c) else { return 0 };
    BodyBuilder::new(out)
        .option_uint(OPT_CONTENT_FORMAT, CF_CBOR as u32)
        .payload(&c[..n])
        .unwrap_or(0)
}
