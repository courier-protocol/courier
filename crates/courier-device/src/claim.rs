//! Local claim (Section 8.7).
//!
//! The state of a claim exists only in RAM. A reboot closes the window and deletes the context
//! of the claim, so no index of it can repeat.

use crate::handshake::{combined_request, parse_ctl_down};
use crate::machine::{max_msg_field, Core, Io};
use crate::queue::TOKEN;
use crate::session::Sent;
use crate::Application;
use core::convert::Infallible;
use courier_core::cbor::{ClaimResult, CtlDown, CtlUp};
use courier_core::coap::{Body, Message, CODE_POST};
use courier_core::consts::*;
use courier_core::ids::sha256;
use courier_core::io::{BlePeripheral, Storage, StorageKey};
use courier_core::time::Instant;
use courier_security::device::DeviceContexts;
use courier_security::edhoc::{Accept, InitiatorSession, MESSAGE_MAX};
use courier_security::index::UplinkClass;
use courier_security::{ct_eq, transport, SetId};
use rand_core::{CryptoRng, RngCore};

/// Storage of the context of the claim: nothing is kept.
#[derive(Debug)]
struct Volatile;

impl Storage for Volatile {
    type Error = Infallible;
    fn load(&mut self, _: StorageKey, _: &mut [u8]) -> Result<Option<usize>, Infallible> {
        Ok(None)
    }
    fn store(&mut self, _: StorageKey, _: &[u8]) -> Result<(), Infallible> {
        Ok(())
    }
    fn remove(&mut self, _: StorageKey) -> Result<(), Infallible> {
        Ok(())
    }
}

#[derive(Debug)]
enum Phase {
    /// The device sent `message_1`.
    Message2(InitiatorSession),
    /// The device sent the combined request. The response carries code and home record.
    Code(DeviceContexts),
    /// The device sent the result.
    Result {
        ctx: DeviceContexts,
        set: SetId,
        index: u32,
    },
}

/// One run of steps 3 to 7. It ends with the BLE session.
#[derive(Debug)]
struct Run {
    c_i: i8,
    token: [u8; TOKEN],
    phase: Phase,
}

/// An open claim window.
#[derive(Debug)]
pub(crate) struct Claim {
    pub until: Instant,
    /// Handshakes in which the device sent `message_3`.
    ///
    /// SPEC-GAP: "after 3 handshakes of step 3" does not say when a handshake counts. A run
    /// counts when the device verified `message_2`, because the device then discloses `CRED_I`.
    /// A connection without a valid `message_2` does not use up the window.
    handshakes: u32,
    success: bool,
    run: Option<Run>,
}

impl Claim {
    pub fn uses_token(&self, t: &[u8; TOKEN]) -> bool {
        self.run.as_ref().is_some_and(|r| r.token == *t)
    }
    pub fn uses_c_i(&self, c: i8) -> bool {
        self.run.as_ref().is_some_and(|r| r.c_i == c)
    }
}

impl<S: Storage, R: RngCore + CryptoRng> Core<S, R> {
    /// The physical action opened the window. A second action starts the window again.
    ///
    /// SPEC-GAP: the advertisement needs a hint and an EID, and both belong to a binding. A device
    /// without a binding can therefore not advertise the claim window. It needs a home record at
    /// manufacture.
    pub fn open_claim_window<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        if self.identity.is_none() {
            return;
        }
        // A session from before the window offers uplinks. The tool needs a new connection.
        self.close_session(io);
        self.budget = crate::budget::Budget::full();
        self.claim = Some(Claim {
            until: self.now + CLAIM_WINDOW,
            handshakes: 0,
            success: false,
            run: None,
        });
    }

    /// Closes the window after 120 s. Ends a session of the claim with it.
    pub fn close_claim_window<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        if self
            .claim
            .as_ref()
            .is_some_and(|c| self.now.reached(c.until))
        {
            self.claim = None;
            if self
                .session
                .as_ref()
                .is_some_and(|s| s.claim && s.is_open())
            {
                self.close_session(io);
            }
        }
    }

    /// Step 3: the device sends `message_1`.
    pub fn start_claim_handshake<B: BlePeripheral, A: Application>(
        &mut self,
        io: &mut Io<'_, B, A>,
    ) {
        let c_i = self.free_c_i();
        let token = self.new_token();
        let mut m1 = [0u8; MESSAGE_MAX];
        let Ok((session, n)) = InitiatorSession::start(&mut self.rng, c_i, &mut m1) else {
            return;
        };
        let Ok(n) = transport::message_1_request(&token, &m1[..n], &mut self.buf.c) else {
            return;
        };
        if let Some(c) = self.claim.as_mut() {
            c.run = Some(Run {
                c_i,
                token,
                phase: Phase::Message2(session),
            });
            self.send_claim(n, io);
        }
    }

    fn send_claim<B: BlePeripheral, A: Application>(&mut self, len: usize, io: &mut Io<'_, B, A>) {
        if let Some(s) = self.session.as_mut() {
            s.send(
                self.now,
                ENTRY_CLAIM,
                &self.buf.c[..len],
                Sent::Other,
                io.ble,
            );
        }
    }

    /// A message with the entry value 255. The device takes only the response of the current
    /// step.
    pub fn on_claim_message<B: BlePeripheral, A: Application>(
        &mut self,
        msg: &Message<'_>,
        io: &mut Io<'_, B, A>,
    ) {
        let Some(run) = self
            .claim
            .as_mut()
            .and_then(|c| c.run.take_if(|r| r.token == msg.token))
        else {
            return;
        };
        let c_i = run.c_i;
        // Each step returns the next phase, or the run again if the message had no effect.
        let next = match run.phase {
            Phase::Message2(session) => self.claim_message_2(session, c_i, run.token, msg, io),
            Phase::Code(ctx) => self.claim_code(ctx, c_i, run.token, msg, io),
            Phase::Result {
                mut ctx,
                set,
                index,
            } => {
                let (work, plain) = (&mut self.buf.b, &mut self.buf.a);
                match ctx.verify_response(set, index, msg, work, plain, &mut Volatile) {
                    // The run is complete. The context of the claim is deleted.
                    Ok(_) => {
                        self.claim_verified();
                        if self.claim.as_ref().is_some_and(|c| c.success) {
                            self.claim = None;
                        }
                        None
                    }
                    Err(_) => Some(Run {
                        c_i,
                        token: run.token,
                        phase: Phase::Result { ctx, set, index },
                    }),
                }
            }
        };
        if let Some(c) = self.claim.as_mut() {
            c.run = next;
        }
    }

    fn claim_verified(&mut self) {
        if let Some(s) = self.session.as_mut() {
            s.verified = true;
        }
    }

    fn claim_message_2<B: BlePeripheral, A: Application>(
        &mut self,
        session: InitiatorSession,
        c_i: i8,
        token: [u8; TOKEN],
        msg: &Message<'_>,
        io: &mut Io<'_, B, A>,
    ) -> Option<Run> {
        let mut m3 = [0u8; MESSAGE_MAX];
        let id = self.identity.as_ref()?;
        let verified = transport::parse_message_2_body(msg.code, &msg.body)
            .ok()
            .map(|m2| {
                let private = id.static_key.private_bytes();
                session.process_message_2(
                    &mut self.rng,
                    m2,
                    private,
                    &id.cred_i,
                    true,
                    Accept::AnyByValue,
                    &mut m3,
                )
            });
        let (result, n) = match verified {
            Some(Ok(r)) => r,
            other => {
                if other.is_some() {
                    self.count_bad_message_2(io);
                }
                return Some(Run {
                    c_i,
                    token,
                    phase: Phase::Message2(session),
                });
            }
        };
        // `message_1` is complete, so its token is free again. `new_token` does not know the run
        // that is in progress here and could return the same value, which does no harm.
        let token = self.new_token();
        let mut ctx = DeviceContexts::create(0, &mut Volatile).ok()?;
        ctx.install_pending(&result, &mut Volatile).ok()?;
        let len = combined_request(
            &result,
            &token,
            &self.claim_ctl_up(None),
            &m3[..n],
            &mut self.buf.c,
        )?;
        self.claim_verified();
        if let Some(c) = self.claim.as_mut() {
            c.handshakes += 1;
        }
        self.send_claim(len, io);
        Some(Run {
            c_i,
            token,
            phase: Phase::Code(ctx),
        })
    }

    /// SPEC-GAP: `ctl-up` needs the version of "the home record of this binding" (Section 5.6).
    /// The claim has no binding. The device sends 0, which also tells the tool nothing about the
    /// bindings of the device before it presented the code.
    fn claim_ctl_up(&self, claim_result: Option<ClaimResult>) -> CtlUp {
        CtlUp {
            n: self.n().unwrap_or(0),
            home_version: 0,
            release: false,
            max_msg: max_msg_field(),
            claim_result,
        }
    }

    /// Steps 5 to 7.
    fn claim_code<B: BlePeripheral, A: Application>(
        &mut self,
        mut ctx: DeviceContexts,
        c_i: i8,
        token: [u8; TOKEN],
        msg: &Message<'_>,
        io: &mut Io<'_, B, A>,
    ) -> Option<Run> {
        let now = self.now;
        let done =
            ctx.complete_handshake(now, msg, &mut self.buf.b, &mut self.buf.a, &mut Volatile);
        let ctl = match done {
            Ok(plain) => parse_ctl_down(plain.code, &plain.body).unwrap_or_default(),
            Err(_) => {
                return Some(Run {
                    c_i,
                    token,
                    phase: Phase::Code(ctx),
                })
            }
        };
        self.claim_verified();
        let result = self.decide_claim(&ctl, io.app);
        if let Some(c) = self.claim.as_mut() {
            c.success |= result == ClaimResult::Success;
        }

        let token = self.new_token();
        let mut p = [0u8; CtlUp::MAX_LEN];
        let n = self.claim_ctl_up(Some(result)).encode(&mut p).ok()?;
        let n = transport::control_body(&p[..n], &mut self.buf.a).ok()?;
        let inner = Body::parse(&self.buf.a[..n]).ok()?;
        let u = ctx
            .protect_request(
                UplinkClass::Protocol,
                &token,
                CODE_POST,
                &inner,
                &mut self.buf.c,
                &mut Volatile,
            )
            .ok()?;
        self.send_claim(u.len, io);
        Some(Run {
            c_i,
            token,
            phase: Phase::Result {
                ctx,
                set: u.set,
                index: u.index,
            },
        })
    }

    fn decide_claim<A: Application>(&mut self, ctl: &CtlDown, app: &mut A) -> ClaimResult {
        let Some(id) = self.identity.as_ref() else {
            return ClaimResult::NoPermission;
        };
        let code_ok = ctl
            .claim_code
            .as_ref()
            .is_some_and(|c| ct_eq(&sha256(c), &id.claim_code_hash));
        if !code_ok {
            return ClaimResult::WrongCode;
        }
        if !id.claim_permission {
            return ClaimResult::NoPermission;
        }
        // SPEC-GAP: Section 8.7 defines no result for a correct code with a missing or unusable
        // home record, or for a failed write. The device changes nothing and reports 1, the only
        // value that tells the tool to try again.
        match &ctl.home {
            Some(home) if self.replace_all_bindings(home, app) => ClaimResult::Success,
            _ => ClaimResult::WrongCode,
        }
    }

    /// The session ended. The run and its context are deleted.
    pub fn end_claim_session(&mut self) {
        if let Some(c) = self.claim.as_mut() {
            c.run = None;
            if c.success || c.handshakes >= CLAIM_HANDSHAKES_MAX {
                self.claim = None;
            }
        }
    }
}
