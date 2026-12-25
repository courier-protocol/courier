//! The one response of a verified request.

use crate::cred::CRED_MAX;
use crate::edhoc::{EdhocError, Handshake, IdCred, ResponderSession};
use crate::keys::SetId;
use crate::oscore::{finish_plain, OscoreContext, OscoreError, Plain, OUTER_RESPONSE_CODE};
use crate::transport::{split_combined, TransportError};
use courier_core::coap::{Body, CoapError, Message};
use rand_core::{CryptoRng, RngCore};

/// Largest token ([RFC7252] Section 3).
pub const TOKEN_MAX: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketError {
    /// The ticket protected its response already. A second response under one context would use
    /// the same key and nonce (Section 5.4).
    Used,
    Oscore(OscoreError),
    Coap(CoapError),
}

/// Permission to protect the one response to a verified request (Section 5.4, step 3).
///
/// Only a function that verified and recorded a request creates a ticket. A ticket cannot be
/// cloned and protects one response. If the request is not answered before a reboot, the ticket
/// is lost and later copies of the request get no response.
#[derive(Debug)]
pub struct ResponseTicket {
    ctx: OscoreContext,
    token: heapless::Vec<u8, TOKEN_MAX>,
    pub(crate) req_hash: [u8; 32],
    pub(crate) origin: Option<(SetId, u32)>,
    used: bool,
}

impl ResponseTicket {
    pub(crate) fn new(
        ctx: OscoreContext,
        token: &[u8],
        req_hash: [u8; 32],
        origin: Option<(SetId, u32)>,
    ) -> Result<Self, CoapError> {
        let token = heapless::Vec::from_slice(token).map_err(|_| CoapError::Header)?;
        Ok(ResponseTicket {
            ctx,
            token,
            req_hash,
            origin,
            used: false,
        })
    }

    /// `req-hash` of the request (Section 5.4).
    pub fn req_hash(&self) -> &[u8; 32] {
        &self.req_hash
    }

    /// Context set and index of the request. `None` for a combined request.
    pub fn origin(&self) -> Option<(SetId, u32)> {
        self.origin
    }

    /// Protects the response and writes the complete message with the token of the request.
    /// Returns its length. A response that does not fit or has a wrong option leaves the ticket
    /// usable, so the caller can answer with a smaller response.
    pub fn respond(
        &mut self,
        code: u8,
        inner: &Body<'_>,
        out: &mut [u8],
    ) -> Result<usize, TicketError> {
        if self.used {
            return Err(TicketError::Used);
        }
        let space = 2 + self.token.len() + crate::oscore::protect_space(inner);
        if out.len() < space {
            return Err(TicketError::Oscore(OscoreError::Space));
        }
        crate::oscore::check_plaintext(inner).map_err(TicketError::Oscore)?;
        self.used = true;
        seal(out, OUTER_RESPONSE_CODE, &self.token, |rest| {
            self.ctx.protect_response(code, inner, rest)
        })
        .map_err(TicketError::Oscore)
    }
}

/// Writes header and token to `out` and lets `f` write options and payload behind them.
pub(crate) fn seal(
    out: &mut [u8],
    code: u8,
    token: &[u8],
    f: impl FnOnce(&mut [u8]) -> Result<usize, OscoreError>,
) -> Result<usize, OscoreError> {
    let head = 2 + token.len();
    if token.len() > TOKEN_MAX || out.len() < head {
        return Err(OscoreError::Space);
    }
    let n = f(&mut out[head..])?;
    out[0] = token.len() as u8;
    out[1] = code;
    out[2..head].copy_from_slice(token);
    Ok(head + n)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CombinedError {
    /// The message is no combined request.
    Transport(TransportError),
    /// `message_3` failed. The session stays usable.
    Edhoc(EdhocError),
    /// The OSCORE part failed. The session stays usable.
    Oscore(OscoreError),
    /// The `kid` is not the `C_R` of the session.
    OtherSession,
}

/// Verifies both parts of a combined request against one session (Section 8.3).
///
/// Success means that `message_3` and the OSCORE part verified. The server then commits in one
/// atomic step: it stores the context set (`server::ServerContexts::install_next`) and records
/// the request as processed with [`ResponseTicket::req_hash`]. On an error the session is
/// unchanged, and the server discards the request without an answer.
///
/// The caller applies Section 5.4 first, with `C_R` in place of the index.
pub fn verify_combined<'p, R: RngCore + CryptoRng>(
    session: &ResponderSession,
    rng: &mut R,
    msg: &Message<'_>,
    lookup: impl FnOnce(IdCred<'_>) -> Option<heapless::Vec<u8, CRED_MAX>>,
    work: &mut [u8],
    plain: &'p mut [u8],
) -> Result<(Handshake, Plain<'p>, ResponseTicket), CombinedError> {
    let parts = split_combined(msg).map_err(CombinedError::Transport)?;
    if parts.c_r != session.c_r() {
        return Err(CombinedError::OtherSession);
    }
    let req_hash = msg
        .req_hash()
        .ok_or(CombinedError::Transport(TransportError::Format))?;
    let handshake = session
        .process_message_3(rng, parts.message_3, lookup)
        .map_err(CombinedError::Edhoc)?;
    let ctx = handshake.base_context().map_err(CombinedError::Oscore)?;
    // `split_combined` checked the form of the option, and the `kid` is `C_R`.
    let copied = ctx
        .open_request(parts.oscore_option, parts.ciphertext, work, plain)
        .map_err(CombinedError::Oscore)?;
    let plain = finish_plain(copied, plain).map_err(CombinedError::Oscore)?;
    let ticket = ResponseTicket::new(ctx, msg.token, req_hash, None)
        .map_err(|e| CombinedError::Transport(TransportError::Coap(e)))?;
    Ok((handshake, plain, ticket))
}
