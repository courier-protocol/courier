//! EDHOC with the fixed parameters of Section 8.2, on top of `lakers`.
//!
//! Method 3, cipher suite 2, no EAD, no `message_4`. The device is the Initiator.
//!
//! The sessions of this module are plain data. A session is not consumed by a failed message:
//! Section 8.3 keeps the handshake session of the device after a `message_2` that fails
//! verification, and the session of the server after a `message_3` that fails. The second rule
//! deviates from [RFC9528] Section 5.4.3 (Section 2.3 of `spec.md`). The caller applies the
//! limits that replace the abort (2 failures per BLE session in the device, 2^20 failures per
//! session in the server).

use crate::cred::{parse_lakers, valid_x, CRED_MAX};
use crate::keys::ContextSet;
use crate::oscore::{OscoreContext, OscoreError};
use lakers::{
    credential_check_or_fetch, i_complete_without_message_4, i_parse_message_2,
    i_prepare_message_1, i_prepare_message_3, i_verify_message_2, r_complete_without_message_4,
    r_parse_message_3, r_prepare_message_2, r_process_message_1, r_verify_message_3, ConnId,
    CredentialTransfer, Crypto as _, EdhocBuffer, EdhocMessageBuffer, InitiatorStart,
    ResponderStart, WaitM2, WaitM3, MAX_SUITES_LEN,
};
use lakers_crypto_rustcrypto::Crypto;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

pub use courier_core::consts::{C_R_LEN, EDHOC_METHOD, EDHOC_SUITE};

/// Longest connection identifier as an OSCORE Sender ID.
pub const CONN_ID_MAX: usize = 7;
/// Largest EDHOC message of this implementation (credential by value in the local claim).
pub const MESSAGE_MAX: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdhocError {
    /// `C_I` outside -24..=23 or another parameter outside its range.
    Parameter,
    /// A credential is malformed or too long.
    Credential,
    /// The message is malformed, uses another method or suite, or is too long.
    Message,
    /// No accepted credential matches `ID_CRED_x`.
    UnknownCredential,
    /// The message failed verification. The session is unchanged.
    Verify,
    /// The output buffer is too small.
    Space,
    /// A stored session is malformed.
    Session,
}

/// Result of a completed handshake on one side.
#[derive(Clone, Debug)]
pub struct Handshake {
    /// The context set of Section 8.4.
    pub keys: ContextSet,
    /// `C_I` as OSCORE identifier (one byte).
    pub c_i: heapless::Vec<u8, CONN_ID_MAX>,
    /// `C_R` as OSCORE identifier.
    pub c_r: heapless::Vec<u8, CONN_ID_MAX>,
    /// The authenticated credential of the peer.
    pub peer_cred: heapless::Vec<u8, CRED_MAX>,
}

impl Handshake {
    /// The base context, which protects only the combined request and its response.
    pub fn base_context(&self) -> Result<OscoreContext, OscoreError> {
        OscoreContext::base(&self.keys, &self.c_i, &self.c_r)
    }
}

fn conn_id_bytes(id: &ConnId) -> Result<heapless::Vec<u8, CONN_ID_MAX>, EdhocError> {
    heapless::Vec::from_slice(id.as_slice()).map_err(|_| EdhocError::Message)
}

/// Checks `message_1` before the library parses it: method 3, `SUITES_I` = 2, a `G_X` that is
/// a point of the curve, and `C_I` as a one-byte integer (Section 8.2). Bytes after `C_I` are
/// EAD items, which the library parses.
fn check_message_1(m1: &[u8]) -> Result<(), EdhocError> {
    match m1 {
        [EDHOC_METHOD, EDHOC_SUITE, 0x58, 0x20, rest @ ..] if rest.len() >= 33 => {
            let mut g_x = [0u8; 32];
            g_x.copy_from_slice(&rest[..32]);
            let c_i = rest[32];
            if valid_x(&g_x) && (c_i <= 0x17 || (0x20..=0x37).contains(&c_i)) {
                Ok(())
            } else {
                Err(EdhocError::Message)
            }
        }
        _ => Err(EdhocError::Message),
    }
}

/// Checks `message_2` before the library parses it: one byte string in the shortest form that
/// starts with a `G_Y` that is a point of the curve.
fn check_message_2(m2: &[u8]) -> Result<(), EdhocError> {
    let content = crate::transport::canonical_bstr(m2).ok_or(EdhocError::Message)?;
    let g_y: [u8; 32] = content
        .get(..32)
        .and_then(|b| b.try_into().ok())
        .ok_or(EdhocError::Message)?;
    if content.len() > 32 && valid_x(&g_y) {
        Ok(())
    } else {
        Err(EdhocError::Message)
    }
}

/// EAD is not used (Section 8.2). A receiver ignores a non-critical item and rejects a critical
/// item ([RFC9528] Section 3.8).
fn check_ead(ead: &Option<lakers::EADItem>) -> Result<(), EdhocError> {
    match ead {
        Some(item) if item.is_critical => Err(EdhocError::Message),
        _ => Ok(()),
    }
}

fn message(bytes: &[u8]) -> Result<EdhocMessageBuffer, EdhocError> {
    EdhocMessageBuffer::new_from_slice(bytes).map_err(|_| EdhocError::Message)
}

fn copy_out(src: &[u8], out: &mut [u8]) -> Result<usize, EdhocError> {
    out.get_mut(..src.len())
        .ok_or(EdhocError::Space)?
        .copy_from_slice(src);
    Ok(src.len())
}

fn transfer(by_value: bool) -> CredentialTransfer {
    if by_value {
        CredentialTransfer::ByValue
    } else {
        CredentialTransfer::ByReference
    }
}

fn finish(prk_exporter: &mut [u8; 32]) -> Result<ContextSet, EdhocError> {
    let keys = ContextSet::from_prk_exporter(prk_exporter).ok_or(EdhocError::Parameter);
    prk_exporter.zeroize();
    keys
}

/// Which `CRED_R` the device accepts.
#[derive(Clone, Copy, Debug)]
pub enum Accept<'a> {
    /// The pinned `CRED_R` values of the home record (Section 8.2, step 1).
    Pinned(&'a [&'a [u8]]),
    /// Any credential that the Responder sends by value. Only in the claim window
    /// (Section 8.7, step 3).
    AnyByValue,
}

/// State of the device between `message_1` and `message_2`: the handshake session of
/// Section 8.3. It survives BLE sessions and can be stored.
#[derive(Clone)]
pub struct InitiatorSession {
    x: [u8; 32],
    h_message_1: [u8; 32],
    c_i: u8,
}

impl Drop for InitiatorSession {
    fn drop(&mut self) {
        self.x.zeroize();
    }
}

impl core::fmt::Debug for InitiatorSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("InitiatorSession { .. }")
    }
}

impl InitiatorSession {
    /// Length of the stored form.
    pub const LEN: usize = 65;

    /// Creates `message_1` with a new ephemeral key. `c_i` is -24..=23 and unique among the
    /// handshake sessions of the device. Returns the session and the length of `message_1`.
    pub fn start<R: RngCore + CryptoRng>(
        rng: &mut R,
        c_i: i8,
        message_1: &mut [u8],
    ) -> Result<(InitiatorSession, usize), EdhocError> {
        // One-byte CBOR integer: 0..=23 as 0x00..=0x17, -24..=-1 as 0x37..=0x20.
        let raw = match c_i {
            0..=23 => c_i as u8,
            -24..=-1 => 0x20 + (-1 - c_i) as u8,
            _ => return Err(EdhocError::Parameter),
        };
        let conn_id = ConnId::from_slice(&[raw]).ok_or(EdhocError::Parameter)?;
        let mut crypto = Crypto::new(rng);
        let (x, g_x) = crypto.p256_generate_key_pair();
        let mut suites_i = EdhocBuffer::<MAX_SUITES_LEN>::new();
        suites_i
            .push(EDHOC_SUITE)
            .map_err(|_| EdhocError::Parameter)?;
        let mut start = InitiatorStart {
            suites_i,
            method: EDHOC_METHOD,
            x,
            g_x,
        };
        let result = i_prepare_message_1(&start, &mut crypto, conn_id, &None);
        start.x.zeroize();
        let (state, m1) = result.map_err(|_| EdhocError::Message)?;
        let n = copy_out(m1.as_slice(), message_1)?;
        Ok((
            InitiatorSession {
                x: state.x,
                h_message_1: state.h_message_1,
                c_i: raw,
            },
            n,
        ))
    }

    /// Stored form. The bytes are secret.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[..32].copy_from_slice(&self.x);
        b[32..64].copy_from_slice(&self.h_message_1);
        b[64] = self.c_i;
        b
    }

    pub fn from_bytes(b: &[u8; Self::LEN]) -> Result<InitiatorSession, EdhocError> {
        if !(b[64] <= 0x17 || (0x20..=0x37).contains(&b[64])) {
            return Err(EdhocError::Session);
        }
        let mut s = InitiatorSession {
            x: [0; 32],
            h_message_1: [0; 32],
            c_i: b[64],
        };
        s.x.copy_from_slice(&b[..32]);
        s.h_message_1.copy_from_slice(&b[32..64]);
        Ok(s)
    }

    /// Verifies `message_2` and creates `message_3`.
    ///
    /// On an error the session is unchanged and can process another `message_2`. On success
    /// the caller stores the combined request and MUST NOT call this function again for the
    /// same session (Section 8.3: no second `message_3` for the same `message_1`).
    ///
    /// `send_by_value` sends `CRED_I` by value; only the local claim does that.
    ///
    /// SPEC-GAP: Section 8.2 gives `C_R` as 4 random bytes and has no rule for a device that
    /// receives another length. The device rejects every `C_R` that has not exactly 4 bytes. A
    /// `C_R` equal to `C_I` would give both directions of the base context the same Sender ID.
    #[allow(clippy::too_many_arguments)]
    pub fn process_message_2<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        message_2: &[u8],
        static_private: &[u8; 32],
        cred_i: &[u8],
        send_by_value: bool,
        accept: Accept<'_>,
        message_3: &mut [u8],
    ) -> Result<(Handshake, usize), EdhocError> {
        self.process(
            rng,
            message_2,
            static_private,
            cred_i,
            send_by_value,
            accept,
            message_3,
            true,
        )
    }

    /// As [`Self::process_message_2`], with any `C_R` that EDHOC allows. Only for the traces of
    /// RFC 9529, whose `C_R` has one byte. It exists only in the tests of this crate.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn process_message_2_any_c_r<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        message_2: &[u8],
        static_private: &[u8; 32],
        cred_i: &[u8],
        send_by_value: bool,
        accept: Accept<'_>,
        message_3: &mut [u8],
    ) -> Result<(Handshake, usize), EdhocError> {
        self.process(
            rng,
            message_2,
            static_private,
            cred_i,
            send_by_value,
            accept,
            message_3,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn process<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        message_2: &[u8],
        static_private: &[u8; 32],
        cred_i: &[u8],
        send_by_value: bool,
        accept: Accept<'_>,
        message_3: &mut [u8],
        courier_c_r: bool,
    ) -> Result<(Handshake, usize), EdhocError> {
        let cred_i = parse_lakers(cred_i).map_err(|_| EdhocError::Credential)?;
        check_message_2(message_2)?;
        let m2 = message(message_2)?;
        let mut crypto = Crypto::new(rng);
        let state = WaitM2 {
            x: self.x,
            h_message_1: self.h_message_1,
        };
        let (mut processing, c_r, id_cred_r, ead_2) =
            i_parse_message_2(&state, &mut crypto, &m2).map_err(|_| EdhocError::Message)?;
        let c_r_allowed = !courier_c_r || c_r.as_slice().len() == C_R_LEN;
        if check_ead(&ead_2).is_err() || conn_id_bytes(&c_r).is_err() || !c_r_allowed {
            processing.x.zeroize();
            processing.prk_2e.zeroize();
            return Err(EdhocError::Message);
        }

        let mut verified = None;
        let mut last = EdhocError::UnknownCredential;
        match accept {
            Accept::Pinned(list) => {
                for bytes in list {
                    let Ok(candidate) = parse_lakers(bytes) else {
                        continue;
                    };
                    let Ok(cred) = credential_check_or_fetch(Some(candidate), id_cred_r) else {
                        continue;
                    };
                    match i_verify_message_2(&processing, &mut crypto, cred, static_private) {
                        Ok(done) => {
                            verified = Some((done, cred));
                            break;
                        }
                        Err(_) => last = EdhocError::Verify,
                    }
                }
            }
            Accept::AnyByValue => {
                if let Some(cred) = id_cred_r.get_ccs() {
                    if parse_lakers(cred.bytes.as_slice()).is_ok() {
                        match i_verify_message_2(&processing, &mut crypto, cred, static_private) {
                            Ok(done) => verified = Some((done, cred)),
                            Err(_) => last = EdhocError::Verify,
                        }
                    }
                }
            }
        }
        processing.x.zeroize();
        processing.prk_2e.zeroize();
        let (mut done, cred_r) = verified.ok_or(last)?;

        let prepared =
            i_prepare_message_3(&done, &mut crypto, cred_i, transfer(send_by_value), &None);
        done.prk_3e2m.zeroize();
        done.prk_4e3m.zeroize();
        let (mut wait_m4, m3, mut prk_out) = prepared.map_err(|_| EdhocError::Message)?;
        prk_out.zeroize();
        let completed = i_complete_without_message_4(&wait_m4);
        wait_m4.prk_4e3m.zeroize();
        wait_m4.prk_out.zeroize();
        wait_m4.prk_exporter.zeroize();
        let mut completed = completed.map_err(|_| EdhocError::Message)?;
        completed.prk_out.zeroize();
        let keys = finish(&mut completed.prk_exporter)?;
        let n = copy_out(m3.as_slice(), message_3)?;
        let mut c_i = heapless::Vec::new();
        let _ = c_i.push(self.c_i);
        Ok((
            Handshake {
                keys,
                c_i,
                c_r: conn_id_bytes(&c_r)?,
                peer_cred: heapless::Vec::from_slice(cred_r.bytes.as_slice())
                    .map_err(|_| EdhocError::Credential)?,
            },
            n,
        ))
    }
}

/// `ID_CRED_I` as received in `message_3`. Not authenticated at this point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdCred<'a> {
    /// A `kid`. The server finds the credential in its list.
    Kid(&'a [u8]),
    /// The credential by value. Only the claim tool accepts this form.
    Value(&'a [u8]),
}

/// State of the server between `message_2` and the combined request (Section 8.3).
#[derive(Clone)]
pub struct ResponderSession {
    y: [u8; 32],
    prk_3e2m: [u8; 32],
    th_3: [u8; 32],
    c_i: heapless::Vec<u8, CONN_ID_MAX>,
    c_r: [u8; C_R_LEN],
}

impl Drop for ResponderSession {
    fn drop(&mut self) {
        self.y.zeroize();
        self.prk_3e2m.zeroize();
    }
}

impl core::fmt::Debug for ResponderSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResponderSession { .. }")
    }
}

impl ResponderSession {
    /// Length of the stored form.
    pub const LEN: usize = 96 + 1 + CONN_ID_MAX + C_R_LEN;

    /// Processes `message_1` and creates `message_2`. `c_r` is 4 random bytes, unique among
    /// the sessions of the server. Returns the session and the length of `message_2`.
    ///
    /// SPEC-GAP: a `C_R` of 4 bytes whose CBOR form would be a one-byte integer does not exist,
    /// so every 4-byte value is valid.
    pub fn start<R: RngCore + CryptoRng>(
        rng: &mut R,
        message_1: &[u8],
        static_private: &[u8; 32],
        cred_r: &[u8],
        send_by_value: bool,
        c_r: [u8; C_R_LEN],
        message_2: &mut [u8],
    ) -> Result<(ResponderSession, usize), EdhocError> {
        let cred_r = parse_lakers(cred_r).map_err(|_| EdhocError::Credential)?;
        check_message_1(message_1)?;
        let m1 = message(message_1)?;
        let conn_id = ConnId::from_slice(&c_r).ok_or(EdhocError::Parameter)?;
        let mut crypto = Crypto::new(rng);
        let (y, g_y) = crypto.p256_generate_key_pair();
        let mut start = ResponderStart {
            method: EDHOC_METHOD,
            y,
            g_y,
        };
        let processed = r_process_message_1(&start, &mut crypto, &m1);
        start.y.zeroize();
        let (mut processing, c_i, ead_1) = processed.map_err(|_| EdhocError::Message)?;
        if check_ead(&ead_1).is_err() {
            processing.y.zeroize();
            return Err(EdhocError::Message);
        }
        let prepared = r_prepare_message_2(
            &processing,
            &mut crypto,
            cred_r,
            static_private,
            conn_id,
            transfer(send_by_value),
            &None,
        );
        processing.y.zeroize();
        let (state, m2) = prepared.map_err(|_| EdhocError::Message)?;
        let n = copy_out(m2.as_slice(), message_2)?;
        Ok((
            ResponderSession {
                y: state.y,
                prk_3e2m: state.prk_3e2m,
                th_3: state.th_3,
                c_i: conn_id_bytes(&c_i)?,
                c_r,
            },
            n,
        ))
    }

    pub fn c_r(&self) -> &[u8; C_R_LEN] {
        &self.c_r
    }

    /// Stored form. The bytes are secret.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[..32].copy_from_slice(&self.y);
        b[32..64].copy_from_slice(&self.prk_3e2m);
        b[64..96].copy_from_slice(&self.th_3);
        b[96] = self.c_i.len() as u8;
        b[97..97 + self.c_i.len()].copy_from_slice(&self.c_i);
        b[97 + CONN_ID_MAX..].copy_from_slice(&self.c_r);
        b
    }

    pub fn from_bytes(b: &[u8; Self::LEN]) -> Result<ResponderSession, EdhocError> {
        let n = b[96] as usize;
        if n == 0 || n > CONN_ID_MAX {
            return Err(EdhocError::Session);
        }
        let mut s = ResponderSession {
            y: [0; 32],
            prk_3e2m: [0; 32],
            th_3: [0; 32],
            c_i: heapless::Vec::from_slice(&b[97..97 + n]).map_err(|_| EdhocError::Session)?,
            c_r: [0; C_R_LEN],
        };
        s.y.copy_from_slice(&b[..32]);
        s.prk_3e2m.copy_from_slice(&b[32..64]);
        s.th_3.copy_from_slice(&b[64..96]);
        s.c_r.copy_from_slice(&b[97 + CONN_ID_MAX..]);
        Ok(s)
    }

    /// Verifies `message_3`.
    ///
    /// `lookup` receives the unauthenticated `ID_CRED_I` and returns the `CRED_I` that the
    /// server accepts for it, or `None`. In a key update the caller returns the credential only
    /// if it names the device whose context protected `message_1` (Section 8.3).
    ///
    /// On an error the session is unchanged: the server keeps it in the state before
    /// `message_3` and sends no EDHOC error message (Section 8.3). The handshake is complete
    /// for the server only when the OSCORE part of the combined request also verifies under
    /// [`Handshake::base_context`]; the caller commits both in one step.
    pub fn process_message_3<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        message_3: &[u8],
        lookup: impl FnOnce(IdCred<'_>) -> Option<heapless::Vec<u8, CRED_MAX>>,
    ) -> Result<Handshake, EdhocError> {
        // Only the deterministic encoding is accepted, see `transport::canonical_bstr`. The
        // library would also read past the message for some other headers.
        // A ciphertext_3 shorter than its 8-byte tag makes the AES-CCM wrapper of the library
        // panic (integer underflow).
        match crate::transport::canonical_bstr(message_3) {
            Some(ciphertext_3) if ciphertext_3.len() > 8 => {}
            _ => return Err(EdhocError::Message),
        }
        let m3 = message(message_3)?;
        let mut crypto = Crypto::new(rng);
        let mut state = WaitM3 {
            y: self.y,
            prk_3e2m: self.prk_3e2m,
            th_3: self.th_3,
        };
        let parsed = r_parse_message_3(&mut state, &mut crypto, &m3);
        state.y.zeroize();
        state.prk_3e2m.zeroize();
        // A changed ciphertext_3 decrypts to other bytes. Both a parse error and a MAC error
        // mean that the message did not verify.
        let (mut processing, id_cred_i, ead_3) = parsed.map_err(|_| EdhocError::Verify)?;
        let cleanup = |p: &mut lakers::ProcessingM3| {
            p.y.zeroize();
            p.prk_3e2m.zeroize();
        };
        if check_ead(&ead_3).is_err() {
            cleanup(&mut processing);
            return Err(EdhocError::Message);
        }

        let id = if id_cred_i.reference_only() {
            // Full value: a1 04 <bstr kid>.
            match id_cred_i.as_full_value() {
                [0xa1, 0x04, head, kid @ ..]
                    if (0x40..=0x57).contains(head) && kid.len() == (*head - 0x40) as usize =>
                {
                    IdCred::Kid(kid)
                }
                _ => {
                    cleanup(&mut processing);
                    return Err(EdhocError::Verify);
                }
            }
        } else {
            match id_cred_i.as_full_value() {
                [0xa1, 0x0e, value @ ..] => IdCred::Value(value),
                _ => {
                    cleanup(&mut processing);
                    return Err(EdhocError::Verify);
                }
            }
        };
        let Some(cred_bytes) = lookup(id) else {
            cleanup(&mut processing);
            return Err(EdhocError::UnknownCredential);
        };
        let checked = parse_lakers(&cred_bytes)
            .map_err(|_| EdhocError::Credential)
            .and_then(|c| {
                credential_check_or_fetch(Some(c), id_cred_i)
                    .map_err(|_| EdhocError::UnknownCredential)
            });
        let cred_i = match checked {
            Ok(c) => c,
            Err(e) => {
                cleanup(&mut processing);
                return Err(e);
            }
        };
        let verified = r_verify_message_3(&mut processing, &mut crypto, cred_i);
        cleanup(&mut processing);
        let (mut processed, mut prk_out) = verified.map_err(|_| EdhocError::Verify)?;
        prk_out.zeroize();
        let completed = r_complete_without_message_4(&processed);
        processed.prk_4e3m.zeroize();
        processed.prk_out.zeroize();
        processed.prk_exporter.zeroize();
        let mut completed = completed.map_err(|_| EdhocError::Message)?;
        completed.prk_out.zeroize();
        let keys = finish(&mut completed.prk_exporter)?;
        let mut c_r = heapless::Vec::new();
        let _ = c_r.extend_from_slice(&self.c_r);
        Ok(Handshake {
            keys,
            c_i: self.c_i.clone(),
            c_r,
            peer_cred: cred_bytes,
        })
    }
}

#[cfg(test)]
#[path = "edhoc_vectors.rs"]
mod vectors;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cred::StaticKey;
    use rand_core::OsRng;

    struct Party {
        key: StaticKey,
        cred: heapless::Vec<u8, CRED_MAX>,
    }

    fn party(kid: &[u8]) -> Party {
        let key = StaticKey::generate(&mut OsRng);
        let mut buf = [0u8; CRED_MAX];
        let n = key.ccs("", kid, &mut buf).unwrap();
        Party {
            key,
            cred: heapless::Vec::from_slice(&buf[..n]).unwrap(),
        }
    }

    const KID_I: [u8; 8] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
    const C_R: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

    struct Run {
        dev: Party,
        srv: Party,
        isess: InitiatorSession,
        rsess: ResponderSession,
        m1: heapless::Vec<u8, 64>,
        m2: heapless::Vec<u8, MESSAGE_MAX>,
    }

    fn start(by_value: bool) -> Run {
        let (dev, srv) = (party(&KID_I), party(&[0x0a]));
        let mut m1 = [0u8; 64];
        let (isess, n1) = InitiatorSession::start(&mut OsRng, 0, &mut m1).unwrap();
        let mut m2 = [0u8; MESSAGE_MAX];
        let (rsess, n2) = ResponderSession::start(
            &mut OsRng,
            &m1[..n1],
            srv.key.private_bytes(),
            &srv.cred,
            by_value,
            C_R,
            &mut m2,
        )
        .unwrap();
        Run {
            dev,
            srv,
            isess,
            rsess,
            m1: heapless::Vec::from_slice(&m1[..n1]).unwrap(),
            m2: heapless::Vec::from_slice(&m2[..n2]).unwrap(),
        }
    }

    fn lookup_for(
        dev: &Party,
    ) -> impl FnOnce(IdCred<'_>) -> Option<heapless::Vec<u8, CRED_MAX>> + '_ {
        move |id| (id == IdCred::Kid(&KID_I)).then(|| dev.cred.clone())
    }

    /// Section 8.2 and Appendix B: method 3, suite 2, `kid` references, sizes 37, 49 and 28.
    #[test]
    fn handshake_by_reference() {
        let r = start(false);
        assert_eq!((r.m1.len(), r.m2.len()), (37, 49));
        assert_eq!(r.m1[..2], [EDHOC_METHOD, EDHOC_SUITE]);
        assert_eq!(r.m1[36], 0x00); // C_I = 0
        let pinned = [r.srv.cred.as_slice()];
        let mut m3 = [0u8; MESSAGE_MAX];
        let (dev_hs, n3) = r
            .isess
            .process_message_2(
                &mut OsRng,
                &r.m2,
                r.dev.key.private_bytes(),
                &r.dev.cred,
                false,
                Accept::Pinned(&pinned),
                &mut m3,
            )
            .unwrap();
        assert_eq!(n3, 28);
        let srv_hs = r
            .rsess
            .process_message_3(&mut OsRng, &m3[..n3], lookup_for(&r.dev))
            .unwrap();
        // Both sides derive the same context set and identifiers.
        assert_eq!(dev_hs.keys, srv_hs.keys);
        assert_eq!(
            (dev_hs.c_i.as_slice(), dev_hs.c_r.as_slice()),
            (&[0x00][..], &C_R[..])
        );
        assert_eq!(
            (srv_hs.c_i.as_slice(), srv_hs.c_r.as_slice()),
            (&[0x00][..], &C_R[..])
        );
        assert_eq!(srv_hs.peer_cred, r.dev.cred);
        assert_eq!(dev_hs.peer_cred, r.srv.cred);
        // The stored forms restore sessions that give the same result.
        let isess = InitiatorSession::from_bytes(&r.isess.to_bytes()).unwrap();
        let rsess = ResponderSession::from_bytes(&r.rsess.to_bytes()).unwrap();
        let (dev2, n) = isess
            .process_message_2(
                &mut OsRng,
                &r.m2,
                r.dev.key.private_bytes(),
                &r.dev.cred,
                false,
                Accept::Pinned(&pinned),
                &mut m3,
            )
            .unwrap();
        let srv2 = rsess
            .process_message_3(&mut OsRng, &m3[..n], lookup_for(&r.dev))
            .unwrap();
        assert_eq!(dev2.keys, srv2.keys);
        assert_eq!(dev2.keys, dev_hs.keys);
    }

    /// Cross-check of the exporter: `ContextSet` (own HKDF-Expand) against the `lakers`
    /// exporter for the labels 0 and 1.
    #[test]
    fn exporter_matches_lakers() {
        let prk: [u8; 32] = core::array::from_fn(|i| (i * 3) as u8);
        let state = lakers::Completed {
            prk_out: [0; 32],
            prk_exporter: prk,
        };
        let mut crypto = Crypto::new(OsRng);
        let ctx = [0u8; lakers::MAX_KDF_CONTEXT_LEN];
        let set = ContextSet::from_prk_exporter(&prk).unwrap();
        let secret = lakers::edhoc_exporter(&state, &mut crypto, 0, &ctx, 0, 16);
        let salt = lakers::edhoc_exporter(&state, &mut crypto, 1, &ctx, 0, 8);
        assert_eq!(set.master_secret, secret[..16]);
        assert_eq!(set.master_salt, salt[..8]);
    }

    /// Section 8.3: a `message_2` that fails verification leaves the session usable.
    #[test]
    fn device_keeps_session_after_bad_message_2() {
        let r = start(false);
        let pinned = [r.srv.cred.as_slice()];
        let mut m3 = [0u8; MESSAGE_MAX];
        let run = |m2: &[u8], accept: Accept<'_>, m3: &mut [u8]| {
            r.isess.process_message_2(
                &mut OsRng,
                m2,
                r.dev.key.private_bytes(),
                &r.dev.cred,
                false,
                accept,
                m3,
            )
        };
        for i in 0..r.m2.len() {
            let mut bad = r.m2.clone();
            bad[i] ^= 0x01;
            assert!(
                run(&bad, Accept::Pinned(&pinned), &mut m3).is_err(),
                "byte {i}"
            );
        }
        assert!(run(&r.m2[..48], Accept::Pinned(&pinned), &mut m3).is_err());
        assert!(run(&[], Accept::Pinned(&pinned), &mut m3).is_err());
        assert!(run(&[0u8; 300], Accept::Pinned(&pinned), &mut m3).is_err());
        // A credential that is not pinned: same kid, other key; and no pinned credential.
        let other = party(&[0x0a]);
        let wrong = [other.cred.as_slice()];
        assert_eq!(
            run(&r.m2, Accept::Pinned(&wrong), &mut m3)
                .map(|_| ())
                .unwrap_err(),
            EdhocError::Verify
        );
        let other_kid = party(&[0x0b]);
        let wrong = [other_kid.cred.as_slice()];
        assert_eq!(
            run(&r.m2, Accept::Pinned(&wrong), &mut m3)
                .map(|_| ())
                .unwrap_err(),
            EdhocError::UnknownCredential
        );
        assert_eq!(
            run(&r.m2, Accept::Pinned(&[]), &mut m3)
                .map(|_| ())
                .unwrap_err(),
            EdhocError::UnknownCredential
        );
        // A by-reference message_2 is not accepted in the claim mode.
        assert!(run(&r.m2, Accept::AnyByValue, &mut m3).is_err());
        // Two pinned credentials: the second one matches.
        let two = [other.cred.as_slice(), r.srv.cred.as_slice()];
        assert!(run(&r.m2, Accept::Pinned(&two), &mut m3).is_ok());
        // After all failures the genuine message still verifies.
        assert!(run(&r.m2, Accept::Pinned(&pinned), &mut m3).is_ok());
        assert_eq!(
            run(&r.m2, Accept::Pinned(&pinned), &mut [0u8; 8])
                .map(|_| ())
                .unwrap_err(),
            EdhocError::Space
        );
    }

    /// Section 8.3: a `message_3` that fails verification leaves the server session in the
    /// state before `message_3`. This deviates from [RFC9528] Section 5.4.3.
    #[test]
    fn server_keeps_session_after_bad_message_3() {
        let r = start(false);
        let pinned = [r.srv.cred.as_slice()];
        let mut m3 = [0u8; MESSAGE_MAX];
        let (dev_hs, n3) = r
            .isess
            .process_message_2(
                &mut OsRng,
                &r.m2,
                r.dev.key.private_bytes(),
                &r.dev.cred,
                false,
                Accept::Pinned(&pinned),
                &mut m3,
            )
            .unwrap();
        let m3 = &m3[..n3];
        for i in 0..m3.len() {
            let mut bad = heapless::Vec::<u8, 64>::from_slice(m3).unwrap();
            bad[i] ^= 0x01;
            assert!(
                r.rsess
                    .process_message_3(&mut OsRng, &bad, lookup_for(&r.dev))
                    .is_err(),
                "byte {i}"
            );
        }
        assert!(r
            .rsess
            .process_message_3(&mut OsRng, &m3[..27], lookup_for(&r.dev))
            .is_err());
        assert!(r
            .rsess
            .process_message_3(&mut OsRng, &[], lookup_for(&r.dev))
            .is_err());
        // Unknown device, and a credential with the right kid and another key.
        assert_eq!(
            r.rsess
                .process_message_3(&mut OsRng, m3, |_| None)
                .map(|_| ())
                .unwrap_err(),
            EdhocError::UnknownCredential
        );
        let impostor = party(&KID_I);
        assert_eq!(
            r.rsess
                .process_message_3(&mut OsRng, m3, |_| Some(impostor.cred.clone()))
                .map(|_| ())
                .unwrap_err(),
            EdhocError::Verify
        );
        // A credential whose kid differs from ID_CRED_I is refused before the MAC check.
        let other_kid = party(&[1, 2, 3, 4, 5, 6, 7, 9]);
        assert_eq!(
            r.rsess
                .process_message_3(&mut OsRng, m3, |_| Some(other_kid.cred.clone()))
                .map(|_| ())
                .unwrap_err(),
            EdhocError::UnknownCredential
        );
        // A message_3 of another handshake fails.
        let r2 = start(false);
        let pinned2 = [r2.srv.cred.as_slice()];
        let mut other_m3 = [0u8; MESSAGE_MAX];
        let (_, n) = r2
            .isess
            .process_message_2(
                &mut OsRng,
                &r2.m2,
                r.dev.key.private_bytes(),
                &r.dev.cred,
                false,
                Accept::Pinned(&pinned2),
                &mut other_m3,
            )
            .unwrap();
        assert!(r
            .rsess
            .process_message_3(&mut OsRng, &other_m3[..n], lookup_for(&r.dev))
            .is_err());
        // The genuine message_3 still verifies.
        let srv_hs = r
            .rsess
            .process_message_3(&mut OsRng, m3, lookup_for(&r.dev))
            .unwrap();
        assert_eq!(srv_hs.keys, dev_hs.keys);
    }

    /// Section 8.7, step 3: credentials by value in the local claim.
    #[test]
    fn handshake_by_value() {
        let r = start(true);
        let mut m3 = [0u8; MESSAGE_MAX];
        let (dev_hs, n3) = r
            .isess
            .process_message_2(
                &mut OsRng,
                &r.m2,
                r.dev.key.private_bytes(),
                &r.dev.cred,
                true,
                Accept::AnyByValue,
                &mut m3,
            )
            .unwrap();
        assert_eq!(dev_hs.peer_cred, r.srv.cred);
        let mut seen = heapless::Vec::<u8, CRED_MAX>::new();
        let srv_hs = r
            .rsess
            .process_message_3(&mut OsRng, &m3[..n3], |id| match id {
                IdCred::Value(v) => {
                    seen = heapless::Vec::from_slice(v).unwrap();
                    Some(seen.clone())
                }
                IdCred::Kid(_) => None,
            })
            .unwrap();
        // The tool learns CRED_I and compares its hash with the label (step 4).
        assert_eq!(seen, r.dev.cred);
        assert_eq!(srv_hs.keys, dev_hs.keys);
        // A pinned list also accepts the by-value form of a pinned credential.
        let pinned = [r.srv.cred.as_slice()];
        assert!(r
            .isess
            .process_message_2(
                &mut OsRng,
                &r.m2,
                r.dev.key.private_bytes(),
                &r.dev.cred,
                false,
                Accept::Pinned(&pinned),
                &mut m3
            )
            .is_ok());
    }

    /// Deterministic pseudo-random bytes for robustness tests (xorshift, not cryptographic).
    fn noise(seed: &mut u64, out: &mut [u8]) {
        for b in out {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *b = *seed as u8;
        }
    }

    /// Untrusted input must not panic. `lakers` 0.8.0 panics on a public key that is no point
    /// of the curve and reads past a `message_3` with a non-canonical header; the checks of
    /// this module stop both.
    #[test]
    fn malformed_messages_do_not_panic() {
        let r = start(false);
        let srv = &r.srv;
        let mut m2 = [0u8; MESSAGE_MAX];
        let mut m3 = [0u8; MESSAGE_MAX];
        let mut seed = 0x1234_5678_9abc_def1u64;
        let pinned = [srv.cred.as_slice()];

        // message_1: every single-bit change, and the example of Appendix B whose G_X
        // (00 01 .. 1f) is no point of the curve.
        let mut go1 = |m1: &[u8]| {
            ResponderSession::start(
                &mut OsRng,
                m1,
                srv.key.private_bytes(),
                &srv.cred,
                false,
                C_R,
                &mut m2,
            )
            .map(|_| ())
        };
        for i in 0..r.m1.len() {
            for bit in [0x01u8, 0x80] {
                let mut bad = r.m1.clone();
                bad[i] ^= bit;
                let _ = go1(&bad);
            }
        }
        // A G_X that is no point of the curve: x = 01 01 .. 01.
        let mut off_curve = [0x01u8; 37];
        off_curve[..4].copy_from_slice(&[0x03, 0x02, 0x58, 0x20]);
        off_curve[36] = 0x00;
        assert_eq!(go1(&off_curve), Err(EdhocError::Message));
        // The message_1 of Appendix B (G_X = 00 01 .. 1f) is accepted by the format check.
        // SPEC-GAP: Appendix B calls this G_X "not a valid point". It is the x coordinate of a
        // point of P-256.
        let mut appendix_b = off_curve;
        for i in 0..32 {
            appendix_b[4 + i] = i as u8;
        }
        assert_eq!(go1(&appendix_b), Ok(()));
        // message_1 with random bytes after C_I (EAD position).
        for len in [1usize, 2, 3, 8, 40, 200] {
            let mut long = heapless::Vec::<u8, 256>::from_slice(&r.m1).unwrap();
            long.resize(37 + len, 0).unwrap();
            for _ in 0..8 {
                noise(&mut seed, &mut long[37..]);
                let _ = go1(&long);
            }
        }

        // message_2: random ciphertext_2 behind a valid G_Y. The attacker controls the
        // plaintext, because it knows the ephemeral key that it sent.
        let mut go2 = |m2: &[u8], accept: Accept<'_>| {
            r.isess
                .process_message_2(
                    &mut OsRng,
                    m2,
                    r.dev.key.private_bytes(),
                    &r.dev.cred,
                    false,
                    accept,
                    &mut m3,
                )
                .map(|_| ())
        };
        for len in [33usize, 34, 40, 47, 60, 134, 200, 253] {
            let mut bad = heapless::Vec::<u8, 256>::new();
            bad.extend_from_slice(&[0x58, len as u8]).unwrap();
            bad.extend_from_slice(&r.m2[2..34]).unwrap();
            bad.resize(2 + len, 0).unwrap();
            for _ in 0..40 {
                noise(&mut seed, &mut bad[34..]);
                assert!(go2(&bad, Accept::Pinned(&pinned)).is_err());
                assert!(go2(&bad, Accept::AnyByValue).is_err());
            }
        }
        // Non-canonical or truncated headers of message_2.
        for bad in [
            &[0x58u8, 0xff][..],
            &[0x59, 0x00, 0x2f],
            &[0x40],
            &[0x58, 0x20],
            &[0x5f],
        ] {
            assert_eq!(go2(bad, Accept::Pinned(&pinned)), Err(EdhocError::Message));
        }

        // message_3: headers that the library would accept or that make it read past the end.
        let mut genuine = [0u8; MESSAGE_MAX];
        let (_, n3) = r
            .isess
            .process_message_2(
                &mut OsRng,
                &r.m2,
                r.dev.key.private_bytes(),
                &r.dev.cred,
                false,
                Accept::Pinned(&pinned),
                &mut genuine,
            )
            .unwrap();
        let go3 = |m3: &[u8]| {
            r.rsess
                .process_message_3(&mut OsRng, m3, lookup_for(&r.dev))
                .map(|_| ())
        };
        let mut other_header = heapless::Vec::<u8, 64>::from_slice(&genuine[..n3]).unwrap();
        for first in [0x59u8, 0x00, 0x18, 0x78, 0x98, 0xff] {
            other_header[0] = first;
            assert_eq!(
                go3(&other_header),
                Err(EdhocError::Message),
                "header {first:#x}"
            );
        }
        for bad in [
            &[0x58u8, 0xff][..],
            &[0x58, 0xff, 0, 0],
            &[0x58],
            &[0x57],
            &[0x58, 0x17, 0],
        ] {
            assert_eq!(go3(bad), Err(EdhocError::Message));
        }
        let mut trailing = heapless::Vec::<u8, 64>::from_slice(&genuine[..n3]).unwrap();
        trailing.push(0).unwrap();
        assert_eq!(go3(&trailing), Err(EdhocError::Message));
        for len in [0usize, 1, 7, 8, 9, 26, 100, 250] {
            let mut bad = heapless::Vec::<u8, 256>::new();
            if len < 24 {
                bad.push(0x40 + len as u8).unwrap();
            } else {
                bad.extend_from_slice(&[0x58, len as u8]).unwrap();
            }
            let head = bad.len();
            bad.resize(head + len, 0).unwrap();
            for _ in 0..4 {
                noise(&mut seed, &mut bad[head..]);
                assert!(go3(&bad).is_err());
            }
        }
        assert!(go3(&genuine[..n3]).is_ok());
    }

    /// A CCS of exactly `CRED_MAX` bytes (long subject).
    fn big_party(kid: &[u8]) -> Party {
        let key = StaticKey::generate(&mut OsRng);
        let mut v = heapless::Vec::<u8, CRED_MAX>::new();
        v.extend_from_slice(&[0xa2, 0x02, 0x78, 106 - kid.len() as u8])
            .unwrap();
        v.resize(4 + 106 - kid.len(), b's').unwrap();
        v.extend_from_slice(&[
            0x08,
            0xa1,
            0x01,
            0xa5,
            0x01,
            0x02,
            0x02,
            0x40 | kid.len() as u8,
        ])
        .unwrap();
        v.extend_from_slice(kid).unwrap();
        v.extend_from_slice(&[0x20, 0x01, 0x21, 0x58, 0x20])
            .unwrap();
        v.extend_from_slice(&key.public_x).unwrap();
        v.extend_from_slice(&[0x22, 0x58, 0x20]).unwrap();
        v.extend_from_slice(&key.public_y).unwrap();
        assert_eq!(v.len(), CRED_MAX);
        Party { key, cred: v }
    }

    /// Builds a `message_2` with an EAD_2 item through the low-level functions of `lakers`.
    fn message_2_with_ead(
        m1: &[u8],
        srv: &Party,
        by_value: bool,
        critical: bool,
        ead_len: usize,
    ) -> Option<heapless::Vec<u8, MESSAGE_MAX>> {
        // The encoder of the library supports a message_2 of at most 255 content bytes.
        let id_cred = if by_value { srv.cred.len() + 2 } else { 1 };
        if 32 + 5 + id_cred + 9 + 1 + ead_len > 250 {
            return None;
        }
        let mut crypto = Crypto::new(OsRng);
        let (y, g_y) = crypto.p256_generate_key_pair();
        let start = ResponderStart {
            method: EDHOC_METHOD,
            y,
            g_y,
        };
        let (processing, _, _) =
            r_process_message_1(&start, &mut crypto, &message(m1).unwrap()).unwrap();
        let value = (ead_len > 0).then(|| {
            EdhocMessageBuffer::new_from_slice(&[0x55u8; MESSAGE_MAX][..ead_len]).unwrap()
        });
        let ead = Some(lakers::EADItem {
            label: 5,
            is_critical: critical,
            value,
        });
        let (_, m2) = r_prepare_message_2(
            &processing,
            &mut crypto,
            parse_lakers(&srv.cred).unwrap(),
            srv.key.private_bytes(),
            ConnId::from_slice(&C_R).unwrap(),
            transfer(by_value),
            &ead,
        )
        .ok()?;
        heapless::Vec::from_slice(m2.as_slice()).ok()
    }

    /// Section 8.2: an EAD item in `message_1`. The receiver ignores a non-critical item and
    /// rejects a critical one. The item follows `C_I`: label 5, or -5 for the critical form.
    #[test]
    fn ead_items_in_message_1() {
        let r = start(false);
        let run = |ead: &[u8]| {
            let mut m1 = r.m1.clone();
            m1.extend_from_slice(ead).unwrap();
            let mut m2 = [0u8; MESSAGE_MAX];
            ResponderSession::start(
                &mut OsRng,
                &m1,
                r.srv.key.private_bytes(),
                &r.srv.cred,
                false,
                C_R,
                &mut m2,
            )
            .map(|_| ())
        };
        assert_eq!(run(&[]), Ok(()));
        assert_eq!(run(&[0x05]), Ok(()));
        assert_eq!(run(&[0x05, 0x42, 1, 2]), Ok(()));
        assert_eq!(run(&[0x24]), Err(EdhocError::Message));
        assert_eq!(run(&[0x24, 0x42, 1, 2]), Err(EdhocError::Message));
    }

    /// Builds a `message_3` with an EAD_3 item through the low-level functions of `lakers`.
    fn message_3_with_ead(r: &Run, critical: bool) -> heapless::Vec<u8, MESSAGE_MAX> {
        let mut crypto = Crypto::new(OsRng);
        let state = WaitM2 {
            x: r.isess.x,
            h_message_1: r.isess.h_message_1,
        };
        let (processing, _, id_cred_r, _) =
            i_parse_message_2(&state, &mut crypto, &message(&r.m2).unwrap()).unwrap();
        let cred =
            credential_check_or_fetch(Some(parse_lakers(&r.srv.cred).unwrap()), id_cred_r).unwrap();
        let done =
            i_verify_message_2(&processing, &mut crypto, cred, r.dev.key.private_bytes()).unwrap();
        let ead = Some(lakers::EADItem {
            label: 5,
            is_critical: critical,
            value: None,
        });
        let cred_i = parse_lakers(&r.dev.cred).unwrap();
        let (_, m3, _) =
            i_prepare_message_3(&done, &mut crypto, cred_i, transfer(false), &ead).unwrap();
        heapless::Vec::from_slice(m3.as_slice()).unwrap()
    }

    /// Section 8.2: an EAD item in `message_3`. A critical item is rejected and the session
    /// stays usable (Section 8.3).
    #[test]
    fn ead_items_in_message_3() {
        let r = start(false);
        let critical = message_3_with_ead(&r, true);
        let plain = message_3_with_ead(&r, false);
        let run = |m3: &[u8]| {
            r.rsess
                .process_message_3(&mut OsRng, m3, lookup_for(&r.dev))
                .map(|h| h.keys)
        };
        assert_eq!(run(&critical).unwrap_err(), EdhocError::Message);
        let keys = run(&plain).unwrap();
        // The same message without the check of the item gives these keys: the item was the
        // only reason for the rejection.
        assert_eq!(run(&critical).unwrap_err(), EdhocError::Message);
        assert_eq!(run(&plain).unwrap(), keys);
    }

    /// Credentials at the size limit and EAD items of an unauthenticated peer. With the default
    /// buffer sizes of `lakers` 0.8.0 several of these cases panic; the workspace enables
    /// larger buffers (root `Cargo.toml`).
    #[test]
    fn large_credentials_and_ead_do_not_panic() {
        let dev = big_party(&KID_I);
        let srv = big_party(&[0x0a]);
        let impostor = big_party(&[0x0a]);
        let mut m1 = [0u8; 64];
        let (isess, n1) = InitiatorSession::start(&mut OsRng, 0, &mut m1).unwrap();
        let pinned = [srv.cred.as_slice()];
        let mut m3 = [0u8; MESSAGE_MAX];
        let mut built = 0;
        for by_value in [false, true] {
            for ead_len in [0usize, 1, 5, 20, 60, 100, 150, 190, 200] {
                // A genuine server with a non-critical EAD item: the item is ignored.
                if let Some(m2) = message_2_with_ead(&m1[..n1], &srv, by_value, false, ead_len) {
                    built += 1;
                    let r = isess.process_message_2(
                        &mut OsRng,
                        &m2,
                        dev.key.private_bytes(),
                        &dev.cred,
                        by_value,
                        Accept::Pinned(&pinned),
                        &mut m3,
                    );
                    assert!(r.is_ok(), "by_value {by_value} ead {ead_len}");
                    let any = isess.process_message_2(
                        &mut OsRng,
                        &m2,
                        dev.key.private_bytes(),
                        &dev.cred,
                        by_value,
                        Accept::AnyByValue,
                        &mut m3,
                    );
                    assert_eq!(any.is_ok(), by_value);
                }
                // A critical EAD item is rejected.
                if let Some(m2) = message_2_with_ead(&m1[..n1], &srv, by_value, true, ead_len) {
                    let r = isess.process_message_2(
                        &mut OsRng,
                        &m2,
                        dev.key.private_bytes(),
                        &dev.cred,
                        by_value,
                        Accept::Pinned(&pinned),
                        &mut m3,
                    );
                    assert_eq!(r.map(|_| ()).unwrap_err(), EdhocError::Message);
                }
                // A peer without the pinned key: the MAC check fails, without a panic.
                if let Some(m2) = message_2_with_ead(&m1[..n1], &impostor, by_value, false, ead_len)
                {
                    let r = isess.process_message_2(
                        &mut OsRng,
                        &m2,
                        dev.key.private_bytes(),
                        &dev.cred,
                        by_value,
                        Accept::Pinned(&pinned),
                        &mut m3,
                    );
                    assert!(r.is_err());
                }
            }
        }
        assert!(built >= 10, "only {built} messages were built");

        // Complete handshakes with credentials of the largest size, by reference and by value.
        for by_value in [false, true] {
            let mut m2 = [0u8; MESSAGE_MAX];
            let (rsess, n2) = ResponderSession::start(
                &mut OsRng,
                &m1[..n1],
                srv.key.private_bytes(),
                &srv.cred,
                by_value,
                C_R,
                &mut m2,
            )
            .unwrap();
            let accept = if by_value {
                Accept::AnyByValue
            } else {
                Accept::Pinned(&pinned)
            };
            let (dev_hs, n3) = isess
                .process_message_2(
                    &mut OsRng,
                    &m2[..n2],
                    dev.key.private_bytes(),
                    &dev.cred,
                    by_value,
                    accept,
                    &mut m3,
                )
                .unwrap();
            let srv_hs = rsess
                .process_message_3(&mut OsRng, &m3[..n3], |_| Some(dev.cred.clone()))
                .unwrap();
            assert_eq!(dev_hs.keys, srv_hs.keys);
        }
    }

    #[test]
    fn parameters_and_stored_sessions() {
        let mut m1 = [0u8; 64];
        for (c_i, raw) in [(0i8, 0x00u8), (23, 0x17), (-1, 0x20), (-24, 0x37)] {
            let (s, n) = InitiatorSession::start(&mut OsRng, c_i, &mut m1).unwrap();
            assert_eq!((n, m1[36], s.to_bytes()[64]), (37, raw, raw));
        }
        for c_i in [24i8, -25, 127, -128] {
            assert_eq!(
                InitiatorSession::start(&mut OsRng, c_i, &mut m1)
                    .map(|_| ())
                    .unwrap_err(),
                EdhocError::Parameter
            );
        }
        assert_eq!(
            InitiatorSession::start(&mut OsRng, 0, &mut [0u8; 36])
                .map(|_| ())
                .unwrap_err(),
            EdhocError::Space
        );
        let mut bad = [0u8; InitiatorSession::LEN];
        bad[64] = 0x18;
        assert!(InitiatorSession::from_bytes(&bad).is_err());
        assert!(ResponderSession::from_bytes(&[0u8; ResponderSession::LEN]).is_err());

        // The server rejects another method, another suite and malformed input.
        let srv = party(&[0x0a]);
        let (_, n) = InitiatorSession::start(&mut OsRng, 0, &mut m1).unwrap();
        let mut m2 = [0u8; MESSAGE_MAX];
        let mut go = |m1: &[u8]| {
            ResponderSession::start(
                &mut OsRng,
                m1,
                srv.key.private_bytes(),
                &srv.cred,
                false,
                C_R,
                &mut m2,
            )
            .map(|_| ())
        };
        assert!(go(&m1[..n]).is_ok());
        let mut method0 = m1;
        method0[0] = 0x00;
        assert!(go(&method0[..n]).is_err());
        let mut suite0 = m1;
        suite0[1] = 0x00;
        assert!(go(&suite0[..n]).is_err());
        assert!(go(&m1[..n - 1]).is_err());
        assert!(go(&[]).is_err());
        assert!(go(&[0xff; 37]).is_err());
    }
}
