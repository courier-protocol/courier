//! OSCORE protection with the contexts of Section 8.4, on top of `liboscore`.
//!
//! A context of this module has no state. Every request uses Partial IV 0, and a response uses
//! the nonce of its request and carries no Partial IV. The replay protection of OSCORE is
//! therefore not in this module: the caller keeps the record of processed indexes and the
//! response cache (Sections 5.4, 8.4). See the crate documentation.

use crate::keys::{ContextSet, Direction};
use coap_message::{MessageOption, MinimalWritableMessage, ReadableMessage};
use coap_message_implementations::inmemory_write::Message as WriteMessage;
use courier_core::coap::{
    Body, BodyBuilder, CODE_CHANGED, CODE_POST, OPT_EDHOC, OPT_OBSERVE, OPT_OSCORE,
};
use liboscore::{raw, AeadAlg, HkdfAlg, OscoreOption, PrimitiveContext, PrimitiveImmutables};

/// AES-CCM-16-64-128 (COSE algorithm 10).
const AEAD_ALG: i32 = 10;
/// HKDF SHA-256, identified by the COSE number of HMAC 256/256.
const HKDF_ALG: i32 = 5;
/// Length of the AEAD tag.
pub const TAG_LEN: usize = 8;
/// Outer code of a protected request ([RFC8613] Section 4.2).
pub const OUTER_REQUEST_CODE: u8 = CODE_POST;
/// Outer code of a protected response ([RFC8613] Section 4.2). `liboscore` writes 2.05; this
/// module returns the constant of the RFC. The outer code is not protected.
pub const OUTER_RESPONSE_CODE: u8 = CODE_CHANGED;
/// Longest Sender ID with AES-CCM-16-64-128: nonce length 13 minus 6.
pub const ID_MAX: usize = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OscoreError {
    /// A Sender ID, Recipient ID or ID Context is too long.
    Id,
    /// The OSCORE option does not have the form that Section 8.4 fixes for this context.
    Option,
    /// The message failed verification.
    Verify,
    /// The plaintext contains an option that must not be inside OSCORE, or is malformed.
    Plaintext,
    /// A buffer is too small.
    Space,
    /// The library reported an error while it protected a message.
    Protect,
}

/// Decrypted and verified message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plain<'a> {
    /// Inner code.
    pub code: u8,
    /// Inner options and payload. All options are authenticated.
    pub body: Body<'a>,
}

/// One OSCORE security context: the base context of a handshake, or the derived context of one
/// request (Section 8.4).
#[derive(Clone)]
pub struct OscoreContext {
    secret: [u8; 16],
    salt: [u8; 8],
    id_context: Option<[u8; 5]>,
    requester_id: heapless::Vec<u8, ID_MAX>,
    responder_id: heapless::Vec<u8, ID_MAX>,
}

impl core::fmt::Debug for OscoreContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OscoreContext { .. }")
    }
}

impl Drop for OscoreContext {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
        self.salt.zeroize();
    }
}

impl OscoreContext {
    /// The derived context of the request with index `index` in direction `dir`:
    /// ID Context = dir || uint32(index), Sender ID of the requester = kid(dir, index),
    /// Sender ID of the responder = empty.
    pub fn derived(set: &ContextSet, dir: Direction, index: u32) -> OscoreContext {
        let mut id_context = [0u8; 5];
        id_context[0] = dir as u8;
        id_context[1..].copy_from_slice(&index.to_be_bytes());
        let mut requester_id = heapless::Vec::new();
        // 7 bytes fit the capacity of 7.
        let _ = requester_id.extend_from_slice(&set.kid(dir, index));
        OscoreContext {
            secret: set.master_secret,
            salt: set.master_salt,
            id_context: Some(id_context),
            requester_id,
            responder_id: heapless::Vec::new(),
        }
    }

    /// The base context of [RFC9528] Appendix A.1 without ID Context. The device is the
    /// requester with Sender ID `c_r`; the server has Sender ID `c_i`. It protects only the
    /// combined request and its response.
    pub fn base(set: &ContextSet, c_i: &[u8], c_r: &[u8]) -> Result<OscoreContext, OscoreError> {
        Ok(OscoreContext {
            secret: set.master_secret,
            salt: set.master_salt,
            id_context: None,
            requester_id: heapless::Vec::from_slice(c_r).map_err(|_| OscoreError::Id)?,
            responder_id: heapless::Vec::from_slice(c_i).map_err(|_| OscoreError::Id)?,
        })
    }

    /// The `kid` that a request under this context carries.
    pub fn kid(&self) -> &[u8] {
        &self.requester_id
    }

    fn lib_context(&self, requester: bool) -> Result<PrimitiveContext, OscoreError> {
        let (sender, recipient) = if requester {
            (&self.requester_id, &self.responder_id)
        } else {
            (&self.responder_id, &self.requester_id)
        };
        let hkdf = HkdfAlg::from_number(HKDF_ALG).map_err(|_| OscoreError::Protect)?;
        let aead = AeadAlg::from_number(AEAD_ALG).map_err(|_| OscoreError::Protect)?;
        let immutables = PrimitiveImmutables::derive(
            hkdf,
            &self.secret,
            &self.salt,
            self.id_context.as_ref().map(|c| c.as_slice()),
            aead,
            sender,
            recipient,
        )
        .map_err(|_| OscoreError::Id)?;
        Ok(PrimitiveContext::new_from_fresh_material(immutables))
    }

    /// Request identity of this context: Partial IV 0.
    fn request_id(first_use: bool) -> raw::oscore_requestid_t {
        raw::oscore_requestid_t {
            used_bytes: 1,
            bytes: [0; 5],
            is_first_use: first_use,
        }
    }

    /// Writes the expected OSCORE option of a request: flag byte, Partial IV 0, kid.
    fn request_option(&self) -> heapless::Vec<u8, { 2 + ID_MAX }> {
        let mut v = heapless::Vec::new();
        // 0x08 = kid present, 0x01 = one byte of Partial IV. The capacity fits 2 + 7 bytes.
        let _ = v.extend_from_slice(&[0x09, 0x00]);
        let _ = v.extend_from_slice(&self.requester_id);
        v
    }

    /// Protects the one request of this context.
    ///
    /// `inner` holds the options and the payload that OSCORE encrypts. `out` receives the outer
    /// options and payload: the OSCORE option, the payload marker and the ciphertext. The outer
    /// code is [`OUTER_REQUEST_CODE`]. Returns the length written.
    pub fn protect_request(
        &self,
        code: u8,
        inner: &Body<'_>,
        out: &mut [u8],
    ) -> Result<usize, OscoreError> {
        if out.len() < protect_space(inner) {
            return Err(OscoreError::Space);
        }
        let mut ctx = self.lib_context(true)?;
        let mut outer_code = 0u8;
        let n = {
            let mut msg = WriteMessage::new(&mut outer_code, out);
            let (_, written) =
                liboscore::protect_request(&mut msg, &mut ctx, |m| write_plain(m, code, inner))
                    .map_err(|_| OscoreError::Space)?;
            written?;
            msg.finish()
        };
        // The library started at sequence number 0. Check the result before it leaves.
        let body = Body::parse(&out[..n]).map_err(|_| OscoreError::Protect)?;
        if body.option(OPT_OSCORE) != Some(self.request_option().as_slice()) {
            return Err(OscoreError::Protect);
        }
        Ok(n)
    }

    /// Verifies and decrypts the request of this context.
    ///
    /// `oscore_option` is the value of the OSCORE option and `ciphertext` the OSCORE payload of
    /// the received message. Other outer options are not passed in and have no effect, as
    /// Section 5.4 requires. `work` needs `ciphertext.len() + 16` bytes; `plain` receives the
    /// inner options and payload.
    ///
    /// The caller runs the duplicate rule of Section 5.4 first and records the request as
    /// processed before it acts on the result.
    pub fn unprotect_request<'p>(
        &self,
        oscore_option: &[u8],
        ciphertext: &[u8],
        work: &mut [u8],
        plain: &'p mut [u8],
    ) -> Result<Plain<'p>, OscoreError> {
        if oscore_option != self.request_option().as_slice() {
            return Err(OscoreError::Option);
        }
        let copied = self.open_request(oscore_option, ciphertext, work, plain)?;
        finish_plain(copied, plain)
    }

    /// [`Self::unprotect_request`] without the borrow of the result: returns the code and the
    /// length in `plain`. The caller checked the form of the option.
    pub(crate) fn open_request(
        &self,
        oscore_option: &[u8],
        ciphertext: &[u8],
        work: &mut [u8],
        plain: &mut [u8],
    ) -> Result<(u8, usize), OscoreError> {
        let mut ctx = self.lib_context(false)?;
        let n = stage(oscore_option, ciphertext, work)?;
        let mut code = OUTER_REQUEST_CODE;
        let mut msg = WriteMessage::new_from_existing(&mut code, &mut work[..n]);
        let option = OscoreOption::parse(oscore_option).map_err(|_| OscoreError::Option)?;
        let (_, copied) =
            liboscore::unprotect_request(&mut msg, option, &mut ctx, |p| read_plain(p, plain))
                .map_err(|_| OscoreError::Verify)?;
        copied
    }

    /// Protects the one response of this context. It uses the nonce of the request and carries
    /// an empty OSCORE option. `out` receives the outer options and payload. The outer code is
    /// [`OUTER_RESPONSE_CODE`].
    pub fn protect_response(
        &self,
        code: u8,
        inner: &Body<'_>,
        out: &mut [u8],
    ) -> Result<usize, OscoreError> {
        if out.len() < protect_space(inner) {
            return Err(OscoreError::Space);
        }
        let mut ctx = self.lib_context(false)?;
        let mut request_id = Self::request_id(true);
        let mut outer_code = 0u8;
        let n = {
            let mut msg = WriteMessage::new(&mut outer_code, out);
            let written = liboscore::protect_response(&mut msg, &mut ctx, &mut request_id, |m| {
                write_plain(m, code, inner)
            })
            .map_err(|_| OscoreError::Space)?;
            written?;
            msg.finish()
        };
        let body = Body::parse(&out[..n]).map_err(|_| OscoreError::Protect)?;
        if body.option(OPT_OSCORE) != Some(&[][..]) {
            return Err(OscoreError::Protect);
        }
        Ok(n)
    }

    /// Verifies and decrypts the response to the request of this context. The OSCORE option of
    /// a response MUST be empty.
    pub fn unprotect_response<'p>(
        &self,
        oscore_option: &[u8],
        ciphertext: &[u8],
        work: &mut [u8],
        plain: &'p mut [u8],
    ) -> Result<Plain<'p>, OscoreError> {
        if !oscore_option.is_empty() {
            return Err(OscoreError::Option);
        }
        let mut ctx = self.lib_context(true)?;
        let n = stage(oscore_option, ciphertext, work)?;
        let mut code = OUTER_RESPONSE_CODE;
        let mut request_id = Self::request_id(false);
        let mut msg = WriteMessage::new_from_existing(&mut code, &mut work[..n]);
        let option = OscoreOption::parse(oscore_option).map_err(|_| OscoreError::Option)?;
        let copied =
            liboscore::unprotect_response(&mut msg, &mut ctx, option, &mut request_id, |p| {
                read_plain(p, plain)
            })
            .map_err(|_| OscoreError::Verify)?;
        finish_plain(copied?, plain)
    }
}

/// Bytes that `protect_*` needs in `out` for a plaintext: outer OSCORE option (at most 10
/// bytes), marker, inner code, inner options, marker, payload and tag.
///
/// `liboscore` 0.2.7 panics when the output buffer is too small ("Truncation failed"). The
/// check keeps a short buffer of the caller from reaching the library.
pub fn protect_space(inner: &Body<'_>) -> usize {
    PROTECT_OVERHEAD + inner.options_raw().len() + inner.payload().len()
}

/// Upper bound of the bytes that OSCORE adds to the inner options and payload.
pub const PROTECT_OVERHEAD: usize = 10 + 1 + 1 + 1 + TAG_LEN + 3;

/// Builds the message that the library decrypts in place: OSCORE option, marker, ciphertext.
fn stage(oscore_option: &[u8], ciphertext: &[u8], work: &mut [u8]) -> Result<usize, OscoreError> {
    if ciphertext.len() < 1 + TAG_LEN {
        return Err(OscoreError::Verify);
    }
    BodyBuilder::new(work)
        .option(OPT_OSCORE, oscore_option)
        .payload(ciphertext)
        .map_err(|_| OscoreError::Space)
}

/// Options that are not encrypted by OSCORE (class U) or that this layer adds itself, and
/// Observe, which version 1 forbids (Section 5.1) and which the library would also write outside
/// the ciphertext. They must not appear in the plaintext given to `protect_*`.
fn is_outer_only(number: u16) -> bool {
    matches!(number, 3 | 7 | 35 | 39)
        || number == OPT_OBSERVE
        || number == OPT_OSCORE
        || number == OPT_EDHOC
}

/// Checks that OSCORE can protect these options. A caller that assigns an index runs this check
/// first, so that a wrong option does not use up the index.
pub fn check_plaintext(inner: &Body<'_>) -> Result<(), OscoreError> {
    if inner.options().any(|(n, _)| is_outer_only(n)) {
        Err(OscoreError::Plaintext)
    } else {
        Ok(())
    }
}

fn write_plain(
    m: &mut liboscore::ProtectedMessage,
    code: u8,
    inner: &Body<'_>,
) -> Result<(), OscoreError> {
    m.set_code(code);
    for (number, value) in inner.options() {
        if is_outer_only(number) {
            return Err(OscoreError::Plaintext);
        }
        m.add_option(number, value)
            .map_err(|_| OscoreError::Space)?;
    }
    if !inner.payload().is_empty() {
        m.set_payload(inner.payload())
            .map_err(|_| OscoreError::Space)?;
    }
    Ok(())
}

/// Copies the verified plaintext into `plain`. Returns the code and the length.
fn read_plain(
    p: &liboscore::ProtectedMessage,
    plain: &mut [u8],
) -> Result<(u8, usize), OscoreError> {
    let mut b = BodyBuilder::new(plain);
    for o in p.options() {
        b = b.option(o.number(), o.value());
    }
    let n = b.payload(p.payload()).map_err(|_| OscoreError::Space)?;
    Ok((p.code(), n))
}

pub(crate) fn finish_plain(
    copied: (u8, usize),
    plain: &mut [u8],
) -> Result<Plain<'_>, OscoreError> {
    let (code, n) = copied;
    let body = Body::parse(&plain[..n]).map_err(|_| OscoreError::Plaintext)?;
    Ok(Plain { code, body })
}

#[cfg(test)]
mod tests {
    use super::*;
    use courier_core::coap::{self, OPT_CONTENT_FORMAT, OPT_URI_PATH};

    fn hx(s: &str) -> heapless::Vec<u8, 128> {
        let mut v = heapless::Vec::new();
        v.resize(s.len() / 2, 0).unwrap();
        hex::decode_to_slice(s, &mut v).unwrap();
        v
    }

    fn set() -> ContextSet {
        let mut prk = [0u8; 32];
        for (i, b) in prk.iter_mut().enumerate() {
            *b = i as u8;
        }
        ContextSet::from_prk_exporter(&prk).unwrap()
    }

    fn inner<'a>(buf: &'a mut [u8], path: &[&str], cf: Option<u32>, payload: &[u8]) -> Body<'a> {
        let mut b = BodyBuilder::new(buf).path(path);
        if let Some(cf) = cf {
            b = b.option_uint(OPT_CONTENT_FORMAT, cf);
        }
        let n = b.payload(payload).unwrap();
        Body::parse(&buf[..n]).unwrap()
    }

    /// [RFC8613] Appendix C.4 (request, context C.1) and C.7 (response without Partial IV).
    /// The vector has Partial IV 20, so it runs against `liboscore` directly. It shows that the
    /// library produces the bytes of the RFC, including the response that reuses the request
    /// nonce.
    #[test]
    fn rfc8613_c4_c7_known_answer() {
        let secret = hx("0102030405060708090a0b0c0d0e0f10");
        let salt = hx("9e7ca92223786340");
        let im = PrimitiveImmutables::derive(
            HkdfAlg::from_number(HKDF_ALG).unwrap(),
            &secret,
            &salt,
            None,
            AeadAlg::from_number(AEAD_ALG).unwrap(),
            &[0x01],
            &[],
        )
        .unwrap();
        let mut server = PrimitiveContext::new_from_fresh_material(im);
        // 44 02 5d1f 00003974 | 39 6c6f63616c686f7374 62 0914 ff 612f1092f1776f1c1668b3825e
        let mut tail = hx("396c6f63616c686f7374620914ff612f1092f1776f1c1668b3825e");
        let mut code = 0x02u8;
        let mut msg = WriteMessage::new_from_existing(&mut code, &mut tail);
        let option = OscoreOption::parse(&[0x09, 0x14]).unwrap();
        let (mut request_id, (inner_code, path)) =
            liboscore::unprotect_request(&mut msg, option, &mut server, |p| {
                let path: heapless::Vec<u8, 8> = p
                    .options()
                    .find(|o| o.number() == OPT_URI_PATH)
                    .map(|o| heapless::Vec::from_slice(o.value()).unwrap())
                    .unwrap();
                (p.code(), path)
            })
            .unwrap();
        assert_eq!((inner_code, path.as_slice()), (0x01, &b"tv1"[..]));
        let mut out = [0u8; 64];
        let mut outer = 0u8;
        let mut msg = WriteMessage::new(&mut outer, &mut out);
        liboscore::protect_response(&mut msg, &mut server, &mut request_id, |m| {
            m.set_code(0x45);
            m.set_payload(b"Hello World!").unwrap();
        })
        .unwrap();
        let n = msg.finish();
        // 64 44 5d1f 00003974 | 90 ff dbaad1e9a7e7b2a813d3c31524378303cdafae119106
        assert_eq!(
            &out[..n],
            &hx("90ffdbaad1e9a7e7b2a813d3c31524378303cdafae119106")[..]
        );
    }

    /// [RFC8613] Appendix C.5 (no Master Salt), C.6 (ID Context, empty Sender ID) and C.8
    /// (response with Partial IV): the library opens and rejects the messages of the RFC. The
    /// changed copies differ in one byte of the ciphertext.
    #[test]
    fn rfc8613_c5_c6_c8() {
        let derive = |salt: &str, id_context: Option<&[u8]>, sender: &[u8], recipient: &[u8]| {
            PrimitiveContext::new_from_fresh_material(
                PrimitiveImmutables::derive(
                    HkdfAlg::from_number(HKDF_ALG).unwrap(),
                    &hx("0102030405060708090a0b0c0d0e0f10"),
                    &hx(salt),
                    id_context,
                    AeadAlg::from_number(AEAD_ALG).unwrap(),
                    sender,
                    recipient,
                )
                .unwrap(),
            )
        };
        let c6_context = hx("37cbf3210017a2d3");
        // Server side of C.5 and C.6: salt, ID Context, own ID, client ID, option, ciphertext.
        let requests = [
            (
                "",
                None,
                &[0x01][..],
                &[0x00][..],
                "091400",
                "4ed339a5a379b0b8bc731fffb0",
            ),
            (
                "9e7ca92223786340",
                Some(&c6_context[..]),
                &[0x01][..],
                &[][..],
                "19140837cbf3210017a2d3",
                "72cd7273fd331ac45cffbe55c3",
            ),
        ];
        for (salt, id_context, own, client, option, ciphertext) in requests {
            let (option, ciphertext) = (hx(option), hx(ciphertext));
            for change in [None, Some(0), Some(ciphertext.len() - 1)] {
                let mut server = derive(salt, id_context, own, client);
                let mut ct = ciphertext.clone();
                if let Some(i) = change {
                    ct[i] ^= 1;
                }
                let mut work = [0u8; 64];
                let n = stage(&option, &ct, &mut work).unwrap();
                let mut code = 0x02u8;
                let mut msg = WriteMessage::new_from_existing(&mut code, &mut work[..n]);
                let r = liboscore::unprotect_request(
                    &mut msg,
                    OscoreOption::parse(&option).unwrap(),
                    &mut server,
                    |p| {
                        let path = p
                            .options()
                            .find(|o| o.number() == OPT_URI_PATH)
                            .map(|o| o.value() == b"tv1");
                        (p.code(), path)
                    },
                );
                match (r, change) {
                    (Ok((_, plain)), None) => assert_eq!(plain, (0x01, Some(true))),
                    (Err(_), Some(_)) => {}
                    (r, _) => panic!("{}", r.is_ok()),
                }
            }
        }
        // C.8: the client of C.4 (Sender ID empty, Partial IV 20) gets a response with Partial IV.
        let mut client = derive("9e7ca92223786340", None, &[], &[0x01]);
        let mut request_id = raw::oscore_requestid_t {
            used_bytes: 1,
            bytes: [0, 0, 0, 0, 0x14],
            is_first_use: false,
        };
        let option = hx("0100");
        let mut work = [0u8; 64];
        let n = stage(
            &option,
            &hx("4d4c13669384b67354b2b6175ff4b8658c666a6cf88e"),
            &mut work,
        )
        .unwrap();
        let mut code = 0x44u8;
        let mut msg = WriteMessage::new_from_existing(&mut code, &mut work[..n]);
        let plain = liboscore::unprotect_response(
            &mut msg,
            &mut client,
            OscoreOption::parse(&option).unwrap(),
            &mut request_id,
            |p| (p.code(), p.payload() == b"Hello World!"),
        );
        assert_eq!(plain.ok(), Some((0x45, true)));
        // Courier responses carry no Partial IV. The layer refuses the option of C.8.
        let ctx = OscoreContext::base(&set(), &[0], &[1, 2, 3, 4]).unwrap();
        let r = ctx
            .unprotect_response(&option, &[0; 22], &mut [0u8; 64], &mut [0u8; 64])
            .map(|_| ());
        assert_eq!(r, Err(OscoreError::Option));
    }

    /// Section 8.4 and Appendix B: the derived context of uplink index 5.
    #[test]
    fn derived_context_matches_appendix_b() {
        let set = set();
        let ctx = OscoreContext::derived(&set, Direction::Uplink, 5);
        assert_eq!(ctx.kid(), &hx("f426b3116e6125")[..]);
        assert_eq!(ctx.id_context.unwrap(), hx("0100000005")[..]);

        let mut ib = [0u8; 32];
        let mut out = [0u8; 128];
        let n = ctx
            .protect_request(CODE_POST, &inner(&mut ib, &["a"], None, b"hello"), &mut out)
            .unwrap();
        let outer = Body::parse(&out[..n]).unwrap();
        // The OSCORE option is 9 bytes: 09 00 kid. The ID Context is not sent.
        assert_eq!(
            outer.option(OPT_OSCORE).unwrap(),
            &hx("0900f426b3116e6125")[..]
        );
        assert_eq!(outer.options().count(), 1);
        // Appendix B: uplink request with a one-character Uri-Path is 27 bytes + payload
        // (2 bytes header, 2 bytes token).
        assert_eq!(4 + n, 27 + 5);

        // Independent check of the key derivation of the library: AES-CCM of the RustCrypto
        // `ccm` crate with the Sender Key and Common IV of Appendix B opens the ciphertext.
        {
            use ccm::aead::{Aead, KeyInit, Payload};
            type Ccm = ccm::Ccm<aes::Aes128, ccm::consts::U8, ccm::consts::U13>;
            let key = hx("b8a4c9757ecac471a7042ecaee850155");
            let common_iv = hx("26e72b2d06d2dfd2e53aec0612");
            let mut nonce = [0u8; 13];
            nonce[0] = 7;
            nonce[1..8].copy_from_slice(ctx.kid());
            for i in 0..13 {
                nonce[i] ^= common_iv[i];
            }
            // external_aad = [1, [10], kid, piv, h''] in an Encrypt0 Enc_structure
            let mut aad = heapless::Vec::<u8, 64>::new();
            aad.extend_from_slice(&[0x83, 0x68]).unwrap();
            aad.extend_from_slice(b"Encrypt0").unwrap();
            aad.extend_from_slice(&[0x40, 0x4f, 0x85, 0x01, 0x81, 0x0a, 0x47])
                .unwrap();
            aad.extend_from_slice(ctx.kid()).unwrap();
            aad.extend_from_slice(&[0x41, 0x00, 0x40]).unwrap();
            let pt = Ccm::new_from_slice(&key)
                .unwrap()
                .decrypt(
                    (&nonce).into(),
                    Payload {
                        msg: outer.payload(),
                        aad: &aad,
                    },
                )
                .expect("the Sender Key of Appendix B opens the ciphertext");
            assert_eq!(pt[0], CODE_POST);
            assert_eq!(&pt[pt.len() - 5..], b"hello");
        }

        // Server side.
        let (mut work, mut plain) = ([0u8; 128], [0u8; 128]);
        let p = ctx
            .unprotect_request(
                outer.option(OPT_OSCORE).unwrap(),
                outer.payload(),
                &mut work,
                &mut plain,
            )
            .unwrap();
        assert_eq!(p.code, CODE_POST);
        assert!(p.body.path_is(&["a"]));
        assert_eq!(p.body.payload(), b"hello");
    }

    fn exchange(ctx: &OscoreContext) -> ([u8; 128], usize, [u8; 128], usize) {
        let mut ib = [0u8; 64];
        let mut req = [0u8; 128];
        let body = inner(
            &mut ib,
            &[".well-known", "courier"],
            Some(60),
            &[0xa2, 1, 0x19, 3, 0xe8, 2, 1],
        );
        let n = ctx.protect_request(CODE_POST, &body, &mut req).unwrap();
        let mut resp = [0u8; 128];
        let m = ctx
            .protect_response(coap::CODE_CHANGED, &Body::EMPTY, &mut resp)
            .unwrap();
        (req, n, resp, m)
    }

    #[test]
    fn byte_budgets_of_appendix_b() {
        let ctx = OscoreContext::derived(&set(), Direction::Uplink, 0);
        let (_, n, resp, m) = exchange(&ctx);
        // Control request with ctl-up (7 bytes): 54 bytes with header and 2-byte token.
        assert_eq!(4 + n, 54);
        // Response 2.04 without payload: 15 bytes.
        assert_eq!(4 + m, 15);
        assert_eq!(
            Body::parse(&resp[..m]).unwrap().option(OPT_OSCORE),
            Some(&[][..])
        );
        // Response with payload: 16 bytes + payload.
        let mut ib = [0u8; 16];
        let n = BodyBuilder::new(&mut ib).payload(&[1, 2, 3]).unwrap();
        let mut out = [0u8; 64];
        let m = ctx
            .protect_response(
                coap::CODE_CONTENT,
                &Body::parse(&ib[..n]).unwrap(),
                &mut out,
            )
            .unwrap();
        assert_eq!(4 + m, 16 + 3);
    }

    #[test]
    fn response_round_trip_and_rejections() {
        let set = set();
        let ctx = OscoreContext::derived(&set, Direction::Downlink, 7);
        let (req, n, resp, m) = exchange(&ctx);
        let req = Body::parse(&req[..n]).unwrap();
        let resp = Body::parse(&resp[..m]).unwrap();
        let (mut work, mut plain) = ([0u8; 128], [0u8; 128]);

        // A context that is derived again from the stored keys (as after a reboot) verifies.
        let again = OscoreContext::derived(
            &ContextSet::from_bytes(&set.to_bytes()),
            Direction::Downlink,
            7,
        );
        let p = again
            .unprotect_response(&[], resp.payload(), &mut work, &mut plain)
            .unwrap();
        assert_eq!((p.code, p.body.payload().len()), (coap::CODE_CHANGED, 0));
        let p = again
            .unprotect_request(
                req.option(OPT_OSCORE).unwrap(),
                req.payload(),
                &mut work,
                &mut plain,
            )
            .unwrap();
        assert!(p.body.path_is(&[".well-known", "courier"]));
        assert_eq!(p.body.option_uint(OPT_CONTENT_FORMAT), Some(60));
        assert_eq!(p.body.payload(), &[0xa2, 1, 0x19, 3, 0xe8, 2, 1]);

        // Every single-bit change of the ciphertext fails, for request and response.
        for (opt, ct, is_req) in [
            (req.option(OPT_OSCORE).unwrap(), req.payload(), true),
            (&[][..], resp.payload(), false),
        ] {
            for i in 0..ct.len() {
                let mut bad = heapless::Vec::<u8, 128>::from_slice(ct).unwrap();
                bad[i] ^= 0x01;
                let r = if is_req {
                    ctx.unprotect_request(opt, &bad, &mut work, &mut plain)
                        .map(|_| ())
                } else {
                    ctx.unprotect_response(opt, &bad, &mut work, &mut plain)
                        .map(|_| ())
                };
                assert_eq!(r, Err(OscoreError::Verify), "byte {i}");
            }
        }
        // Truncated ciphertext.
        assert_eq!(
            ctx.unprotect_response(&[], &resp.payload()[..8], &mut work, &mut plain)
                .map(|_| ()),
            Err(OscoreError::Verify)
        );
        assert_eq!(
            ctx.unprotect_response(&[], &[], &mut work, &mut plain)
                .map(|_| ()),
            Err(OscoreError::Verify)
        );

        // Another index, the other direction and another context set fail.
        let mut other_prk = [9u8; 32];
        other_prk[0] = 1;
        let other_set = ContextSet::from_prk_exporter(&other_prk).unwrap();
        for wrong in [
            OscoreContext::derived(&set, Direction::Downlink, 8),
            OscoreContext::derived(&set, Direction::Uplink, 7),
            OscoreContext::derived(&other_set, Direction::Downlink, 7),
        ] {
            assert!(wrong
                .unprotect_response(&[], resp.payload(), &mut work, &mut plain)
                .is_err());
            // With the kid of the genuine request forced in, the keys still differ.
            assert!(wrong
                .unprotect_request(
                    req.option(OPT_OSCORE).unwrap(),
                    req.payload(),
                    &mut work,
                    &mut plain
                )
                .is_err());
        }

        // A request is not accepted as a response and the reverse.
        assert!(ctx
            .unprotect_response(&[], req.payload(), &mut work, &mut plain)
            .is_err());
        assert!(ctx
            .unprotect_request(
                req.option(OPT_OSCORE).unwrap(),
                resp.payload(),
                &mut work,
                &mut plain
            )
            .is_err());

        // The OSCORE option must have the fixed form: Partial IV 0, the kid of the context,
        // no kid context; a response has an empty option.
        let good = req.option(OPT_OSCORE).unwrap();
        let mut piv1 = heapless::Vec::<u8, 16>::from_slice(good).unwrap();
        piv1[1] = 1;
        let mut kid = heapless::Vec::<u8, 16>::from_slice(good).unwrap();
        kid[8] ^= 1;
        let mut longer = heapless::Vec::<u8, 16>::from_slice(good).unwrap();
        longer.push(0).unwrap();
        for bad in [
            &piv1[..],
            &kid[..],
            &longer[..],
            &good[..8],
            &[][..],
            &[0x19, 0, 5, 1, 0, 0, 0, 7][..],
        ] {
            assert_eq!(
                ctx.unprotect_request(bad, req.payload(), &mut work, &mut plain)
                    .map(|_| ()),
                Err(OscoreError::Option)
            );
        }
        assert_eq!(
            ctx.unprotect_response(good, resp.payload(), &mut work, &mut plain)
                .map(|_| ()),
            Err(OscoreError::Option)
        );

        // Small buffers are errors, not panics.
        assert_eq!(
            ctx.unprotect_response(&[], resp.payload(), &mut [0u8; 4], &mut plain)
                .map(|_| ()),
            Err(OscoreError::Space)
        );
        assert_eq!(
            ctx.unprotect_request(good, req.payload(), &mut work, &mut [0u8; 4])
                .map(|_| ()),
            Err(OscoreError::Space)
        );
        // Every output size below the need is an error; the library is not reached.
        let mut ib = [0u8; 64];
        let body = inner(&mut ib, &["a"], Some(60), &[0; 40]);
        let mut out = [0u8; 128];
        let need = protect_space(&body);
        for size in 0..need {
            assert_eq!(
                ctx.protect_request(CODE_POST, &body, &mut out[..size]),
                Err(OscoreError::Space)
            );
            assert_eq!(
                ctx.protect_response(CODE_CHANGED, &body, &mut out[..size]),
                Err(OscoreError::Space)
            );
        }
        let n = ctx
            .protect_request(CODE_POST, &body, &mut out[..need])
            .unwrap();
        assert!(n + 3 <= need);
        assert!(ctx
            .protect_response(CODE_CHANGED, &body, &mut out[..need])
            .is_ok());
    }

    #[test]
    fn base_context_and_option_classes() {
        let set = set();
        let c_r = [0xde, 0xad, 0xbe, 0xef];
        let base = OscoreContext::base(&set, &[0x00], &c_r).unwrap();
        assert_eq!(base.kid(), &c_r);
        let (req, n, resp, m) = exchange(&base);
        let req = Body::parse(&req[..n]).unwrap();
        assert_eq!(
            req.option(OPT_OSCORE).unwrap(),
            &[0x09, 0x00, 0xde, 0xad, 0xbe, 0xef]
        );
        let (mut work, mut plain) = ([0u8; 128], [0u8; 128]);
        base.unprotect_request(
            req.option(OPT_OSCORE).unwrap(),
            req.payload(),
            &mut work,
            &mut plain,
        )
        .unwrap();
        let resp = Body::parse(&resp[..m]).unwrap();
        base.unprotect_response(&[], resp.payload(), &mut work, &mut plain)
            .unwrap();
        // The base context and a derived context of the same set do not open each other's
        // messages.
        let derived = OscoreContext::derived(&set, Direction::Uplink, 0);
        assert!(derived
            .unprotect_response(&[], resp.payload(), &mut work, &mut plain)
            .is_err());
        // IDs longer than 7 bytes are rejected.
        assert_eq!(
            OscoreContext::base(&set, &[0x00], &[0; 8]).map(|_| ()),
            Err(OscoreError::Id)
        );
        // Class U options and the OSCORE and EDHOC options are refused as plaintext.
        for number in [3u16, 6, 7, 9, 21, 35, 39] {
            let mut ib = [0u8; 16];
            let n = BodyBuilder::new(&mut ib)
                .option(number, &[1])
                .finish()
                .unwrap();
            let mut out = [0u8; 64];
            assert_eq!(
                base.protect_request(CODE_POST, &Body::parse(&ib[..n]).unwrap(), &mut out),
                Err(OscoreError::Plaintext),
                "option {number}"
            );
        }
    }
}
