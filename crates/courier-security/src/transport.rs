//! EDHOC messages as CoAP messages ([RFC9528] Appendix A.2, [RFC9668]) in the format of
//! Section 5.1 of `spec.md`.

use courier_core::coap::{
    assemble, Body, BodyBuilder, CoapError, Message, CF_CID_EDHOC, CF_EDHOC, CODE_CHANGED,
    CODE_POST, OPT_CONTENT_FORMAT, OPT_EDHOC, OPT_OSCORE,
};
use courier_core::consts::{CTL_URI_PATH, EDHOC_URI_PATH};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    Coap(CoapError),
    /// The message is not the expected EDHOC message.
    Format,
}

impl From<CoapError> for TransportError {
    fn from(e: CoapError) -> Self {
        TransportError::Coap(e)
    }
}

/// Inner options and payload of an EDHOC `message_1` request:
/// `POST /.well-known/edhoc`, Content-Format 65, payload `true || message_1`.
/// The same body is the plaintext of the key update request under CUR (Section 8.5).
pub fn message_1_body(message_1: &[u8], out: &mut [u8]) -> Result<usize, TransportError> {
    let mut payload = [0u8; 1 + crate::edhoc::MESSAGE_MAX];
    let p = payload
        .get_mut(..1 + message_1.len())
        .ok_or(TransportError::Format)?;
    p[0] = 0xf5;
    p[1..].copy_from_slice(message_1);
    Ok(BodyBuilder::new(out)
        .path(&EDHOC_URI_PATH)
        .option_uint(OPT_CONTENT_FORMAT, CF_CID_EDHOC as u32)
        .payload(p)?)
}

/// Extracts `message_1` from a request body (unprotected, or the plaintext of a key update).
pub fn parse_message_1_body<'a>(code: u8, body: &Body<'a>) -> Result<&'a [u8], TransportError> {
    if code != CODE_POST || !body.path_is(&EDHOC_URI_PATH) {
        return Err(TransportError::Format);
    }
    match body.payload() {
        [0xf5, m1 @ ..] if !m1.is_empty() => Ok(m1),
        _ => Err(TransportError::Format),
    }
}

/// The unprotected `message_1` request of an unprotected handshake (Section 8.2).
pub fn message_1_request(
    token: &[u8],
    message_1: &[u8],
    out: &mut [u8],
) -> Result<usize, TransportError> {
    let mut body = [0u8; 32 + crate::edhoc::MESSAGE_MAX];
    let n = message_1_body(message_1, &mut body)?;
    Ok(assemble(out, CODE_POST, token, &body[..n])?)
}

/// Inner options and payload of the `message_2` response: 2.04, Content-Format 64.
pub fn message_2_body(message_2: &[u8], out: &mut [u8]) -> Result<usize, TransportError> {
    Ok(BodyBuilder::new(out)
        .option_uint(OPT_CONTENT_FORMAT, CF_EDHOC as u32)
        .payload(message_2)?)
}

/// The unprotected `message_2` response.
pub fn message_2_response(
    token: &[u8],
    message_2: &[u8],
    out: &mut [u8],
) -> Result<usize, TransportError> {
    let mut body = [0u8; 8 + crate::edhoc::MESSAGE_MAX];
    let n = message_2_body(message_2, &mut body)?;
    Ok(assemble(out, CODE_CHANGED, token, &body[..n])?)
}

/// Extracts `message_2` from a response (unprotected, or the plaintext of a key update).
///
/// SPEC-GAP: Section 5.1 lets the device accept an unprotected `message_2` "that matches a
/// pending handshake by its token". It does not state the code. Only a 2.04 response without an
/// OSCORE option is taken as `message_2`; the EDHOC verification decides the rest.
pub fn parse_message_2_body<'a>(code: u8, body: &Body<'a>) -> Result<&'a [u8], TransportError> {
    if code != CODE_CHANGED || body.has_option(OPT_OSCORE) || body.payload().is_empty() {
        return Err(TransportError::Format);
    }
    Ok(body.payload())
}

/// Inner options of a control request: `POST /.well-known/courier`, Content-Format 60, with a
/// `ctl-up` or `ctl-down` payload (Section 5.6).
pub fn control_body(ctl: &[u8], out: &mut [u8]) -> Result<usize, TransportError> {
    Ok(BodyBuilder::new(out)
        .path(&CTL_URI_PATH)
        .option_uint(OPT_CONTENT_FORMAT, courier_core::coap::CF_CBOR as u32)
        .payload(ctl)?)
}

/// Builds the combined request of [RFC9668] from the protected control request.
///
/// `protected` is the output of `OscoreContext::protect_request` under the base context. The
/// result has the OSCORE option, the EDHOC option and the payload `message_3 || ciphertext`.
pub fn combined_request(
    token: &[u8],
    message_3: &[u8],
    protected: &[u8],
    out: &mut [u8],
) -> Result<usize, TransportError> {
    let body = Body::parse(protected)?;
    let option = body.option(OPT_OSCORE).ok_or(TransportError::Format)?;
    let mut payload = [0u8; courier_core::consts::MSG_MAX];
    let total = message_3.len() + body.payload().len();
    let p = payload.get_mut(..total).ok_or(TransportError::Format)?;
    p[..message_3.len()].copy_from_slice(message_3);
    p[message_3.len()..].copy_from_slice(body.payload());
    let mut rest = [0u8; courier_core::consts::MSG_MAX];
    let n = BodyBuilder::new(&mut rest)
        .option(OPT_OSCORE, option)
        .option(OPT_EDHOC, &[])
        .payload(p)?;
    Ok(assemble(out, CODE_POST, token, &rest[..n])?)
}

/// The parts of a combined request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Combined<'a> {
    /// `C_R`: the `kid` of the OSCORE option. The server finds the session with it.
    pub c_r: &'a [u8],
    pub oscore_option: &'a [u8],
    pub message_3: &'a [u8],
    pub ciphertext: &'a [u8],
}

/// True if the message carries the EDHOC option, which marks a combined request.
pub fn is_combined(msg: &Message<'_>) -> bool {
    msg.body.has_option(OPT_EDHOC) && msg.body.has_option(OPT_OSCORE)
}

/// Returns the content of `b` if `b` is exactly one CBOR byte string in the shortest
/// definite-length form, without trailing bytes.
///
/// EDHOC does not authenticate the CBOR header of `message_3`, and `lakers` 0.8.0 accepts other
/// headers. A gateway could then change the header of a combined request without an effect on
/// the verification, and the changed copy would have another `req-hash` than the genuine one
/// (Section 5.4). The server therefore accepts only the deterministic encoding.
pub fn canonical_bstr(b: &[u8]) -> Option<&[u8]> {
    let (head, len) = bstr_head(b)?;
    (b.len() == head + len).then(|| &b[head..])
}

/// Header length and content length of a byte string head in the shortest form.
fn bstr_head(b: &[u8]) -> Option<(usize, usize)> {
    match b {
        [h @ 0x40..=0x57, ..] => Some((1, (*h - 0x40) as usize)),
        [0x58, l, ..] if *l >= 24 => Some((2, *l as usize)),
        [0x59, hi, lo, ..] if *hi != 0 => Some((3, u16::from_be_bytes([*hi, *lo]) as usize)),
        _ => None,
    }
}

/// Splits a combined request ([RFC9668] Section 3.3.1). `message_3` is the first CBOR byte
/// string of the payload, in the shortest form.
pub fn split_combined<'a>(msg: &Message<'a>) -> Result<Combined<'a>, TransportError> {
    if !is_combined(msg) {
        return Err(TransportError::Format);
    }
    let oscore_option = msg.body.option(OPT_OSCORE).ok_or(TransportError::Format)?;
    // The option of a request under the base context: 09 00 C_R.
    let c_r = match oscore_option {
        [0x09, 0x00, kid @ ..] if !kid.is_empty() => kid,
        _ => return Err(TransportError::Format),
    };
    let payload = msg.body.payload();
    let (head, len) = bstr_head(payload).ok_or(TransportError::Format)?;
    let end = head.checked_add(len).ok_or(TransportError::Format)?;
    let message_3 = payload.get(..end).ok_or(TransportError::Format)?;
    let ciphertext = &payload[end..];
    if ciphertext.is_empty() {
        return Err(TransportError::Format);
    }
    Ok(Combined {
        c_r,
        oscore_option,
        message_3,
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::keys::ContextSet;
    use crate::oscore::OscoreContext;

    // Appendix B, "Messages".
    #[test]
    fn appendix_b_message_sizes() {
        let (m1, m2, m3) = ([0x11u8; 37], [0x22u8; 49], {
            let mut m = [0x33u8; 28];
            m[0] = 0x58;
            m[1] = 26;
            m
        });
        let mut out = [0u8; 256];
        let n = message_1_request(&[0xaa, 0xbb], &m1, &mut out).unwrap();
        assert_eq!(n, 63);
        let msg = Message::parse(&out[..n]).unwrap();
        assert_eq!(parse_message_1_body(msg.code, &msg.body).unwrap(), &m1);
        assert_eq!(msg.body.option_uint(OPT_CONTENT_FORMAT), Some(65));

        let n = message_2_response(&[0xaa, 0xbb], &m2, &mut out).unwrap();
        assert_eq!(n, 56);
        let msg = Message::parse(&out[..n]).unwrap();
        assert_eq!(parse_message_2_body(msg.code, &msg.body).unwrap(), &m2);

        // Combined request with a ctl-up of 7 bytes: 80 bytes.
        let set = ContextSet::from_prk_exporter(&[7; 32]).unwrap();
        let base = OscoreContext::base(&set, &[0x00], &[1, 2, 3, 4]).unwrap();
        let mut inner = [0u8; 64];
        let k = control_body(&[0xa2, 1, 0x19, 3, 0xe8, 2, 1], &mut inner).unwrap();
        let mut protected = [0u8; 128];
        let p = base
            .protect_request(
                CODE_POST,
                &Body::parse(&inner[..k]).unwrap(),
                &mut protected,
            )
            .unwrap();
        let n = combined_request(&[0xaa, 0xbb], &m3, &protected[..p], &mut out).unwrap();
        assert_eq!(n, 80);
        let msg = Message::parse(&out[..n]).unwrap();
        let c = split_combined(&msg).unwrap();
        assert_eq!((c.c_r, c.message_3), (&[1, 2, 3, 4][..], &m3[..]));
        let (mut work, mut plain) = ([0u8; 128], [0u8; 128]);
        let plain = base
            .unprotect_request(c.oscore_option, c.ciphertext, &mut work, &mut plain)
            .unwrap();
        assert!(plain.body.path_is(&CTL_URI_PATH));
        assert_eq!(plain.body.payload(), &[0xa2, 1, 0x19, 3, 0xe8, 2, 1]);

        // Key update: message_1 and message_2 inside OSCORE are 83 and 67 bytes.
        let cur = OscoreContext::derived(&set, crate::Direction::Uplink, 3);
        let k = message_1_body(&m1, &mut inner).unwrap();
        let p = cur
            .protect_request(
                CODE_POST,
                &Body::parse(&inner[..k]).unwrap(),
                &mut protected,
            )
            .unwrap();
        assert_eq!(4 + p, 83);
        let k = message_2_body(&m2, &mut inner).unwrap();
        let p = cur
            .protect_response(
                CODE_CHANGED,
                &Body::parse(&inner[..k]).unwrap(),
                &mut protected,
            )
            .unwrap();
        assert_eq!(4 + p, 67);
    }

    /// Size of a downlink with a home record, with an 8-byte token.
    fn home_record_downlink(name: &str, subjects: &[&str], kid_r: &[u8]) -> (usize, usize) {
        let key = crate::cred::StaticKey::from_private(&[7; 32]).unwrap();
        let mut cred_r = heapless::Vec::new();
        let mut cred_len = 0;
        for s in subjects {
            let mut c = [0u8; crate::cred::CRED_MAX];
            cred_len = key.ccs(s, kid_r, &mut c).unwrap();
            cred_r
                .push(heapless::Vec::from_slice(&c[..cred_len]).unwrap())
                .unwrap();
        }
        let name = courier_core::cbor::ServerName::new(name).unwrap();
        let home = courier_core::cbor::HomeRecord {
            version: 1,
            name,
            cred_r,
        };
        let ctl = courier_core::cbor::CtlDown {
            home: Some(home),
            ..Default::default()
        };
        let (mut c, mut inner, mut out) = ([0u8; 600], [0u8; 700], [0u8; 800]);
        let k = ctl.encode(&mut c).unwrap();
        let k = control_body(&c[..k], &mut inner).unwrap();
        let set = ContextSet::from_prk_exporter(&[7; 32]).unwrap();
        let ctx = OscoreContext::derived(&set, crate::Direction::Downlink, 0);
        let n = ctx
            .protect_request(CODE_POST, &Body::parse(&inner[..k]).unwrap(), &mut out)
            .unwrap();
        (cred_len, 2 + 8 + n)
    }

    #[test]
    fn appendix_b_home_record_downlinks() {
        let name = "iot.example.com";
        assert_eq!(home_record_downlink(name, &[name], &[0x0a]), (99, 178));
        // SPEC-GAP: Appendix B gives 535 bytes for a 100-byte name and two CRED_R with 100-byte
        // subject names. The encoding has 537 bytes. 535 results from 99-byte subject names.
        let name = std::format!("{}.{}", "a".repeat(49), "b".repeat(50));
        assert_eq!(
            home_record_downlink(&name, &[&name, &name], &[0x0a]),
            (185, 537)
        );
        let short = &name[1..];
        assert_eq!(
            home_record_downlink(&name, &[short, short], &[0x0a]),
            (184, 535)
        );
    }

    #[test]
    fn rejects_other_messages() {
        let mut out = [0u8; 256];
        // message_2 parser: wrong code, OSCORE option present, empty payload.
        let n = message_2_response(&[1, 2], &[0x22; 49], &mut out).unwrap();
        let msg = Message::parse(&out[..n]).unwrap();
        assert!(parse_message_2_body(0x81, &msg.body).is_err());
        assert!(parse_message_2_body(CODE_CHANGED, &Body::EMPTY).is_err());
        let mut b = [0u8; 16];
        let k = BodyBuilder::new(&mut b)
            .option(OPT_OSCORE, &[])
            .payload(&[1])
            .unwrap();
        assert!(parse_message_2_body(CODE_CHANGED, &Body::parse(&b[..k]).unwrap()).is_err());
        // message_1 parser: wrong path, missing `true`.
        assert!(parse_message_1_body(CODE_POST, &msg.body).is_err());
        let mut b = [0u8; 32];
        let k = BodyBuilder::new(&mut b)
            .path(&EDHOC_URI_PATH)
            .payload(&[0x03, 0x02])
            .unwrap();
        assert!(parse_message_1_body(CODE_POST, &Body::parse(&b[..k]).unwrap()).is_err());
        // Combined request: no EDHOC option; truncated message_3; no ciphertext; wrong option.
        let mk = |opt: &[u8], edhoc: bool, payload: &[u8], out: &mut [u8]| {
            let mut rest = [0u8; 64];
            let mut bb = BodyBuilder::new(&mut rest).option(OPT_OSCORE, opt);
            if edhoc {
                bb = bb.option(OPT_EDHOC, &[]);
            }
            let k = bb.payload(payload).unwrap();
            assemble(out, CODE_POST, &[1, 2], &rest[..k]).unwrap()
        };
        let good_opt = [0x09, 0x00, 1, 2, 3, 4];
        // 0x58 with a length below 24 and 0x59 with a length below 256 are not the shortest form.
        let cases: [(&[u8], bool, &[u8]); 8] = [
            (&good_opt, true, &[0x58, 0x01, 0xaa, 0xbb]),
            (&good_opt, true, &[0x59, 0x00, 0x01, 0xaa, 0xbb]),
            (&good_opt, false, &[0x41, 0xaa, 0xbb]),
            (&good_opt, true, &[0x45, 0xaa, 0xbb]),
            (&good_opt, true, &[0x41, 0xaa]),
            (&good_opt, true, &[0x01, 0xaa, 0xbb]),
            (&[0x09, 0x00], true, &[0x41, 0xaa, 0xbb]),
            (&[0x09, 0x01, 1, 2, 3, 4], true, &[0x41, 0xaa, 0xbb]),
        ];
        for (opt, edhoc, payload) in cases {
            let n = mk(opt, edhoc, payload, &mut out);
            assert!(split_combined(&Message::parse(&out[..n]).unwrap()).is_err());
        }
        let n = mk(&good_opt, true, &[0x41, 0xaa, 0xbb], &mut out);
        assert!(split_combined(&Message::parse(&out[..n]).unwrap()).is_ok());
        assert_eq!(canonical_bstr(&[0x42, 1, 2]), Some(&[1, 2][..]));
        assert_eq!(canonical_bstr(&[0x40]), Some(&[][..]));
        for bad in [
            &[0x42, 1][..],
            &[0x42, 1, 2, 3],
            &[0x58, 2, 1, 2],
            &[0x5f, 0x41, 1, 0xff],
            &[0x02],
            &[],
        ] {
            assert_eq!(canonical_bstr(bad), None);
        }
    }
}
