//! Identifiers of Section 3 and the request hash of Section 5.4.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// An EID as advertised: 8 bytes (Profile S) or its first 6 bytes (Profile L).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Eid {
    len: u8,
    bytes: [u8; 8],
}

impl Eid {
    pub const fn full(bytes: [u8; 8]) -> Self {
        Eid { len: 8, bytes }
    }
    /// The 6-byte form of Profile L.
    pub fn short(first6: [u8; 6]) -> Self {
        let mut bytes = [0u8; 8];
        bytes[..6].copy_from_slice(&first6);
        Eid { len: 6, bytes }
    }
    /// Accepts 6 or 8 bytes.
    pub fn from_slice(b: &[u8]) -> Option<Self> {
        match b.len() {
            8 => {
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(b);
                Some(Eid { len: 8, bytes })
            }
            6 => {
                let mut bytes = [0u8; 8];
                bytes[..6].copy_from_slice(b);
                Some(Eid { len: 6, bytes })
            }
            _ => None,
        }
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
    pub fn len(&self) -> usize {
        self.len as usize
    }
    pub fn is_empty(&self) -> bool {
        false
    }
    /// The form that Profile L advertises.
    pub fn truncated(&self) -> Eid {
        let mut bytes = [0u8; 8];
        bytes[..6].copy_from_slice(&self.bytes[..6]);
        Eid { len: 6, bytes }
    }
    /// True if `advertised` is this EID or its 6-byte form.
    pub fn matches_advertised(&self, advertised: &Eid) -> bool {
        let n = advertised.len();
        n <= self.len() && self.bytes[..n] == advertised.bytes[..n]
    }
    /// Tag of this EID (Section 3.4).
    pub fn tag(&self) -> [u8; 8] {
        tag(self.as_slice())
    }
}

fn first<const N: usize>(digest: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&digest[..N]);
    out
}

/// `hint = SHA-256("courier hint" || 0x00 || server-name)[0..3]` (Section 3.1).
pub fn hint(server_name: &str) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(b"courier hint");
    h.update([0u8]);
    h.update(server_name.as_bytes());
    first(&h.finalize())
}

/// `EID(n) = HMAC-SHA-256(K_eid, uint32(n))[0..7]` (Section 3.3).
pub fn eid(k_eid: &[u8; 16], n: u32) -> Eid {
    // HMAC accepts keys of any length; the error branch is unreachable.
    let mut m = match Hmac::<Sha256>::new_from_slice(k_eid) {
        Ok(m) => m,
        Err(_) => return Eid::full([0; 8]),
    };
    m.update(&n.to_be_bytes());
    Eid::full(first(&m.finalize().into_bytes()))
}

/// `EID_hs = SHA-256("courier hs" || message_1)[0..7]` (Section 3.3).
pub fn eid_hs(message_1: &[u8]) -> Eid {
    let mut h = Sha256::new();
    h.update(b"courier hs");
    h.update(message_1);
    Eid::full(first(&h.finalize()))
}

/// `tag = SHA-256("courier tag" || eid)[0..7]`, `eid` as advertised (Section 3.4).
pub fn tag(eid_as_advertised: &[u8]) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(b"courier tag");
    h.update(eid_as_advertised);
    first(&h.finalize())
}

/// `msg-id = SHA-256(msg)[0..7]` (Section 3.5).
pub fn msg_id(msg: &[u8]) -> [u8; 8] {
    first(&Sha256::digest(msg))
}

/// `kid(dir, i) = HMAC-SHA-256(K_kid, dir || uint32(i))[0..6]` (Section 8.4).
pub fn kid(k_kid: &[u8; 16], dir: u8, index: u32) -> [u8; 7] {
    let mut m = match Hmac::<Sha256>::new_from_slice(k_kid) {
        Ok(m) => m,
        Err(_) => return [0; 7],
    };
    m.update(&[dir]);
    m.update(&index.to_be_bytes());
    first(&m.finalize().into_bytes())
}

/// `req-hash = SHA-256(uint8(L) || option || payload)` (Section 5.4).
///
/// `option` is the value of the OSCORE option, `payload` the complete CoAP payload.
/// Returns `None` if the option is longer than 255 bytes.
pub fn req_hash(option: &[u8], payload: &[u8]) -> Option<[u8; 32]> {
    let l = u8::try_from(option.len()).ok()?;
    let mut h = Sha256::new();
    h.update([l]);
    h.update(option);
    h.update(payload);
    Some(h.finalize().into())
}

/// SHA-256 of arbitrary data, for example the server session key `SHA-256(message_1)`
/// (Section 8.3) and the claim code hash (Section 8.7).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        hex::decode_to_slice(s, &mut out).unwrap();
        out
    }

    // Appendix B test vectors.
    #[test]
    fn appendix_b_hint() {
        assert_eq!(hint("iot.example.com"), hx::<4>("7f263fb8"));
        assert_ne!(hint("iot.example.org"), hx::<4>("7f263fb8"));
    }

    #[test]
    fn appendix_b_eid_and_tag() {
        let k_eid = hx::<16>("fe223f6e9943e8cd9ac6b4874453bbbd");
        let e = eid(&k_eid, 5);
        assert_eq!(e.as_slice(), hx::<8>("1b9c42e8442dce4d"));
        assert_eq!(e.tag(), hx::<8>("cf0105f9e6c3e847"));
        assert_ne!(eid(&k_eid, 6), e);
        // The tag of the 6-byte form differs: the tag covers the EID as advertised.
        assert_ne!(e.truncated().tag(), e.tag());
        assert!(e.matches_advertised(&e.truncated()));
        assert!(!e.truncated().matches_advertised(&e));
    }

    #[test]
    fn appendix_b_kid() {
        let k_kid = hx::<16>("c6261a854678b59cc02757ba841be9c7");
        assert_eq!(kid(&k_kid, 1, 5), hx::<7>("f426b3116e6125"));
        assert_ne!(kid(&k_kid, 2, 5), hx::<7>("f426b3116e6125"));
    }

    #[test]
    fn appendix_b_eid_hs() {
        let mut m1 = [0u8; 37];
        m1[..4].copy_from_slice(&[0x03, 0x02, 0x58, 0x20]);
        for i in 0..32 {
            m1[4 + i] = i as u8;
        }
        m1[36] = 0x00;
        assert_eq!(eid_hs(&m1).as_slice(), hx::<8>("0c0dc4386fcba54e"));
    }

    #[test]
    fn appendix_b_msg_id_and_req_hash() {
        let option = hx::<9>("0900f426b3116e6125");
        let mut payload = [0u8; 28];
        for (i, b) in payload[..20].iter_mut().enumerate() {
            *b = 0x10 + i as u8;
        }
        let build = |token: [u8; 2]| {
            let mut m = [0u8; 4 + 1 + 9 + 1 + 28];
            m[0] = 0x02;
            m[1] = 0x02;
            m[2..4].copy_from_slice(&token);
            m[4] = 0x99;
            m[5..14].copy_from_slice(&option);
            m[14] = 0xff;
            m[15..].copy_from_slice(&payload);
            m
        };
        let a = build([0xaa, 0xbb]);
        let b = build([0x12, 0x34]);
        assert_eq!(msg_id(&a), hx::<8>("6b029b4da0747015"));
        assert_eq!(msg_id(&b), hx::<8>("9b091a7916cf6a90"));
        let expect = hx::<32>("7089e3e912ca079809ed9d190408b689dcbd863a8aa3074f7cc219ffa5677f83");
        assert_eq!(req_hash(&option, &payload).unwrap(), expect);
        // The hash is taken from the parsed message, so both copies give the same value.
        for m in [a, b] {
            let msg = crate::coap::Message::parse(&m).unwrap();
            assert_eq!(msg.req_hash().unwrap(), expect);
        }
        // A changed payload gives another hash.
        payload[0] ^= 1;
        assert_ne!(req_hash(&option, &payload).unwrap(), expect);
    }
}
