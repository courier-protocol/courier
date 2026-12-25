//! Key schedule of Section 8.4.

use courier_core::consts::EDHOC_EXPORTER_LABEL_TBD1;
use courier_core::ids::{self, Eid};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

/// Direction of a request. The value is the first byte of the ID Context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Direction {
    /// Request from device to server.
    Uplink = 0x01,
    /// Request from server to device.
    Downlink = 0x02,
}

/// Identifier of a context set in one binding. The device and the server number their sets
/// independently. A number is never used twice in one binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SetId(pub u32);

/// `EDHOC_Exporter(label, context, length)` of [RFC9528] Section 4.2.1:
/// HKDF-Expand(PRK_exporter, info, length) with info = CBOR sequence (label, context, length).
///
/// The `lakers` exporter takes the label as one byte and cannot express the label 32768 of
/// Section 8.4. This function therefore calls HKDF-Expand of the `hkdf` crate on the
/// `PRK_exporter` that `lakers` computed. A test compares it with the `lakers` exporter for the
/// labels 0 and 1, and with the vectors of Appendix B.
///
/// Returns `false` if `context` is longer than 23 bytes or `out` is longer than 255 bytes.
pub fn edhoc_exporter(prk_exporter: &[u8; 32], label: u32, context: &[u8], out: &mut [u8]) -> bool {
    if context.len() > 23 || out.len() > 255 {
        return false;
    }
    let mut info = [0u8; 5 + 1 + 23 + 2];
    let mut n = cbor_uint(&mut info, label);
    info[n] = 0x40 | context.len() as u8;
    n += 1;
    info[n..n + context.len()].copy_from_slice(context);
    n += context.len();
    n += cbor_uint(&mut info[n..], out.len() as u32);
    let ok = match Hkdf::<Sha256>::from_prk(prk_exporter) {
        Ok(hk) => hk.expand(&info[..n], out).is_ok(),
        Err(_) => false,
    };
    info.zeroize();
    ok
}

fn cbor_uint(buf: &mut [u8], v: u32) -> usize {
    if v < 24 {
        buf[0] = v as u8;
        1
    } else if v < 0x100 {
        buf[0] = 24;
        buf[1] = v as u8;
        2
    } else if v < 0x1_0000 {
        buf[0] = 25;
        buf[1..3].copy_from_slice(&(v as u16).to_be_bytes());
        3
    } else {
        buf[0] = 26;
        buf[1..5].copy_from_slice(&v.to_be_bytes());
        5
    }
}

/// The keys that one handshake produced for a binding (Section 8.4).
#[derive(Clone, PartialEq, Eq)]
pub struct ContextSet {
    pub(crate) master_secret: [u8; 16],
    pub(crate) master_salt: [u8; 8],
    k_eid: [u8; 16],
    k_kid: [u8; 16],
}

impl ContextSet {
    /// Length of the stored form.
    pub const LEN: usize = 56;

    /// Derives the context set from `PRK_exporter` of a completed handshake.
    pub fn from_prk_exporter(prk_exporter: &[u8; 32]) -> Option<ContextSet> {
        let mut s = ContextSet {
            master_secret: [0; 16],
            master_salt: [0; 8],
            k_eid: [0; 16],
            k_kid: [0; 16],
        };
        let ok = edhoc_exporter(prk_exporter, 0, &[], &mut s.master_secret)
            && edhoc_exporter(prk_exporter, 1, &[], &mut s.master_salt)
            && edhoc_exporter(
                prk_exporter,
                EDHOC_EXPORTER_LABEL_TBD1,
                &[0x01],
                &mut s.k_eid,
            )
            && edhoc_exporter(
                prk_exporter,
                EDHOC_EXPORTER_LABEL_TBD1,
                &[0x02],
                &mut s.k_kid,
            );
        ok.then_some(s)
    }

    /// Stored form: Master Secret, Master Salt, K_eid, K_kid. The bytes are secret.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[..16].copy_from_slice(&self.master_secret);
        b[16..24].copy_from_slice(&self.master_salt);
        b[24..40].copy_from_slice(&self.k_eid);
        b[40..].copy_from_slice(&self.k_kid);
        b
    }

    pub fn from_bytes(b: &[u8; Self::LEN]) -> ContextSet {
        let mut s = ContextSet {
            master_secret: [0; 16],
            master_salt: [0; 8],
            k_eid: [0; 16],
            k_kid: [0; 16],
        };
        s.master_secret.copy_from_slice(&b[..16]);
        s.master_salt.copy_from_slice(&b[16..24]);
        s.k_eid.copy_from_slice(&b[24..40]);
        s.k_kid.copy_from_slice(&b[40..]);
        s
    }

    /// `EID(n)` (Section 3.3).
    pub fn eid(&self, n: u32) -> Eid {
        ids::eid(&self.k_eid, n)
    }

    /// `kid(dir, i)` (Section 8.4).
    pub fn kid(&self, dir: Direction, index: u32) -> [u8; 7] {
        ids::kid(&self.k_kid, dir as u8, index)
    }
}

impl Drop for ContextSet {
    fn drop(&mut self) {
        self.master_secret.zeroize();
        self.master_salt.zeroize();
        self.k_eid.zeroize();
        self.k_kid.zeroize();
    }
}

impl core::fmt::Debug for ContextSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ContextSet { .. }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        hex::decode_to_slice(s, &mut out).unwrap();
        out
    }

    fn prk() -> [u8; 32] {
        let mut p = [0u8; 32];
        for (i, b) in p.iter_mut().enumerate() {
            *b = i as u8;
        }
        p
    }

    // Appendix B: PRK_exporter = 00 01 .. 1f, TBD1 = 32768.
    #[test]
    fn appendix_b_context_set() {
        let s = ContextSet::from_prk_exporter(&prk()).unwrap();
        assert_eq!(
            s.master_secret,
            hx::<16>("507ccdf782f18ae0879116ca125acb5a")
        );
        assert_eq!(s.master_salt, hx::<8>("5582780dd4647f61"));
        assert_eq!(s.k_eid, hx::<16>("fe223f6e9943e8cd9ac6b4874453bbbd"));
        assert_eq!(s.k_kid, hx::<16>("c6261a854678b59cc02757ba841be9c7"));
        assert_eq!(s.eid(5).as_slice(), hx::<8>("1b9c42e8442dce4d"));
        assert_eq!(s.kid(Direction::Uplink, 5), hx::<7>("f426b3116e6125"));
        assert_ne!(s.kid(Direction::Downlink, 5), s.kid(Direction::Uplink, 5));
        assert_eq!(ContextSet::from_bytes(&s.to_bytes()), s);
        let mut other = prk();
        other[0] ^= 1;
        assert_ne!(ContextSet::from_prk_exporter(&other).unwrap(), s);
    }

    #[test]
    fn exporter_limits_and_separation() {
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        assert!(edhoc_exporter(&prk(), 32768, &[1], &mut a));
        assert!(edhoc_exporter(&prk(), 32768, &[2], &mut b));
        assert_ne!(a, b);
        assert!(edhoc_exporter(&prk(), 32769, &[1], &mut b));
        assert_ne!(a, b);
        assert!(!edhoc_exporter(&prk(), 0, &[0; 24], &mut a));
        assert!(!edhoc_exporter(&prk(), 0, &[], &mut [0u8; 256]));
    }

    #[test]
    fn debug_hides_keys() {
        extern crate std;
        let s = ContextSet::from_prk_exporter(&prk()).unwrap();
        assert_eq!(std::format!("{s:?}"), "ContextSet { .. }");
    }
}
