//! Advertisement payload (Section 4.1).

use crate::consts::{PROFILE_L_UUID128, PROFILE_S_UUID16_TBD};
use crate::ids::Eid;

/// Flags octet of the advertisement payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvFlags {
    /// Bits 7-5. 1 for this document.
    pub version: u8,
    pub claim: bool,
    pub blob_wanted: bool,
    pub data_ready: bool,
}

impl AdvFlags {
    pub const fn v1() -> Self {
        AdvFlags {
            version: crate::VERSION,
            claim: false,
            blob_wanted: false,
            data_ready: false,
        }
    }
    pub fn to_byte(self) -> u8 {
        ((self.version & 0x07) << 5)
            | ((self.claim as u8) << 2)
            | ((self.blob_wanted as u8) << 1)
            | (self.data_ready as u8)
    }
    /// Reserved bits 4-3 are ignored.
    pub fn from_byte(b: u8) -> Self {
        AdvFlags {
            version: b >> 5,
            claim: b & 0x04 != 0,
            blob_wanted: b & 0x02 != 0,
            data_ready: b & 0x01 != 0,
        }
    }
}

/// Advertisement profile. The profile is replaceable: all users go through this enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// 16-bit UUID, 4-byte hint, 8-byte EID. The UUID is not assigned (Section 10).
    S,
    /// Interim profile: 128-bit UUID, 3-byte hint, 6-byte EID. Not for products.
    L,
}

impl Profile {
    pub const fn hint_len(self) -> usize {
        match self {
            Profile::S => 4,
            Profile::L => 3,
        }
    }
    pub const fn eid_len(self) -> usize {
        match self {
            Profile::S => 8,
            Profile::L => 6,
        }
    }
    pub const fn adv_len(self) -> usize {
        match self {
            Profile::S => 24,
            Profile::L => 31,
        }
    }
}

/// Content of one advertising event: the hint and EID of one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvPayload {
    pub flags: AdvFlags,
    /// The first `profile.hint_len()` bytes are valid; the rest is zero.
    pub hint: [u8; 4],
    /// EID as advertised (8 bytes in Profile S, 6 bytes in Profile L).
    pub eid: Eid,
}

impl AdvPayload {
    /// Builds the payload of `profile` from the full hint and the full EID.
    pub fn new(profile: Profile, flags: AdvFlags, hint: [u8; 4], eid: Eid) -> Self {
        match profile {
            Profile::S => AdvPayload { flags, hint, eid },
            Profile::L => AdvPayload {
                flags,
                hint: [hint[0], hint[1], hint[2], 0],
                eid: eid.truncated(),
            },
        }
    }
    /// True if the full `hint` of a server name matches the advertised hint.
    pub fn hint_matches(&self, profile: Profile, hint: &[u8; 4]) -> bool {
        let n = profile.hint_len();
        self.hint[..n] == hint[..n]
    }
}

/// Encodes the complete advertising data. Returns the number of bytes (24 or 31).
pub fn encode(profile: Profile, p: &AdvPayload, out: &mut [u8; 31]) -> usize {
    out[..3].copy_from_slice(&[0x02, 0x01, 0x06]);
    match profile {
        Profile::S => {
            let u = PROFILE_S_UUID16_TBD.to_le_bytes();
            out[3..7].copy_from_slice(&[0x03, 0x03, u[0], u[1]]);
            out[7..11].copy_from_slice(&[0x10, 0x16, u[0], u[1]]);
            out[11] = p.flags.to_byte();
            out[12..16].copy_from_slice(&p.hint);
            let e = p.eid.as_slice();
            let n = e.len().min(8);
            out[16..24].fill(0);
            out[16..16 + n].copy_from_slice(&e[..n]);
            24
        }
        Profile::L => {
            out[3] = 0x1b;
            out[4] = 0x21;
            for (i, b) in PROFILE_L_UUID128.iter().rev().enumerate() {
                out[5 + i] = *b;
            }
            out[21] = p.flags.to_byte();
            out[22..25].copy_from_slice(&p.hint[..3]);
            out[25..31].copy_from_slice(&p.eid.truncated().as_slice()[..6]);
            31
        }
    }
}

/// Length of the wake advertisement.
pub const WAKE_LEN: usize = 21;

/// Encodes the wake advertisement (Section 4.1): the flags and the list of service UUIDs with the
/// UUID of Profile L. A phone in the background finds devices by this list only.
pub fn encode_wake(out: &mut [u8; 31]) -> usize {
    out[..5].copy_from_slice(&[0x02, 0x01, 0x06, 0x11, 0x07]);
    for (o, b) in out[5..WAKE_LEN]
        .iter_mut()
        .zip(PROFILE_L_UUID128.iter().rev())
    {
        *o = *b;
    }
    WAKE_LEN
}

/// True for a wake advertisement. It has no payload, so [`parse`] returns `None` for it.
pub fn is_wake(ad: &[u8]) -> bool {
    let mut out = [0u8; 31];
    let n = encode_wake(&mut out);
    ad == &out[..n]
}

/// Finds the Courier service data in advertising data. Returns `None` for foreign or malformed
/// data and for a version that this implementation does not support (Section 2.4).
pub fn parse(ad: &[u8]) -> Option<(Profile, AdvPayload)> {
    let mut rest = ad;
    while let [len, tail @ ..] = rest {
        let len = *len as usize;
        if len == 0 || len > tail.len() {
            return None;
        }
        let (field, next) = tail.split_at(len);
        rest = next;
        let (ty, data) = (field[0], &field[1..]);
        let found = match ty {
            0x16 if data.len() == 2 + 13 && data[..2] == PROFILE_S_UUID16_TBD.to_le_bytes() => {
                let d = &data[2..];
                let eid = Eid::from_slice(&d[5..13])?;
                Some((
                    Profile::S,
                    AdvPayload {
                        flags: AdvFlags::from_byte(d[0]),
                        hint: [d[1], d[2], d[3], d[4]],
                        eid,
                    },
                ))
            }
            0x21 if data.len() == 16 + 10
                && data[..16].iter().rev().eq(PROFILE_L_UUID128.iter()) =>
            {
                let d = &data[16..];
                let eid = Eid::from_slice(&d[4..10])?;
                Some((
                    Profile::L,
                    AdvPayload {
                        flags: AdvFlags::from_byte(d[0]),
                        hint: [d[1], d[2], d[3], 0],
                        eid,
                    },
                ))
            }
            _ => None,
        };
        if let Some((profile, payload)) = found {
            if payload.flags.version != crate::VERSION {
                return None;
            }
            return Some((profile, payload));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx(s: &str) -> heapless::Vec<u8, 64> {
        let mut v = heapless::Vec::new();
        v.resize(s.len() / 2, 0).unwrap();
        hex::decode_to_slice(s, &mut v).unwrap();
        v
    }

    fn sample(profile: Profile) -> AdvPayload {
        let eid = Eid::from_slice(&hx("1b9c42e8442dce4d")).unwrap();
        let flags = AdvFlags {
            data_ready: true,
            ..AdvFlags::v1()
        };
        AdvPayload::new(profile, flags, crate::ids::hint("iot.example.com"), eid)
    }

    // Appendix B, "Advertisement".
    #[test]
    fn appendix_b_profile_s() {
        let mut out = [0u8; 31];
        let n = encode(Profile::S, &sample(Profile::S), &mut out);
        assert_eq!(
            &out[..n],
            &hx("0201060303ffff1016ffff217f263fb81b9c42e8442dce4d")[..]
        );
        assert_eq!(parse(&out[..n]), Some((Profile::S, sample(Profile::S))));
    }

    #[test]
    fn appendix_b_profile_l() {
        let mut out = [0u8; 31];
        let n = encode(Profile::L, &sample(Profile::L), &mut out);
        assert_eq!(
            &out[..n],
            &hx("0201061b21828981e8c95230b78a41d2b65a9516c6217f263f1b9c42e8442d")[..]
        );
        let (profile, p) = parse(&out[..n]).unwrap();
        assert_eq!((profile, p), (Profile::L, sample(Profile::L)));
        assert!(p.hint_matches(profile, &crate::ids::hint("iot.example.com")));
        assert!(!p.hint_matches(profile, &[0x7f, 0x26, 0x40, 0xb8]));
    }

    #[test]
    fn wake_has_the_uuid_list_and_no_payload() {
        let mut out = [0u8; 31];
        let n = encode_wake(&mut out);
        assert_eq!(
            &out[..n],
            &hx("0201061107828981e8c95230b78a41d2b65a9516c6")[..]
        );
        assert!(is_wake(&out[..n]) && !is_wake(&out[..n - 1]) && !is_wake(&out));
        assert_eq!(parse(&out[..n]), None);
    }

    #[test]
    fn rejects_foreign_truncated_and_other_versions() {
        let mut out = [0u8; 31];
        let n = encode(Profile::L, &sample(Profile::L), &mut out);
        assert_eq!(parse(&out[..n - 1]), None);
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&[0x02, 0x01, 0x06]), None);
        let mut other_uuid = out;
        other_uuid[5] ^= 1;
        assert_eq!(parse(&other_uuid[..n]), None);
        let mut v2 = out;
        v2[21] = (v2[21] & 0x1f) | (2 << 5);
        assert_eq!(parse(&v2[..n]), None);
        // Reserved bits are ignored.
        let mut reserved = out;
        reserved[21] |= 0x18;
        assert_eq!(parse(&reserved[..n]).unwrap().1, sample(Profile::L));
    }

    #[test]
    fn flags_round_trip() {
        for b in 0u8..=255 {
            let f = AdvFlags::from_byte(b);
            assert_eq!(f.to_byte(), b & 0xe7);
        }
    }
}
