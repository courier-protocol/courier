//! CBOR messages on the BLE hop and inside OSCORE (Sections 4.2 and 5.6).
//!
//! Encoders write deterministic CBOR ([RFC8949] Section 4.2.1). Decoders accept only definite
//! lengths, ignore unknown map keys (Section 2.4) and reject duplicate known keys. All sizes are
//! bounded; decoding does not allocate.

use crate::consts::{INFO_ENTRIES_MAX, SERVER_NAME_MAX, SERVER_NAME_MIN};
use crate::ids::Eid;
use minicbor::data::Type;
use minicbor::encode::write::Cursor;
use minicbor::{Decoder, Encoder};

/// Largest credential (`CRED_I`, `CRED_R`) in bytes. The limit comes from the EDHOC library:
/// `lakers` 0.8.0 holds `ID_CRED_x` in 192 bytes, and a credential by value needs 2 more bytes
/// than the credential.
pub const CRED_MAX: usize = 190;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CborError {
    /// Not well-formed, wrong type, indefinite length, duplicate key or trailing bytes.
    Malformed,
    /// A required key is missing.
    Missing,
    /// A value is outside the range that the CDDL allows.
    Range,
    /// The version is not supported (Section 2.4). The receiver ignores the message.
    Version,
    /// The output buffer is too small.
    Space,
}

impl From<minicbor::decode::Error> for CborError {
    fn from(_: minicbor::decode::Error) -> Self {
        CborError::Malformed
    }
}

impl<E> From<minicbor::encode::Error<E>> for CborError {
    fn from(_: minicbor::encode::Error<E>) -> Self {
        CborError::Space
    }
}

/// A validated `server-name` (Section 3.1): DNS host name in lowercase A-label form, 4 to 100
/// bytes, no trailing dot, no port, not an IP address literal.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServerName(heapless::String<SERVER_NAME_MAX>);

impl ServerName {
    pub fn new(name: &str) -> Result<Self, CborError> {
        let b = name.as_bytes();
        if b.len() < SERVER_NAME_MIN || b.len() > SERVER_NAME_MAX {
            return Err(CborError::Range);
        }
        let mut last_label_numeric = false;
        for label in name.split('.') {
            let l = label.as_bytes();
            if l.is_empty() || l.len() > 63 || l[0] == b'-' || l[l.len() - 1] == b'-' {
                return Err(CborError::Range);
            }
            if !l
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            {
                return Err(CborError::Range);
            }
            last_label_numeric = l.iter().all(|c| c.is_ascii_digit());
        }
        // SPEC-GAP: Section 3.1 forbids IP address literals and gives no test. A name whose last
        // label has only digits is rejected: no top-level domain is numeric, and every IPv4
        // literal has this form. IPv6 literals contain ':' and fail the character test.
        if last_label_numeric {
            return Err(CborError::Range);
        }
        let mut s = heapless::String::new();
        s.push_str(name).map_err(|_| CborError::Range)?;
        Ok(ServerName(s))
    }
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
    pub fn hint(&self) -> [u8; 4] {
        crate::ids::hint(self.as_str())
    }
}

/// Iterates over a definite-length map with uint keys. `f` returns `true` if it consumed the
/// value. Unknown keys and their values are skipped. A repeated key below 64 is an error.
pub(crate) fn read_map<'b>(
    d: &mut Decoder<'b>,
    mut f: impl FnMut(u64, &mut Decoder<'b>) -> Result<bool, CborError>,
) -> Result<(), CborError> {
    let n = d.map()?.ok_or(CborError::Malformed)?;
    let mut seen = 0u64;
    for _ in 0..n {
        let known = match d.datatype()? {
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
                let key = d.u64()?;
                if key < 64 {
                    if seen & (1 << key) != 0 {
                        return Err(CborError::Malformed);
                    }
                    seen |= 1 << key;
                }
                f(key, d)?
            }
            _ => {
                d.skip()?;
                false
            }
        };
        if !known {
            d.skip()?;
        }
    }
    Ok(())
}

pub(crate) fn finish(d: &Decoder<'_>) -> Result<(), CborError> {
    if d.position() == d.input().len() {
        Ok(())
    } else {
        Err(CborError::Malformed)
    }
}

pub(crate) fn read_array_len(d: &mut Decoder<'_>) -> Result<u64, CborError> {
    d.array()?.ok_or(CborError::Malformed)
}

pub(crate) fn read_true(d: &mut Decoder<'_>) -> Result<bool, CborError> {
    if d.bool()? {
        Ok(true)
    } else {
        Err(CborError::Range)
    }
}

pub(crate) fn read_fixed<const N: usize>(d: &mut Decoder<'_>) -> Result<[u8; N], CborError> {
    <[u8; N]>::try_from(d.bytes()?).map_err(|_| CborError::Range)
}

pub(crate) fn read_eid(d: &mut Decoder<'_>) -> Result<Eid, CborError> {
    Eid::from_slice(d.bytes()?).ok_or(CborError::Range)
}

pub(crate) fn read_name(d: &mut Decoder<'_>) -> Result<ServerName, CborError> {
    ServerName::new(d.str()?)
}

pub(crate) fn read_u32(d: &mut Decoder<'_>) -> Result<u32, CborError> {
    u32::try_from(d.u64()?).map_err(|_| CborError::Range)
}

/// One pair of server name and EID in `info` (Section 4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfoEntry {
    pub name: ServerName,
    pub eid: Eid,
}

/// The first message of a session (Section 4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    /// The index in this list is the entry index of the session.
    pub entries: heapless::Vec<InfoEntry, INFO_ENTRIES_MAX>,
    /// Largest message in bytes that the device accepts, at least 512.
    pub max_msg: u32,
    pub blob: bool,
    pub claim: bool,
}

impl Info {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CborError> {
        if self.entries.is_empty() || self.max_msg < 512 {
            return Err(CborError::Range);
        }
        let mut e = Encoder::new(Cursor::new(out));
        e.map(3 + self.blob as u64 + self.claim as u64)?;
        e.u8(0)?.u8(crate::VERSION)?;
        e.u8(1)?.array(self.entries.len() as u64)?;
        for entry in &self.entries {
            e.array(2)?
                .str(entry.name.as_str())?
                .bytes(entry.eid.as_slice())?;
        }
        e.u8(2)?.u32(self.max_msg)?;
        if self.blob {
            e.u8(3)?.bool(true)?;
        }
        if self.claim {
            e.u8(4)?.bool(true)?;
        }
        Ok(e.writer().position())
    }

    pub fn decode(b: &[u8]) -> Result<Info, CborError> {
        let mut d = Decoder::new(b);
        let mut version = None;
        let mut entries: Option<heapless::Vec<InfoEntry, INFO_ENTRIES_MAX>> = None;
        let mut max_msg = None;
        let (mut blob, mut claim) = (false, false);
        read_map(&mut d, |key, d| {
            match key {
                0 => version = Some(d.u64()?),
                1 => {
                    let n = read_array_len(d)?;
                    if n == 0 || n > INFO_ENTRIES_MAX as u64 {
                        return Err(CborError::Range);
                    }
                    let mut v = heapless::Vec::new();
                    for _ in 0..n {
                        if read_array_len(d)? != 2 {
                            return Err(CborError::Malformed);
                        }
                        let entry = InfoEntry {
                            name: read_name(d)?,
                            eid: read_eid(d)?,
                        };
                        v.push(entry).map_err(|_| CborError::Range)?;
                    }
                    entries = Some(v);
                }
                2 => max_msg = Some(read_u32(d)?),
                3 => blob = read_true(d)?,
                4 => claim = read_true(d)?,
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        if version.ok_or(CborError::Missing)? != crate::VERSION as u64 {
            return Err(CborError::Version);
        }
        let max_msg = max_msg.ok_or(CborError::Missing)?;
        if max_msg < 512 {
            return Err(CborError::Range);
        }
        Ok(Info {
            entries: entries.ok_or(CborError::Missing)?,
            max_msg,
            blob,
            claim,
        })
    }

    /// Index of the first entry whose name has the advertised hint and whose EID has the
    /// advertised form (Section 4.2). `hint_len` and the EID length come from the profile.
    pub fn find_advertised(&self, hint: &[u8], eid: &Eid) -> Option<usize> {
        self.entries.iter().position(|e| {
            let h = e.name.hint();
            hint.len() <= 4 && h[..hint.len()] == *hint && e.eid.matches_advertised(eid)
        })
    }
}

/// Result of a local claim in `ctl-up` key 5 (Section 8.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimResult {
    Success = 0,
    WrongCode = 1,
    NoPermission = 2,
}

/// Control message from device to server (Section 5.6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtlUp {
    /// EID counter when the message was created.
    pub n: u32,
    /// Version of the home record of this binding.
    pub home_version: u64,
    pub release: bool,
    /// Largest message that the device accepts. `None` means 512.
    pub max_msg: Option<u32>,
    pub claim_result: Option<ClaimResult>,
}

impl CtlUp {
    pub const MAX_LEN: usize = 32;

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CborError> {
        if matches!(self.max_msg, Some(m) if m < 512) {
            return Err(CborError::Range);
        }
        let mut e = Encoder::new(Cursor::new(out));
        let n = 2
            + self.release as u64
            + self.max_msg.is_some() as u64
            + self.claim_result.is_some() as u64;
        e.map(n)?;
        e.u8(1)?.u32(self.n)?;
        e.u8(2)?.u64(self.home_version)?;
        if self.release {
            e.u8(3)?.bool(true)?;
        }
        if let Some(m) = self.max_msg {
            e.u8(4)?.u32(m)?;
        }
        if let Some(r) = self.claim_result {
            e.u8(5)?.u8(r as u8)?;
        }
        Ok(e.writer().position())
    }

    pub fn decode(b: &[u8]) -> Result<CtlUp, CborError> {
        let mut d = Decoder::new(b);
        let (mut n, mut home_version) = (None, None);
        let mut out = CtlUp::default();
        read_map(&mut d, |key, d| {
            match key {
                1 => n = Some(read_u32(d)?),
                2 => home_version = Some(d.u64()?),
                3 => out.release = read_true(d)?,
                4 => {
                    let m = read_u32(d)?;
                    if m < 512 {
                        return Err(CborError::Range);
                    }
                    out.max_msg = Some(m);
                }
                5 => {
                    out.claim_result = Some(match d.u64()? {
                        0 => ClaimResult::Success,
                        1 => ClaimResult::WrongCode,
                        2 => ClaimResult::NoPermission,
                        _ => return Err(CborError::Range),
                    })
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        out.n = n.ok_or(CborError::Missing)?;
        out.home_version = home_version.ok_or(CborError::Missing)?;
        Ok(out)
    }
}

/// Home record (Section 5.6): the server of a binding and its accepted credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeRecord {
    /// Strictly increasing per binding.
    pub version: u64,
    pub name: ServerName,
    /// One or two accepted `CRED_R` values.
    pub cred_r: heapless::Vec<heapless::Vec<u8, CRED_MAX>, 2>,
}

impl HomeRecord {
    fn encode_into<W: minicbor::encode::Write>(&self, e: &mut Encoder<W>) -> Result<(), CborError> {
        if self.cred_r.is_empty() {
            return Err(CborError::Range);
        }
        e.map(3)?;
        e.u8(1)?.u64(self.version)?;
        e.u8(2)?.str(self.name.as_str())?;
        e.u8(3)?.array(self.cred_r.len() as u64)?;
        for c in &self.cred_r {
            e.bytes(c)?;
        }
        Ok(())
    }

    fn decode_from(d: &mut Decoder<'_>) -> Result<HomeRecord, CborError> {
        let (mut version, mut name, mut cred_r) = (None, None, None);
        read_map(d, |key, d| {
            match key {
                1 => version = Some(d.u64()?),
                2 => name = Some(read_name(d)?),
                3 => {
                    let n = read_array_len(d)?;
                    if n == 0 || n > 2 {
                        return Err(CborError::Range);
                    }
                    let mut v: heapless::Vec<heapless::Vec<u8, CRED_MAX>, 2> = heapless::Vec::new();
                    for _ in 0..n {
                        let c =
                            heapless::Vec::from_slice(d.bytes()?).map_err(|_| CborError::Range)?;
                        v.push(c).map_err(|_| CborError::Range)?;
                    }
                    cred_r = Some(v);
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        Ok(HomeRecord {
            version: version.ok_or(CborError::Missing)?,
            name: name.ok_or(CborError::Missing)?,
            cred_r: cred_r.ok_or(CborError::Missing)?,
        })
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CborError> {
        let mut e = Encoder::new(Cursor::new(out));
        self.encode_into(&mut e)?;
        Ok(e.writer().position())
    }

    pub fn decode(b: &[u8]) -> Result<HomeRecord, CborError> {
        let mut d = Decoder::new(b);
        let r = Self::decode_from(&mut d)?;
        finish(&d)?;
        Ok(r)
    }
}

/// Control message from server to device (Section 5.6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtlDown {
    pub rekey: bool,
    pub home: Option<HomeRecord>,
    /// Only in the local claim (Section 8.7).
    pub claim_code: Option<[u8; 16]>,
}

impl CtlDown {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CborError> {
        let mut e = Encoder::new(Cursor::new(out));
        e.map(self.rekey as u64 + self.home.is_some() as u64 + self.claim_code.is_some() as u64)?;
        if self.rekey {
            e.u8(1)?.bool(true)?;
        }
        if let Some(h) = &self.home {
            e.u8(2)?;
            h.encode_into(&mut e)?;
        }
        if let Some(c) = &self.claim_code {
            e.u8(3)?.bytes(c)?;
        }
        Ok(e.writer().position())
    }

    pub fn decode(b: &[u8]) -> Result<CtlDown, CborError> {
        let mut d = Decoder::new(b);
        let mut out = CtlDown::default();
        read_map(&mut d, |key, d| {
            match key {
                1 => out.rekey = read_true(d)?,
                2 => out.home = Some(HomeRecord::decode_from(d)?),
                3 => out.claim_code = Some(read_fixed::<16>(d)?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(n: usize) -> ServerName {
        // "aaaa....example.com" style name of exactly n bytes
        let mut s = heapless::String::<SERVER_NAME_MAX>::new();
        let tail = ".example.com";
        let mut left = n - tail.len();
        while left > 0 {
            let l = left.min(50);
            if !s.is_empty() {
                s.push('.').unwrap();
                left -= 1;
                if left == 0 {
                    s.pop();
                    s.push('a').unwrap();
                    break;
                }
            }
            let l = l.min(left);
            for _ in 0..l {
                s.push('a').unwrap();
            }
            left -= l;
        }
        s.push_str(tail).unwrap();
        assert_eq!(s.len(), n);
        ServerName::new(&s).unwrap()
    }

    fn info(entries: usize, name_len: usize, flags: bool) -> Info {
        let mut v = heapless::Vec::new();
        for i in 0..entries {
            let n = if name_len == 15 {
                ServerName::new("iot.example.com").unwrap()
            } else {
                name(name_len)
            };
            v.push(InfoEntry {
                name: n,
                eid: Eid::full([i as u8; 8]),
            })
            .unwrap();
        }
        Info {
            entries: v,
            max_msg: 512,
            blob: flags,
            claim: flags,
        }
    }

    // Appendix B, "GATT and gateway interface".
    #[test]
    fn appendix_b_info_sizes() {
        let mut out = [0u8; 1152];
        for (i, want) in [
            (info(1, 15, false), 35),
            (info(1, 100, false), 121),
            (info(4, 100, true), 461),
            (info(8, 100, true), 909),
        ] {
            let n = i.encode(&mut out).unwrap();
            assert_eq!(n, want);
            assert_eq!(Info::decode(&out[..n]).unwrap(), i);
        }
    }

    #[test]
    fn info_rejects() {
        let mut out = [0u8; 64];
        let n = info(1, 15, false).encode(&mut out).unwrap();
        // every truncation fails
        for cut in 0..n {
            assert!(Info::decode(&out[..cut]).is_err(), "cut {cut}");
        }
        // trailing byte
        out[n] = 0;
        assert_eq!(Info::decode(&out[..n + 1]), Err(CborError::Malformed));
        // unsupported version: a1 00 02 ...
        let mut v2 = out;
        assert_eq!(v2[1..3], [0x00, 0x01]);
        v2[2] = 0x02;
        assert_eq!(Info::decode(&v2[..n]), Err(CborError::Version));
        // max message below 512
        assert!(Info {
            max_msg: 511,
            ..info(1, 15, false)
        }
        .encode(&mut out)
        .is_err());
        // a3 00 01 01 80 02 19 02 00: no entries
        assert_eq!(
            Info::decode(&[0xa3, 0x00, 0x01, 0x01, 0x80, 0x02, 0x19, 0x02, 0x00]),
            Err(CborError::Range)
        );
        // duplicate key 0
        assert_eq!(
            Info::decode(&[0xa2, 0x00, 0x01, 0x00, 0x01]),
            Err(CborError::Malformed)
        );
        // indefinite map
        assert_eq!(
            Info::decode(&[0xbf, 0x00, 0x01, 0xff]),
            Err(CborError::Malformed)
        );
        // too small buffer
        assert_eq!(
            info(1, 15, false).encode(&mut [0u8; 34]),
            Err(CborError::Space)
        );
    }

    #[test]
    fn info_ignores_unknown_keys_and_finds_advertised() {
        // info(1 entry) plus key 16 => [1, 2] and key "x" => 0
        let mut base = [0u8; 64];
        let n = info(1, 15, false).encode(&mut base).unwrap();
        let mut ext = heapless::Vec::<u8, 96>::new();
        ext.push(0xa5).unwrap();
        ext.extend_from_slice(&base[1..n]).unwrap();
        ext.extend_from_slice(&[0x10, 0x82, 0x01, 0x02, 0x61, b'x', 0x00])
            .unwrap();
        let i = Info::decode(&ext).unwrap();
        assert_eq!(i, info(1, 15, false));
        let hint = crate::ids::hint("iot.example.com");
        assert_eq!(i.find_advertised(&hint, &Eid::full([0; 8])), Some(0));
        assert_eq!(i.find_advertised(&hint[..3], &Eid::short([0; 6])), Some(0));
        assert_eq!(i.find_advertised(&hint, &Eid::full([1; 8])), None);
        assert_eq!(i.find_advertised(&[0, 0, 0, 0], &Eid::full([0; 8])), None);
    }

    #[test]
    fn server_name_rules() {
        for ok in [
            "iot.example.com",
            "a.io",
            "xn--bcher-kva.example",
            "a-b.c1.de",
        ] {
            assert!(ServerName::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "a.b",
            "Iot.example.com",
            "iot.example.com.",
            ".example.com",
            "iot..com",
            "192.168.1.1",
            "10.0.0.1",
            "example.123",
            "[::1]",
            "::1",
            "host:443",
            "a_b.example",
            "-a.example",
            "a-.example",
            "ex ample.com",
            "",
        ] {
            assert!(ServerName::new(bad).is_err(), "{bad}");
        }
        assert!(ServerName::new(name(100).as_str()).is_ok());
        let mut long = heapless::String::<128>::new();
        long.push_str(name(100).as_str()).unwrap();
        long.push('a').unwrap();
        assert!(ServerName::new(&long).is_err());
    }

    #[test]
    fn appendix_b_ctl_up() {
        let mut out = [0u8; CtlUp::MAX_LEN];
        let c = CtlUp {
            n: 1000,
            home_version: 1,
            ..Default::default()
        };
        let n = c.encode(&mut out).unwrap();
        assert_eq!(n, 7);
        assert_eq!(CtlUp::decode(&out[..n]).unwrap(), c);
        // key 4 with 1152 adds 4 bytes
        let c4 = CtlUp {
            max_msg: Some(1152),
            ..c.clone()
        };
        let n4 = c4.encode(&mut out).unwrap();
        assert_eq!(n4, 11);
        assert_eq!(CtlUp::decode(&out[..n4]).unwrap(), c4);
        let all = CtlUp {
            n: u32::MAX,
            home_version: u64::MAX,
            release: true,
            max_msg: Some(512),
            claim_result: Some(ClaimResult::NoPermission),
        };
        let n = all.encode(&mut out).unwrap();
        assert!(n <= CtlUp::MAX_LEN);
        assert_eq!(CtlUp::decode(&out[..n]).unwrap(), all);
        // missing key 2; n above 32 bits; release = false; claim result 3
        assert_eq!(CtlUp::decode(&[0xa1, 0x01, 0x05]), Err(CborError::Missing));
        assert_eq!(
            CtlUp::decode(&[0xa2, 0x01, 0x1b, 0, 0, 0, 1, 0, 0, 0, 0, 0x02, 0x00]),
            Err(CborError::Range)
        );
        assert_eq!(
            CtlUp::decode(&[0xa3, 0x01, 0x05, 0x02, 0x00, 0x03, 0xf4]),
            Err(CborError::Range)
        );
        assert_eq!(
            CtlUp::decode(&[0xa3, 0x01, 0x05, 0x02, 0x00, 0x05, 0x03]),
            Err(CborError::Range)
        );
    }

    #[test]
    fn ctl_down_round_trip() {
        let mut out = [0u8; 600];
        assert_eq!(CtlDown::default().encode(&mut out).unwrap(), 1);
        assert_eq!(out[0], 0xa0);
        assert_eq!(CtlDown::decode(&[0xa0]).unwrap(), CtlDown::default());
        let mut cred_r = heapless::Vec::new();
        cred_r
            .push(heapless::Vec::from_slice(&[0xa5; 84]).unwrap())
            .unwrap();
        cred_r
            .push(heapless::Vec::from_slice(&[0x5a; CRED_MAX]).unwrap())
            .unwrap();
        let c = CtlDown {
            rekey: true,
            home: Some(HomeRecord {
                version: 7,
                name: ServerName::new("iot.example.com").unwrap(),
                cred_r,
            }),
            claim_code: Some([9; 16]),
        };
        let n = c.encode(&mut out).unwrap();
        assert_eq!(CtlDown::decode(&out[..n]).unwrap(), c);
        for cut in 0..n {
            assert!(CtlDown::decode(&out[..cut]).is_err());
        }
        // a credential of CRED_MAX + 1 bytes is rejected; three credentials are rejected
        let mut big = heapless::Vec::<u8, 256>::new();
        big.extend_from_slice(&[0xa1, 0x02, 0xa3, 0x01, 0x01, 0x02, 0x64])
            .unwrap();
        big.extend_from_slice(b"a.io").unwrap();
        big.extend_from_slice(&[0x03, 0x81, 0x58, CRED_MAX as u8 + 1])
            .unwrap();
        big.extend_from_slice(&[0u8; CRED_MAX + 1]).unwrap();
        assert_eq!(CtlDown::decode(&big), Err(CborError::Range));
        assert_eq!(
            CtlDown::decode(&[
                0xa1, 0x02, 0xa3, 0x01, 0x01, 0x02, 0x64, b'a', b'.', b'i', b'o', 0x03, 0x83, 0x40,
                0x40, 0x40
            ]),
            Err(CborError::Range)
        );
        // rekey = false is not in the CDDL
        assert_eq!(CtlDown::decode(&[0xa1, 0x01, 0xf4]), Err(CborError::Range));
        // claim code with 15 bytes
        let mut short = [0u8; 18];
        short[..3].copy_from_slice(&[0xa1, 0x03, 0x4f]);
        assert_eq!(CtlDown::decode(&short), Err(CborError::Range));
    }
}
