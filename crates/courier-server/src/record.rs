//! Encoding of the stored records. Each record starts with a format version. Lengths are
//! explicit, and a record with missing or surplus bytes is malformed.

use crate::eid::{DevKey, Evidence};
use crate::store::Value;
use crate::SourcePrefix;
use courier_core::cbor::HomeRecord;
use courier_core::time::Instant;
use courier_security::edhoc::ResponderSession;
use courier_security::server::ProcessedUplink;
use courier_security::SetId;
use zeroize::Zeroizing;

const FORMAT: u8 = 1;

struct W(Vec<u8>);

impl W {
    fn new() -> W {
        // Larger than the records with keys, so that these do not leave copies in freed memory.
        let mut v = Vec::with_capacity(512);
        v.push(FORMAT);
        W(v)
    }
    fn raw(&mut self, b: &[u8]) -> &mut W {
        self.0.extend_from_slice(b);
        self
    }
    fn u8(&mut self, v: u8) -> &mut W {
        self.raw(&[v])
    }
    fn u32(&mut self, v: u32) -> &mut W {
        self.raw(&v.to_be_bytes())
    }
    fn u64(&mut self, v: u64) -> &mut W {
        self.raw(&v.to_be_bytes())
    }
    fn time(&mut self, t: Instant) -> &mut W {
        self.u64(t.as_millis())
    }
    fn bytes(&mut self, b: &[u8]) -> &mut W {
        self.u32(b.len() as u32).raw(b)
    }
    fn opt<T>(&mut self, v: Option<T>, f: impl FnOnce(&mut W, T)) -> &mut W {
        self.u8(v.is_some() as u8);
        if let Some(v) = v {
            f(self, v);
        }
        self
    }
    fn prefix(&mut self, p: SourcePrefix) -> &mut W {
        match p {
            SourcePrefix::V4(b) => self.u8(4).raw(&b),
            SourcePrefix::V6(b) => self.u8(6).raw(&b),
        }
    }
    fn end(&mut self) -> Value {
        Zeroizing::new(std::mem::take(&mut self.0))
    }
}

struct R<'a>(&'a [u8]);

impl<'a> R<'a> {
    fn new(b: &'a [u8]) -> Option<R<'a>> {
        let mut r = R(b);
        (r.u8()? == FORMAT).then_some(r)
    }
    fn raw(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.raw(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        self.array().map(|[b]| b)
    }
    fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }
    fn time(&mut self) -> Option<Instant> {
        self.u64().map(Instant::from_millis)
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()?;
        self.raw(n as usize)
    }
    fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        if self.flag()? {
            f(self).map(Some)
        } else {
            Some(None)
        }
    }
    fn prefix(&mut self) -> Option<SourcePrefix> {
        match self.u8()? {
            4 => self.array().map(SourcePrefix::V4),
            6 => self.array().map(SourcePrefix::V6),
            _ => None,
        }
    }
    fn end<T>(self, v: T) -> Option<T> {
        self.0.is_empty().then_some(v)
    }
}

/// Settings and evidence of a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Profile {
    pub cred_i: Vec<u8>,
    pub evidence: Option<Evidence>,
    /// Message limit from a verified `ctl-up`.
    pub max_msg: Option<u32>,
    /// Home record version that the device reported.
    pub home_version: Option<u64>,
    /// Home record that the device should adopt.
    pub home: Option<HomeRecord>,
    /// Largest cover of the tags for offline gateways. `None` uses the default of the server.
    pub offline_cover_s: Option<u32>,
}

impl Profile {
    pub fn new(cred_i: Vec<u8>) -> Self {
        Profile {
            cred_i,
            evidence: None,
            max_msg: None,
            home_version: None,
            home: None,
            offline_cover_s: None,
        }
    }

    pub fn encode(&self) -> Value {
        let mut home = [0u8; 1024];
        let home = self
            .home
            .as_ref()
            .and_then(|h| h.encode(&mut home).ok().map(|n| &home[..n]));
        W::new()
            .bytes(&self.cred_i)
            .opt(self.evidence, |w, e| {
                w.u32(e.low).u32(e.best_n).time(e.best_t);
            })
            .opt(self.max_msg, |w, v| {
                w.u32(v);
            })
            .opt(self.home_version, |w, v| {
                w.u64(v);
            })
            .opt(home, |w, v| {
                w.bytes(v);
            })
            .opt(self.offline_cover_s, |w, v| {
                w.u32(v);
            })
            .end()
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = R::new(b)?;
        let p = Profile {
            cred_i: r.bytes()?.to_vec(),
            evidence: r.opt(|r| {
                Some(Evidence {
                    low: r.u32()?,
                    best_n: r.u32()?,
                    best_t: r.time()?,
                })
            })?,
            max_msg: r.opt(R::u32)?,
            home_version: r.opt(R::u64)?,
            home: r.opt(|r| HomeRecord::decode(r.bytes()?).ok())?,
            offline_cover_s: r.opt(R::u32)?,
        };
        r.end(p)
    }
}

/// A late response that no sync response contained yet (Section 6.6): `msg-id` and token of the
/// uplink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Late {
    pub msg_id: [u8; 8],
    pub token: Vec<u8>,
}

pub(crate) fn encode_uplink(u: &ProcessedUplink, late: Option<&Late>) -> Value {
    W::new()
        .raw(&u.req_hash)
        .time(u.processed_at)
        .opt(u.response.as_ref(), |w, (code, rest)| {
            w.u8(*code).bytes(rest);
        })
        .opt(late, |w, l| {
            w.raw(&l.msg_id).bytes(&l.token);
        })
        .end()
}

pub(crate) fn decode_uplink(
    set: u32,
    index: u32,
    b: &[u8],
) -> Option<(ProcessedUplink, Option<Late>)> {
    let mut r = R::new(b)?;
    let u = ProcessedUplink {
        set: SetId(set),
        index,
        req_hash: r.array()?,
        processed_at: r.time()?,
        response: r.opt(|r| Some((r.u8()?, r.bytes()?.to_vec())))?,
    };
    let late = r.opt(|r| {
        Some(Late {
            msg_id: r.array()?,
            token: r.bytes()?.to_vec(),
        })
    })?;
    r.end((u, late))
}

/// A response whose context set was deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Retained {
    pub device: DevKey,
    pub until: Instant,
    pub code: u8,
    pub rest: Vec<u8>,
}

impl Retained {
    pub fn encode(&self) -> Value {
        W::new()
            .raw(&self.device)
            .time(self.until)
            .u8(self.code)
            .bytes(&self.rest)
            .end()
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = R::new(b)?;
        let v = Retained {
            device: r.array()?,
            until: r.time()?,
            code: r.u8()?,
            rest: r.bytes()?.to_vec(),
        };
        r.end(v)
    }
}

/// A handshake session (Section 8.3).
#[derive(Clone, Debug)]
pub(crate) struct Session {
    /// Creation times of the server are strictly increasing.
    pub created: Instant,
    pub c_r: [u8; 4],
    pub message_2: Vec<u8>,
    pub owner: Owner,
    pub state: SessionState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Owner {
    /// Unprotected handshake from this source prefix.
    Prefix(SourcePrefix),
    /// Key update of this device.
    KeyUpdate(DevKey),
}

impl Owner {
    /// The device part of the session key.
    pub fn key_device(&self) -> Option<DevKey> {
        match self {
            Owner::Prefix(_) => None,
            Owner::KeyUpdate(d) => Some(*d),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum SessionState {
    Pending {
        edhoc: ResponderSession,
        /// Failed combined requests. The stored value is never below the real one.
        failures: u32,
    },
    /// The combined request verified. The ephemeral key is erased.
    Complete {
        device: DevKey,
        at: Instant,
        req_hash: [u8; 32],
        code: u8,
        rest: Vec<u8>,
    },
}

impl Session {
    /// The device of a key update or of a completed handshake.
    pub fn device(&self) -> Option<DevKey> {
        match (self.owner, &self.state) {
            (_, SessionState::Complete { device, .. }) => Some(*device),
            (Owner::KeyUpdate(device), _) => Some(device),
            _ => None,
        }
    }

    pub fn encode(&self) -> Value {
        let mut w = W::new();
        w.time(self.created).raw(&self.c_r).bytes(&self.message_2);
        match self.owner {
            Owner::Prefix(p) => w.u8(0).prefix(p),
            Owner::KeyUpdate(d) => w.u8(1).raw(&d),
        };
        match &self.state {
            SessionState::Pending { edhoc, failures } => {
                let b = Zeroizing::new(edhoc.to_bytes());
                w.u8(0).raw(&b[..]).u32(*failures)
            }
            SessionState::Complete {
                device,
                at,
                req_hash,
                code,
                rest,
            } => w
                .u8(1)
                .raw(device)
                .time(*at)
                .raw(req_hash)
                .u8(*code)
                .bytes(rest),
        };
        w.end()
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = R::new(b)?;
        let (created, c_r, message_2) = (r.time()?, r.array()?, r.bytes()?.to_vec());
        let owner = match r.u8()? {
            0 => Owner::Prefix(r.prefix()?),
            1 => Owner::KeyUpdate(r.array()?),
            _ => return None,
        };
        let state = match r.u8()? {
            0 => {
                let edhoc = Zeroizing::new(r.array::<{ ResponderSession::LEN }>()?);
                let edhoc = ResponderSession::from_bytes(&edhoc)
                    .ok()
                    .filter(|s| *s.c_r() == c_r)?;
                SessionState::Pending {
                    edhoc,
                    failures: r.u32()?,
                }
            }
            1 => SessionState::Complete {
                device: r.array()?,
                at: r.time()?,
                req_hash: r.array()?,
                code: r.u8()?,
                rest: r.bytes()?.to_vec(),
            },
            _ => return None,
        };
        r.end(Session {
            created,
            c_r,
            message_2,
            owner,
            state,
        })
    }
}

/// A downlink request (Section 5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub handle: u64,
    pub token: [u8; 8],
    pub code: u8,
    /// Inner options and payload, for the repetition with an Echo value.
    pub inner: Vec<u8>,
    pub msg: Vec<u8>,
    pub ttl_s: u32,
    pub wake: bool,
    /// A control request with `ctl-down`. Its response carries `ctl-up`.
    pub control: bool,
    pub abandoned: bool,
    /// Repetitions with an Echo value.
    pub echoes: u8,
    /// Copies with tags of later EIDs in the last 6 h.
    pub copies: Vec<(Instant, SourcePrefix)>,
}

impl Request {
    pub fn encode(&self, device: DevKey, set: SetId, index: u32) -> Value {
        let mut w = W::new();
        w.raw(&device)
            .u32(set.0)
            .u32(index)
            .raw(&self.token)
            .u8(self.code)
            .bytes(&self.inner)
            .bytes(&self.msg);
        w.u32(self.ttl_s)
            .u8(self.wake as u8)
            .u8(self.control as u8)
            .u8(self.abandoned as u8)
            .u8(self.echoes);
        w.u32(self.copies.len() as u32);
        for (at, p) in &self.copies {
            w.time(*at).prefix(*p);
        }
        w.end()
    }

    pub fn decode(handle: u64, b: &[u8]) -> Option<(DevKey, SetId, u32, Self)> {
        let mut r = R::new(b)?;
        let (device, set, index) = (r.array()?, SetId(r.u32()?), r.u32()?);
        let mut q = Request {
            handle,
            token: r.array()?,
            code: r.u8()?,
            inner: r.bytes()?.to_vec(),
            msg: r.bytes()?.to_vec(),
            ttl_s: r.u32()?,
            wake: r.flag()?,
            control: r.flag()?,
            abandoned: r.flag()?,
            echoes: r.u8()?,
            copies: Vec::new(),
        };
        for _ in 0..r.u32()? {
            q.copies.push((r.time()?, r.prefix()?));
        }
        r.end((device, set, index, q))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use courier_core::cbor::ServerName;

    fn t(ms: u64) -> Instant {
        Instant::from_millis(ms)
    }

    /// Every shortened or extended record is malformed.
    fn strict(b: &[u8], ok: impl Fn(&[u8]) -> bool) {
        assert!(ok(b));
        for cut in 0..b.len() {
            assert!(!ok(&b[..cut]), "cut {cut}");
        }
        let mut long = b.to_vec();
        long.push(0);
        assert!(!ok(&long));
        long.pop();
        long[0] = 2;
        assert!(!ok(&long));
    }

    #[test]
    fn records_round_trip() {
        let home = HomeRecord {
            version: 9,
            name: ServerName::new("iot.example.com").unwrap(),
            cred_r: heapless::Vec::from_slice(&[heapless::Vec::from_slice(&[7; 90]).unwrap()])
                .unwrap(),
        };
        let full = Profile {
            cred_i: vec![1; 107],
            evidence: Some(Evidence {
                low: 5,
                best_n: 4,
                best_t: t(77),
            }),
            max_msg: Some(1152),
            home_version: Some(8),
            home: Some(home),
            offline_cover_s: Some(0),
        };
        for p in [full, Profile::new(vec![1, 2])] {
            let b = p.encode();
            assert_eq!(Profile::decode(&b), Some(p));
            strict(&b, |b| Profile::decode(b).is_some());
        }

        let late = Late {
            msg_id: [5; 8],
            token: vec![1, 2],
        };
        for (response, late) in [(None, None), (Some((0x44, vec![1, 2, 3])), Some(late))] {
            let u = ProcessedUplink {
                set: SetId(3),
                index: 9,
                req_hash: [6; 32],
                processed_at: t(5),
                response,
            };
            let b = encode_uplink(&u, late.as_ref());
            assert_eq!(decode_uplink(3, 9, &b), Some((u, late)));
            strict(&b, |b| decode_uplink(3, 9, b).is_some());
        }

        let x = Retained {
            device: [1; 8],
            until: t(9),
            code: 0x44,
            rest: vec![4; 20],
        };
        assert_eq!(Retained::decode(&x.encode()), Some(x.clone()));
        strict(&x.encode(), |b| Retained::decode(b).is_some());

        let q = Request {
            handle: 5,
            token: [2; 8],
            code: 2,
            inner: vec![1; 9],
            msg: vec![2; 30],
            ttl_s: 60,
            wake: true,
            control: false,
            abandoned: true,
            echoes: 1,
            copies: vec![
                (t(1), SourcePrefix::V4([1, 2, 3])),
                (t(2), SourcePrefix::V6([1; 6])),
            ],
        };
        let b = q.encode([3; 8], SetId(1), 7);
        assert_eq!(Request::decode(5, &b), Some(([3; 8], SetId(1), 7, q)));
        strict(&b, |b| Request::decode(5, b).is_some());

        let s = Session {
            created: t(4),
            c_r: [1, 2, 3, 4],
            message_2: vec![9; 49],
            owner: Owner::KeyUpdate([1; 8]),
            state: SessionState::Complete {
                device: [1; 8],
                at: t(6),
                req_hash: [2; 32],
                code: 0x44,
                rest: vec![1; 9],
            },
        };
        assert_eq!(Session::decode(&s.encode()).unwrap().encode(), s.encode());
        strict(&s.encode(), |b| Session::decode(b).is_some());
    }

    #[test]
    fn a_huge_length_does_not_allocate() {
        let mut b = vec![FORMAT];
        b.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(Profile::decode(&b), None);
    }
}
