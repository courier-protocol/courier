//! Messages of the gateway and server interface (Sections 6.1 to 6.4 and 6.8). Needs `alloc`.
//!
//! These types describe the body of the current transport (HTTPS). The transport itself is
//! behind `courier_gateway::Transport`, so another transport can carry the same types.

use crate::cbor::{
    finish, read_array_len, read_eid, read_fixed, read_map, read_name, read_true, read_u32,
    CborError, ServerName,
};
use crate::consts::{
    CARRY_TIME_MAX_S, CONSENT_VALIDITY_DEFAULT_S, CONSENT_VALIDITY_MAX_S, CONSENT_VALIDITY_MIN_S,
    DOWNLINK_TTL_MAX_S, MSG_MAX, MSG_MIN, SIGHTING_INTERVAL_DEFAULT_S,
    SYNC_DOWNLINK_BUDGET_DEFAULT, TAGS_PER_DOWNLINK_MAX, WAIT_HELD_MAX, WAIT_NEAR_MAX,
};
use crate::ids::Eid;
use alloc::vec::Vec;
use minicbor::data::Type;
use minicbor::{Decoder, Encoder};

/// Body of `GET /.well-known/courier` (Section 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consent {
    pub versions: Vec<u64>,
    /// MUST equal the requested name.
    pub name: ServerName,
    /// Validity in seconds. `None` means 86400.
    pub validity: Option<u32>,
    pub blobs: bool,
    /// The server offers the wait resource (Section 6.8).
    pub wait: bool,
}

impl Consent {
    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        if self.versions.is_empty()
            || matches!(self.validity, Some(v) if v < CONSENT_VALIDITY_MIN_S)
        {
            return Err(CborError::Range);
        }
        let mut e = Encoder::new(Vec::new());
        e.map(2 + self.validity.is_some() as u64 + self.blobs as u64 + self.wait as u64)?;
        e.u8(0)?.array(self.versions.len() as u64)?;
        for v in &self.versions {
            e.u64(*v)?;
        }
        e.u8(1)?.str(self.name.as_str())?;
        if let Some(v) = self.validity {
            e.u8(2)?.u32(v)?;
        }
        if self.blobs {
            e.u8(3)?.bool(true)?;
        }
        if self.wait {
            e.u8(4)?.bool(true)?;
        }
        Ok(e.into_writer())
    }

    pub fn decode(b: &[u8]) -> Result<Consent, CborError> {
        let mut d = Decoder::new(b);
        let (mut versions, mut name, mut validity) = (None, None, None);
        let (mut blobs, mut wait) = (false, false);
        read_map(&mut d, |key, d| {
            match key {
                0 => {
                    let n = read_array_len(d)?;
                    if n == 0 || n > 32 {
                        return Err(CborError::Range);
                    }
                    let mut v = Vec::new();
                    for _ in 0..n {
                        v.push(d.u64()?);
                    }
                    versions = Some(v);
                }
                1 => name = Some(read_name(d)?),
                2 => {
                    let v = read_u32(d)?;
                    if v < CONSENT_VALIDITY_MIN_S {
                        return Err(CborError::Range);
                    }
                    validity = Some(v);
                }
                3 => blobs = read_true(d)?,
                4 => wait = read_true(d)?,
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        Ok(Consent {
            versions: versions.ok_or(CborError::Missing)?,
            name: name.ok_or(CborError::Missing)?,
            validity,
            blobs,
            wait,
        })
    }

    /// Validity in seconds: the default without key 2, at most 604800.
    pub fn validity_secs(&self) -> u32 {
        self.validity
            .unwrap_or(CONSENT_VALIDITY_DEFAULT_S)
            .min(CONSENT_VALIDITY_MAX_S)
    }

    /// The check of Section 6.1 on the body: the name equals the requested name and the server
    /// lists the version of this implementation.
    pub fn accepts(&self, requested: &ServerName) -> bool {
        self.name == *requested && self.versions.contains(&(crate::VERSION as u64))
    }
}

/// Latitude and longitude in 1e-4 degrees (WGS 84), accuracy in metres.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Location {
    pub lat: i32,
    pub lon: i32,
    pub accuracy: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sighting {
    pub eid: Eid,
    /// Seconds since the gateway received the advertisement. `None` if unknown.
    pub age: Option<u32>,
    pub rssi: Option<i16>,
    pub location: Option<Location>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uplink {
    /// EID that the entry had in `info`.
    pub eid: Eid,
    pub age: Option<u32>,
    pub msg: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncRequest {
    pub sightings: Vec<Sighting>,
    pub uplinks: Vec<Uplink>,
    /// Largest sum of downlink message bytes that the gateway accepts. `None` means 16384.
    pub downlink_budget: Option<u32>,
    /// Carry time in seconds. `None` means 0.
    pub carry_time: Option<u32>,
}

fn write_age<W: minicbor::encode::Write>(
    e: &mut Encoder<W>,
    age: Option<u32>,
) -> Result<(), minicbor::encode::Error<W::Error>> {
    match age {
        Some(a) => e.u32(a)?,
        None => e.null()?,
    };
    Ok(())
}

fn read_age(d: &mut Decoder<'_>) -> Result<Option<u32>, CborError> {
    if d.datatype()? == Type::Null {
        d.null()?;
        Ok(None)
    } else {
        // An age above 32 bits is treated as the largest value. `age` is an untrusted statement.
        Ok(Some(u32::try_from(d.u64()?).unwrap_or(u32::MAX)))
    }
}

/// A CDDL `int`. `None` if the value is outside the range of `T`.
fn read_int<T: TryFrom<i128>>(d: &mut Decoder<'_>) -> Result<Option<T>, CborError> {
    Ok(T::try_from(i128::from(d.int()?)).ok())
}

fn read_msg(d: &mut Decoder<'_>) -> Result<Vec<u8>, CborError> {
    let b = d.bytes()?;
    if b.len() < MSG_MIN || b.len() > MSG_MAX {
        return Err(CborError::Range);
    }
    Ok(b.to_vec())
}

impl SyncRequest {
    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        if matches!(self.carry_time, Some(c) if c > CARRY_TIME_MAX_S) {
            return Err(CborError::Range);
        }
        let mut e = Encoder::new(Vec::new());
        e.map(
            1 + !self.sightings.is_empty() as u64
                + !self.uplinks.is_empty() as u64
                + self.downlink_budget.is_some() as u64
                + self.carry_time.is_some() as u64,
        )?;
        e.u8(0)?.u8(crate::VERSION)?;
        if !self.sightings.is_empty() {
            e.u8(1)?.array(self.sightings.len() as u64)?;
            for s in &self.sightings {
                e.map(2 + s.rssi.is_some() as u64 + s.location.is_some() as u64)?;
                e.u8(1)?.bytes(s.eid.as_slice())?;
                e.u8(2)?;
                write_age(&mut e, s.age)?;
                if let Some(r) = s.rssi {
                    e.u8(3)?.i16(r)?;
                }
                if let Some(l) = s.location {
                    e.u8(4)?
                        .array(2 + l.accuracy.is_some() as u64)?
                        .i32(l.lat)?
                        .i32(l.lon)?;
                    if let Some(a) = l.accuracy {
                        e.u32(a)?;
                    }
                }
            }
        }
        if !self.uplinks.is_empty() {
            e.u8(2)?.array(self.uplinks.len() as u64)?;
            for u in &self.uplinks {
                if u.msg.len() < MSG_MIN || u.msg.len() > MSG_MAX {
                    return Err(CborError::Range);
                }
                e.map(3)?.u8(1)?.bytes(u.eid.as_slice())?;
                e.u8(2)?;
                write_age(&mut e, u.age)?;
                e.u8(3)?.bytes(&u.msg)?;
            }
        }
        if let Some(b) = self.downlink_budget {
            e.u8(3)?.u32(b)?;
        }
        if let Some(c) = self.carry_time {
            e.u8(4)?.u32(c)?;
        }
        Ok(e.into_writer())
    }

    /// Decodes a request body on the server. `Err(Version)` maps to HTTP 400.
    pub fn decode(b: &[u8]) -> Result<SyncRequest, CborError> {
        let mut d = Decoder::new(b);
        let mut version = None;
        let mut out = SyncRequest::default();
        read_map(&mut d, |key, d| {
            match key {
                0 => version = Some(d.u64()?),
                1 => {
                    let n = read_array_len(d)?;
                    if n == 0 {
                        return Err(CborError::Range);
                    }
                    for _ in 0..n {
                        out.sightings.push(Self::read_sighting(d)?);
                    }
                }
                2 => {
                    let n = read_array_len(d)?;
                    if n == 0 {
                        return Err(CborError::Range);
                    }
                    for _ in 0..n {
                        let (mut eid, mut age, mut msg) = (None, None, None);
                        read_map(d, |key, d| {
                            match key {
                                1 => eid = Some(read_eid(d)?),
                                2 => age = Some(read_age(d)?),
                                3 => msg = Some(read_msg(d)?),
                                _ => return Ok(false),
                            }
                            Ok(true)
                        })?;
                        out.uplinks.push(Uplink {
                            eid: eid.ok_or(CborError::Missing)?,
                            age: age.ok_or(CborError::Missing)?,
                            msg: msg.ok_or(CborError::Missing)?,
                        });
                    }
                }
                3 => out.downlink_budget = Some(read_u32(d)?),
                4 => {
                    let c = read_u32(d)?;
                    if c > CARRY_TIME_MAX_S {
                        return Err(CborError::Range);
                    }
                    out.carry_time = Some(c);
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        if version.ok_or(CborError::Missing)? != crate::VERSION as u64 {
            return Err(CborError::Version);
        }
        Ok(out)
    }

    fn read_sighting(d: &mut Decoder<'_>) -> Result<Sighting, CborError> {
        let (mut eid, mut age, mut rssi, mut location) = (None, None, None, None);
        read_map(d, |key, d| {
            match key {
                1 => eid = Some(read_eid(d)?),
                2 => age = Some(read_age(d)?),
                // SPEC-GAP: the CDDL says `int` and `uint` without a range. A value that no radio or
                // position can have is valid CBOR. The optional field is then dropped and the
                // sighting stays, so one such value does not reject the request of a gateway.
                3 => rssi = read_int::<i16>(d)?,
                4 => {
                    let n = read_array_len(d)?;
                    if n != 2 && n != 3 {
                        return Err(CborError::Malformed);
                    }
                    let lat = read_int::<i32>(d)?;
                    let lon = read_int::<i32>(d)?;
                    let accuracy = if n == 3 {
                        Some(u32::try_from(d.u64()?).ok())
                    } else {
                        None
                    };
                    location = match (lat, lon, accuracy) {
                        (Some(lat), Some(lon), None) => Some(Location {
                            lat,
                            lon,
                            accuracy: None,
                        }),
                        (Some(lat), Some(lon), Some(Some(a))) => Some(Location {
                            lat,
                            lon,
                            accuracy: Some(a),
                        }),
                        _ => None,
                    };
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        Ok(Sighting {
            eid: eid.ok_or(CborError::Missing)?,
            age: age.ok_or(CborError::Missing)?,
            rssi,
            location,
        })
    }

    pub fn downlink_budget(&self) -> u32 {
        self.downlink_budget.unwrap_or(SYNC_DOWNLINK_BUDGET_DEFAULT)
    }
    pub fn carry_time_secs(&self) -> u32 {
        self.carry_time.unwrap_or(0)
    }
}

/// One device near a gateway that waits (Section 6.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Near {
    pub eid: Eid,
    /// `msg-id` of the downlink requests that the gateway holds for this EID, at most 16.
    pub held: Vec<[u8; 8]>,
}

/// Body of `POST /.well-known/courier/wait` (Section 6.8). The answer is a [`SyncResponse`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaitRequest {
    /// 1 to 1000 entries.
    pub near: Vec<Near>,
    /// As in [`SyncRequest`].
    pub downlink_budget: Option<u32>,
}

impl WaitRequest {
    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        if self.near.is_empty()
            || self.near.len() > WAIT_NEAR_MAX
            || self.near.iter().any(|n| n.held.len() > WAIT_HELD_MAX)
        {
            return Err(CborError::Range);
        }
        let mut e = Encoder::new(Vec::new());
        e.map(2 + self.downlink_budget.is_some() as u64)?;
        e.u8(0)?.u8(crate::VERSION)?;
        e.u8(1)?.array(self.near.len() as u64)?;
        for n in &self.near {
            e.map(1 + !n.held.is_empty() as u64)?;
            e.u8(1)?.bytes(n.eid.as_slice())?;
            if !n.held.is_empty() {
                e.u8(2)?.array(n.held.len() as u64)?;
                for id in &n.held {
                    e.bytes(id)?;
                }
            }
        }
        if let Some(b) = self.downlink_budget {
            e.u8(3)?.u32(b)?;
        }
        Ok(e.into_writer())
    }

    /// Decodes a request body on the server. Every error maps to HTTP 400.
    pub fn decode(b: &[u8]) -> Result<WaitRequest, CborError> {
        let mut d = Decoder::new(b);
        let (mut version, mut near, mut downlink_budget) = (None, None, None);
        read_map(&mut d, |key, d| {
            match key {
                0 => version = Some(d.u64()?),
                1 => {
                    let n = read_array_len(d)?;
                    if n == 0 || n > WAIT_NEAR_MAX as u64 {
                        return Err(CborError::Range);
                    }
                    let mut v = Vec::new();
                    for _ in 0..n {
                        v.push(Self::read_near(d)?);
                    }
                    near = Some(v);
                }
                3 => downlink_budget = Some(read_u32(d)?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        if version.ok_or(CborError::Missing)? != crate::VERSION as u64 {
            return Err(CborError::Version);
        }
        Ok(WaitRequest {
            near: near.ok_or(CborError::Missing)?,
            downlink_budget,
        })
    }

    fn read_near(d: &mut Decoder<'_>) -> Result<Near, CborError> {
        let (mut eid, mut held) = (None, Vec::new());
        read_map(d, |key, d| {
            match key {
                1 => eid = Some(read_eid(d)?),
                2 => {
                    let n = read_array_len(d)?;
                    if n == 0 || n > WAIT_HELD_MAX as u64 {
                        return Err(CborError::Range);
                    }
                    for _ in 0..n {
                        held.push(read_fixed::<8>(d)?);
                    }
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        Ok(Near {
            eid: eid.ok_or(CborError::Missing)?,
            held,
        })
    }

    pub fn downlink_budget(&self) -> u32 {
        self.downlink_budget.unwrap_or(SYNC_DOWNLINK_BUDGET_DEFAULT)
    }
}

/// Status of an uplink in a sync response (Section 6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpStatus {
    /// Delete.
    Done = 0,
    /// Keep and send again later.
    Keep = 1,
    /// Delete, a response follows.
    ResponseFollows = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpResult {
    pub msg_id: [u8; 8],
    pub status: UpStatus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Downlink {
    /// 1 to 98 tags.
    pub tags: Vec<[u8; 8]>,
    pub msg: Vec<u8>,
    /// TTL in seconds, at most 86400.
    pub ttl: u32,
    pub wake: bool,
    /// The message is the response to the uplink with this identifier.
    pub response_to: Option<[u8; 8]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobHint {
    pub blob_id: [u8; 16],
    pub size: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncResponse {
    pub results: Vec<UpResult>,
    pub downlinks: Vec<Downlink>,
    /// Least time in seconds between two sightings of the same EID. `None` means 900.
    pub sighting_interval: Option<u32>,
    pub blob_hints: Vec<BlobHint>,
}

impl SyncResponse {
    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        let mut e = Encoder::new(Vec::new());
        e.map(
            !self.results.is_empty() as u64
                + !self.downlinks.is_empty() as u64
                + self.sighting_interval.is_some() as u64
                + !self.blob_hints.is_empty() as u64,
        )?;
        if !self.results.is_empty() {
            e.u8(1)?.array(self.results.len() as u64)?;
            for r in &self.results {
                e.array(2)?.bytes(&r.msg_id)?.u8(r.status as u8)?;
            }
        }
        if !self.downlinks.is_empty() {
            e.u8(2)?.array(self.downlinks.len() as u64)?;
            for dl in &self.downlinks {
                if dl.tags.is_empty()
                    || dl.tags.len() > TAGS_PER_DOWNLINK_MAX
                    || dl.msg.len() < MSG_MIN
                    || dl.msg.len() > MSG_MAX
                    || dl.ttl > DOWNLINK_TTL_MAX_S
                {
                    return Err(CborError::Range);
                }
                e.map(3 + dl.wake as u64 + dl.response_to.is_some() as u64)?;
                e.u8(1)?.array(dl.tags.len() as u64)?;
                for t in &dl.tags {
                    e.bytes(t)?;
                }
                e.u8(2)?.bytes(&dl.msg)?;
                e.u8(3)?.u32(dl.ttl)?;
                if dl.wake {
                    e.u8(4)?.bool(true)?;
                }
                if let Some(id) = &dl.response_to {
                    e.u8(5)?.bytes(id)?;
                }
            }
        }
        if let Some(i) = self.sighting_interval {
            e.u8(3)?.u32(i)?;
        }
        if !self.blob_hints.is_empty() {
            e.u8(4)?.array(self.blob_hints.len() as u64)?;
            for h in &self.blob_hints {
                e.array(2)?.bytes(&h.blob_id)?.u32(h.size)?;
            }
        }
        Ok(e.into_writer())
    }

    /// Decodes a response body on the gateway. The caller bounds the body size.
    pub fn decode(b: &[u8]) -> Result<SyncResponse, CborError> {
        let mut d = Decoder::new(b);
        let mut out = SyncResponse::default();
        read_map(&mut d, |key, d| {
            match key {
                1 => {
                    for _ in 0..read_array_len(d)? {
                        if read_array_len(d)? != 2 {
                            return Err(CborError::Malformed);
                        }
                        let msg_id = read_fixed::<8>(d)?;
                        let status = match d.u64()? {
                            0 => UpStatus::Done,
                            1 => UpStatus::Keep,
                            2 => UpStatus::ResponseFollows,
                            _ => return Err(CborError::Range),
                        };
                        out.results.push(UpResult { msg_id, status });
                    }
                }
                2 => {
                    for _ in 0..read_array_len(d)? {
                        out.downlinks.push(Self::read_downlink(d)?);
                    }
                }
                3 => out.sighting_interval = Some(read_u32(d)?),
                4 => {
                    for _ in 0..read_array_len(d)? {
                        if read_array_len(d)? != 2 {
                            return Err(CborError::Malformed);
                        }
                        out.blob_hints.push(BlobHint {
                            blob_id: read_fixed::<16>(d)?,
                            size: read_u32(d)?,
                        });
                    }
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        Ok(out)
    }

    fn read_downlink(d: &mut Decoder<'_>) -> Result<Downlink, CborError> {
        let (mut tags, mut msg, mut ttl) = (None, None, None);
        let (mut wake, mut response_to) = (false, None);
        read_map(d, |key, d| {
            match key {
                1 => {
                    let n = read_array_len(d)?;
                    if n == 0 || n > TAGS_PER_DOWNLINK_MAX as u64 {
                        return Err(CborError::Range);
                    }
                    let mut v = Vec::new();
                    for _ in 0..n {
                        v.push(read_fixed::<8>(d)?);
                    }
                    tags = Some(v);
                }
                2 => msg = Some(read_msg(d)?),
                // SPEC-GAP: Section 6.4 limits the TTL to 86400 s and gives no rule for a larger
                // value from a server. The gateway limits the value to 86400 s.
                3 => {
                    ttl = Some(
                        u32::try_from(d.u64()?)
                            .unwrap_or(u32::MAX)
                            .min(DOWNLINK_TTL_MAX_S),
                    )
                }
                4 => wake = read_true(d)?,
                5 => response_to = Some(read_fixed::<8>(d)?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        Ok(Downlink {
            tags: tags.ok_or(CborError::Missing)?,
            msg: msg.ok_or(CborError::Missing)?,
            ttl: ttl.ok_or(CborError::Missing)?,
            wake,
            response_to,
        })
    }

    pub fn sighting_interval_secs(&self) -> u32 {
        self.sighting_interval
            .unwrap_or(SIGHTING_INTERVAL_DEFAULT_S)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn name() -> ServerName {
        ServerName::new("iot.example.com").unwrap()
    }

    // Appendix B, "GATT and gateway interface".
    #[test]
    fn appendix_b_consent() {
        let c = Consent {
            versions: vec![1],
            name: name(),
            validity: Some(86400),
            blobs: true,
            wait: false,
        };
        let b = c.encode().unwrap();
        assert_eq!(b.len(), 29);
        let wait = Consent {
            wait: true,
            ..c.clone()
        };
        let w = wait.encode().unwrap();
        assert_eq!(w.len(), 31);
        assert_eq!(Consent::decode(&w).unwrap(), wait);
        let d = Consent::decode(&b).unwrap();
        assert_eq!(d, c);
        assert!(d.accepts(&name()));
        assert!(!d.accepts(&ServerName::new("iot.example.org").unwrap()));
        let v2 = Consent {
            versions: vec![2, 3],
            ..c.clone()
        };
        assert!(!Consent::decode(&v2.encode().unwrap())
            .unwrap()
            .accepts(&name()));
        assert_eq!(
            Consent {
                validity: Some(10_000_000),
                ..c.clone()
            }
            .validity_secs(),
            604_800
        );
        assert_eq!(
            Consent {
                validity: None,
                ..c.clone()
            }
            .validity_secs(),
            86_400
        );
        assert!(Consent {
            validity: Some(299),
            ..c
        }
        .encode()
        .is_err());
        // validity 299 in the body: a2 00 81 01 01 64 "a.io" 02 19 01 2b
        let mut raw = vec![0xa3, 0x00, 0x81, 0x01, 0x01, 0x64];
        raw.extend_from_slice(b"a.io");
        raw.extend_from_slice(&[0x02, 0x19, 0x01, 0x2b]);
        assert_eq!(Consent::decode(&raw), Err(CborError::Range));
        for cut in 0..b.len() {
            assert!(Consent::decode(&b[..cut]).is_err());
        }
    }

    #[test]
    fn appendix_b_sync_request() {
        let eid = Eid::full([1; 8]);
        let one = SyncRequest {
            sightings: vec![Sighting {
                eid,
                age: Some(3),
                rssi: None,
                location: None,
            }],
            ..Default::default()
        };
        assert_eq!(one.encode().unwrap().len(), 18);
        let rich = SyncRequest {
            sightings: vec![Sighting {
                eid,
                age: None,
                rssi: Some(-70),
                location: Some(Location {
                    lat: 525_200,
                    lon: 134_050,
                    accuracy: Some(15),
                }),
            }],
            ..Default::default()
        };
        assert_eq!(rich.encode().unwrap().len(), 34);
        let up = SyncRequest {
            uplinks: vec![Uplink {
                eid,
                age: Some(0),
                msg: vec![0x55; 47],
            }],
            ..Default::default()
        };
        assert_eq!(up.encode().unwrap().len(), 68);
        let all = SyncRequest {
            sightings: rich.sightings.clone(),
            uplinks: vec![Uplink {
                eid: Eid::short([2; 6]),
                age: None,
                msg: vec![0; 1152],
            }],
            downlink_budget: Some(4096),
            carry_time: Some(86400),
        };
        for r in [one, rich, up, all] {
            let b = r.encode().unwrap();
            assert_eq!(SyncRequest::decode(&b).unwrap(), r);
        }
    }

    // Appendix B, "GATT and gateway interface".
    #[test]
    fn appendix_b_wait_request() {
        let near = |held| Near {
            eid: Eid::full([1; 8]),
            held,
        };
        let request = |near| WaitRequest {
            near,
            downlink_budget: None,
        };
        let one = request(vec![near(vec![])]);
        assert_eq!(one.encode().unwrap().len(), 16);
        let held = request(vec![near(vec![[2; 8]])]);
        assert_eq!(held.encode().unwrap().len(), 27);
        let largest = WaitRequest {
            near: vec![near(vec![]); 1000],
            downlink_budget: Some(4096),
        };
        for r in [one, held, largest] {
            let b = r.encode().unwrap();
            assert_eq!(WaitRequest::decode(&b).unwrap(), r);
            if b.len() < 100 {
                for cut in 0..b.len() {
                    assert!(WaitRequest::decode(&b[..cut]).is_err());
                }
            }
        }
        assert!(request(vec![]).encode().is_err());
        assert!(request(vec![near(vec![]); 1001]).encode().is_err());
        assert!(request(vec![near(vec![[0; 8]; 17])]).encode().is_err());
    }

    #[test]
    fn wait_request_rejects() {
        let eid = [0x48, 1, 1, 1, 1, 1, 1, 1, 1];
        let body = |version: u8, head: &[u8], tail: &[u8]| {
            let mut b = vec![0xa2, 0x00, version, 0x01];
            b.extend_from_slice(head);
            b.extend_from_slice(tail);
            b
        };
        let one = [&[0xa1, 0x01][..], &eid].concat();
        assert!(WaitRequest::decode(&body(1, &[0x81], &one)).is_ok());
        let of = |b: &[u8]| WaitRequest::decode(b).unwrap_err();
        assert_eq!(of(&body(2, &[0x81], &one)), CborError::Version);
        assert_eq!(of(&body(1, &[0x80], &[])), CborError::Range);
        assert_eq!(of(&[0xa1, 0x00, 0x01]), CborError::Missing);
        // 1001 entries, and a length that the body cannot hold.
        let many = body(1, &[0x99, 0x03, 0xe9], &one.repeat(1001));
        assert_eq!(of(&many), CborError::Range);
        assert_eq!(
            of(&body(1, &[0x9a, 0xff, 0xff, 0xff, 0xff], &[])),
            CborError::Range
        );
        // No identifier and 17 identifiers.
        let mut none = [&[0xa2, 0x01][..], &eid, &[0x02, 0x80]].concat();
        assert_eq!(of(&body(1, &[0x81], &none)), CborError::Range);
        none.pop();
        none.push(0x91);
        none.extend([0x48, 0, 0, 0, 0, 0, 0, 0, 0].repeat(17));
        assert_eq!(of(&body(1, &[0x81], &none)), CborError::Range);
        // A sync request has other entries with the same first keys. Its age is no list.
        let sync = SyncRequest {
            sightings: vec![Sighting {
                eid: Eid::full([1; 8]),
                age: Some(3),
                rssi: None,
                location: None,
            }],
            ..Default::default()
        };
        assert!(WaitRequest::decode(&sync.encode().unwrap()).is_err());
    }

    #[test]
    fn sync_request_rejects() {
        let eid = Eid::full([1; 8]);
        let mk = |len: usize| SyncRequest {
            uplinks: vec![Uplink {
                eid,
                age: None,
                msg: vec![0; len],
            }],
            ..Default::default()
        };
        assert!(mk(3).encode().is_err());
        assert!(mk(1153).encode().is_err());
        assert!(SyncRequest {
            carry_time: Some(86401),
            ..Default::default()
        }
        .encode()
        .is_err());
        // version 2
        assert_eq!(
            SyncRequest::decode(&[0xa1, 0x00, 0x02]),
            Err(CborError::Version)
        );
        assert_eq!(SyncRequest::decode(&[0xa0]), Err(CborError::Missing));
        // msg of 3 bytes in the body
        let mut b = mk(4).encode().unwrap();
        let p = b.len() - 5;
        assert_eq!(b[p], 0x44);
        b[p] = 0x43;
        b.pop();
        assert_eq!(SyncRequest::decode(&b), Err(CborError::Range));
        // EID with 7 bytes: a2 00 01 01 81 a2 01 47 .. 02 f6
        let mut bad = vec![0xa2, 0x00, 0x01, 0x01, 0x81, 0xa2, 0x01, 0x47];
        bad.extend_from_slice(&[0; 7]);
        bad.extend_from_slice(&[0x02, 0xf6]);
        assert_eq!(SyncRequest::decode(&bad), Err(CborError::Range));
        let good = mk(47).encode().unwrap();
        for cut in 0..good.len() {
            assert!(SyncRequest::decode(&good[..cut]).is_err());
        }
    }

    #[test]
    fn appendix_b_sync_response() {
        let r1 = SyncResponse {
            results: vec![UpResult {
                msg_id: [1; 8],
                status: UpStatus::Done,
            }],
            downlinks: vec![Downlink {
                tags: vec![[2; 8]],
                msg: vec![0; 15],
                ttl: 3600,
                wake: true,
                response_to: Some([1; 8]),
            }],
            ..Default::default()
        };
        assert_eq!(r1.encode().unwrap().len(), 61);
        let mk = |tags: usize, ttl: u32| SyncResponse {
            downlinks: vec![Downlink {
                tags: vec![[3; 8]; tags],
                msg: vec![0; 47],
                ttl,
                wake: true,
                response_to: None,
            }],
            ..Default::default()
        };
        assert_eq!(mk(26, 21600).encode().unwrap().len(), 297);
        assert_eq!(mk(98, 86400).encode().unwrap().len(), 947);
        assert!(mk(99, 60).encode().is_err());
        assert!(mk(0, 60).encode().is_err());
        assert!(mk(1, 86401).encode().is_err());
        let full = SyncResponse {
            sighting_interval: Some(300),
            blob_hints: vec![BlobHint {
                blob_id: [4; 16],
                size: 1_048_576,
            }],
            ..r1.clone()
        };
        for r in [r1, mk(98, 86400), full, SyncResponse::default()] {
            let b = r.encode().unwrap();
            assert_eq!(SyncResponse::decode(&b).unwrap(), r);
            for cut in 0..b.len() {
                assert!(SyncResponse::decode(&b[..cut]).is_err());
            }
        }
    }

    #[test]
    fn sync_response_rejects_and_limits() {
        // status 3
        let mut b = vec![0xa1, 0x01, 0x81, 0x82, 0x48];
        b.extend_from_slice(&[0; 8]);
        b.push(0x03);
        assert_eq!(SyncResponse::decode(&b), Err(CborError::Range));
        // TTL above 86400 is limited: a1 02 81 a3 01 81 48 <tag> 02 44 <msg> 03 1a 00 0f 42 40
        let mut b = vec![0xa1, 0x02, 0x81, 0xa3, 0x01, 0x81, 0x48];
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&[0x02, 0x44, 0, 0, 0, 0, 0x03, 0x1a, 0x00, 0x0f, 0x42, 0x40]);
        assert_eq!(SyncResponse::decode(&b).unwrap().downlinks[0].ttl, 86400);
        // 99 tags
        let mut b = vec![0xa1, 0x02, 0x81, 0xa3, 0x01, 0x98, 99];
        for _ in 0..99 {
            b.push(0x48);
            b.extend_from_slice(&[0; 8]);
        }
        b.extend_from_slice(&[0x02, 0x44, 0, 0, 0, 0, 0x03, 0x00]);
        assert_eq!(SyncResponse::decode(&b), Err(CborError::Range));
        // An array length that the body cannot hold does not allocate and fails.
        assert!(SyncResponse::decode(&[
            0xa1, 0x01, 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
        ])
        .is_err());
    }
}
