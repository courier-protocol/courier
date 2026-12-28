//! Bindings and handshake sessions with their records (Sections 3.2, 8.3, 8.5, 8.6).

use crate::echo::EchoStore;
use crate::queue::{time_at, u32_at};
use courier_core::cbor::HomeRecord;
use courier_core::consts::KID_LEN;
use courier_core::ids::Eid;
use courier_core::io::{Area, Storage, StorageKey};
use courier_core::time::Instant;
use courier_security::device::{DeviceContexts, STORAGE_IDS};
use courier_security::edhoc::InitiatorSession;
use courier_security::{Direction, SetId};
use zeroize::Zeroize;

/// First record identifier of the context sets of a binding.
pub(crate) const fn ctx_base(binding: usize) -> u32 {
    binding as u32 * STORAGE_IDS
}

/// A change of server (Section 8.6). It belongs to the old binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Moving {
    /// Place of the new binding.
    pub to: u8,
    pub started: Instant,
    /// The change created the new binding (step 4). Otherwise the device had it before.
    pub created: bool,
}

/// State of a binding that is stored next to the home record. All times are times of operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Meta {
    /// Last verified response on this binding.
    pub last_verified: Instant,
    /// Uplinks with an ACK since then.
    pub acked: u32,
    pub last_recovery: Option<Instant>,
    /// The server asked for a key update, or its credentials changed.
    pub rekey: bool,
    pub moving: Option<Moving>,
    /// Place of the old binding whose change created this binding.
    pub created_by: Option<u8>,
}

const META: usize = 1 + 8 + 4 + 1 + 8 + 1 + 1 + 1 + 8 + 1;
const FORMAT: u8 = 1;
const NONE: u8 = 0xff;

impl Meta {
    pub fn new(op: Instant) -> Self {
        Meta {
            last_verified: op,
            acked: 0,
            last_recovery: None,
            rekey: false,
            moving: None,
            created_by: None,
        }
    }

    fn to_bytes(self) -> [u8; META] {
        let mut b = [0u8; META];
        b[0] = FORMAT;
        b[1..9].copy_from_slice(&self.last_verified.as_millis().to_le_bytes());
        b[9..13].copy_from_slice(&self.acked.to_le_bytes());
        if let Some(t) = self.last_recovery {
            b[13] = 1;
            b[14..22].copy_from_slice(&t.as_millis().to_le_bytes());
        }
        b[22] = self.rekey as u8;
        b[23] = NONE;
        if let Some(m) = self.moving {
            b[23] = m.to;
            b[24] = m.created as u8;
            b[25..33].copy_from_slice(&m.started.as_millis().to_le_bytes());
        }
        b[33] = self.created_by.unwrap_or(NONE);
        b
    }

    fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < META || b[0] != FORMAT {
            return None;
        }
        Some(Meta {
            last_verified: time_at(b, 1),
            acked: u32_at(b, 9),
            last_recovery: (b[13] == 1).then(|| time_at(b, 14)),
            rekey: b[22] == 1,
            moving: (b[23] != NONE).then(|| Moving {
                to: b[23],
                created: b[24] == 1,
                started: time_at(b, 25),
            }),
            created_by: (b[33] != NONE).then_some(b[33]),
        })
    }
}

/// Handshake session (Section 8.3).
#[derive(Debug)]
pub(crate) struct Handshaking {
    /// Creation of `message_1`, time of operation.
    pub created: Instant,
    /// `message_1` travels without OSCORE, and the binding has an entry with `eid`.
    pub unprotected: bool,
    pub eid: Eid,
    pub c_i: i8,
    /// `None` after the device stored the combined request. No second `message_3` is possible.
    pub session: Option<InitiatorSession>,
}

const HS: usize = 8 + 1 + 8 + 1 + 1 + InitiatorSession::LEN;

impl Handshaking {
    fn key(binding: usize) -> StorageKey {
        StorageKey {
            area: Area::Handshake,
            id: binding as u32,
        }
    }

    pub fn store<S: Storage>(&self, binding: usize, storage: &mut S) -> Result<(), S::Error> {
        let mut b = [0u8; HS];
        b[..8].copy_from_slice(&self.created.as_millis().to_le_bytes());
        b[8] = self.unprotected as u8;
        b[9..17].copy_from_slice(self.eid.as_slice());
        b[17] = self.c_i as u8;
        if let Some(s) = &self.session {
            b[18] = 1;
            let mut raw = s.to_bytes();
            b[19..].copy_from_slice(&raw);
            raw.zeroize();
        }
        let r = storage.store(Self::key(binding), &b);
        b.zeroize();
        r
    }

    pub fn load<S: Storage>(binding: usize, storage: &mut S) -> Result<Option<Self>, S::Error> {
        let mut b = [0u8; HS];
        if storage.load(Self::key(binding), &mut b)? != Some(HS) {
            return Ok(None);
        }
        let mut raw = [0u8; InitiatorSession::LEN];
        raw.copy_from_slice(&b[19..]);
        let hs = Eid::from_slice(&b[9..17]).map(|eid| Handshaking {
            created: time_at(&b, 0),
            unprotected: b[8] == 1,
            eid,
            c_i: b[17] as i8,
            session: (b[18] == 1)
                .then(|| InitiatorSession::from_bytes(&raw).ok())
                .flatten(),
        });
        raw.zeroize();
        b.zeroize();
        Ok(hs)
    }

    pub fn remove<S: Storage>(binding: usize, storage: &mut S) {
        // Without its uplink the record has no effect after a reboot.
        let _ = storage.remove(Self::key(binding));
    }
}

#[derive(Debug)]
pub(crate) struct Binding {
    /// Server name, version and pinned `CRED_R` values. During a change to another server the
    /// version is the one of the new record, so that `ctl-up` reports it.
    pub home: HomeRecord,
    pub meta: Meta,
    pub ctx: DeviceContexts,
    pub hs: Option<Handshaking>,
    pub echo: EchoStore,
    /// A 4.01 arrived while the conditions of Section 8.5 were true.
    pub recover: bool,
    /// The last recovery. It counts while its context set is CUR.
    pub recovered: Option<Recovered>,
    /// A control request is due and could not be stored.
    pub control_missing: bool,
    /// No key update before this time of operation, after the server refused one.
    pub no_key_update_until: Instant,
    /// `meta.last_verified` in the record.
    pub stored_verified: Instant,
}

/// Bytes of a stored binding: a home record has at most 499 bytes.
pub(crate) const BINDING_RECORD: usize = META + 512;

pub(crate) fn binding_key(binding: usize) -> StorageKey {
    StorageKey {
        area: Area::Binding,
        id: binding as u32,
    }
}

/// The area also holds the binding records from 0 and the claim intent at 0x100.
const RECOVERED_IDS: u32 = 0x200;

/// CUR of a binding came from a recovery, not from a key update (Section 8.5). The value is the
/// first uplink `kid` of CUR, which no other context set has. So a record that an older firmware
/// left behind matches nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Recovered([u8; KID_LEN]);

impl Recovered {
    fn of(ctx: &DeviceContexts) -> Option<Self> {
        let cur = ctx.current_keys()?;
        Some(Recovered(cur.kid(Direction::Uplink, 0)))
    }

    /// A record of its own, so that a firmware without this rule still reads the binding record.
    fn key(binding: usize) -> StorageKey {
        StorageKey {
            area: Area::Binding,
            id: RECOVERED_IDS + binding as u32,
        }
    }

    pub fn load<S: Storage>(binding: usize, storage: &mut S) -> Option<Self> {
        let mut b = [0u8; KID_LEN];
        let n = storage.load(Self::key(binding), &mut b).ok()??;
        (n == KID_LEN).then_some(Recovered(b))
    }

    pub fn remove<S: Storage>(binding: usize, storage: &mut S) -> Result<(), S::Error> {
        let mut b = [0u8; KID_LEN];
        match storage.load(Self::key(binding), &mut b) {
            Ok(None) => Ok(()),
            _ => storage.remove(Self::key(binding)),
        }
    }
}

impl Binding {
    /// A recovery replaced the set `id`, and the server confirmed CUR: the device makes a set CUR
    /// only after it verified the response to the combined request. A 4.01 for an uplink under
    /// `id` is then final (Section 8.5).
    pub fn is_lost(&self, id: SetId) -> bool {
        self.ctx.previous() == Some(id)
            && self.recovered.is_some()
            && self.recovered == Recovered::of(&self.ctx)
    }

    /// CUR is the result of a recovery. If the write is lost, a 4.01 ends no uplink after a reboot.
    pub fn set_recovered<S: Storage>(&mut self, binding: usize, storage: &mut S) {
        self.recovered = Recovered::of(&self.ctx);
        if let Some(r) = &self.recovered {
            let _ = storage.store(Recovered::key(binding), &r.0);
        }
    }

    pub fn new(home: HomeRecord, meta: Meta, ctx: DeviceContexts) -> Self {
        Binding {
            home,
            meta,
            ctx,
            hs: None,
            echo: EchoStore::default(),
            recover: false,
            recovered: None,
            control_missing: false,
            no_key_update_until: Instant::ZERO,
            stored_verified: meta.last_verified,
        }
    }

    pub fn is_active(&self) -> bool {
        self.ctx.current().is_some()
    }

    /// Writes home record and state in one record.
    pub fn store<S: Storage>(&mut self, binding: usize, storage: &mut S) -> Result<(), ()> {
        store_record(binding, &self.home, &self.meta, storage)?;
        self.stored_verified = self.meta.last_verified;
        Ok(())
    }
}

pub(crate) fn store_record<S: Storage>(
    binding: usize,
    home: &HomeRecord,
    meta: &Meta,
    storage: &mut S,
) -> Result<(), ()> {
    let mut b = [0u8; BINDING_RECORD];
    b[..META].copy_from_slice(&meta.to_bytes());
    let n = home.encode(&mut b[META..]).map_err(|_| ())?;
    storage
        .store(binding_key(binding), &b[..META + n])
        .map_err(|_| ())
}

/// Reads the record of a binding. `Ok(None)`: the binding does not exist or the record is
/// malformed.
pub(crate) fn load_record<S: Storage>(
    binding: usize,
    storage: &mut S,
) -> Result<Option<(HomeRecord, Meta)>, S::Error> {
    let mut b = [0u8; BINDING_RECORD];
    let Some(n) = storage.load(binding_key(binding), &mut b)? else {
        return Ok(None);
    };
    let Some(b) = b.get(..n) else { return Ok(None) };
    let Some(meta) = Meta::from_bytes(b) else {
        return Ok(None);
    };
    Ok(HomeRecord::decode(&b[META..]).ok().map(|home| (home, meta)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_round_trip() {
        let t = Instant::from_millis;
        let mut m = Meta::new(t(5));
        assert_eq!(Meta::from_bytes(&m.to_bytes()), Some(m));
        m.acked = 21;
        m.last_recovery = Some(t(0));
        m.rekey = true;
        m.moving = Some(Moving {
            to: 1,
            started: t(u64::MAX),
            created: true,
        });
        m.created_by = Some(0);
        assert_eq!(Meta::from_bytes(&m.to_bytes()), Some(m));
        assert_eq!(Meta::from_bytes(&m.to_bytes()[..META - 1]), None);
        let mut b = m.to_bytes();
        b[0] = 9;
        assert_eq!(Meta::from_bytes(&b), None);
    }
}
