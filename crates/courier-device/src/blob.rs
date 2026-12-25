//! Blob reception (Section 7.4). Feature `blob`.
//!
//! The device loads one blob at a time. A unit is collected and verified in RAM. The records in
//! [`Area::Blob`] hold the job, the received units and the blob map. The blocks go to the
//! application or, for firmware, to the firmware functions of the application.

use crate::machine::{Core, Io};
use crate::{limits, Application, BindingId, Error};
use courier_core::blob::{block_hash, unit_count, unit_len};
use courier_core::consts::*;
use courier_core::frame::{Frame, BLOB_STATE_FETCHING, BLOB_STATE_UNITS_FOLLOW};
use courier_core::io::{Area, BlePeripheral, Storage, StorageKey};
use courier_core::time::{Duration, Instant};
use rand_core::{CryptoRng, RngCore};

const UNITS_MAX: usize = (BLOB_MAX / BLOB_BLOCK) as usize + 1;
const HAVE: usize = UNITS_MAX.div_ceil(8);
const JOB: usize = 1 + 1 + 16 + 4 + HAVE;
const HOUR: Duration = Duration::from_hours(1);
/// The map is stored in parts, so that the check of a block loads 256 bytes and not 4096.
const MAP_PART: usize = 256;

const JOB_KEY: StorageKey = StorageKey {
    area: Area::Blob,
    id: 0,
};
fn map_key(part: usize) -> StorageKey {
    StorageKey {
        area: Area::Blob,
        id: 1 + part as u32,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Owner {
    Application,
    #[cfg_attr(not(feature = "fw-update"), allow(dead_code))]
    Firmware,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Job {
    pub owner: Owner,
    pub binding: u8,
    pub id: [u8; 16],
    pub size: u32,
    have: [u8; HAVE],
}

impl Job {
    fn units(&self) -> u32 {
        unit_count(self.size).unwrap_or(0)
    }
    fn has(&self, unit: u32) -> bool {
        self.have
            .get(unit as usize / 8)
            .is_some_and(|b| b & (0x80 >> (unit % 8)) != 0)
    }
    fn set(&mut self, unit: u32) {
        if let Some(b) = self.have.get_mut(unit as usize / 8) {
            *b |= 0x80 >> (unit % 8);
        }
    }
    fn missing(&self) -> u32 {
        (0..self.units()).filter(|u| !self.has(*u)).count() as u32
    }
    /// Verified blocks, without the map.
    #[cfg(feature = "fw-update")]
    pub fn blocks(&self) -> u32 {
        (1..self.units()).filter(|u| self.has(*u)).count() as u32
    }

    fn to_bytes(self) -> [u8; JOB] {
        let mut b = [0u8; JOB];
        b[0] = self.owner as u8;
        b[1] = self.binding;
        b[2..18].copy_from_slice(&self.id);
        b[18..22].copy_from_slice(&self.size.to_le_bytes());
        b[22..].copy_from_slice(&self.have);
        b
    }

    fn from_bytes(b: &[u8; JOB]) -> Option<Self> {
        let mut j = Job {
            owner: if b[0] == 0 {
                Owner::Application
            } else {
                Owner::Firmware
            },
            binding: b[1],
            id: [0; 16],
            size: crate::queue::u32_at(b, 18),
            have: [0; HAVE],
        };
        j.id.copy_from_slice(&b[2..18]);
        j.have.copy_from_slice(&b[22..]);
        ((j.binding as usize) < limits::BINDINGS && j.units() > 0).then_some(j)
    }
}

/// Blob transfer of the current session.
#[derive(Debug)]
struct Transfer {
    /// The last BLOB-WANT has open units.
    active: bool,
    first: u16,
    want: [u8; 32],
    unit: Option<u16>,
    filled: usize,
    bad: u32,
    /// The session received a complete unit and counts for the budget.
    counted: bool,
    extended: bool,
}

pub(crate) struct BlobState {
    pub job: Option<Job>,
    transfer: Option<Transfer>,
    /// Uptimes of the last blob sessions.
    sessions: heapless::Vec<Instant, { BLOB_SESSIONS_PER_HOUR as usize }>,
    unit: [u8; BLOB_BLOCK as usize],
}

impl BlobState {
    pub const fn new() -> Self {
        BlobState {
            job: None,
            transfer: None,
            sessions: heapless::Vec::new(),
            unit: [0; BLOB_BLOCK as usize],
        }
    }

    fn within_budget(&self, now: Instant) -> bool {
        self.sessions
            .iter()
            .filter(|t| now.since(**t) < HOUR)
            .count()
            < BLOB_SESSIONS_PER_HOUR as usize
    }

    fn count_session(&mut self, now: Instant) {
        if self.sessions.is_full() {
            self.sessions.remove(0);
        }
        let _ = self.sessions.push(now);
    }
}

impl<S: Storage, R: RngCore + CryptoRng> Core<S, R> {
    pub fn restore_blob(&mut self) -> Result<(), ()> {
        let mut b = [0u8; JOB];
        self.blob.job = match self.storage.load(JOB_KEY, &mut b).map_err(|_| ())? {
            Some(JOB) => {
                Job::from_bytes(&b).filter(|j| self.bindings[j.binding as usize].is_some())
            }
            _ => None,
        };
        Ok(())
    }

    /// Starts to load a blob. The caller has `id` and `size` from an OSCORE message.
    pub fn start_blob(
        &mut self,
        owner: Owner,
        b: usize,
        id: [u8; 16],
        size: u32,
    ) -> Result<(), Error> {
        if !self.config.blob || unit_count(size).is_none() {
            return Err(Error::Invalid);
        }
        if self.bindings.get(b).and_then(Option::as_ref).is_none() {
            return Err(Error::NoBinding);
        }
        if let Some(j) = &self.blob.job {
            // The same blob again: the verified units stay valid.
            let same = j.owner == owner && j.binding as usize == b && j.id == id && j.size == size;
            return if same { Ok(()) } else { Err(Error::Busy) };
        }
        let job = Job {
            owner,
            binding: b as u8,
            id,
            size,
            have: [0; HAVE],
        };
        self.storage
            .store(JOB_KEY, &job.to_bytes())
            .map_err(|_| Error::Storage)?;
        self.blob.job = Some(job);
        Ok(())
    }

    /// Ends the job. The records of the map have no effect without it.
    pub fn drop_blob(&mut self) -> Result<(), Error> {
        self.storage.remove(JOB_KEY).map_err(|_| Error::Storage)?;
        self.blob.job = None;
        if let Some(t) = self.blob.transfer.as_mut() {
            t.active = false;
        }
        Ok(())
    }

    pub fn forget_blob_of(&mut self, b: usize) {
        if self.blob.job.is_some_and(|j| j.binding as usize == b) {
            let _ = self.storage.remove(JOB_KEY);
            self.blob.job = None;
            if let Some(t) = self.blob.transfer.as_mut() {
                t.active = false;
            }
        }
        #[cfg(feature = "fw-update")]
        self.forget_fw_of(b);
    }

    pub fn blob_wanted(&self) -> bool {
        self.config.blob
            && self.blob.job.is_some_and(|j| j.missing() > 0)
            && self.blob.within_budget(self.now)
    }

    /// True while the device waits for units.
    pub fn blob_active(&self) -> bool {
        self.blob.transfer.as_ref().is_some_and(|t| t.active)
    }

    /// The flag `BLOB_WANTED` returns when the oldest session leaves the budget.
    pub fn blob_deadline(&self) -> Option<Instant> {
        let job = self.blob.job.as_ref()?;
        if job.missing() == 0 {
            // The end of the job could not be stored. `maintain_blob` tries again.
            return Some(self.now + Duration::from_secs(60));
        }
        if self.blob_wanted() {
            return None;
        }
        self.blob
            .sessions
            .iter()
            .map(|t| *t + HOUR)
            .filter(|t| !self.now.reached(*t))
            .min()
    }

    /// Starts the transfer after the END of the device (rule 2).
    pub fn request_units<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        if self.blob.transfer.is_some() || !self.blob_wanted() {
            return;
        }
        let Some(s) = self.session.as_mut().filter(|s| s.mtu >= ATT_MTU_BLOB_MIN) else {
            return;
        };
        s.max = SESSION_MAX_BLOB;
        self.blob.transfer = Some(Transfer {
            active: true,
            first: 0,
            want: [0; 32],
            unit: None,
            filled: 0,
            bad: 0,
            counted: false,
            extended: false,
        });
        self.send_want(io);
    }

    /// Sends a BLOB-WANT for at most 32 units, from a random missing unit on (rule 8).
    fn send_want<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        let (Some(j), Some(s)) = (self.blob.job.as_ref(), self.session.as_mut()) else {
            return;
        };
        let Some(t) = self.blob.transfer.as_mut() else {
            return;
        };
        let Some(entry) = s.entry_for(j.binding, false) else {
            t.active = false;
            return;
        };
        let mut want = [0u8; 32];
        let mut len = 1;
        let mut first = 0;
        if j.has(0) {
            let nth = self.rng.next_u32() % j.missing().max(1);
            let missing = |u: &u32| !j.has(*u);
            first = (0..j.units())
                .filter(missing)
                .nth(nth as usize)
                .unwrap_or(0);
            for u in (first..j.units().min(first + 256))
                .filter(missing)
                .take(BLOB_UNITS_PER_WANT)
            {
                let bit = (u - first) as usize;
                want[bit / 8] |= 0x80 >> (bit % 8);
                len = bit / 8 + 1;
            }
        } else {
            // Unit 0 is the map (rule 3).
            want[0] = 0x80;
        }
        t.first = first as u16;
        t.want = want;
        t.unit = None;
        s.own_end = false;
        s.peer_end = false;
        let f = Frame::BlobWant {
            entry,
            blob_id: j.id,
            first: first as u16,
            bitmap: &want[..len],
        };
        s.send_ctrl(self.now, &f, io.ble);
    }

    pub fn on_blob_status(&mut self, id: &[u8; 16], state: u8) {
        let (Some(t), Some(j), Some(s)) = (
            self.blob.transfer.as_mut(),
            self.blob.job.as_ref(),
            self.session.as_mut(),
        ) else {
            return;
        };
        if !t.active || j.id != *id {
            return;
        }
        match state {
            BLOB_STATE_UNITS_FOLLOW => {}
            BLOB_STATE_FETCHING => {
                if !core::mem::replace(&mut t.extended, true) {
                    s.extend_idle(SESSION_BLOB_STATUS_EXTENSION);
                }
            }
            // SPEC-GAP: Section 7.3 defines 4 states and no receiver rule for other values. They
            // end the transfer like "not available" and "refused".
            _ => {
                t.active = false;
                // The gateway sends END again: BLOB-WANT made the last one void.
                s.peer_end = false;
            }
        }
    }

    pub fn on_blob_data<B: BlePeripheral, A: Application>(
        &mut self,
        unit: u16,
        offset: u16,
        data: &[u8],
        io: &mut Io<'_, B, A>,
    ) {
        let (Some(t), Some(j), Some(s)) = (
            self.blob.transfer.as_mut(),
            self.blob.job.as_ref(),
            self.session.as_mut(),
        ) else {
            return;
        };
        s.own_end = false;
        s.peer_end = false;
        let u = unit as u32;
        let Some(len) = unit_len(j.size, u).map(|l| l as usize) else {
            return;
        };
        if !t.active || data.is_empty() || j.has(u) || (u != 0 && !j.has(0)) {
            return;
        }
        // A frame of another unit, or a gap: the incomplete unit is discarded (rule 6).
        if t.unit != Some(unit) || t.filled != offset as usize {
            t.unit = None;
            t.filled = 0;
            if offset != 0 {
                return;
            }
            t.unit = Some(unit);
        }
        let end = t.filled + data.len();
        if end > len {
            t.unit = None;
            t.filled = 0;
            return;
        }
        self.blob.unit[t.filled..end].copy_from_slice(data);
        t.filled = end;
        if end < len {
            return;
        }

        // The unit is complete.
        t.unit = None;
        t.filled = 0;
        if let Some(bit) = u.checked_sub(t.first as u32).filter(|b| *b < 256) {
            t.want[bit as usize / 8] &= !(0x80 >> (bit % 8));
        }
        let count = !core::mem::replace(&mut t.counted, true);
        if count {
            self.blob.count_session(self.now);
        }
        if !self.unit_is_valid(u, len) {
            self.bad_unit(io);
        } else {
            if let Some(s) = self.session.as_mut() {
                s.verified = true;
                s.active(self.now);
            }
            if !self.store_unit(u, len, io.app) {
                // The storage of the unit failed. Another try in this session would fail again.
                self.stop_transfer();
                return;
            }
        }
        if self.blob.job.is_some_and(|j| j.missing() == 0) {
            self.stop_transfer();
            if let Some(s) = self.session.as_mut() {
                s.end_when_settled = true;
            }
            self.blob_complete(io.app);
        } else if self
            .blob
            .transfer
            .as_ref()
            .is_some_and(|t| t.active && t.want == [0; 32])
        {
            self.send_want(io);
        }
    }

    fn stop_transfer(&mut self) {
        if let Some(t) = self.blob.transfer.as_mut() {
            t.active = false;
        }
        if let Some(s) = self.session.as_mut() {
            s.peer_end = false;
        }
    }

    /// Compares the hash of a complete unit with the `blob-id` or with the map (rules 3, 4).
    fn unit_is_valid(&mut self, unit: u32, len: usize) -> bool {
        let Some(j) = self.blob.job.as_ref() else {
            return false;
        };
        let hash = block_hash(&self.blob.unit[..len]);
        if unit == 0 {
            return hash == j.id;
        }
        let at = (unit as usize - 1) * BLOB_HASH_LEN;
        let mut part = [0u8; MAP_PART];
        match self.storage.load(map_key(at / MAP_PART), &mut part) {
            Ok(Some(n)) if n <= MAP_PART => {
                part[..n].get(at % MAP_PART..at % MAP_PART + BLOB_HASH_LEN) == Some(&hash[..])
            }
            _ => false,
        }
    }

    /// Two complete units that fail in one session end the session (rule 6).
    fn bad_unit<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        if let (Some(t), Some(s)) = (self.blob.transfer.as_mut(), self.session.as_mut()) {
            t.bad += 1;
            if t.bad >= BLOB_BAD_UNITS_PER_SESSION {
                t.active = false;
                s.close(self.now, io.ble);
            }
        }
    }

    fn store_unit<A: Application>(&mut self, unit: u32, len: usize, app: &mut A) -> bool {
        let Some(mut j) = self.blob.job else {
            return false;
        };
        let data = &self.blob.unit[..len];
        let stored = if unit == 0 {
            data.chunks(MAP_PART)
                .enumerate()
                .all(|(i, c)| self.storage.store(map_key(i), c).is_ok())
        } else {
            let offset = (unit - 1) * BLOB_BLOCK;
            match j.owner {
                Owner::Application => app.blob_block(&j.id, offset, data),
                #[cfg(feature = "fw-update")]
                Owner::Firmware => self.fw.store_block(offset, data, app),
                #[cfg(not(feature = "fw-update"))]
                Owner::Firmware => false,
            }
        };
        if !stored {
            return false;
        }
        // The record follows the data. After a power loss between both, the device loads the
        // unit again.
        j.set(unit);
        self.blob.job = Some(j);
        let _ = self.storage.store(JOB_KEY, &j.to_bytes());
        true
    }

    /// Completes a job whose last step a power loss or a failed write interrupted.
    pub fn maintain_blob<A: Application>(&mut self, app: &mut A) {
        if self.blob.job.is_some_and(|j| j.missing() == 0) {
            self.blob_complete(app);
        }
    }

    fn blob_complete<A: Application>(&mut self, app: &mut A) {
        let Some(j) = self.blob.job else { return };
        match j.owner {
            Owner::Application => {
                app.blob_complete(BindingId(j.binding), &j.id);
                let _ = self.drop_blob();
            }
            Owner::Firmware => {
                #[cfg(feature = "fw-update")]
                self.fw_blob_complete(app);
            }
        }
    }

    pub fn end_blob_session(&mut self) {
        self.blob.transfer = None;
    }
}
