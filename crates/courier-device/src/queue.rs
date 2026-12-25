//! Uplink queue and uplink states (Section 4.5).
//!
//! The RAM holds the state of each uplink. The bytes are only in the storage, so the device
//! offers the bytes that it stored, also after a reboot. An uplink has two records:
//!
//! - Body: what the uplink contains (head and message). Written when the uplink is created and
//!   when it is protected.
//! - Meta: state and times. Written when the state changes. A lost write has no effect on the
//!   protocol: after a reboot the uplink is offered earlier or later.
//!
//! Application uplinks and protocol uplinks (handshake, control, release, firmware status) have
//! separate places. A full application queue therefore never displaces a protocol uplink.

use crate::limits;
use courier_core::consts::{REOFFER_BASE, REOFFER_MAX};
use courier_core::io::{Area, Storage, StorageKey};
use courier_core::time::{Duration, Instant};
use courier_security::SetId;
use rand_core::RngCore;

pub(crate) const HEAD: usize = 16;
pub(crate) const TOKEN: usize = courier_core::consts::DEVICE_TOKEN_MIN;
const META: usize = 4 + 1 + 1 + 8 + 4 + 8 + 8 + 1;
const PROTO: usize = 5;
pub(crate) const SLOTS: usize = limits::UPLINKS + limits::BINDINGS * PROTO;
const BODY_IDS: u32 = 0x100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    /// `message_1`, then the combined request. The order of the variants is the order in which
    /// a session offers QUEUED uplinks.
    Handshake,
    Release,
    Control,
    Firmware,
    App,
}

/// Slot of a protocol uplink of a binding.
pub(crate) const fn proto_slot(binding: usize, kind: Kind, n: usize) -> usize {
    limits::UPLINKS
        + binding * PROTO
        + match kind {
            Kind::Handshake => 0,
            Kind::Release => 1,
            Kind::Firmware => 2,
            _ => 3 + n,
        }
}

/// Slots of all protocol uplinks of a binding.
pub(crate) fn proto_slots(binding: usize) -> core::ops::Range<usize> {
    let first = limits::UPLINKS + binding * PROTO;
    first..first + PROTO
}

/// Number of control requests of one binding that can wait at the same time. A reboot adds one
/// (Section 3.3) and the earlier one stays valid.
pub(crate) const CONTROLS: usize = 2;

fn kind_of(slot: usize) -> Kind {
    match slot.checked_sub(limits::UPLINKS).map(|s| s % PROTO) {
        None => Kind::App,
        Some(0) => Kind::Handshake,
        Some(1) => Kind::Release,
        Some(2) => Kind::Firmware,
        Some(_) => Kind::Control,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Content {
    /// Options and payload without protection. The device assigns the index directly before the
    /// first offer (Section 8.4).
    Plain,
    /// A complete message under a derived context.
    Protected { set: SetId, index: u32 },
    /// The unprotected `message_1` request.
    Message1,
    /// The combined request.
    Combined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Queued,
    HandedOff {
        /// End of the re-offer timer.
        until: Instant,
    },
}

/// One uplink. Times are times of operation, except `last_offer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Uplink {
    pub uid: u32,
    pub binding: u8,
    pub kind: Kind,
    pub code: u8,
    pub content: Content,
    /// Valid if `content` is not `Plain`.
    pub token: [u8; TOKEN],
    pub state: State,
    /// Number of entries into HANDED-OFF.
    pub k: u32,
    /// First entry into HANDED-OFF. Valid if `k` is above 0.
    pub first_handed_off: Instant,
    pub expires: Instant,
    /// A gateway sent ACK since the last verified response of the binding (Section 8.5).
    pub acked: bool,
    /// Uptime of the last offer.
    pub last_offer: Option<Instant>,
    /// Number of the session that offered the uplink last.
    pub session: u32,
}

impl Uplink {
    pub fn new(
        slot: usize,
        binding: usize,
        code: u8,
        content: Content,
        token: [u8; TOKEN],
        expires: Instant,
    ) -> Self {
        Uplink {
            uid: 0,
            binding: binding as u8,
            kind: kind_of(slot),
            code,
            content,
            token,
            state: State::Queued,
            k: 0,
            first_handed_off: Instant::ZERO,
            expires,
            acked: false,
            last_offer: None,
            session: 0,
        }
    }

    pub fn is_queued(&self) -> bool {
        self.state == State::Queued
    }

    fn head(&self) -> [u8; HEAD] {
        let (tag, set, index) = match self.content {
            Content::Plain => (0, 0, 0),
            Content::Protected { set, index } => (1, set.0, index),
            Content::Message1 => (2, 0, 0),
            Content::Combined => (3, 0, 0),
        };
        let mut b = [0u8; HEAD];
        b[0] = tag;
        b[1..5].copy_from_slice(&self.uid.to_le_bytes());
        b[5] = self.code;
        b[6..10].copy_from_slice(&set.to_le_bytes());
        b[10..14].copy_from_slice(&index.to_le_bytes());
        b[14..].copy_from_slice(&self.token);
        b
    }

    fn meta(&self) -> [u8; META] {
        let mut b = [0u8; META];
        b[..4].copy_from_slice(&self.uid.to_le_bytes());
        b[4] = self.binding;
        if let State::HandedOff { until } = self.state {
            b[5] = 1;
            b[6..14].copy_from_slice(&until.as_millis().to_le_bytes());
        }
        b[14..18].copy_from_slice(&self.k.to_le_bytes());
        b[18..26].copy_from_slice(&self.first_handed_off.as_millis().to_le_bytes());
        b[26..34].copy_from_slice(&self.expires.as_millis().to_le_bytes());
        b[34] = self.acked as u8;
        b
    }

    fn from_head(slot: usize, h: &[u8]) -> Option<Self> {
        let h: &[u8; HEAD] = h.get(..HEAD)?.try_into().ok()?;
        let content = match h[0] {
            0 => Content::Plain,
            1 => Content::Protected {
                set: SetId(u32_at(h, 6)),
                index: u32_at(h, 10),
            },
            2 => Content::Message1,
            3 => Content::Combined,
            _ => return None,
        };
        let binding = slot.checked_sub(limits::UPLINKS).map_or(0, |s| s / PROTO);
        let mut u = Uplink::new(slot, binding, h[5], content, [h[14], h[15]], Instant::ZERO);
        u.uid = u32_at(h, 1);
        Some(u)
    }

    fn apply_meta(&mut self, m: &[u8; META]) {
        self.binding = m[4];
        if m[5] == 1 {
            self.state = State::HandedOff {
                until: time_at(m, 6),
            };
        }
        self.k = u32_at(m, 14);
        self.first_handed_off = time_at(m, 18);
        self.expires = time_at(m, 26);
        self.acked = m[34] == 1;
    }
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> u32 {
    let mut v = [0u8; 4];
    v.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(v)
}

pub(crate) fn time_at(b: &[u8], at: usize) -> Instant {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    Instant::from_millis(u64::from_le_bytes(v))
}

/// Re-offer time after the k-th entry into HANDED-OFF:
/// min(60 s x 4^(k-1), 1 h) x (0.75 to 1.25).
pub(crate) fn reoffer_delay<R: RngCore>(k: u32, rng: &mut R) -> Duration {
    // 4^3 minutes is above 1 h.
    let base =
        (REOFFER_BASE.as_millis() << (2 * k.saturating_sub(1).min(3))).min(REOFFER_MAX.as_millis());
    Duration::from_millis(base * (750 + rng.next_u32() as u64 % 501) / 1000)
}

fn body_key(slot: usize) -> StorageKey {
    StorageKey {
        area: Area::Uplink,
        id: BODY_IDS + slot as u32,
    }
}
fn meta_key(slot: usize) -> StorageKey {
    StorageKey {
        area: Area::Uplink,
        id: slot as u32,
    }
}

#[derive(Debug)]
pub(crate) struct Queue {
    slots: [Option<Uplink>; SLOTS],
    next_uid: u32,
}

impl Queue {
    pub const fn new() -> Self {
        Queue {
            slots: [None; SLOTS],
            next_uid: 1,
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (usize, &Uplink)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, u)| u.as_ref().map(|u| (i, u)))
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (usize, &mut Uplink)> {
        self.slots
            .iter_mut()
            .enumerate()
            .filter_map(|(i, u)| u.as_mut().map(|u| (i, u)))
    }
    pub fn get(&self, slot: usize) -> Option<&Uplink> {
        self.slots.get(slot)?.as_ref()
    }
    pub fn get_mut(&mut self, slot: usize) -> Option<&mut Uplink> {
        self.slots.get_mut(slot)?.as_mut()
    }
    pub fn free_app_slot(&self) -> Option<usize> {
        (0..limits::UPLINKS).find(|s| self.slots[*s].is_none())
    }
    /// The uplink of a binding that a response with this token answers.
    pub fn find_token(&self, binding: usize, token: &[u8]) -> Option<usize> {
        self.iter()
            .find(|(_, u)| {
                u.binding as usize == binding && u.content != Content::Plain && u.token == token
            })
            .map(|(s, _)| s)
    }
    pub fn token_in_use(&self, token: &[u8]) -> bool {
        self.iter()
            .any(|(_, u)| u.content != Content::Plain && u.token == token)
    }

    /// Stores an uplink. `record` holds the content from [`HEAD`] on. The function writes the
    /// head. On an error the slot is unchanged in RAM.
    pub fn put<S: Storage>(
        &mut self,
        slot: usize,
        mut u: Uplink,
        record: &mut [u8],
        storage: &mut S,
    ) -> Result<u32, S::Error> {
        u.uid = self.next_uid;
        record[..HEAD].copy_from_slice(&u.head());
        storage.store(body_key(slot), record)?;
        let meta = storage.store(meta_key(slot), &u.meta());
        if u.kind != Kind::Handshake {
            // Without this record the restore drops the uplink. The caller must know that. For
            // a handshake uplink the handshake session has the same values.
            meta?;
        }
        self.next_uid = self.next_uid.wrapping_add(1);
        self.slots[slot] = Some(u);
        Ok(u.uid)
    }

    /// Replaces the plain content of an uplink by the protected message in `record` (content from
    /// [`HEAD`] on). State and times stay. The caller sends the message only after success.
    pub fn set_protected<S: Storage>(
        &mut self,
        slot: usize,
        set: SetId,
        index: u32,
        token: [u8; TOKEN],
        record: &mut [u8],
        storage: &mut S,
    ) -> Result<(), S::Error> {
        let Some(u) = self.slots[slot].as_mut() else {
            return Ok(());
        };
        let new = Uplink {
            content: Content::Protected { set, index },
            token,
            ..*u
        };
        record[..HEAD].copy_from_slice(&new.head());
        storage.store(body_key(slot), record)?;
        *u = new;
        Ok(())
    }

    /// Loads the record of an uplink into `buf`. The content starts at [`HEAD`]. Returns the
    /// end of the content.
    pub fn load_body<S: Storage>(
        &self,
        slot: usize,
        buf: &mut [u8],
        storage: &mut S,
    ) -> Option<usize> {
        let u = self.get(slot)?;
        let n = storage.load(body_key(slot), buf).ok()??;
        (n >= HEAD && n <= buf.len() && buf[..HEAD] == u.head()).then_some(n)
    }

    pub fn save_meta<S: Storage>(&self, slot: usize, storage: &mut S) {
        if let Some(u) = self.get(slot) {
            let _ = storage.store(meta_key(slot), &u.meta());
        }
    }

    /// QUEUED or HANDED-OFF to HANDED-OFF, with a new re-offer timer.
    pub fn hand_off<S: Storage, R: RngCore>(
        &mut self,
        slot: usize,
        op: Instant,
        rng: &mut R,
        storage: &mut S,
    ) {
        if let Some(u) = self.get_mut(slot) {
            u.k = u.k.saturating_add(1);
            if u.k == 1 {
                u.first_handed_off = op;
            }
            u.state = State::HandedOff {
                until: op + reoffer_delay(u.k, rng),
            };
            self.save_meta(slot, storage);
        }
    }

    /// HANDED-OFF to QUEUED for every expired timer.
    pub fn requeue_due<S: Storage>(&mut self, op: Instant, storage: &mut S) {
        for slot in 0..SLOTS {
            if let Some(u) = self.slots[slot].as_mut() {
                if matches!(u.state, State::HandedOff { until } if op.reached(until)) {
                    u.state = State::Queued;
                    self.save_meta(slot, storage);
                }
            }
        }
    }

    /// Deletes an uplink (DONE or EXPIRED). If the storage fails, the uplink can come back after
    /// a reboot. The device then offers the same bytes again, which is harmless.
    pub fn remove<S: Storage>(&mut self, slot: usize, storage: &mut S) -> Option<Uplink> {
        let u = self.slots.get_mut(slot)?.take()?;
        let _ = storage.remove(meta_key(slot));
        let _ = storage.remove(body_key(slot));
        Some(u)
    }

    /// Deletes the records of a slot, also if the RAM does not know the uplink.
    pub fn purge<S: Storage>(&mut self, slot: usize, storage: &mut S) -> Result<(), S::Error> {
        self.slots[slot] = None;
        storage.remove(meta_key(slot))?;
        storage.remove(body_key(slot))
    }

    /// Restores the queue after a reboot. `buf` needs the size of the largest body record.
    pub fn load<S: Storage>(storage: &mut S, buf: &mut [u8]) -> Result<Queue, S::Error> {
        let mut q = Queue::new();
        for slot in 0..SLOTS {
            let mut m = [0u8; META];
            let meta = storage.load(meta_key(slot), &mut m)? == Some(META);
            let n = storage.load(body_key(slot), buf)?;
            let u = n
                .and_then(|n| buf.get(..n))
                .and_then(|b| Uplink::from_head(slot, b));
            let Some(mut u) = u else { continue };
            q.next_uid = q.next_uid.max(u.uid.saturating_add(1));
            if meta
                && u32_at(&m, 0) == u.uid
                && (u.kind != Kind::App || (m[4] as usize) < limits::BINDINGS)
            {
                let binding = u.binding;
                u.apply_meta(&m);
                if u.kind != Kind::App {
                    u.binding = binding;
                }
            } else if u.kind != Kind::Handshake {
                // The body of a deleted uplink, or the power failed before the creation was
                // complete. The binding and the lifetime are unknown.
                continue;
            }
            // A handshake uplink without its meta record: the power failed between the two
            // writes. The handshake session gives binding and lifetime. The uplink is QUEUED.
            q.slots[slot] = Some(u);
        }
        Ok(q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn reoffer_timer_bounds() {
        for (k, minutes) in [
            (1, 1),
            (2, 4),
            (3, 16),
            (4, 60),
            (5, 60),
            (40, 60),
            (u32::MAX, 60),
        ] {
            let base = minutes * 60_000;
            let (mut low, mut high) = (u64::MAX, 0);
            for _ in 0..2000 {
                let d = reoffer_delay(k, &mut OsRng).as_millis();
                assert!((base * 3 / 4..=base * 5 / 4).contains(&d), "k {k}: {d}");
                (low, high) = (low.min(d), high.max(d));
            }
            assert!(
                low < base * 8 / 10 && high > base * 12 / 10,
                "the factor varies"
            );
        }
    }

    #[test]
    fn slots_are_disjoint_and_typed() {
        let mut seen = [false; SLOTS];
        for b in 0..limits::BINDINGS {
            for (kind, n) in [
                (Kind::Handshake, 0),
                (Kind::Release, 0),
                (Kind::Firmware, 0),
                (Kind::Control, 0),
                (Kind::Control, 1),
            ] {
                let s = proto_slot(b, kind, n);
                assert_eq!(kind_of(s), kind);
                assert!(!core::mem::replace(&mut seen[s], true));
            }
        }
        for (s, seen) in seen.iter().enumerate().take(limits::UPLINKS) {
            assert_eq!(kind_of(s), Kind::App);
            assert!(!seen);
        }
    }

    #[test]
    fn records_round_trip() {
        let mut u = Uplink::new(
            1,
            1,
            2,
            Content::Protected {
                set: SetId(7),
                index: 9,
            },
            [3, 4],
            Instant::from_millis(55),
        );
        u.uid = 12;
        u.k = 3;
        u.state = State::HandedOff {
            until: Instant::from_millis(99),
        };
        u.first_handed_off = Instant::from_millis(44);
        u.acked = true;
        let mut again = Uplink::from_head(1, &u.head()).unwrap();
        again.apply_meta(&u.meta());
        assert_eq!(again, u);
        let mut h = u.head();
        h[0] = 4;
        assert!(Uplink::from_head(1, &h).is_none());
        assert!(Uplink::from_head(1, &h[..10]).is_none());
    }
}
