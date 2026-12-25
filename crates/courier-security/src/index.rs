//! Counters and windows of Sections 3.3 and 8.4.
//!
//! The types hold no keys and do no I/O. A function that needs a durable write first takes a
//! `persist` closure. It calls the closure with the new record before it changes its own state
//! and before it returns a value to use. If the closure fails, the state is unchanged and no
//! value leaves. A power loss after the write and before the use therefore loses values and
//! never repeats one.

use courier_core::consts::{
    DOWNLINK_INDEX_LOOKAHEAD, DOWNLINK_INDEX_WINDOW, EID_COUNTER_RESERVE, EID_ROTATION,
    INDEX_RESERVE, UPLINK_INDEX_APP_LOOKAHEAD, UPLINK_INDEX_LOOKAHEAD, UPLINK_INDEX_WINDOW,
};
use courier_core::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexError<E> {
    /// The rules of Section 8.4 allow no index now. A verified response opens the window.
    Window,
    /// The counter reached its end. The binding needs a key update.
    Exhausted,
    /// The write failed. No value was given out.
    Storage(E),
}

fn le32(b: &[u8], at: usize) -> u32 {
    let mut v = [0u8; 4];
    v.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(v)
}

// --- EID counter ----------------------------------------------------------------------------

/// The counter `n` of the device (Section 3.3).
///
/// Record: the reserved value. Every value below it can have been used, the value itself was
/// not. After a reboot the device continues at the reserved value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EidCounter {
    n: u32,
    reserved: u32,
}

impl EidCounter {
    pub const LEN: usize = 4;

    /// Starts a new counter at 0.
    pub fn provision<E>(
        persist: impl FnOnce(&[u8; 4]) -> Result<(), E>,
    ) -> Result<Self, IndexError<E>> {
        Self::start(0, persist)
    }

    /// Continues after a reboot. Writes the next reservation before it uses the stored value.
    pub fn restore<E>(
        record: &[u8; 4],
        persist: impl FnOnce(&[u8; 4]) -> Result<(), E>,
    ) -> Result<Self, IndexError<E>> {
        Self::start(u32::from_le_bytes(*record), persist)
    }

    fn start<E>(
        n: u32,
        persist: impl FnOnce(&[u8; 4]) -> Result<(), E>,
    ) -> Result<Self, IndexError<E>> {
        let reserved = n
            .checked_add(EID_COUNTER_RESERVE)
            .ok_or(IndexError::Exhausted)?;
        persist(&reserved.to_le_bytes()).map_err(IndexError::Storage)?;
        Ok(EidCounter { n, reserved })
    }

    pub fn n(&self) -> u32 {
        self.n
    }

    /// Goes to the next value. On an error the counter keeps its value, and the EID does not
    /// change until a later call succeeds.
    pub fn advance<E>(
        &mut self,
        persist: impl FnOnce(&[u8; 4]) -> Result<(), E>,
    ) -> Result<u32, IndexError<E>> {
        let next = self.n.checked_add(1).ok_or(IndexError::Exhausted)?;
        if next >= self.reserved {
            *self = Self::start(next, persist)?;
        } else {
            self.n = next;
        }
        Ok(self.n)
    }

    /// Time of operation of the device: `n` periods of 900 s plus the time in the current period.
    ///
    /// The value continues after a reboot and never goes back. It can be up to 16 periods (4 h)
    /// ahead per reboot. [`crate::device::DeviceContexts`] takes it as `now`.
    pub fn operation_time(&self, in_period: Duration) -> Instant {
        let period = EID_ROTATION.as_millis();
        Instant::from_millis(self.n as u64 * period + in_period.as_millis().min(period - 1))
    }
}

// --- Uplink, device side --------------------------------------------------------------------

/// Use of an uplink index (Section 8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UplinkClass {
    /// Up to U + 56.
    Application,
    /// Handshake and control messages, up to U + 64.
    Protocol,
}

/// Uplink indexes that the device assigns under one context set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UplinkIndexes {
    /// H + 1: the next index.
    next: u32,
    /// U + 1.
    acked: u32,
    /// Indexes below this value are reserved in the record.
    reserved: u32,
    /// `acked` in the record.
    acked_stored: u32,
}

impl Default for UplinkIndexes {
    fn default() -> Self {
        Self::new()
    }
}

impl UplinkIndexes {
    pub const LEN: usize = 8;

    /// State of a new context set. Store [`Self::to_bytes`] before the set is used.
    pub const fn new() -> Self {
        UplinkIndexes {
            next: 0,
            acked: 0,
            reserved: 0,
            acked_stored: 0,
        }
    }

    fn record(acked: u32, reserved: u32) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&acked.to_le_bytes());
        b[4..].copy_from_slice(&reserved.to_le_bytes());
        b
    }

    pub fn to_bytes(&self) -> [u8; 8] {
        Self::record(self.acked, self.reserved)
    }

    /// Restores the state after a reboot. All reserved indexes count as assigned. Returns
    /// `None` for a record that this type cannot have written.
    pub fn from_bytes(b: &[u8; 8]) -> Option<Self> {
        let (acked, reserved) = (le32(b, 0), le32(b, 4));
        if acked > reserved || reserved as u64 > acked as u64 + UPLINK_INDEX_LOOKAHEAD as u64 {
            return None;
        }
        Some(UplinkIndexes {
            next: reserved,
            acked,
            reserved,
            acked_stored: acked,
        })
    }

    /// Indexes that a reservation takes.
    ///
    /// SPEC-GAP: Section 8.4 recommends 16 indexes per write. Every reboot skips the rest of a
    /// reservation, and Section 3.3 demands a control request after every reboot. With a fixed
    /// 16, four reboots without a verified response use up the 64 indexes above U, and the
    /// device can send nothing on this binding until recovery. The reservation therefore
    /// shrinks to a third of what is left when less than 48 indexes are left.
    fn block(left: u64) -> u64 {
        (left / 3).clamp(1, INDEX_RESERVE as u64)
    }

    /// True if [`Self::assign`] has an index for this class. A storage failure is still possible.
    pub fn can_assign(&self, class: UplinkClass) -> bool {
        let lookahead = match class {
            UplinkClass::Application => UPLINK_INDEX_APP_LOOKAHEAD,
            UplinkClass::Protocol => UPLINK_INDEX_LOOKAHEAD,
        };
        // i <= U + lookahead, with acked = U + 1.
        self.next != u32::MAX && (self.next as u64) < self.acked as u64 + lookahead as u64
    }

    /// Assigns the next index.
    pub fn assign<E>(
        &mut self,
        class: UplinkClass,
        persist: impl FnOnce(&[u8; 8]) -> Result<(), E>,
    ) -> Result<u32, IndexError<E>> {
        let i = self.next;
        if i == u32::MAX {
            return Err(IndexError::Exhausted);
        }
        if !self.can_assign(class) {
            return Err(IndexError::Window);
        }
        if i >= self.reserved {
            let end = self.acked as u64 + UPLINK_INDEX_LOOKAHEAD as u64;
            let reserved = (i as u64 + Self::block(end - i as u64)).min(u32::MAX as u64) as u32;
            persist(&Self::record(self.acked, reserved)).map_err(IndexError::Storage)?;
            self.reserved = reserved;
            self.acked_stored = self.acked;
        }
        self.next = i + 1;
        Ok(i)
    }

    /// Records a verified response to index `i`.
    ///
    /// Writes only when the stored U is so old that a reboot would leave less than 48 indexes.
    /// U rises in RAM also if the write fails; an old stored U only makes the window smaller.
    /// Returns `false` for an index that was never assigned.
    pub fn complete<E>(
        &mut self,
        i: u32,
        persist: impl FnOnce(&[u8; 8]) -> Result<(), E>,
    ) -> Result<bool, E> {
        if i >= self.next {
            return Ok(false);
        }
        self.acked = self.acked.max(i + 1);
        let left = self.acked_stored as u64 + UPLINK_INDEX_LOOKAHEAD as u64 - self.reserved as u64;
        if self.acked > self.acked_stored && left < 3 * INDEX_RESERVE as u64 {
            persist(&self.to_bytes())?;
            self.acked_stored = self.acked;
        }
        Ok(true)
    }

    /// True if an uplink with index `i` is EXPIRED: `i <= H - 64`.
    pub fn is_expired(&self, i: u32) -> bool {
        i as u64 + (UPLINK_INDEX_WINDOW as u64) < self.next as u64
    }

    /// H, the highest assigned index.
    pub fn highest(&self) -> Option<u32> {
        self.next.checked_sub(1)
    }

    /// U, the highest index with a verified response.
    pub fn highest_verified(&self) -> Option<u32> {
        self.acked.checked_sub(1)
    }

    /// The index is so high that the device starts a key update (Section 8.5).
    pub fn near_end(&self) -> bool {
        self.next >= u32::MAX - 1024
    }
}

// --- Uplink, server side --------------------------------------------------------------------

/// State of an index at the receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexState {
    /// Not processed and inside the window.
    New,
    /// Not processed, inside the window and below the highest processed index. Only the device
    /// uses this state: it answers with 4.09 (Section 5.5).
    NewOutOfOrder,
    Processed,
    Outside,
}

/// Uplink indexes that the server processed under one context set: T and the 64 indexes that
/// end at T.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UplinkWindow {
    /// T + 1.
    end: u32,
    /// Bit k: index T - k is processed.
    bits: u64,
}

impl UplinkWindow {
    pub const LEN: usize = 12;

    pub const fn new() -> Self {
        UplinkWindow { end: 0, bits: 0 }
    }

    /// `T - 64 < i <= T + 64`.
    pub fn state(&self, i: u32) -> IndexState {
        let (i, end) = (i as u64, self.end as u64);
        if i >= end {
            return if i < end + UPLINK_INDEX_LOOKAHEAD as u64 {
                IndexState::New
            } else {
                IndexState::Outside
            };
        }
        let k = end - 1 - i;
        if k >= UPLINK_INDEX_WINDOW as u64 {
            IndexState::Outside
        } else if self.bits & (1 << k) != 0 {
            IndexState::Processed
        } else {
            IndexState::New
        }
    }

    /// Records `i` as processed. Returns `false` and changes nothing if `i` is not new.
    #[must_use]
    pub fn record(&mut self, i: u32) -> bool {
        if self.state(i) != IndexState::New || i == u32::MAX {
            return false;
        }
        if i >= self.end {
            let shift = i - self.end + 1;
            self.bits = self.bits.checked_shl(shift).unwrap_or(0) | 1;
            self.end = i + 1;
        } else {
            self.bits |= 1 << (self.end - 1 - i);
        }
        true
    }

    /// Indexes that the server accepts now.
    pub fn accepted(&self) -> impl Iterator<Item = u32> + '_ {
        let from = self.end.saturating_sub(UPLINK_INDEX_WINDOW);
        let to = self.end.saturating_add(UPLINK_INDEX_LOOKAHEAD);
        (from..to).filter(|i| self.state(*i) == IndexState::New)
    }

    /// Indexes of the window that are recorded as processed.
    pub fn processed(&self) -> impl Iterator<Item = u32> + '_ {
        let from = self.end.saturating_sub(UPLINK_INDEX_WINDOW);
        (from..self.end).filter(|i| self.state(*i) == IndexState::Processed)
    }

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[..4].copy_from_slice(&self.end.to_le_bytes());
        b[4..].copy_from_slice(&self.bits.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8; Self::LEN]) -> Option<Self> {
        let mut bits = [0u8; 8];
        bits.copy_from_slice(&b[4..]);
        let w = UplinkWindow {
            end: le32(b, 0),
            bits: u64::from_le_bytes(bits),
        };
        // Bit 0 is the highest processed index itself. No bit exists below index 0.
        let ok = if w.end == 0 {
            w.bits == 0
        } else {
            w.bits & 1 == 1 && (w.end >= 64 || w.bits >> w.end == 0)
        };
        ok.then_some(w)
    }
}

// --- Downlink, server side ------------------------------------------------------------------

/// Kind of a downlink request (Section 8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownlinkKind {
    Normal,
    /// A control request with `rekey`. Only this kind uses the index A + 32.
    Rekey,
}

/// Downlink indexes that the server assigns under one context set.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DownlinkIndexes {
    next: u32,
    /// A + 1.
    acked: u32,
    /// Requests that are neither complete nor abandoned.
    open: heapless::Vec<u32, { DOWNLINK_INDEX_WINDOW as usize }>,
}

impl DownlinkIndexes {
    pub const LEN: usize = 4 + 4 + 1 + 16;

    pub const fn new() -> Self {
        DownlinkIndexes {
            next: 0,
            acked: 0,
            open: heapless::Vec::new(),
        }
    }

    /// Assigns the next index. The request is open until `complete` or `abandon`.
    pub fn assign<E>(
        &mut self,
        kind: DownlinkKind,
        persist: impl FnOnce(&[u8; Self::LEN]) -> Result<(), E>,
    ) -> Result<u32, IndexError<E>> {
        let j = self.next;
        if j == u32::MAX {
            return Err(IndexError::Exhausted);
        }
        // Highest index: A + 32 for a rekey request, A + 31 otherwise, with acked = A + 1.
        let end = self.acked as u64 + DOWNLINK_INDEX_LOOKAHEAD as u64
            - (kind == DownlinkKind::Normal) as u64;
        if j as u64 >= end
            || self
                .open
                .iter()
                .any(|o| *o as u64 + DOWNLINK_INDEX_WINDOW as u64 <= j as u64)
        {
            return Err(IndexError::Window);
        }
        let mut new = self.clone();
        new.next = j + 1;
        // At most 3 open requests are above j - 4, so the list has room.
        new.open.push(j).map_err(|_| IndexError::Window)?;
        persist(&new.to_bytes()).map_err(IndexError::Storage)?;
        *self = new;
        Ok(j)
    }

    /// Records a verified response. Returns `true` if the request was open. A response to an
    /// abandoned request also raises A.
    pub fn complete(&mut self, i: u32) -> bool {
        if i >= self.next {
            return false;
        }
        self.acked = self.acked.max(i + 1);
        self.abandon(i)
    }

    /// Abandons a request (Section 6.6). Returns `true` if it was open.
    pub fn abandon(&mut self, i: u32) -> bool {
        let before = self.open.len();
        self.open.retain(|o| *o != i);
        self.open.len() != before
    }

    pub fn open(&self) -> &[u32] {
        &self.open
    }

    pub fn is_assigned(&self, i: u32) -> bool {
        i < self.next
    }

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[..4].copy_from_slice(&self.next.to_le_bytes());
        b[4..8].copy_from_slice(&self.acked.to_le_bytes());
        b[8] = self.open.len() as u8;
        for (k, o) in self.open.iter().enumerate() {
            b[9 + 4 * k..13 + 4 * k].copy_from_slice(&o.to_le_bytes());
        }
        b
    }

    pub fn from_bytes(b: &[u8; Self::LEN]) -> Option<Self> {
        let mut s = DownlinkIndexes {
            next: le32(b, 0),
            acked: le32(b, 4),
            open: heapless::Vec::new(),
        };
        if s.acked > s.next || b[8] as u32 > DOWNLINK_INDEX_WINDOW {
            return None;
        }
        for k in 0..b[8] as usize {
            let o = le32(b, 9 + 4 * k);
            if o >= s.next || s.open.contains(&o) {
                return None;
            }
            s.open.push(o).ok()?;
        }
        Some(s)
    }
}

// --- Downlink, device side ------------------------------------------------------------------

/// Downlink indexes that the device processed under one context set: `top` and the processed
/// indexes above `top - 4`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DownlinkWindow {
    /// top + 1.
    end: u32,
    /// Bit k: index top - k is processed.
    bits: u8,
}

impl DownlinkWindow {
    pub const LEN: usize = 5;

    pub const fn new() -> Self {
        DownlinkWindow { end: 0, bits: 0 }
    }

    pub fn state(&self, i: u32) -> IndexState {
        let (i, end) = (i as u64, self.end as u64);
        if i >= end {
            return if i < end + DOWNLINK_INDEX_LOOKAHEAD as u64 {
                IndexState::New
            } else {
                IndexState::Outside
            };
        }
        let k = end - 1 - i;
        if k >= DOWNLINK_INDEX_WINDOW as u64 {
            IndexState::Outside
        } else if self.bits & (1 << k) != 0 {
            IndexState::Processed
        } else {
            IndexState::NewOutOfOrder
        }
    }

    /// Records `i` as processed. Returns `false` and changes nothing if `i` is not new.
    #[must_use]
    pub fn record(&mut self, i: u32) -> bool {
        match self.state(i) {
            IndexState::New if i != u32::MAX => {
                let shift = i - self.end + 1;
                let moved = (self.bits as u32).checked_shl(shift).unwrap_or(0) as u8;
                self.bits = (moved | 1) & ((1 << DOWNLINK_INDEX_WINDOW) - 1);
                self.end = i + 1;
                true
            }
            IndexState::NewOutOfOrder => {
                self.bits |= 1 << (self.end - 1 - i);
                true
            }
            _ => false,
        }
    }

    /// `top`, the highest processed index.
    pub fn top(&self) -> Option<u32> {
        self.end.checked_sub(1)
    }

    /// Indexes inside the window that are not processed.
    pub fn accepted(&self) -> impl Iterator<Item = u32> + '_ {
        let from = self.end.saturating_sub(DOWNLINK_INDEX_WINDOW);
        let to = self.end.saturating_add(DOWNLINK_INDEX_LOOKAHEAD);
        (from..to).filter(|i| matches!(self.state(*i), IndexState::New | IndexState::NewOutOfOrder))
    }

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let e = self.end.to_le_bytes();
        [e[0], e[1], e[2], e[3], self.bits]
    }

    pub fn from_bytes(b: &[u8; Self::LEN]) -> Option<Self> {
        let w = DownlinkWindow {
            end: le32(b, 0),
            bits: b[4],
        };
        let ok = if w.end == 0 {
            w.bits == 0
        } else {
            w.bits & 1 == 1
                && w.bits < 1 << DOWNLINK_INDEX_WINDOW
                && (w.end >= 4 || w.bits >> w.end == 0)
        };
        ok.then_some(w)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::Infallible;

    fn ok<const N: usize>(_: &[u8; N]) -> Result<(), Infallible> {
        Ok(())
    }
    fn fail<const N: usize>(_: &[u8; N]) -> Result<(), &'static str> {
        Err("write")
    }
    fn never<const N: usize>(_: &[u8; N]) -> Result<(), Infallible> {
        panic!("unexpected write")
    }

    #[test]
    fn eid_counter_reserves_before_use() {
        let mut rec = [0u8; 4];
        let mut c = EidCounter::provision(|r| {
            rec = *r;
            Ok::<_, Infallible>(())
        })
        .unwrap();
        assert_eq!((c.n(), u32::from_le_bytes(rec)), (0, 16));
        let mut writes = 0;
        for want in 1..=40u32 {
            let n = c
                .advance(|r| {
                    rec = *r;
                    writes += 1;
                    Ok::<_, Infallible>(())
                })
                .unwrap();
            assert_eq!(n, want);
            // The stored value is above every used value at every moment.
            assert!(u32::from_le_bytes(rec) > n);
        }
        assert_eq!(writes, 2);
        // A reboot continues at the stored value, above every value used before.
        let stored = u32::from_le_bytes(rec);
        let again = EidCounter::restore(&rec, ok).unwrap();
        assert_eq!(again.n(), stored);
        assert!(again.n() > 40);
        // A failed write keeps the counter; a failed write at boot gives no counter.
        let mut c = EidCounter::provision(ok).unwrap();
        for _ in 0..15 {
            c.advance(never).unwrap();
        }
        assert_eq!(c.advance(fail), Err(IndexError::Storage("write")));
        assert_eq!(c.n(), 15);
        assert_eq!(c.advance(ok), Ok(16));
        assert_eq!(
            EidCounter::restore(&rec, fail),
            Err(IndexError::Storage("write"))
        );
        assert_eq!(
            EidCounter::restore(&u32::MAX.to_le_bytes(), ok),
            Err(IndexError::Exhausted)
        );
        assert_eq!(
            again.operation_time(Duration::from_secs(5)).as_millis(),
            stored as u64 * 900_000 + 5000
        );
        assert_eq!(
            again.operation_time(Duration::from_hours(9)).as_millis(),
            (stored as u64 + 1) * 900_000 - 1
        );
    }

    #[test]
    fn uplink_boundaries_u56_u64() {
        let mut u = UplinkIndexes::new();
        assert_eq!((u.highest(), u.highest_verified()), (None, None));
        // U = -1: application indexes 0..=55, protocol indexes up to 63.
        for want in 0..56 {
            assert_eq!(u.assign(UplinkClass::Application, ok), Ok(want));
        }
        assert_eq!(
            u.assign(UplinkClass::Application, ok),
            Err(IndexError::Window)
        );
        for want in 56..64 {
            assert_eq!(u.assign(UplinkClass::Protocol, ok), Ok(want));
        }
        assert_eq!(u.assign(UplinkClass::Protocol, ok), Err(IndexError::Window));
        // U = 10: up to 66 and 74.
        assert_eq!(u.complete(10, ok), Ok(true));
        assert_eq!(u.highest_verified(), Some(10));
        for want in 64..=66 {
            assert_eq!(u.assign(UplinkClass::Application, ok), Ok(want));
        }
        assert_eq!(
            u.assign(UplinkClass::Application, ok),
            Err(IndexError::Window)
        );
        for want in 67..=74 {
            assert_eq!(u.assign(UplinkClass::Protocol, ok), Ok(want));
        }
        assert_eq!(u.assign(UplinkClass::Protocol, ok), Err(IndexError::Window));
        // H = 74: 10 is expired (H - 64), 11 is not.
        assert_eq!(u.highest(), Some(74));
        assert!(u.is_expired(10) && !u.is_expired(11));
        // A lower response does not lower U. An index that was not assigned is refused.
        assert_eq!(u.complete(3, ok), Ok(true));
        assert_eq!(u.highest_verified(), Some(10));
        assert_eq!(u.complete(75, ok), Ok(false));
    }

    #[test]
    fn uplink_reservation_and_reboot() {
        let mut rec = UplinkIndexes::new().to_bytes();
        let mut u = UplinkIndexes::from_bytes(&rec).unwrap();
        let mut writes = 0;
        for i in 0..160 {
            assert_eq!(
                u.assign(UplinkClass::Application, |r| {
                    rec = *r;
                    writes += 1;
                    Ok::<_, Infallible>(())
                }),
                Ok(i)
            );
            assert!(le32(&rec, 4) > i);
            u.complete(i, |r| {
                rec = *r;
                writes += 1;
                Ok::<_, Infallible>(())
            })
            .unwrap();
        }
        assert_eq!(writes, 10); // 16 indexes per write
                                // A failed write gives no index and keeps the state.
        let before = u.clone();
        assert_eq!(
            u.assign(UplinkClass::Protocol, fail),
            Err(IndexError::Storage("write"))
        );
        assert_eq!(u, before);
        // A reboot continues above every reserved index.
        let r = UplinkIndexes::from_bytes(&rec).unwrap();
        assert_eq!(r.next, le32(&rec, 4));
        assert!(r.next >= 160);
        // Records that cannot exist.
        assert!(UplinkIndexes::from_bytes(&UplinkIndexes::record(5, 4)).is_none());
        assert!(UplinkIndexes::from_bytes(&UplinkIndexes::record(5, 70)).is_none());
        assert!(UplinkIndexes::from_bytes(&UplinkIndexes::record(5, 69)).is_some());
        // The end of the counter.
        let mut e = UplinkIndexes {
            next: u32::MAX - 1,
            acked: u32::MAX - 1,
            reserved: u32::MAX - 1,
            acked_stored: u32::MAX - 1,
        };
        assert!(e.near_end());
        assert_eq!(e.assign(UplinkClass::Protocol, ok), Ok(u32::MAX - 1));
        assert_eq!(
            e.assign(UplinkClass::Protocol, ok),
            Err(IndexError::Exhausted)
        );
    }

    /// Reboots that each send one control request.
    #[test]
    fn uplink_window_survives_reboots() {
        // No response at all: the device can still send after many reboots.
        let mut rec = UplinkIndexes::new().to_bytes();
        let mut boots = 0;
        let mut last = None;
        loop {
            let mut u = UplinkIndexes::from_bytes(&rec).unwrap();
            match u.assign(UplinkClass::Protocol, |r| {
                rec = *r;
                Ok::<_, Infallible>(())
            }) {
                Ok(i) => {
                    assert!(last < Some(i));
                    last = Some(i);
                    boots += 1;
                }
                Err(e) => {
                    assert_eq!(e, IndexError::Window);
                    break;
                }
            }
        }
        assert!(boots >= 12, "only {boots} boots"); // a fixed block of 16 gives 4
                                                    // With a verified response per boot the window never closes.
        let mut rec = UplinkIndexes::new().to_bytes();
        for _ in 0..500 {
            let mut u = UplinkIndexes::from_bytes(&rec).unwrap();
            let i = u
                .assign(UplinkClass::Protocol, |r| {
                    rec = *r;
                    Ok::<_, Infallible>(())
                })
                .unwrap();
            u.complete(i, |r| {
                rec = *r;
                Ok::<_, Infallible>(())
            })
            .unwrap();
        }
    }

    #[test]
    fn uplink_window_boundaries() {
        let mut w = UplinkWindow::new();
        // T = -1: 0..=63.
        assert_eq!(
            (w.state(63), w.state(64)),
            (IndexState::New, IndexState::Outside)
        );
        assert!(w.record(63));
        assert_eq!(w.state(63), IndexState::Processed);
        assert!(!w.record(63));
        // T = 100: 37..=164.
        assert!(w.record(100));
        for (i, want) in [
            (36, IndexState::Outside),
            (37, IndexState::New),
            (63, IndexState::Processed),
            (99, IndexState::New),
            (100, IndexState::Processed),
            (164, IndexState::New),
            (165, IndexState::Outside),
        ] {
            assert_eq!(w.state(i), want, "index {i}");
        }
        assert!(w.record(37));
        assert_eq!(w.state(37), IndexState::Processed);
        assert_eq!(w.accepted().count(), 64 - 3 + 64);
        assert_eq!(UplinkWindow::from_bytes(&w.to_bytes()), Some(w));
        // A step of 64 clears the window.
        assert!(w.record(164));
        assert_eq!(
            (w.state(100), w.state(101)),
            (IndexState::Outside, IndexState::New)
        );
        assert_eq!(w.bits, 1);
        // Records that cannot exist.
        for (end, bits) in [(0u32, 1u64), (5, 0), (5, 2), (5, 0x21)] {
            assert!(UplinkWindow::from_bytes(&UplinkWindow { end, bits }.to_bytes()).is_none());
        }
        // The end of the range does not overflow.
        let e = UplinkWindow {
            end: u32::MAX,
            bits: 1,
        };
        assert_eq!(e.state(u32::MAX), IndexState::New);
        assert!(!e.clone().record(u32::MAX));
        assert_eq!(e.accepted().max(), Some(u32::MAX - 2));
    }

    /// The window against a plain set, with a pseudo-random order of indexes.
    #[test]
    fn windows_match_model() {
        extern crate std;
        use std::collections::BTreeSet;
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let (mut up, mut down) = (UplinkWindow::new(), DownlinkWindow::new());
        let (mut up_set, mut down_set) = (BTreeSet::<i64>::new(), BTreeSet::<i64>::new());
        for _ in 0..20_000 {
            let t = up_set.last().copied().unwrap_or(-1);
            let i = (t - 70 + (next() % 145) as i64 / (1 + (next() % 3) as i64)).max(0);
            let want = !up_set.contains(&i) && i > t - 64 && i <= t + 64;
            assert_eq!(up.record(i as u32), want, "uplink {i} T {t}");
            if want {
                up_set.insert(i);
            }
            let top = down_set.last().copied().unwrap_or(-1);
            let i = (top - 6 + (next() % 45) as i64 / (1 + (next() % 4) as i64)).max(0);
            let want = if down_set.contains(&i) && i > top - 4 {
                IndexState::Processed
            } else if i > top && i <= top + 32 {
                IndexState::New
            } else if i > top - 4 && i < top {
                IndexState::NewOutOfOrder
            } else {
                IndexState::Outside
            };
            assert_eq!(down.state(i as u32), want, "downlink {i} top {top}");
            if down.record(i as u32) {
                down_set.insert(i);
            }
            assert_eq!(DownlinkWindow::from_bytes(&down.to_bytes()), Some(down));
            assert_eq!(UplinkWindow::from_bytes(&up.to_bytes()), Some(up));
        }
    }

    #[test]
    fn downlink_assignment_rules() {
        let mut d = DownlinkIndexes::new();
        for want in 0..4 {
            assert_eq!(d.assign(DownlinkKind::Normal, ok), Ok(want));
        }
        // 0 is open: 4 is not assigned.
        assert_eq!(d.assign(DownlinkKind::Rekey, ok), Err(IndexError::Window));
        assert!(d.complete(2));
        assert_eq!(d.assign(DownlinkKind::Normal, ok), Err(IndexError::Window));
        assert!(d.complete(0));
        assert!(!d.complete(0)); // a second response
        assert!(!d.complete(9)); // never assigned
        let before = d.clone();
        assert_eq!(
            d.assign(DownlinkKind::Normal, fail),
            Err(IndexError::Storage("write"))
        );
        assert_eq!(d, before);
        assert_eq!(d.assign(DownlinkKind::Normal, ok), Ok(4));
        assert_eq!(d.open(), &[1, 3, 4]);
        assert_eq!(DownlinkIndexes::from_bytes(&d.to_bytes()), Some(d.clone()));
        // Without responses (A = 2) the indexes end at A + 31, and A + 32 needs a rekey.
        for i in [1, 3, 4] {
            assert!(d.abandon(i));
        }
        assert!(!d.abandon(1));
        for want in 5..=33 {
            assert_eq!(d.assign(DownlinkKind::Normal, ok), Ok(want));
            assert!(d.abandon(want));
        }
        assert_eq!(d.assign(DownlinkKind::Normal, ok), Err(IndexError::Window));
        assert_eq!(d.assign(DownlinkKind::Rekey, ok), Ok(34));
        assert!(d.abandon(34));
        assert_eq!(d.assign(DownlinkKind::Rekey, ok), Err(IndexError::Window));
        // The response to an abandoned request opens the window again.
        assert!(!d.complete(34));
        assert_eq!(d.assign(DownlinkKind::Normal, ok), Ok(35));
        let mut bad = d.to_bytes();
        bad[8] = 5;
        assert!(DownlinkIndexes::from_bytes(&bad).is_none());
        let mut bad = d.to_bytes();
        bad[9] = 200;
        assert!(DownlinkIndexes::from_bytes(&bad).is_none());
    }

    #[test]
    fn downlink_window_boundaries() {
        let mut w = DownlinkWindow::new();
        assert_eq!(
            (w.top(), w.state(31), w.state(32)),
            (None, IndexState::New, IndexState::Outside)
        );
        assert!(w.record(10));
        for (i, want) in [
            (6, IndexState::Outside),
            (7, IndexState::NewOutOfOrder),
            (9, IndexState::NewOutOfOrder),
            (10, IndexState::Processed),
            (11, IndexState::New),
            (42, IndexState::New),
            (43, IndexState::Outside),
        ] {
            assert_eq!(w.state(i), want, "index {i}");
        }
        assert!(w.record(8));
        assert!(!w.record(8));
        assert_eq!(w.top(), Some(10));
        assert!(w.record(12));
        assert_eq!(w.state(8), IndexState::Outside);
        assert_eq!(w.state(9), IndexState::NewOutOfOrder);
        assert_eq!(w.accepted().count(), 2 + 32);
        for (end, bits) in [(0u32, 1u8), (9, 0), (9, 0x11), (2, 0x05)] {
            assert!(DownlinkWindow::from_bytes(&DownlinkWindow { end, bits }.to_bytes()).is_none());
        }
    }
}
