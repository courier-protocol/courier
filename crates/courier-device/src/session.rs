//! One BLE connection (Section 4.4): message numbers, ACK, END and the timeouts.

use crate::limits;
use courier_core::consts::{
    FRAME_MAX, SESSION_CCCD_TIMEOUT, SESSION_INACTIVITY, SESSION_MAX, UNACKED_MAX, WAIT_FRAMES_MAX,
    WAIT_SECONDS_MAX,
};
use courier_core::frame::{Frame, Segmenter};
use courier_core::ids::Eid;
use courier_core::io::BlePeripheral;
use courier_core::time::{Duration, Instant};

/// Largest number of entries: `EID(n)` and `EID_hs` per binding.
pub(crate) const ENTRIES: usize = limits::BINDINGS * 2;
/// One advertising set per entry, and the wake advertisement.
pub(crate) const ADV_SETS: usize = ENTRIES + 1;
/// Uplinks from the queue without ACK or NACK. The other places of the limit of Section 4.3 stay
/// free for responses to downlink requests, of which a binding has at most 4.
const UPLINKS_UNACKED: usize = 4;
/// Binding of an entry whose binding was deleted during the session.
const NO_BINDING: u8 = 0xff;
/// The device repeats a disconnect request after this time if the connection did not end.
const DISCONNECT_RETRY: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub binding: u8,
    /// The entry with `EID_hs` of an unprotected handshake.
    pub hs: bool,
    /// The advertised form.
    pub eid: Eid,
}

/// What a sent message was, for its ACK or NACK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sent {
    Info,
    Uplink {
        slot: usize,
        uid: u32,
    },
    /// The response to a downlink request, or a message of the local claim.
    Other,
}

#[derive(Debug)]
pub(crate) struct Session {
    connected_at: Instant,
    /// Set when the gateway enabled notifications.
    pub enabled: bool,
    pub mtu: u16,
    pub entries: heapless::Vec<Entry, ENTRIES>,
    /// The session belongs to an open claim window.
    pub claim: bool,
    next_num: u8,
    unacked: heapless::Vec<(u8, Sent), UNACKED_MAX>,
    pub own_end: bool,
    pub peer_end: bool,
    /// A message from the gateway is incomplete.
    pub receiving: bool,
    /// End of the inactivity limit.
    idle_at: Instant,
    waits: u8,
    /// HANDED-OFF uplinks offered in this session.
    pub reoffers: usize,
    pub bad_message_2: u32,
    /// The device verified a message or a unit. The token of the budget returns.
    pub verified: bool,
    /// The device holds all units of a blob. The session ends when every message is settled,
    /// without an END of the gateway (Section 7.4, rule 7).
    pub end_when_settled: bool,
    /// The session took a token.
    pub paid: bool,
    /// Longest duration.
    pub max: Duration,
    /// The device requested the disconnection at this time.
    closing: Option<Instant>,
}

impl Session {
    pub fn new(
        now: Instant,
        entries: heapless::Vec<Entry, ENTRIES>,
        claim: bool,
        paid: bool,
    ) -> Self {
        Session {
            connected_at: now,
            enabled: false,
            mtu: courier_core::consts::ATT_MTU_MIN,
            entries,
            claim,
            next_num: 0,
            unacked: heapless::Vec::new(),
            own_end: false,
            peer_end: false,
            receiving: false,
            idle_at: now,
            waits: 0,
            reoffers: 0,
            bad_message_2: 0,
            verified: false,
            end_when_settled: false,
            paid,
            max: SESSION_MAX,
            closing: None,
        }
    }

    pub fn enable(&mut self, now: Instant, mtu: u16) {
        self.enabled = true;
        self.mtu = mtu;
        self.active(now);
    }

    /// Restarts the inactivity limit: a complete message, an ACK, a NACK or a verified unit.
    pub fn active(&mut self, now: Instant) {
        self.idle_at = now + SESSION_INACTIVITY;
    }

    pub fn extend_idle(&mut self, d: Duration) {
        self.idle_at = self.idle_at + d;
    }

    /// WAIT(n) extends the running inactivity limit once.
    ///
    /// SPEC-GAP: Section 4.3 allows 1 to 10 seconds and gives no receiver rule for other values.
    /// 0 is ignored and does not count, values above 10 count as 10. A third WAIT is ignored.
    pub fn wait(&mut self, seconds: u8) {
        if seconds > 0 && self.waits < WAIT_FRAMES_MAX {
            self.waits += 1;
            self.extend_idle(Duration::from_secs(seconds.min(WAIT_SECONDS_MAX) as u64));
        }
    }

    pub fn is_open(&self) -> bool {
        self.closing.is_none()
    }

    /// True if a time limit ended.
    pub fn timed_out(&self, now: Instant) -> bool {
        now.reached(self.deadline())
    }

    pub fn deadline(&self) -> Instant {
        if let Some(t) = self.closing {
            return t + DISCONNECT_RETRY;
        }
        let limit = if self.enabled {
            self.idle_at
        } else {
            self.connected_at + SESSION_CCCD_TIMEOUT
        };
        limit.min(self.connected_at + self.max)
    }

    /// Requests the disconnection. The session ends with the event of the driver.
    pub fn close<B: BlePeripheral>(&mut self, now: Instant, ble: &mut B) {
        self.closing = Some(now);
        let _ = ble.disconnect();
    }

    // --- Receive ---------------------------------------------------------------------------

    /// Notes a MSG frame. Both ENDs become void.
    pub fn received_msg_frame(&mut self, receiving: bool) {
        self.own_end = false;
        self.peer_end = false;
        self.receiving = receiving;
    }

    /// Handles END of the gateway.
    ///
    /// SPEC-GAP: Section 4.4 makes an END void when its sender receives a MSG frame after it. The
    /// device cannot see that order directly. It uses this rule:
    /// An END is void if the gateway received a MSG frame after it sent the END. The gateway
    /// sends ACK or NACK for each message before the END that covers the message. If a message is
    /// still open, the END crossed it on the link and is void.
    pub fn received_end(&mut self) {
        self.peer_end = self.unacked.is_empty();
    }

    /// Takes the message with this number out of the open messages.
    pub fn settled(&mut self, num: u8) -> Option<Sent> {
        let i = self.unacked.iter().position(|(n, _)| *n == num)?;
        Some(self.unacked.remove(i).1)
    }

    /// Entry for a message of a binding. Handshake messages of an unprotected handshake use the
    /// entry with `EID_hs`, other messages the entry with `EID(n)`. If the session has only one
    /// entry of the binding, for example after the first handshake, all messages use it.
    pub fn entry_for(&self, binding: u8, hs: bool) -> Option<u8> {
        let find = |f: &dyn Fn(&Entry) -> bool| self.entries.iter().position(f).map(|i| i as u8);
        find(&|e| e.binding == binding && e.hs == hs).or_else(|| find(&|e| e.binding == binding))
    }

    pub fn binding_of(&self, entry: u8) -> Option<usize> {
        self.entries
            .get(entry as usize)
            .map(|e| e.binding)
            .filter(|b| *b != NO_BINDING)
            .map(usize::from)
    }

    /// The binding was deleted. A new binding in the same place is not part of this session.
    pub fn forget_binding(&mut self, binding: u8) {
        for e in self.entries.iter_mut().filter(|e| e.binding == binding) {
            e.binding = NO_BINDING;
        }
    }

    // --- Send ------------------------------------------------------------------------------

    pub fn can_offer_uplink(&self) -> bool {
        self.unacked.len() < UPLINKS_UNACKED
    }
    pub fn can_send(&self) -> bool {
        self.is_open() && !self.unacked.is_full()
    }
    pub fn all_settled(&self) -> bool {
        self.unacked.is_empty()
    }
    /// The messages without ACK or NACK, at the end of the session.
    pub fn unsettled(&self) -> &[(u8, Sent)] {
        &self.unacked
    }

    /// Sends one message. If the driver reports an error, the session ends: the frame layer has
    /// no retransmission.
    pub fn send<B: BlePeripheral>(
        &mut self,
        now: Instant,
        entry: u8,
        msg: &[u8],
        what: Sent,
        ble: &mut B,
    ) -> bool {
        if !self.can_send() {
            return false;
        }
        let Some(mut s) = Segmenter::new(msg, entry, self.next_num, self.mtu) else {
            return false;
        };
        let _ = self.unacked.push((self.next_num, what));
        self.next_num = (self.next_num + 1) & 0x0f;
        self.own_end = false;
        self.peer_end = false;
        let mut f = [0u8; FRAME_MAX];
        while let Some(n) = s.next_frame(&mut f) {
            if ble.notify(&f[..n]).is_err() {
                self.close(now, ble);
                return false;
            }
        }
        true
    }

    pub fn send_ctrl<B: BlePeripheral>(
        &mut self,
        now: Instant,
        frame: &Frame<'_>,
        ble: &mut B,
    ) -> bool {
        let mut f = [0u8; 64];
        let ok = frame
            .encode(&mut f)
            .is_ok_and(|n| ble.notify(&f[..n]).is_ok());
        if !ok {
            self.close(now, ble);
        }
        ok
    }
}
