//! State of one BLE session on the gateway side (Section 4.4).

use crate::cache::MsgId;
use crate::{Action, BleAddr, ConnId};
use courier_core::adv::Profile;
use courier_core::cbor::ServerName;
use courier_core::consts::{
    FRAME_MAX, GATEWAY_DISCONNECT_AFTER_END, MSG_MAX, SESSION_INACTIVITY, SESSION_MAX,
    SESSION_MAX_BLOB, SYNC_AFTER_STATUS2_MAX, UNACKED_MAX, WAIT_FRAMES_MAX, WAIT_SECONDS_MAX,
};
use courier_core::frame::{Frame, Reassembler, Segmenter};
use courier_core::ids::Eid;
use courier_core::time::{Duration, Instant};

/// The gateway sends WAIT when it sent nothing that restarts the 5 s limit of the device for
/// this time. The value leaves 2 s for the transfer.
pub(crate) const WAIT_AFTER: Duration = Duration::from_secs(3);
/// Header, unit and offset of a BLOB frame.
const BLOB_FRAME_HEADER: usize = 5;
/// Offered uplinks of one session for which the gateway remembers the `msg-id` (key 5 of
/// Section 6.4). The gateway accepts 16 uplinks per session.
pub(crate) const OFFERED_MAX: usize = 32;

/// One entry of the validated `info`.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub name: ServerName,
    /// EID as in `info`. Uplinks carry this value.
    pub eid: Eid,
    /// EID as advertised in the profile of the session.
    pub adv_eid: Eid,
    pub tags: [[u8; 8]; 2],
}

impl Entry {
    pub fn new(name: ServerName, eid: Eid, profile: Profile) -> Self {
        let adv_eid = as_advertised(profile, &eid);
        // SPEC-GAP: in Profile L the advertisement has 6 bytes of the EID and `info` can have 8.
        // Section 3.4 defines the tag over the EID as advertised, Section 6.6 over the reported
        // EID, which for an uplink is the EID of `info`. Both forms are accepted.
        let tags = [eid.tag(), adv_eid.tag()];
        Entry {
            name,
            eid,
            adv_eid,
            tags,
        }
    }
}

/// The form of an EID that a profile advertises.
fn as_advertised(profile: Profile, eid: &Eid) -> Eid {
    match profile {
        Profile::S => *eid,
        Profile::L => eid.truncated(),
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Offered {
    pub entry: usize,
    pub id: MsgId,
}

/// Syncs after status 2 (Section 6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FollowUp {
    None,
    Due(Instant),
    InFlight(crate::RequestId),
}

pub(crate) struct Session {
    pub conn: ConnId,
    pub addr: BleAddr,
    pub profile: Profile,
    /// The connection followed a wake advertisement (Section 4.1), with this signal strength.
    /// `hint` and `eid` are valid after `info`.
    pub wake: Option<Option<i16>>,
    pub hint: [u8; 4],
    pub eid: Eid,
    pub att_mtu: u16,
    pub started: Instant,
    /// Empty until `info` is valid.
    pub entries: Vec<Entry>,
    /// Largest message that the device accepts.
    pub max_msg: usize,
    pub rx: Reassembler<MSG_MAX>,
    pub offered: Vec<Offered>,
    /// Uplinks that the gateway acknowledged in this session.
    pub accepted: usize,
    /// Downlinks sent in this session.
    pub sent: Vec<(ServerName, MsgId)>,
    /// Sent downlinks without ACK: message number, key, EID.
    pub unacked: Vec<(u8, ServerName, MsgId, Eid)>,
    tx_num: u8,
    /// The set of downlinks for this session can have changed.
    pub dirty: bool,
    /// A downlink waits for a free place among the 8 messages without ACK.
    pub more_to_write: bool,
    /// Responses that the server announced with status 2.
    pub announced: Vec<Offered>,
    pub follow_up: FollowUp,
    pub follow_ups: u8,
    pub device_end: bool,
    pub gateway_end: bool,
    pub both_end_at: Option<Instant>,
    /// Last ACK, NACK or complete message to the device.
    pub last_progress: Instant,
    pub waits: u8,
    pub waited: bool,
    /// The last BLOB-WANT, until all units went out.
    pub want: Option<crate::blob::Want>,
    /// The session carried a BLOB-WANT that the gateway serves. The longer limit applies.
    pub blob: bool,
    /// Frames of a unit wait in the driver.
    pub writing: bool,
}

impl Session {
    pub fn new(
        conn: ConnId,
        addr: BleAddr,
        profile: Profile,
        hint: [u8; 4],
        eid: Eid,
        att_mtu: u16,
        now: Instant,
    ) -> Self {
        Session {
            conn,
            addr,
            profile,
            wake: None,
            hint,
            eid,
            att_mtu,
            started: now,
            entries: Vec::new(),
            max_msg: 0,
            rx: Reassembler::new(),
            offered: Vec::new(),
            accepted: 0,
            sent: Vec::new(),
            unacked: Vec::new(),
            tx_num: 0,
            dirty: false,
            more_to_write: false,
            announced: Vec::new(),
            follow_up: FollowUp::None,
            follow_ups: 0,
            device_end: false,
            gateway_end: false,
            both_end_at: None,
            last_progress: now,
            waits: 0,
            waited: false,
            want: None,
            blob: false,
            writing: false,
        }
    }

    pub fn has_info(&self) -> bool {
        !self.entries.is_empty()
    }

    /// All EIDs of the device, as advertised.
    pub fn adv_eids(&self) -> Vec<Eid> {
        let mut v = vec![self.eid];
        for e in &self.entries {
            if !v.contains(&e.adv_eid) {
                v.push(e.adv_eid);
            }
        }
        v
    }

    /// The gateway disconnects at this time at the latest.
    pub fn deadline(&self) -> Instant {
        let mut t = self.started.plus(if self.blob {
            SESSION_MAX_BLOB
        } else {
            SESSION_MAX
        });
        if !self.has_info() {
            t = t.min(self.started.plus(SESSION_INACTIVITY));
        }
        if let Some(e) = self.both_end_at {
            t = t.min(e.plus(GATEWAY_DISCONNECT_AFTER_END));
        }
        t
    }

    /// The next WAIT, if the gateway waits for a server.
    pub fn wait_at(&self) -> Option<Instant> {
        // SPEC-GAP: Section 4.4 lets one WAIT extend the 5 s limit once and allows two per
        // session. The second one is sent only after the limit was restarted.
        (self.waits < WAIT_FRAMES_MAX && !self.waited).then(|| self.last_progress.plus(WAIT_AFTER))
    }

    fn write(&self, frame: &Frame<'_>, out: &mut Vec<Action>) {
        let mut buf = [0u8; FRAME_MAX];
        if let Ok(n) = frame.encode(&mut buf) {
            out.push(Action::Write {
                conn: self.conn,
                frame: buf[..n].to_vec(),
            });
        }
    }

    fn progress(&mut self, now: Instant) {
        self.last_progress = now;
        self.waited = false;
    }

    pub fn ack(&mut self, num: u8, now: Instant, out: &mut Vec<Action>) {
        self.write(&Frame::Ack { num }, out);
        self.progress(now);
    }

    pub fn nack(&mut self, num: u8, reason: u8, now: Instant, out: &mut Vec<Action>) {
        self.write(&Frame::Nack { num, reason }, out);
        self.progress(now);
    }

    pub fn wait(&mut self, out: &mut Vec<Action>) {
        self.write(
            &Frame::Wait {
                seconds: WAIT_SECONDS_MAX,
            },
            out,
        );
        self.waits += 1;
        self.waited = true;
    }

    pub fn blob_status(&self, blob_id: [u8; 16], state: u8, out: &mut Vec<Action>) {
        self.write(&Frame::BlobStatus { blob_id, state }, out);
    }

    /// Writes all frames of one verified unit.
    pub fn send_unit(&mut self, unit: u32, data: &[u8], out: &mut Vec<Action>) {
        let max = courier_core::frame::max_frame_len(self.att_mtu) - BLOB_FRAME_HEADER;
        for (i, data) in data.chunks(max).enumerate() {
            let frame = Frame::BlobData {
                unit: unit as u16,
                offset: (i * max) as u16,
                data,
            };
            self.write(&frame, out);
        }
        self.void_ends();
        self.writing = true;
    }

    pub fn end(&mut self, now: Instant, out: &mut Vec<Action>) {
        self.write(&Frame::End, out);
        self.gateway_end = true;
        self.update_ends(now);
    }

    pub fn on_device_end(&mut self, now: Instant) {
        self.device_end = true;
        self.update_ends(now);
    }

    fn update_ends(&mut self, now: Instant) {
        if self.device_end && self.gateway_end {
            self.both_end_at.get_or_insert(now);
        }
    }

    /// A MSG frame or a BLOB-WANT travelled: the END of both sides is void.
    pub fn void_ends(&mut self) {
        self.device_end = false;
        self.gateway_end = false;
        self.both_end_at = None;
    }

    pub fn window_full(&self) -> bool {
        self.unacked.len() >= UNACKED_MAX
    }

    /// Writes one downlink. Returns its message number, or `None` if it is too long.
    pub fn send(
        &mut self,
        msg: &[u8],
        entry: u8,
        now: Instant,
        out: &mut Vec<Action>,
    ) -> Option<u8> {
        let num = self.tx_num;
        let mut s = Segmenter::new(msg, entry, num, self.att_mtu)?;
        let mut buf = [0u8; FRAME_MAX];
        while let Some(n) = s.next_frame(&mut buf) {
            out.push(Action::Write {
                conn: self.conn,
                frame: buf[..n].to_vec(),
            });
        }
        self.tx_num = (num + 1) & 0x0f;
        self.void_ends();
        self.progress(now);
        Some(num)
    }

    /// Records a response that the server announced. The gateway asks for it at most twice.
    pub fn announce(&mut self, o: Offered, due: Instant) {
        if self.follow_ups < SYNC_AFTER_STATUS2_MAX {
            self.announced.push(o);
            if self.follow_up == FollowUp::None {
                self.follow_up = FollowUp::Due(due);
            }
        }
    }

    /// A follow-up sync ended, or could not start.
    pub fn follow_up_done(&mut self, now: Instant, again_after: Duration) {
        self.follow_up = FollowUp::None;
        if self.announced.is_empty() || self.follow_ups >= SYNC_AFTER_STATUS2_MAX {
            self.announced.clear();
        } else {
            self.follow_up = FollowUp::Due(now.plus(again_after));
        }
    }
}
