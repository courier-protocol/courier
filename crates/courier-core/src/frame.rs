//! Frames on the GATT characteristic (Sections 4.3 and 7.3).
//!
//! One attribute value holds one frame. All input is untrusted: parsing never panics and never
//! allocates.

use crate::consts::{FRAME_MAX, MSG_MAX};

pub const CTRL_ACK: u8 = 1;
pub const CTRL_END: u8 = 2;
pub const CTRL_WAIT: u8 = 3;
pub const CTRL_BLOB_WANT: u8 = 4;
pub const CTRL_BLOB_STATUS: u8 = 5;
pub const CTRL_NACK: u8 = 6;

pub const NACK_BUSY: u8 = 1;
pub const NACK_NOT_SERVED: u8 = 2;

pub const BLOB_STATE_UNITS_FOLLOW: u8 = 0;
pub const BLOB_STATE_FETCHING: u8 = 1;
pub const BLOB_STATE_NOT_AVAILABLE: u8 = 2;
pub const BLOB_STATE_REFUSED: u8 = 3;

/// Largest frame for an ATT_MTU: min(ATT_MTU - 3, 512). An ATT_MTU below 23 counts as 23.
pub fn max_frame_len(att_mtu: u16) -> usize {
    (att_mtu.max(23) as usize - 3).min(FRAME_MAX)
}

/// Number of MSG frames for a message of `len` bytes.
pub fn segment_count(len: usize, att_mtu: u16) -> usize {
    let max = max_frame_len(att_mtu);
    let first = max - 4;
    if len <= first {
        1
    } else {
        1 + (len - first).div_ceil(max - 1)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    Empty,
    /// The frame is shorter than its fixed fields, or a fixed-length frame has extra bytes.
    Length,
    /// The output buffer is too small or a field is out of range.
    Encode,
}

/// One frame. `Ignored` is a frame that a receiver MUST ignore: type 3 or a CTRL frame with an
/// unknown code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    MsgFirst {
        num: u8,
        entry: u8,
        length: u16,
        data: &'a [u8],
    },
    MsgNext {
        num: u8,
        data: &'a [u8],
    },
    Ack {
        num: u8,
    },
    End,
    Wait {
        seconds: u8,
    },
    Nack {
        num: u8,
        reason: u8,
    },
    BlobWant {
        entry: u8,
        blob_id: [u8; 16],
        first: u16,
        bitmap: &'a [u8],
    },
    BlobStatus {
        blob_id: [u8; 16],
        state: u8,
    },
    BlobData {
        unit: u16,
        offset: u16,
        data: &'a [u8],
    },
    Ignored,
}

impl<'a> Frame<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Frame<'a>, FrameError> {
        let (&h, rest) = b.split_first().ok_or(FrameError::Empty)?;
        match h >> 6 {
            0 => {
                // SPEC-GAP: Section 4.3 fixes bit 4 of a MSG header to 0 and gives no receiver
                // rule for 1. Such a frame is ignored.
                if h & 0x10 != 0 {
                    return Ok(Frame::Ignored);
                }
                let num = h & 0x0f;
                if h & 0x20 != 0 {
                    if rest.len() < 3 {
                        return Err(FrameError::Length);
                    }
                    Ok(Frame::MsgFirst {
                        num,
                        entry: rest[0],
                        length: u16::from_be_bytes([rest[1], rest[2]]),
                        data: &rest[3..],
                    })
                } else {
                    Ok(Frame::MsgNext { num, data: rest })
                }
            }
            1 => match h & 0x3f {
                // SPEC-GAP: Section 4.3 does not say what a receiver does with a known CTRL
                // frame that has more bytes than defined. Extra bytes are ignored, which keeps
                // extensions of version 1 possible. Missing bytes are an error.
                CTRL_ACK => Ok(Frame::Ack {
                    num: *rest.first().ok_or(FrameError::Length)?,
                }),
                CTRL_END => Ok(Frame::End),
                CTRL_WAIT => Ok(Frame::Wait {
                    seconds: *rest.first().ok_or(FrameError::Length)?,
                }),
                CTRL_NACK => {
                    if rest.len() < 2 {
                        return Err(FrameError::Length);
                    }
                    Ok(Frame::Nack {
                        num: rest[0],
                        reason: rest[1],
                    })
                }
                CTRL_BLOB_WANT => {
                    if rest.len() < 1 + 16 + 2 + 1 || rest.len() > 1 + 16 + 2 + 32 {
                        return Err(FrameError::Length);
                    }
                    let mut blob_id = [0u8; 16];
                    blob_id.copy_from_slice(&rest[1..17]);
                    Ok(Frame::BlobWant {
                        entry: rest[0],
                        blob_id,
                        first: u16::from_be_bytes([rest[17], rest[18]]),
                        bitmap: &rest[19..],
                    })
                }
                CTRL_BLOB_STATUS => {
                    if rest.len() < 17 {
                        return Err(FrameError::Length);
                    }
                    let mut blob_id = [0u8; 16];
                    blob_id.copy_from_slice(&rest[..16]);
                    Ok(Frame::BlobStatus {
                        blob_id,
                        state: rest[16],
                    })
                }
                _ => Ok(Frame::Ignored),
            },
            2 => {
                // SPEC-GAP: Section 7.3 gives the BLOB header as 0x80 and defines no use for
                // bits 5-0. A BLOB frame with other bits is ignored.
                if h != 0x80 {
                    return Ok(Frame::Ignored);
                }
                if rest.len() < 4 {
                    return Err(FrameError::Length);
                }
                Ok(Frame::BlobData {
                    unit: u16::from_be_bytes([rest[0], rest[1]]),
                    offset: u16::from_be_bytes([rest[2], rest[3]]),
                    data: &rest[4..],
                })
            }
            _ => Ok(Frame::Ignored),
        }
    }

    /// Writes the frame to `out`. Returns its length.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        let mut w = Writer { out, pos: 0 };
        match *self {
            Frame::MsgFirst {
                num,
                entry,
                length,
                data,
            } => {
                w.put(&[0x20 | (num & 0x0f), entry])?;
                w.put(&length.to_be_bytes())?;
                w.put(data)?;
            }
            Frame::MsgNext { num, data } => {
                w.put(&[num & 0x0f])?;
                w.put(data)?;
            }
            Frame::Ack { num } => w.put(&[0x40 | CTRL_ACK, num])?,
            Frame::End => w.put(&[0x40 | CTRL_END])?,
            Frame::Wait { seconds } => {
                if !(1..=10).contains(&seconds) {
                    return Err(FrameError::Encode);
                }
                w.put(&[0x40 | CTRL_WAIT, seconds])?
            }
            Frame::Nack { num, reason } => w.put(&[0x40 | CTRL_NACK, num, reason])?,
            Frame::BlobWant {
                entry,
                blob_id,
                first,
                bitmap,
            } => {
                if bitmap.is_empty() || bitmap.len() > 32 {
                    return Err(FrameError::Encode);
                }
                w.put(&[0x40 | CTRL_BLOB_WANT, entry])?;
                w.put(&blob_id)?;
                w.put(&first.to_be_bytes())?;
                w.put(bitmap)?;
            }
            Frame::BlobStatus { blob_id, state } => {
                w.put(&[0x40 | CTRL_BLOB_STATUS])?;
                w.put(&blob_id)?;
                w.put(&[state])?;
            }
            Frame::BlobData { unit, offset, data } => {
                w.put(&[0x80])?;
                w.put(&unit.to_be_bytes())?;
                w.put(&offset.to_be_bytes())?;
                w.put(data)?;
            }
            Frame::Ignored => return Err(FrameError::Encode),
        }
        Ok(w.pos)
    }
}

struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn put(&mut self, b: &[u8]) -> Result<(), FrameError> {
        let end = self.pos.checked_add(b.len()).ok_or(FrameError::Encode)?;
        self.out
            .get_mut(self.pos..end)
            .ok_or(FrameError::Encode)?
            .copy_from_slice(b);
        self.pos = end;
        Ok(())
    }
}

/// Splits one message into MSG frames. A sender fills every segment except the last.
#[derive(Clone, Debug)]
pub struct Segmenter<'a> {
    msg: &'a [u8],
    entry: u8,
    num: u8,
    max: usize,
    offset: usize,
    started: bool,
}

impl<'a> Segmenter<'a> {
    /// Returns `None` if the message is longer than 1152 bytes.
    pub fn new(msg: &'a [u8], entry: u8, num: u8, att_mtu: u16) -> Option<Self> {
        if msg.len() > MSG_MAX {
            return None;
        }
        Some(Segmenter {
            msg,
            entry,
            num: num & 0x0f,
            max: max_frame_len(att_mtu),
            offset: 0,
            started: false,
        })
    }

    pub fn is_done(&self) -> bool {
        self.started && self.offset >= self.msg.len()
    }

    /// Writes the next frame to `out` (at least `max_frame_len` bytes). Returns its length, or
    /// `None` after the last segment.
    pub fn next_frame(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.is_done() {
            return None;
        }
        let overhead = if self.started { 1 } else { 4 };
        let take = (self.max - overhead).min(self.msg.len() - self.offset);
        let data = &self.msg[self.offset..self.offset + take];
        let frame = if self.started {
            Frame::MsgNext {
                num: self.num,
                data,
            }
        } else {
            Frame::MsgFirst {
                num: self.num,
                entry: self.entry,
                length: self.msg.len() as u16,
                data,
            }
        };
        let n = frame.encode(out).ok()?;
        self.offset += take;
        self.started = true;
        Some(n)
    }
}

/// Result of feeding one MSG frame to a [`Reassembler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reassembly {
    /// More segments are needed, or the frame was not a MSG frame.
    Pending,
    /// The message is complete. Read it with [`Reassembler::message`].
    Complete { entry: u8, num: u8 },
    /// A message was discarded: it is longer than the limit of the receiver, or a first segment
    /// arrived while a message was incomplete (the new message is then in progress).
    Discarded,
}

/// Reassembles the messages of one direction of one session. `N` is the limit of the receiver.
#[derive(Clone, Debug)]
pub struct Reassembler<const N: usize> {
    buf: heapless::Vec<u8, N>,
    expected: usize,
    entry: u8,
    num: u8,
    state: RxState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RxState {
    Idle,
    Collecting,
    /// The current message is over the limit. This number of bytes still arrives and is dropped.
    Skipping(usize),
    Complete,
}

impl<const N: usize> Default for Reassembler<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Reassembler<N> {
    pub const fn new() -> Self {
        Reassembler {
            buf: heapless::Vec::new(),
            expected: 0,
            entry: 0,
            num: 0,
            state: RxState::Idle,
        }
    }

    /// Drops all state, for example at the end of a session.
    pub fn reset(&mut self) {
        self.buf.clear();
        self.state = RxState::Idle;
    }

    /// True while segments of a message are still missing. This includes the segments of a
    /// message above the limit, which the receiver drops.
    pub fn is_receiving(&self) -> bool {
        matches!(self.state, RxState::Collecting | RxState::Skipping(_))
    }

    /// The complete message after [`Reassembly::Complete`], until the next MSG frame.
    pub fn message(&self) -> Option<&[u8]> {
        (self.state == RxState::Complete).then_some(self.buf.as_slice())
    }

    /// Feeds a frame. `limit` is the largest message that the receiver accepts now (at most `N`).
    pub fn push(&mut self, frame: &Frame<'_>, limit: usize) -> Reassembly {
        match *frame {
            Frame::MsgFirst {
                num,
                entry,
                length,
                data,
            } => {
                let dropped = self.state == RxState::Collecting;
                self.buf.clear();
                self.expected = length as usize;
                self.entry = entry;
                self.num = num;
                if self.expected > limit.min(N) {
                    self.state = Self::skip(self.expected, data);
                    return Reassembly::Discarded;
                }
                self.state = RxState::Collecting;
                match self.append(data) {
                    Reassembly::Pending if dropped => Reassembly::Discarded,
                    r => r,
                }
            }
            Frame::MsgNext { num, data } => match self.state {
                RxState::Collecting if num == self.num => self.append(data),
                RxState::Collecting => {
                    // SPEC-GAP: Section 4.3 does not say what a receiver does with a segment
                    // whose number differs from the first segment. The incomplete message is
                    // discarded.
                    self.reset();
                    Reassembly::Discarded
                }
                // A segment beyond `length`. The complete message was reported before.
                RxState::Complete => {
                    self.reset();
                    Reassembly::Pending
                }
                RxState::Skipping(missing) => {
                    self.state = Self::skip(missing, data);
                    Reassembly::Pending
                }
                // A segment without a first segment.
                RxState::Idle => Reassembly::Pending,
            },
            _ => Reassembly::Pending,
        }
    }

    fn skip(missing: usize, data: &[u8]) -> RxState {
        match missing.saturating_sub(data.len()) {
            0 => RxState::Idle,
            left => RxState::Skipping(left),
        }
    }

    fn append(&mut self, data: &[u8]) -> Reassembly {
        let room = self.expected - self.buf.len();
        let take = data.len().min(room);
        // `expected <= N`, so the copy fits.
        if self.buf.extend_from_slice(&data[..take]).is_err() {
            self.reset();
            return Reassembly::Discarded;
        }
        if self.buf.len() == self.expected {
            self.state = RxState::Complete;
            Reassembly::Complete {
                entry: self.entry,
                num: self.num,
            }
        } else {
            Reassembly::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Table "Segments per message" of Section 4.3.
    #[test]
    fn segments_per_message_table() {
        let table: [(u16, [usize; 4]); 4] = [
            (23, [4, 7, 28, 61]),
            (185, [1, 1, 3, 7]),
            (247, [1, 1, 3, 5]),
            (517, [1, 1, 2, 3]),
        ];
        for (mtu, counts) in table {
            for (len, want) in [63usize, 128, 512, 1152].into_iter().zip(counts) {
                assert_eq!(segment_count(len, mtu), want, "mtu {mtu} len {len}");
                // The segmenter produces the same number of frames.
                let msg = [0x5au8; 1152];
                let mut s = Segmenter::new(&msg[..len], 0, 0, mtu).unwrap();
                let mut out = [0u8; 512];
                let mut n = 0;
                while s.next_frame(&mut out).is_some() {
                    n += 1;
                }
                assert_eq!(n, want);
            }
        }
        assert_eq!(max_frame_len(517), 512);
        assert_eq!(max_frame_len(247), 244);
        assert_eq!(max_frame_len(0), 20);
    }

    fn round_trip(len: usize, mtu: u16) {
        let mut msg = [0u8; 1152];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = (i * 7) as u8;
        }
        let mut s = Segmenter::new(&msg[..len], 3, 9, mtu).unwrap();
        let mut r = Reassembler::<1152>::new();
        let mut out = [0u8; 512];
        let mut last = Reassembly::Pending;
        while let Some(n) = s.next_frame(&mut out) {
            assert!(n <= max_frame_len(mtu));
            assert_eq!(last, Reassembly::Pending);
            last = r.push(&Frame::parse(&out[..n]).unwrap(), 1152);
        }
        assert_eq!(last, Reassembly::Complete { entry: 3, num: 9 });
        assert_eq!(r.message().unwrap(), &msg[..len]);
    }

    #[test]
    fn segment_and_reassemble() {
        for mtu in [23, 24, 87, 185, 247, 517] {
            for len in [0, 1, 4, 16, 17, 63, 240, 241, 508, 509, 1151, 1152] {
                round_trip(len, mtu);
            }
        }
        assert!(Segmenter::new(&[0u8; 1153], 0, 0, 247).is_none());
    }

    #[test]
    fn reassembler_rejects() {
        let mut r = Reassembler::<512>::new();
        // Longer than the limit: discarded, later segments are dropped.
        let f = Frame::MsgFirst {
            num: 0,
            entry: 0,
            length: 513,
            data: &[1; 16],
        };
        assert_eq!(r.push(&f, 512), Reassembly::Discarded);
        assert_eq!(
            r.push(
                &Frame::MsgNext {
                    num: 0,
                    data: &[1; 16]
                },
                512
            ),
            Reassembly::Pending
        );
        assert!(r.message().is_none());
        // A first segment during an incomplete message discards the incomplete one.
        let a = Frame::MsgFirst {
            num: 1,
            entry: 0,
            length: 20,
            data: &[1; 10],
        };
        let b = Frame::MsgFirst {
            num: 2,
            entry: 1,
            length: 4,
            data: &[2; 2],
        };
        assert_eq!(r.push(&a, 512), Reassembly::Pending);
        assert_eq!(r.push(&b, 512), Reassembly::Discarded);
        // Bytes beyond `length` are dropped.
        let c = Frame::MsgNext {
            num: 2,
            data: &[3; 9],
        };
        assert_eq!(r.push(&c, 512), Reassembly::Complete { entry: 1, num: 2 });
        assert_eq!(r.message().unwrap(), &[2, 2, 3, 3]);
        assert_eq!(r.push(&c, 512), Reassembly::Pending);
        // A segment without a first segment is dropped.
        r.reset();
        assert_eq!(r.push(&c, 512), Reassembly::Pending);
        // A segment with another number discards the message.
        assert_eq!(r.push(&a, 512), Reassembly::Pending);
        assert_eq!(r.push(&c, 512), Reassembly::Discarded);
        // A lower limit at run time applies.
        let d = Frame::MsgFirst {
            num: 3,
            entry: 0,
            length: 100,
            data: &[0; 4],
        };
        assert_eq!(r.push(&d, 64), Reassembly::Discarded);
    }

    #[test]
    fn ctrl_and_blob_frames() {
        let mut out = [0u8; 64];
        let cases: [(Frame, &[u8]); 5] = [
            (Frame::Ack { num: 3 }, &[0x41, 3]),
            (Frame::End, &[0x42]),
            (Frame::Wait { seconds: 10 }, &[0x43, 10]),
            (
                Frame::Nack {
                    num: 2,
                    reason: NACK_NOT_SERVED,
                },
                &[0x46, 2, 2],
            ),
            (
                Frame::BlobData {
                    unit: 1,
                    offset: 0x0102,
                    data: &[9, 9],
                },
                &[0x80, 0, 1, 1, 2, 9, 9],
            ),
        ];
        for (f, bytes) in cases {
            let n = f.encode(&mut out).unwrap();
            assert_eq!(&out[..n], bytes);
            assert_eq!(Frame::parse(bytes).unwrap(), f);
        }
        // Appendix B: BLOB-WANT for 32 units is 24 bytes, header 0x44.
        let want = Frame::BlobWant {
            entry: 0,
            blob_id: [7; 16],
            first: 0,
            bitmap: &[0xff; 4],
        };
        let n = want.encode(&mut out).unwrap();
        assert_eq!((n, out[0]), (24, 0x44));
        assert_eq!(Frame::parse(&out[..n]).unwrap(), want);
        let status = Frame::BlobStatus {
            blob_id: [7; 16],
            state: BLOB_STATE_REFUSED,
        };
        let n = status.encode(&mut out).unwrap();
        assert_eq!((n, out[0]), (18, 0x45));
        assert_eq!(Frame::parse(&out[..n]).unwrap(), status);

        // Type 3 and unknown CTRL codes are ignored, not errors.
        assert_eq!(Frame::parse(&[0xc0, 1, 2]).unwrap(), Frame::Ignored);
        assert_eq!(Frame::parse(&[0x40 | 63]).unwrap(), Frame::Ignored);
        assert_eq!(Frame::parse(&[0x10]).unwrap(), Frame::Ignored);
        // Truncated frames are errors.
        assert_eq!(Frame::parse(&[]), Err(FrameError::Empty));
        assert_eq!(Frame::parse(&[0x41]), Err(FrameError::Length));
        assert_eq!(Frame::parse(&[0x46, 1]), Err(FrameError::Length));
        assert_eq!(Frame::parse(&[0x20, 0, 0]), Err(FrameError::Length));
        assert_eq!(Frame::parse(&[0x44, 0, 1, 2]), Err(FrameError::Length));
        assert_eq!(Frame::parse(&[0x80, 0, 1, 2]), Err(FrameError::Length));
        // WAIT outside 1..=10 is not encoded.
        assert!(Frame::Wait { seconds: 0 }.encode(&mut out).is_err());
        assert!(Frame::Wait { seconds: 11 }.encode(&mut out).is_err());
        assert!(Frame::End.encode(&mut []).is_err());
    }

    #[test]
    fn parse_never_panics_on_any_two_bytes() {
        for a in 0u8..=255 {
            let _ = Frame::parse(&[a]);
            for b in 0u8..=255 {
                let _ = Frame::parse(&[a, b]);
            }
        }
    }

    #[test]
    fn receiving_ends_with_the_last_byte() {
        let mut r = Reassembler::<8>::new();
        fn first(length: u16, data: &[u8]) -> Frame<'_> {
            Frame::MsgFirst {
                num: 0,
                entry: 0,
                length,
                data,
            }
        }
        fn next(data: &[u8]) -> Frame<'_> {
            Frame::MsgNext { num: 0, data }
        }
        r.push(&first(4, &[1, 2]), 8);
        assert!(r.is_receiving());
        r.push(&next(&[3, 4]), 8);
        assert!(!r.is_receiving() && r.message().is_some());
        // A message above the limit: its segments still arrive.
        assert_eq!(r.push(&first(12, &[0; 5]), 8), Reassembly::Discarded);
        assert!(r.is_receiving());
        r.push(&next(&[0; 5]), 8);
        assert!(r.is_receiving());
        r.push(&next(&[0; 2]), 8);
        assert!(!r.is_receiving() && r.message().is_none());
    }
}
