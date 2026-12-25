//! Messages of the firmware update profile (Appendix A, OPTIONAL). Feature `fw-update`.
//!
//! The module encodes and decodes the messages only. It does not process SUIT manifests and
//! verifies no signature.

use crate::cbor::{finish, read_fixed, read_map, read_u32, CborError};
use minicbor::encode::write::Cursor;
use minicbor::{Decoder, Encoder};

/// COSE algorithm A128CTR ([RFC9459]).
pub const ALG_A128CTR: i32 = -65534;
/// Least value of the server check in hours (Appendix A, rule 4).
pub const SERVER_CHECK_MIN_H: u32 = 96;

/// When the device installs a complete image.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Install {
    #[default]
    WhenComplete = 0,
    /// The device waits for `fw-control` with `activate`.
    Wait = 1,
}

/// `fw-offer`, server to device.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FwOffer<'a> {
    /// SUIT_Envelope, not checked here.
    pub envelope: &'a [u8],
    /// Content encryption key of this blob.
    pub cek: Option<[u8; 16]>,
    /// `None` means [`Install::WhenComplete`].
    pub install: Option<Install>,
    /// Hours after the trial boot in which the device must verify one response, at least 96.
    pub server_check_h: Option<u32>,
}

impl core::fmt::Debug for FwOffer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The content key stays out of logs.
        f.debug_struct("FwOffer")
            .field("envelope_len", &self.envelope.len())
            .field("cek", &self.cek.is_some())
            .field("install", &self.install)
            .field("server_check_h", &self.server_check_h)
            .finish()
    }
}

impl<'a> FwOffer<'a> {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CborError> {
        if matches!(self.server_check_h, Some(h) if h < SERVER_CHECK_MIN_H) {
            return Err(CborError::Range);
        }
        let mut e = Encoder::new(Cursor::new(out));
        e.map(
            1 + self.cek.is_some() as u64
                + self.install.is_some() as u64
                + self.server_check_h.is_some() as u64,
        )?;
        e.u8(1)?.bytes(self.envelope)?;
        if let Some(k) = &self.cek {
            e.u8(2)?.bytes(k)?;
        }
        if let Some(i) = self.install {
            e.u8(3)?.u8(i as u8)?;
        }
        if let Some(h) = self.server_check_h {
            e.u8(4)?.u32(h)?;
        }
        Ok(e.writer().position())
    }

    pub fn decode(b: &'a [u8]) -> Result<Self, CborError> {
        let mut d = Decoder::new(b);
        let (mut envelope, mut cek, mut install, mut server_check_h) = (None, None, None, None);
        read_map(&mut d, |key, d| {
            match key {
                1 => envelope = Some(d.bytes()?),
                2 => cek = Some(read_fixed::<16>(d)?),
                3 => {
                    install = Some(match d.u64()? {
                        0 => Install::WhenComplete,
                        1 => Install::Wait,
                        _ => return Err(CborError::Range),
                    })
                }
                4 => {
                    server_check_h = Some(
                        Some(read_u32(d)?)
                            .filter(|h| *h >= SERVER_CHECK_MIN_H)
                            .ok_or(CborError::Range)?,
                    )
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        Ok(FwOffer {
            envelope: envelope.ok_or(CborError::Missing)?,
            cek,
            install,
            server_check_h,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FwAction {
    Cancel = 0,
    Activate = 1,
}

/// `fw-control`, server to device. The device MUST apply Echo to it (Appendix A, rule 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwControl {
    pub action: FwAction,
    /// Manifest sequence number.
    pub sequence: u64,
}

impl FwControl {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CborError> {
        let mut e = Encoder::new(Cursor::new(out));
        e.map(2)?
            .u8(1)?
            .u8(self.action as u8)?
            .u8(2)?
            .u64(self.sequence)?;
        Ok(e.writer().position())
    }

    pub fn decode(b: &[u8]) -> Result<Self, CborError> {
        let mut d = Decoder::new(b);
        let (mut action, mut sequence) = (None, None);
        read_map(&mut d, |key, d| {
            match key {
                1 => {
                    action = Some(match d.u64()? {
                        0 => FwAction::Cancel,
                        1 => FwAction::Activate,
                        _ => return Err(CborError::Range),
                    })
                }
                2 => sequence = Some(d.u64()?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        Ok(FwControl {
            action: action.ok_or(CborError::Missing)?,
            sequence: sequence.ok_or(CborError::Missing)?,
        })
    }
}

/// State of an update in the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FwState {
    Idle = 0,
    Accepted = 1,
    Loading = 2,
    ImageVerified = 3,
    WaitingForActivation = 4,
    TrialBoot = 5,
    Confirmed = 6,
    RolledBack = 7,
    Rejected = 8,
}

impl FwState {
    pub fn from_u64(v: u64) -> Option<Self> {
        use FwState::*;
        [
            Idle,
            Accepted,
            Loading,
            ImageVerified,
            WaitingForActivation,
            TrialBoot,
            Confirmed,
            RolledBack,
            Rejected,
        ]
        .into_iter()
        .find(|s| *s as u64 == v)
    }
}

/// `fw-status`, device to server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwStatus {
    /// Manifest sequence number.
    pub sequence: u64,
    pub state: FwState,
    /// First 8 bytes of the digest of the running image.
    pub running: Option<[u8; 8]>,
    /// Verified blocks.
    pub blocks: Option<u32>,
    pub error: Option<i32>,
}

impl FwStatus {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CborError> {
        let mut e = Encoder::new(Cursor::new(out));
        e.map(
            2 + self.running.is_some() as u64
                + self.blocks.is_some() as u64
                + self.error.is_some() as u64,
        )?;
        e.u8(1)?.u64(self.sequence)?.u8(2)?.u8(self.state as u8)?;
        if let Some(r) = &self.running {
            e.u8(3)?.bytes(r)?;
        }
        if let Some(b) = self.blocks {
            e.u8(4)?.u32(b)?;
        }
        if let Some(c) = self.error {
            e.u8(5)?.i32(c)?;
        }
        Ok(e.writer().position())
    }

    pub fn decode(b: &[u8]) -> Result<Self, CborError> {
        let mut d = Decoder::new(b);
        let (mut sequence, mut state) = (None, None);
        let (mut running, mut blocks, mut error) = (None, None, None);
        read_map(&mut d, |key, d| {
            match key {
                1 => sequence = Some(d.u64()?),
                2 => state = Some(FwState::from_u64(d.u64()?).ok_or(CborError::Range)?),
                3 => running = Some(read_fixed::<8>(d)?),
                4 => blocks = Some(read_u32(d)?),
                5 => error = Some(i32::try_from(d.i64()?).map_err(|_| CborError::Range)?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        Ok(FwStatus {
            sequence: sequence.ok_or(CborError::Missing)?,
            state: state.ok_or(CborError::Missing)?,
            running,
            blocks,
            error,
        })
    }
}

/// `courier-fetch-args`, content of `suit-parameter-fetch-arguments`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FetchArgs {
    /// Computed over the ciphertext.
    pub blob_id: [u8; 16],
    /// Size of the blob in bytes.
    pub size: u32,
    /// Initial counter block. `Some` means that the blob is encrypted with A128CTR.
    ///
    /// SPEC-GAP: the CDDL makes the algorithm (key 3) and the counter block (key 4) optional
    /// independently. One without the other has no meaning and is rejected.
    pub counter: Option<[u8; 16]>,
}

impl FetchArgs {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CborError> {
        let mut e = Encoder::new(Cursor::new(out));
        e.map(if self.counter.is_some() { 4 } else { 2 })?;
        e.u8(1)?.bytes(&self.blob_id)?.u8(2)?.u32(self.size)?;
        if let Some(c) = &self.counter {
            e.u8(3)?.i32(ALG_A128CTR)?.u8(4)?.bytes(c)?;
        }
        Ok(e.writer().position())
    }

    pub fn decode(b: &[u8]) -> Result<Self, CborError> {
        let mut d = Decoder::new(b);
        let (mut blob_id, mut size, mut encrypted, mut counter) = (None, None, false, None);
        read_map(&mut d, |key, d| {
            match key {
                1 => blob_id = Some(read_fixed::<16>(d)?),
                2 => size = Some(read_u32(d)?),
                3 if d.i64()? == ALG_A128CTR as i64 => encrypted = true,
                3 => return Err(CborError::Range),
                4 => counter = Some(read_fixed::<16>(d)?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&d)?;
        if encrypted != counter.is_some() {
            return Err(CborError::Missing);
        }
        Ok(FetchArgs {
            blob_id: blob_id.ok_or(CborError::Missing)?,
            size: size.ok_or(CborError::Missing)?,
            counter,
        })
    }
}
