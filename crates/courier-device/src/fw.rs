//! Firmware update reception (Appendix A, OPTIONAL). Feature `fw-update`.
//!
//! The module implements the rules of Appendix A for sequence numbers, states, reports, Echo and
//! rollback. It contains no SUIT processing and no signature verification. The product provides
//! both with [`Application::fw_verify_manifest`]. With the feature `suit` the product calls
//! [`verify_suit`] there. Without an implementation the device rejects every offer.

use crate::blob::Owner;
use crate::downlink::check_cbor_post;
use crate::machine::Core;
use crate::queue::{proto_slot, time_at, u32_at, Kind, HEAD};
use crate::{limits, Application, Error, Freshness, FwKey, FwManifest, TrialResult};
use courier_core::coap::{
    Body, BodyBuilder, CF_CBOR, CODE_BAD_REQUEST, CODE_CHANGED, CODE_CONFLICT, CODE_INTERNAL_ERROR,
    CODE_POST, OPT_CONTENT_FORMAT,
};
use courier_core::consts::*;
use courier_core::fw::{FetchArgs, FwAction, FwControl, FwOffer, FwState, FwStatus, Install};
use courier_core::io::{Area, Storage, StorageKey};
use courier_core::time::{earliest, Duration, Instant};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

/// Error codes in key 5 of `fw-status`.
///
/// SPEC-GAP: Appendix A gives no meaning to the error codes. The device uses these values.
/// Positive values come from the application.
pub mod error {
    /// The sequence number is lower than the confirmed or accepted one, or belongs to another
    /// manifest.
    pub const SEQUENCE: i32 = -1;
    /// The blob reference or the content key is unusable.
    pub const BLOB: i32 = -2;
    /// Another transfer or a trial boot is in progress.
    pub const BUSY: i32 = -3;
    /// The digest of the plaintext image is wrong.
    pub const IMAGE: i32 = -4;
    /// The local test failed.
    pub const LOCAL_TEST: i32 = -5;
    /// The device verified no response of the server in the time of key 4.
    pub const NO_SERVER: i32 = -6;
    /// The device has no implementation that verifies manifests.
    pub const UNSUPPORTED: i32 = -7;
    /// The image is larger than the place for it.
    pub const TOO_LARGE: i32 = -8;
    /// The offer asks for a server check, and the device cannot restore a confirmed image.
    pub const NO_RESTORE: i32 = -9;
}

/// Verifies a SUIT envelope with `courier-suit`. The result has the form that
/// [`Application::fw_verify_manifest`] returns.
///
/// The sequence number of a rejected envelope is a claim of the server and not verified.
#[cfg(feature = "suit")]
pub fn verify_suit(
    envelope: &[u8],
    trust: &courier_suit::Trust<'_>,
) -> Result<FwManifest, (u64, i32)> {
    match courier_suit::verify(envelope, trust) {
        Ok(m) => Ok(FwManifest {
            sequence: m.sequence,
            digest: m.digest,
            image_digest: m.image_digest,
            image_size: m.image_size,
            fetch: m.fetch,
        }),
        Err(e) => Err((
            courier_suit::unverified_sequence(envelope).unwrap_or(0),
            e.code(),
        )),
    }
}

const KEY: StorageKey = StorageKey {
    area: Area::Blob,
    id: 0x100,
};
const REPORTS: usize = 6;
const PROGRESS_INTERVAL: Duration = Duration::from_hours(24);
const NO_BINDING: u8 = 0xff;
const RECORD: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Report {
    binding: u8,
    sequence: u64,
    state: FwState,
    error: Option<i32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Image {
    sequence: u64,
    /// Digest of the manifest.
    digest: [u8; 32],
}

/// The update state that survives a reboot.
#[derive(Clone, Debug)]
pub(crate) struct FwRecord {
    pub state: FwState,
    /// Rule 1: the confirmed image and the highest accepted offer.
    confirmed: Image,
    accepted: Image,
    /// The confirmed image before the last update, for rule 4.
    previous: Image,
    binding: u8,
    manifest: Option<FwManifest>,
    cek: Option<[u8; 16]>,
    wait: bool,
    /// Hours of key 4.
    check_h: Option<u32>,
    check_until: Option<Instant>,
    last_progress: Instant,
    reports: heapless::Vec<Report, REPORTS>,
    /// The report in the queue. Not stored.
    sent: Option<Report>,
    /// The bootloader has the image of the trial boot, as far as the device knows. False between
    /// the record "trial boot" and the return of `fw_install`.
    handed_over: bool,
    /// The device did not reboot into the new image yet. Not stored.
    before_reboot: bool,
    /// The device knows which image runs in this trial boot. Not stored.
    trial_checked: bool,
    /// The image check of this boot found the previous image. Not stored.
    old_image: bool,
}

impl Default for FwRecord {
    fn default() -> Self {
        FwRecord {
            state: FwState::Idle,
            confirmed: Image::default(),
            accepted: Image::default(),
            previous: Image::default(),
            binding: NO_BINDING,
            manifest: None,
            cek: None,
            wait: false,
            check_h: None,
            check_until: None,
            last_progress: Instant::ZERO,
            reports: heapless::Vec::new(),
            sent: None,
            handed_over: false,
            before_reboot: false,
            trial_checked: false,
            old_image: false,
        }
    }
}

impl Drop for FwRecord {
    fn drop(&mut self) {
        if let Some(k) = self.cek.as_mut() {
            k.zeroize();
        }
    }
}

struct Out<'a>(&'a mut [u8; RECORD], usize);
impl Out<'_> {
    fn put(&mut self, b: &[u8]) {
        // The record has a fixed upper size below RECORD.
        if let Some(d) = self.0.get_mut(self.1..self.1 + b.len()) {
            d.copy_from_slice(b);
            self.1 += b.len();
        }
    }
    fn opt(&mut self, some: bool, b: &[u8]) {
        self.put(&[some as u8]);
        self.put(b);
    }
}

struct In<'a>(&'a [u8]);
impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32_at(self.take(4)?, 0))
    }
    fn time(&mut self) -> Option<Instant> {
        Some(time_at(self.take(8)?, 0))
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn image(&mut self) -> Option<Image> {
        Some(Image {
            sequence: self.time()?.as_millis(),
            digest: self.array()?,
        })
    }
}

impl FwRecord {
    pub fn confirmed_sequence(&self) -> u64 {
        self.confirmed.sequence
    }

    fn in_progress(&self) -> bool {
        use FwState::*;
        matches!(
            self.state,
            Accepted | Loading | ImageVerified | WaitingForActivation | TrialBoot
        )
    }

    fn encode(&self, b: &mut [u8; RECORD]) -> usize {
        let mut o = Out(b, 0);
        o.put(&[1, self.state as u8, self.binding, self.wait as u8]);
        for i in [&self.confirmed, &self.accepted, &self.previous] {
            o.put(&i.sequence.to_le_bytes());
            o.put(&i.digest);
        }
        o.opt(self.cek.is_some(), &self.cek.unwrap_or_default());
        o.opt(
            self.check_h.is_some(),
            &self.check_h.unwrap_or(0).to_le_bytes(),
        );
        o.opt(
            self.check_until.is_some(),
            &self
                .check_until
                .unwrap_or(Instant::ZERO)
                .as_millis()
                .to_le_bytes(),
        );
        o.put(&self.last_progress.as_millis().to_le_bytes());
        o.put(&[self.reports.len() as u8]);
        for r in &self.reports {
            o.put(&[r.binding, r.state as u8]);
            o.put(&r.sequence.to_le_bytes());
            o.opt(r.error.is_some(), &r.error.unwrap_or(0).to_le_bytes());
        }
        o.put(&[self.manifest.is_some() as u8]);
        if let Some(m) = &self.manifest {
            o.put(&m.sequence.to_le_bytes());
            o.put(&m.digest);
            o.put(&m.image_digest);
            o.put(&m.image_size.to_le_bytes());
            o.put(&m.fetch.blob_id);
            o.put(&m.fetch.size.to_le_bytes());
            o.opt(
                m.fetch.counter.is_some(),
                &m.fetch.counter.unwrap_or_default(),
            );
        }
        o.put(&[self.handed_over as u8]);
        o.1
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut i = In(b);
        if i.u8()? != 1 {
            return None;
        }
        let mut r = FwRecord::default();
        r.state = FwState::from_u64(i.u8()? as u64)?;
        r.binding = i.u8()?;
        r.wait = i.u8()? == 1;
        r.confirmed = i.image()?;
        r.accepted = i.image()?;
        r.previous = i.image()?;
        r.cek = (i.u8()? == 1).then_some(i.array()?);
        r.check_h = (i.u8()? == 1).then_some(i.u32()?);
        r.check_until = (i.u8()? == 1).then_some(i.time()?);
        r.last_progress = i.time()?;
        for _ in 0..i.u8()? {
            let (binding, state) = (i.u8()?, FwState::from_u64(i.u8()? as u64)?);
            let sequence = i.time()?.as_millis();
            let error = (i.u8()? == 1).then_some(i.u32()? as i32);
            r.reports
                .push(Report {
                    binding,
                    sequence,
                    state,
                    error,
                })
                .ok()?;
        }
        if i.u8()? == 1 {
            r.manifest = Some(FwManifest {
                sequence: i.time()?.as_millis(),
                digest: i.array()?,
                image_digest: i.array()?,
                image_size: i.u32()?,
                fetch: FetchArgs {
                    blob_id: i.array()?,
                    size: i.u32()?,
                    counter: (i.u8()? == 1).then_some(i.array()?),
                },
            });
        }
        // A record of an earlier version ends here. Then the device does not install again.
        r.handed_over = i.u8() != Some(0);
        Some(r)
    }

    /// Queues a status message. If too many wait, the oldest one is dropped.
    fn report(&mut self, binding: u8, sequence: u64, state: FwState, error: Option<i32>) {
        if self.reports.is_full() {
            self.reports.remove(0);
        }
        let _ = self.reports.push(Report {
            binding,
            sequence,
            state,
            error,
        });
    }

    fn enter(&mut self, state: FwState, error: Option<i32>) {
        self.state = state;
        self.report(self.binding, self.accepted.sequence, state, error);
    }

    /// Ends the update and forgets its keys.
    fn clear(&mut self) {
        if let Some(k) = self.cek.as_mut() {
            k.zeroize();
        }
        self.cek = None;
        self.manifest = None;
        self.check_h = None;
        self.check_until = None;
    }

    /// The local test failed, or the image did not confirm (rules 2, 3 and 5).
    fn trial_failed(&mut self) {
        self.enter(FwState::RolledBack, Some(error::LOCAL_TEST));
        self.accepted = self.confirmed;
        self.clear();
    }

    /// The hash of the block is verified (rule 7). The application decrypts and stores it.
    pub fn store_block<A: Application>(&self, offset: u32, data: &[u8], app: &mut A) -> bool {
        let Some(m) = &self.manifest else {
            return false;
        };
        let key = match (m.fetch.counter, self.cek) {
            (Some(counter), Some(cek)) => Some(FwKey { cek, counter }),
            (None, _) => None,
            (Some(_), None) => return false,
        };
        app.fw_block(m, offset, data, key.as_ref())
    }
}

/// `fw-control` causes an action and needs Echo (rule 6). A delayed offer is harmless: rule 1
/// and the order of Section 5.5 reject it.
pub(crate) fn freshness(request: &Body<'_>) -> Freshness {
    match FwControl::decode(request.payload()) {
        Ok(_) => Freshness::Echo(ECHO_LIFETIME_ACTION),
        Err(_) => Freshness::None,
    }
}

impl<S: Storage, R: RngCore + CryptoRng> Core<S, R> {
    pub fn restore_fw(&mut self) -> Result<(), ()> {
        let mut b = [0u8; RECORD];
        self.fw = match self.storage.load(KEY, &mut b).map_err(|_| ())? {
            None => FwRecord::default(),
            // The sequence numbers protect against a downgrade. A malformed record MUST NOT
            // become a fresh state.
            Some(n) => b.get(..n).and_then(FwRecord::decode).ok_or(())?,
        };
        b.zeroize();
        // A job without its update, after a power loss.
        if self.blob.job.is_some_and(|j| j.owner == Owner::Firmware) && !self.fw.in_progress() {
            let _ = self.drop_blob();
        }
        Ok(())
    }

    fn save_fw(&mut self, new: FwRecord) -> bool {
        let mut b = [0u8; RECORD];
        let n = new.encode(&mut b);
        let ok = self.storage.store(KEY, &b[..n]).is_ok();
        b.zeroize();
        if ok {
            self.fw = new;
        }
        ok
    }

    /// Handles a request to the firmware resource. The request is in `buf.a[..len]`. Returns the
    /// code of the response.
    ///
    /// SPEC-GAP: Appendix A defines no response to `fw-offer` and `fw-control`. A message that
    /// the device understood gets 2.04 without payload, also if it rejects the manifest; the
    /// result travels in `fw-status`. An `fw-control` that does not fit the state gets 4.09.
    pub fn on_fw_request<A: Application>(
        &mut self,
        b: usize,
        code: u8,
        len: usize,
        op: Instant,
        app: &mut A,
    ) -> u8 {
        let Ok(body) = Body::parse(&self.buf.a[..len]) else {
            return CODE_BAD_REQUEST;
        };
        let payload = match check_cbor_post(code, &body) {
            Ok(p) => p,
            Err(code) => return code,
        };
        if let Ok(c) = FwControl::decode(payload) {
            return self.on_fw_control(b, &c, op, app);
        }
        let Ok(offer) = FwOffer::decode(payload) else {
            return CODE_BAD_REQUEST;
        };
        let verified = app.fw_verify_manifest(offer.envelope);
        let (cek, install, check_h) = (offer.cek, offer.install, offer.server_check_h);
        let mut new = self.fw.clone();
        let image_max = app.fw_image_max();
        let no_restore = check_h.is_some() && !app.fw_can_restore();
        match verified.and_then(|m| {
            if no_restore {
                return Err((m.sequence, error::NO_RESTORE));
            }
            self.check_offer(&m, cek.is_some(), image_max)
                .map_err(|e| (m.sequence, e))
        }) {
            Err((sequence, error)) => {
                // SPEC-GAP: `fw-status` needs a sequence number. The number of a manifest that
                // did not verify is unknown or not trusted; the application returns it or 0.
                new.report(b as u8, sequence, FwState::Rejected, Some(error));
            }
            Ok(m) if m.sequence == new.confirmed.sequence && m.digest == new.confirmed.digest => {
                // The image runs already.
                new.report(b as u8, m.sequence, FwState::Confirmed, None);
            }
            // An equal number of the same manifest: the transfer continues.
            Ok(m) if new.in_progress() && m.digest == new.accepted.digest => return CODE_CHANGED,
            Ok(m) => {
                // A higher number replaces an update that is not installed.
                if new.in_progress() && self.drop_blob().is_err() {
                    return CODE_INTERNAL_ERROR;
                }
                new.clear();
                new.binding = b as u8;
                new.accepted = Image {
                    sequence: m.sequence,
                    digest: m.digest,
                };
                new.cek = cek;
                new.wait = install == Some(Install::Wait);
                new.check_h = check_h;
                new.manifest = Some(m);
                new.last_progress = op;
                new.enter(FwState::Accepted, None);
            }
        }
        if self.save_fw(new) {
            CODE_CHANGED
        } else {
            CODE_INTERNAL_ERROR
        }
    }

    /// Rule 1 and the checks of the blob reference.
    fn check_offer(
        &self,
        m: &FwManifest,
        has_key: bool,
        image_max: u32,
    ) -> Result<FwManifest, i32> {
        for known in [&self.fw.confirmed, &self.fw.accepted] {
            if m.sequence < known.sequence
                || (m.sequence == known.sequence && known.sequence > 0 && m.digest != known.digest)
            {
                return Err(error::SEQUENCE);
            }
        }
        if m.sequence == 0 {
            // 0 is the state of a device without a recorded image.
            return Err(error::SEQUENCE);
        }
        let usable = courier_core::blob::unit_count(m.fetch.size).is_some()
            && (m.fetch.counter.is_none() || has_key);
        if !usable || !self.config.blob {
            return Err(error::BLOB);
        }
        if m.image_size > image_max {
            return Err(error::TOO_LARGE);
        }
        // SPEC-GAP: Appendix A does not cover an offer during the trial boot of another image.
        // The device rejects it, because the result of the trial is open.
        let other = m.digest != self.fw.accepted.digest;
        let foreign_job = self.blob.job.is_some_and(|j| j.owner != Owner::Firmware);
        if (self.fw.state == FwState::TrialBoot && other) || foreign_job {
            return Err(error::BUSY);
        }
        Ok(m.clone())
    }

    fn on_fw_control<A: Application>(
        &mut self,
        b: usize,
        c: &FwControl,
        op: Instant,
        app: &mut A,
    ) -> u8 {
        use FwState::*;
        if self.fw.binding as usize != b || self.fw.accepted.sequence != c.sequence {
            return CODE_CONFLICT;
        }
        let ok = match (c.action, self.fw.state) {
            (FwAction::Cancel, Accepted | Loading | ImageVerified | WaitingForActivation) => {
                let mut new = self.fw.clone();
                new.enter(Idle, None);
                // Rule 2.
                new.accepted = new.confirmed;
                new.clear();
                let _ = self.drop_blob();
                self.save_fw(new)
            }
            (FwAction::Activate, WaitingForActivation) => self.install(op, app),
            _ => return CODE_CONFLICT,
        };
        if ok {
            CODE_CHANGED
        } else {
            CODE_INTERNAL_ERROR
        }
    }

    pub fn fw_blob_complete<A: Application>(&mut self, app: &mut A) {
        if !matches!(self.fw.state, FwState::Accepted | FwState::Loading) {
            // The result is stored already.
            let _ = self.drop_blob();
            return;
        }
        let mut new = self.fw.clone();
        let Some(m) = new.manifest.clone() else {
            return;
        };
        if app.fw_image_ok(&m) {
            new.enter(FwState::ImageVerified, None);
            if new.wait {
                new.enter(FwState::WaitingForActivation, None);
            }
        } else {
            new.enter(FwState::Rejected, Some(error::IMAGE));
            new.clear();
        }
        if self.save_fw(new) {
            let _ = self.drop_blob();
        }
    }

    fn install<A: Application>(&mut self, op: Instant, app: &mut A) -> bool {
        let mut new = self.fw.clone();
        let Some(m) = new.manifest.clone() else {
            return false;
        };
        new.enter(FwState::TrialBoot, None);
        new.check_until = new.check_h.map(|h| op + Duration::from_hours(h as u64));
        new.before_reboot = true;
        new.handed_over = false;
        // The state is durable before the bootloader gets the image.
        if !self.save_fw(new) {
            return false;
        }
        app.fw_install(&m);
        let mut new = self.fw.clone();
        new.handed_over = true;
        // Without this record the device can install the image a second time (`check_trial`).
        self.save_fw(new);
        true
    }

    /// Finds out after a boot in the state "trial boot" whether the new image runs.
    ///
    /// The previous image runs in two cases. A power loss came between the record "trial boot"
    /// and the hand-over to the bootloader: the device installs the image now, once. Or the
    /// bootloader restored the previous image, because the new one did not confirm: the update
    /// ends as a failed local test (rules 3 and 5).
    fn check_trial<A: Application>(&mut self, app: &mut A) {
        if self.fw.before_reboot || self.fw.trial_checked {
            return;
        }
        let Some(m) = self.fw.manifest.clone() else {
            return;
        };
        let runs = app.fw_new_image_runs(&m);
        // The answer holds for this boot, also if a record below is not written. Without it the
        // previous image could confirm the new sequence number after a failed write.
        self.fw.old_image = runs == Some(false);
        let mut new = self.fw.clone();
        if runs != Some(false) {
            self.fw.trial_checked = true;
            new.trial_checked = true;
            if runs == Some(true) && !new.handed_over {
                new.handed_over = true;
                self.save_fw(new);
            }
        } else if !new.handed_over && app.fw_image_ok(&m) {
            new.handed_over = true;
            new.before_reboot = true;
            if self.save_fw(new) {
                app.fw_install(&m);
            }
        } else {
            new.trial_failed();
            self.save_fw(new);
        }
    }

    /// The product reports the end of the trial boot (rules 3 and 5).
    pub fn fw_trial_result(&mut self, result: TrialResult) -> Result<(), Error> {
        if !self.loaded || self.fw.state != FwState::TrialBoot {
            return Err(Error::Invalid);
        }
        // The previous image cannot confirm the new one.
        if result == TrialResult::Passed && (self.fw.before_reboot || self.fw.old_image) {
            return Err(Error::Invalid);
        }
        let mut new = self.fw.clone();
        match result {
            TrialResult::Passed => {
                new.previous = new.confirmed;
                new.confirmed = new.accepted;
                new.enter(FwState::Confirmed, None);
                let (h, until) = (new.check_h, new.check_until);
                new.clear();
                (new.check_h, new.check_until) = (h, until);
            }
            TrialResult::Failed => new.trial_failed(),
        }
        if self.save_fw(new) {
            Ok(())
        } else {
            Err(Error::Storage)
        }
    }

    /// Records the image that runs at manufacture.
    pub fn fw_set_running(&mut self, sequence: u64, digest: [u8; 32]) -> Result<(), Error> {
        if !self.loaded || self.fw.in_progress() || sequence < self.fw.confirmed.sequence {
            return Err(Error::Invalid);
        }
        let mut new = self.fw.clone();
        new.confirmed = Image { sequence, digest };
        new.accepted = new.confirmed;
        if self.save_fw(new) {
            Ok(())
        } else {
            Err(Error::Storage)
        }
    }

    /// Rule 4: a verified response of the server after the trial boot.
    pub fn fw_server_contact(&mut self, b: usize) {
        let ours = self.fw.binding as usize == b || self.fw.binding == NO_BINDING;
        if ours && self.fw.check_until.is_some() && !self.fw.before_reboot {
            let mut new = self.fw.clone();
            new.check_until = None;
            new.check_h = None;
            self.save_fw(new);
        }
    }

    /// The binding that sent the offer is deleted.
    ///
    /// SPEC-GAP: Appendix A does not cover a change of server during an update. An update that
    /// is not installed stops and its blob is dropped. The accepted number stays: rule 2 sets it
    /// back only after a failed local test or a cancel by `fw-control`. The next server can
    /// continue with the same manifest or offer a higher number. For the server check of rule 4
    /// a response of any server counts then.
    pub fn forget_fw_of(&mut self, b: usize) {
        if self.fw.binding as usize != b {
            return;
        }
        let mut new = self.fw.clone();
        new.binding = NO_BINDING;
        new.reports.retain(|r| r.binding as usize != b);
        if new.in_progress() && new.state != FwState::TrialBoot {
            new.state = FwState::Idle;
            new.clear();
        }
        if !self.save_fw(new.clone()) {
            self.fw = new;
        }
    }

    pub fn maintain_fw<A: Application>(&mut self, op: Instant, app: &mut A) {
        use FwState::*;
        if !self.fw.in_progress() && self.blob.job.is_some_and(|j| j.owner == Owner::Firmware) {
            let _ = self.drop_blob();
        }
        match self.fw.state {
            Accepted => {
                if let Some(m) = self.fw.manifest.as_ref() {
                    let (id, size) = (m.fetch.blob_id, m.fetch.size);
                    if self
                        .start_blob(Owner::Firmware, self.fw.binding as usize, id, size)
                        .is_ok()
                    {
                        let mut new = self.fw.clone();
                        new.enter(Loading, None);
                        self.save_fw(new);
                    }
                }
            }
            Loading => {
                // A power loss between the end of the job and the record of a cancel leaves this
                // state without a job. The transfer starts again; the server repeats the cancel.
                if self.blob.job.is_none() {
                    if let Some(m) = self.fw.manifest.as_ref() {
                        let (id, size) = (m.fetch.blob_id, m.fetch.size);
                        let _ =
                            self.start_blob(Owner::Firmware, self.fw.binding as usize, id, size);
                    }
                }
                // At most one progress message per day.
                if op.reached(self.fw.last_progress + PROGRESS_INTERVAL) {
                    let mut new = self.fw.clone();
                    new.last_progress = op;
                    new.enter(Loading, None);
                    self.save_fw(new);
                }
            }
            ImageVerified if !self.fw.wait => {
                self.install(op, app);
            }
            TrialBoot => self.check_trial(app),
            _ => {}
        }
        // Rule 4.
        if self.fw.check_until.is_some_and(|t| op.reached(t)) && !self.fw.before_reboot {
            let mut new = self.fw.clone();
            if new.state == Confirmed {
                new.confirmed = new.previous;
            }
            new.enter(RolledBack, Some(error::NO_SERVER));
            new.clear();
            // The accepted number and digest stay: this rollback does not block the digest.
            if self.save_fw(new) {
                app.fw_restore_previous();
            }
        }
        self.send_report(app);
    }

    /// The status message of a lost context set ended without an answer (Section 8.5). The device
    /// creates a new message with this status. After a reboot it reports the present state.
    pub fn fw_report_lost(&mut self, b: usize) {
        let mut new = self.fw.clone();
        let present = Report {
            binding: new.binding,
            sequence: new.accepted.sequence,
            state: new.state,
            error: None,
        };
        let r = new.sent.take().unwrap_or(present);
        // A newer report replaces the status of an idle device and a full list.
        if r.binding as usize != b || r.state == FwState::Idle {
            return;
        }
        if new.reports.insert(0, r).is_ok() && !self.save_fw(new.clone()) {
            self.fw = new;
        }
    }

    fn send_report<A: Application>(&mut self, app: &mut A) {
        let Some(r) = self.fw.reports.first().copied() else {
            return;
        };
        let b = r.binding as usize;
        let mut new = self.fw.clone();
        new.reports.remove(0);
        new.sent = Some(r);
        let known = b < limits::BINDINGS && self.bindings[b].is_some();
        if known {
            let slot = proto_slot(b, Kind::Firmware, 0);
            if self.queue.get(slot).is_some() {
                return;
            }
            let loading = r.state == FwState::Loading;
            let status = FwStatus {
                sequence: r.sequence,
                state: r.state,
                running: app.fw_running_digest(),
                blocks: self
                    .blob
                    .job
                    .filter(|j| loading && j.owner == Owner::Firmware)
                    .map(|j| j.blocks()),
                error: r.error,
            };
            let mut p = [0u8; 64];
            let Ok(n) = status.encode(&mut p) else { return };
            let body = BodyBuilder::new(&mut self.buf.c[HEAD..])
                .path(&FW_URI_PATH)
                .option_uint(OPT_CONTENT_FORMAT, CF_CBOR as u32)
                .payload(&p[..n]);
            let Ok(n) = body else { return };
            if !self.queue_plain(slot, b, CODE_POST, n) {
                return;
            }
        }
        // If this write fails, the server gets the same status twice.
        if !self.save_fw(new.clone()) {
            self.fw = new;
        }
    }

    pub fn fw_deadline(&self) -> Option<Instant> {
        let check = self.fw.check_until.filter(|_| !self.fw.before_reboot);
        let progress =
            (self.fw.state == FwState::Loading).then(|| self.fw.last_progress + PROGRESS_INTERVAL);
        let waiting = matches!(self.fw.state, FwState::Accepted)
            || (self.fw.state == FwState::ImageVerified && !self.fw.wait);
        earliest(earliest(check, progress), waiting.then(|| self.op()))
    }
}

#[cfg(test)]
impl FwRecord {
    /// Accepted and confirmed sequence number (rule 1).
    pub(crate) fn sequences(&self) -> (u64, u64) {
        (self.accepted.sequence, self.confirmed.sequence)
    }
}
