//! Courier device.
//!
//! The device logic is one state machine without I/O. A driver feeds it [`Event`]s with the
//! current [`Instant`]. The machine answers through three interfaces that the driver provides:
//!
//! - [`BlePeripheral`]: advertising, notifications, disconnect, address change.
//! - [`Storage`]: persistent records (Sections 3.3, 4.5, 5.4, 8.4).
//! - [`Application`]: requests from the server and results of own uplinks.
//!
//! The simulator and a real BLE stack drive the same code. The crate is `no_std` and uses no
//! heap. All buffers have fixed sizes from [`limits`].
//!
//! Experimental. Not reviewed. Sections 5.4, 8.3 and 8.4 of the specification define security
//! mechanisms without cryptographic review.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

mod binding;
#[cfg(feature = "blob")]
mod blob;
mod budget;
mod claim;
mod downlink;
mod echo;
#[cfg(feature = "fw-update")]
mod fw;
mod handshake;
mod machine;
mod queue;
mod session;
#[cfg(test)]
mod tests;

pub use courier_core::adv::Profile;
pub use courier_core::cbor::{HomeRecord, ServerName};
pub use courier_core::coap::Body;
use courier_core::frame::{Frame, Reassembler, Reassembly};
pub use courier_core::io::{Advertising, BlePeripheral, CryptoRng, RngCore, Storage};
pub use courier_core::time::{Duration, Instant};

/// Fixed sizes of this build.
pub mod limits {
    /// Bindings that the device holds (Section 3.2: 1 to 4, at least 2).
    pub const BINDINGS: usize = courier_core::consts::BINDINGS_MIN_SUPPORTED;
    /// Largest message that the device accepts (Section 5.1: at least 512).
    pub const MAX_MSG: usize = courier_core::consts::DEVICE_MSG_LIMIT_MIN;
    /// Application uplinks in the queue, over all bindings. Handshake, control and firmware
    /// messages have separate places.
    pub const UPLINKS: usize = 8;
}

/// Static configuration of a device.
#[derive(Clone, Debug)]
pub struct Config {
    /// Advertisement profile. Profile S has no assigned UUID (Section 10).
    pub profile: Profile,
    /// The device takes part in blob transfer. No effect without the feature `blob`.
    pub blob: bool,
    /// Interval of the control request without other traffic (Section 3.3: 24 h to 7 days).
    pub control_interval: Duration,
    /// `T_401`: time without a verified response after which a 4.01 starts a recovery
    /// (Section 8.5: 1 h to 24 h). A shorter time restores the connection to a server that lost
    /// its contexts earlier. It also lets a gateway cause a handshake with a forged 4.01 earlier,
    /// and the device shows a constant `EID_hs` during the handshake (Section 8.9). The value
    /// should not be below the time in which the device expects a verified response, or else each
    /// 4.01 starts a recovery (Section 8.8).
    pub recovery_after_401: Duration,
    /// Advertising interval in microseconds while no uplink is QUEUED (Section 4.1: 1285 ms is
    /// recommended, 10.24 s is the limit). A gateway that hears the device more often delivers a
    /// downlink earlier, and the radio uses more energy. The device advertises at least this often
    /// while an uplink is QUEUED.
    pub adv_interval_idle_us: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            profile: Profile::L,
            blob: false,
            control_interval: courier_core::consts::CONTROL_IDLE_INTERVAL,
            recovery_after_401: courier_core::consts::RECOVERY_AFTER_401,
            adv_interval_idle_us: courier_core::consts::ADV_INTERVAL_IDLE_US,
        }
    }
}

/// Identity of a device, written at manufacture (Section 8.1).
#[derive(Clone)]
pub struct Identity {
    pub static_key: courier_security::cred::StaticKey,
    /// `CRED_I`, a CCS with an 8-byte `kid_I`.
    pub cred_i: heapless::Vec<u8, { courier_security::cred::CRED_MAX }>,
    /// SHA-256 of the claim code (Section 8.7).
    pub claim_code_hash: [u8; 32],
    /// Claim permission. No message changes it.
    pub claim_permission: bool,
}

/// Input of the state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// The time passed. The driver sends it at the time of [`Device::next_deadline`] at the
    /// latest. Every other event also advances the time.
    Tick,
    /// The device started. `uptime_reset` is true: the monotonic clock started at 0 again.
    /// The machine restores its state from the storage (Sections 3.3, 4.5, 8.4).
    Boot,
    /// A gateway connected.
    Connected,
    /// The gateway wrote 0x0001 to the CCCD. `att_mtu` is the current ATT_MTU.
    NotificationsEnabled { att_mtu: u16 },
    /// The ATT_MTU changed.
    MtuChanged { att_mtu: u16 },
    /// The gateway wrote one attribute value: one frame (Section 4.3).
    Frame(&'a [u8]),
    /// The connection ended.
    Disconnected,
    /// The physical action of Section 8.7 opened the claim window.
    ClaimAction,
}

/// Handle of an uplink of the application. After a reboot with an empty queue the values can start
/// again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UplinkId(pub u32);

/// Index of a binding, 0 to `limits::BINDINGS - 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BindingId(pub u8);

/// Requirement of a resource for the freshness of a request (Section 5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    /// Read without side effect.
    None,
    /// Echo with the given lifetime. 24 h for correctable state, 30 s for actions.
    Echo(Duration),
}

/// Result of an uplink for the application (Section 4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UplinkResult<'a> {
    /// The device verified the OSCORE response.
    Response { code: u8, body: Body<'a> },
    /// The lifetime ended or the index left the window.
    Expired,
}

/// Response of the application to a request of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppResponse {
    pub code: u8,
    /// Length of the options and payload that the application wrote.
    pub len: usize,
}

/// The application on the device.
pub trait Application {
    /// States the freshness requirement of a request before it is executed (Section 5.5).
    fn freshness(&mut self, binding: BindingId, code: u8, request: &Body<'_>) -> Freshness;
    /// Executes a verified request of the server that passed the order and freshness rules.
    /// The application writes inner options and payload of the response to `response`.
    fn request(
        &mut self,
        binding: BindingId,
        code: u8,
        request: &Body<'_>,
        response: &mut [u8],
    ) -> AppResponse;
    /// Reports the end of an uplink. After a power loss a response can be reported twice.
    fn uplink_done(&mut self, id: UplinkId, result: UplinkResult<'_>);
    /// Reports a change of a binding. A change of server moves the application to another
    /// [`BindingId`] (Section 8.6).
    fn binding_event(&mut self, _binding: BindingId, _event: BindingEvent) {}

    /// Stores a verified block of a blob that [`Device::request_blob`] requested. `offset` is the
    /// position in the blob. The data is durable when the function returns `true`. After
    /// `false` the device requests the block again in a later session.
    #[cfg(feature = "blob")]
    fn blob_block(&mut self, _id: &[u8; 16], _offset: u32, _data: &[u8]) -> bool {
        false
    }
    /// The application holds all blocks of the blob. After a failed write or a power loss the
    /// call can come again.
    #[cfg(feature = "blob")]
    fn blob_complete(&mut self, _binding: BindingId, _id: &[u8; 16]) {}

    /// Verifies a SUIT envelope (Appendix A): the COSE signature with an author key of the
    /// device, the manifest format, and the vendor and class conditions. Returns the error code
    /// for `fw-status` and the sequence number, or 0 if the number is unknown.
    ///
    /// The default rejects every offer. With the feature `suit`, [`fw_verify_suit`] is the
    /// implementation.
    #[cfg(feature = "fw-update")]
    fn fw_verify_manifest(&mut self, _envelope: &[u8]) -> Result<FwManifest, (u64, i32)> {
        Err((0, fw_error::UNSUPPORTED))
    }
    /// Size of the place for an image in bytes. The device rejects a larger image before it
    /// loads a block.
    #[cfg(feature = "fw-update")]
    fn fw_image_max(&mut self) -> u32 {
        u32::MAX
    }
    /// Decrypts and stores a block of the image whose hash is verified. The data is durable when
    /// the function returns `true`. `key` is `None` for an image without encryption.
    #[cfg(feature = "fw-update")]
    fn fw_block(
        &mut self,
        _manifest: &FwManifest,
        _offset: u32,
        _data: &[u8],
        _key: Option<&FwKey>,
    ) -> bool {
        false
    }
    /// Compares digest and size of the stored plaintext image with the manifest.
    #[cfg(feature = "fw-update")]
    fn fw_image_ok(&mut self, _manifest: &FwManifest) -> bool {
        false
    }
    /// The device installs the image. The product starts the trial boot after this call and then
    /// calls [`Device::fw_trial_result`].
    #[cfg(feature = "fw-update")]
    fn fw_install(&mut self, _manifest: &FwManifest) {}
    /// Tells after a boot in the state "trial boot" whether the image of this manifest runs. For
    /// example: SHA-256 over the first `image_size` bytes of the primary slot equals
    /// `image_digest`. The device calls the function once per boot.
    ///
    /// With `Some(false)` the device repeats an installation that a power loss prevented, or
    /// reports the rollback of the bootloader. With `None` (default) it does neither, and the
    /// product itself must call [`Device::fw_trial_result`] with the result for the *new* image.
    #[cfg(feature = "fw-update")]
    fn fw_new_image_runs(&mut self, _manifest: &FwManifest) -> Option<bool> {
        None
    }
    /// Tells whether the product can restore the previous image after the new one confirmed
    /// itself. The device rejects an offer with a server check (Appendix A, rule 4) without it.
    #[cfg(feature = "fw-update")]
    fn fw_can_restore(&mut self) -> bool {
        true
    }
    /// The server check failed (Appendix A, rule 4). The product restores the previous image.
    #[cfg(feature = "fw-update")]
    fn fw_restore_previous(&mut self) {}
    /// First 8 bytes of the digest of the running image, for `fw-status`.
    #[cfg(feature = "fw-update")]
    fn fw_running_digest(&mut self) -> Option<[u8; 8]> {
        None
    }
}

/// Change of a binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingEvent {
    /// A home record or a local claim created the binding.
    Created,
    /// A handshake is complete, and its context set is active.
    ContextActive,
    /// The binding is deleted.
    Deleted,
}

/// State of the device (Section 4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceState {
    Idle,
    Waiting,
    Ready,
    Connected,
}

#[cfg(feature = "fw-update")]
pub use fw::error as fw_error;
#[cfg(feature = "suit")]
pub use fw::verify_suit as fw_verify_suit;

/// Content of a verified manifest that the device needs (Appendix A).
#[cfg(feature = "fw-update")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FwManifest {
    pub sequence: u64,
    /// SHA-256 of the manifest.
    pub digest: [u8; 32],
    /// Digest and size of the plaintext image.
    pub image_digest: [u8; 32],
    pub image_size: u32,
    pub fetch: courier_core::fw::FetchArgs,
}

/// Content key of an encrypted image, for AES-128-CTR.
#[cfg(feature = "fw-update")]
#[derive(Clone)]
pub struct FwKey {
    pub cek: [u8; 16],
    /// Initial counter block, for offset 0 of the image.
    pub counter: [u8; 16],
}

#[cfg(feature = "fw-update")]
impl Drop for FwKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.cek);
    }
}

/// Result of the local test after a trial boot (Appendix A, rule 3).
#[cfg(feature = "fw-update")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialResult {
    /// The new image runs and its local test passed.
    Passed,
    /// The test failed or the boot time limit ended. The previous image runs again.
    Failed,
}

/// Errors of the device API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The binding does not exist.
    NoBinding,
    /// All places for bindings are in use.
    NoFreeBinding,
    /// The uplink queue is full (Section 4.5).
    QueueFull,
    /// The message is larger than the limit.
    TooLarge,
    /// The persistent storage failed, or the device did not start. The device does not use an
    /// index or counter that it could not reserve.
    Storage,
    /// A value from the caller is invalid, or the function does not fit the state.
    Invalid,
    /// Another blob is in progress.
    Busy,
}

/// The device state machine.
///
/// The driver sends one event at a time. After each event and after each call of another
/// function it reads [`Device::next_deadline`] and sends [`Event::Tick`] at that time. The
/// notifications of one event can be up to 4 messages; the driver queues them.
///
/// The inactivity limit of 5 s starts at the time of the event. The time that the device needs to
/// process a downlink therefore counts, which Section 4.4 does not intend. A driver excludes it
/// if it reads the clock after the previous event is complete.
pub struct Device<S: Storage, R: RngCore + CryptoRng> {
    rx: Reassembler<{ limits::MAX_MSG }>,
    core: machine::Core<S, R>,
}

impl<S: Storage, R: RngCore + CryptoRng> Device<S, R> {
    /// Creates the machine. Send [`Event::Boot`] before any other event.
    pub fn new(config: Config, storage: S, rng: R) -> Self {
        Device {
            rx: Reassembler::new(),
            core: machine::Core::new(config, storage, rng),
        }
    }

    pub fn config(&self) -> &Config {
        &self.core.config
    }

    /// Access for drivers and tests.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.core.storage
    }

    pub fn rng_mut(&mut self) -> &mut R {
        &mut self.core.rng
    }

    /// State of Section 4.5.
    pub fn state(&self) -> DeviceState {
        self.core.state()
    }

    /// The EID counter (Section 3.3). `None` before the start.
    pub fn eid_counter(&self) -> Option<u32> {
        self.core.n()
    }

    /// Tokens of the connection budget (Section 4.6).
    pub fn connection_budget(&self) -> u8 {
        self.core.budget.tokens()
    }

    /// The home record of a binding.
    pub fn home(&self, binding: BindingId) -> Option<&HomeRecord> {
        self.core
            .bindings
            .get(binding.0 as usize)?
            .as_ref()
            .map(|b| &b.home)
    }

    /// True if the binding has an active security context.
    pub fn is_active(&self, binding: BindingId) -> bool {
        self.core
            .bindings
            .get(binding.0 as usize)
            .and_then(Option::as_ref)
            .is_some_and(|b| b.is_active())
    }

    /// `CRED_I` of the device (Section 8.1). This is public data. `None` before the first
    /// [`Event::Boot`] and for a device without an identity.
    pub fn credential(&self) -> Option<&[u8]> {
        self.core.identity.as_ref().map(|i| i.cred_i.as_slice())
    }

    /// Writes the identity at manufacture.
    pub fn provision_identity(&mut self, identity: &Identity) -> Result<(), Error> {
        self.core.provision_identity(identity)
    }

    /// Changes [`Config::recovery_after_401`], for example with the reporting interval.
    pub fn set_recovery_after_401(&mut self, t_401: Duration) {
        self.core.config.recovery_after_401 = t_401;
    }

    /// Creates a binding from a home record at manufacture or installation. The next event starts
    /// its handshake.
    pub fn provision_binding(
        &mut self,
        now: Instant,
        home: &HomeRecord,
    ) -> Result<BindingId, Error> {
        self.core.provision_binding(now, home)
    }

    /// Handles one event. All output goes to `ble`, to the storage and to `app`.
    pub fn handle<B: BlePeripheral, A: Application>(
        &mut self,
        now: Instant,
        event: Event<'_>,
        ble: &mut B,
        app: &mut A,
    ) {
        let io = &mut machine::Io { ble, app };
        if event == Event::Boot {
            self.rx.reset();
            self.core.boot(now, io);
        } else if !self.core.begin(now, io) {
            // Without a valid state the device accepts no connection.
            match event {
                Event::Connected => {
                    let _ = io.ble.disconnect();
                }
                Event::Disconnected => self.core.forget_session(),
                _ => {}
            }
            return;
        }
        match event {
            Event::Boot | Event::Tick => {}
            Event::Connected => {
                self.rx.reset();
                self.core.connected(io);
            }
            Event::NotificationsEnabled { att_mtu } => self.core.notifications_enabled(att_mtu, io),
            Event::MtuChanged { att_mtu } => self.core.mtu_changed(att_mtu),
            Event::Frame(bytes) => self.frame(bytes, io),
            Event::Disconnected => {
                self.rx.reset();
                self.core.end_session();
            }
            Event::ClaimAction => self.core.open_claim_window(io),
        }
        self.core.finish(io);
    }

    fn frame<B: BlePeripheral, A: Application>(
        &mut self,
        bytes: &[u8],
        io: &mut machine::Io<'_, B, A>,
    ) {
        // The gateway sends nothing before it enabled notifications.
        let Some(s) = self
            .core
            .session
            .as_mut()
            .filter(|s| s.is_open() && s.enabled)
        else {
            return;
        };
        let Ok(frame) = Frame::parse(bytes) else {
            return;
        };
        if !matches!(frame, Frame::MsgFirst { .. } | Frame::MsgNext { .. }) {
            return self.core.on_frame(&frame, io);
        }
        let result = self.rx.push(&frame, limits::MAX_MSG);
        s.received_msg_frame(self.rx.is_receiving());
        if let Reassembly::Complete { entry, num } = result {
            if let Some(msg) = self.rx.message() {
                self.core.on_message(entry, num, msg, io);
            }
        }
    }

    /// The next time at which the machine needs [`Event::Tick`].
    pub fn next_deadline(&self) -> Option<Instant> {
        self.core.next_deadline()
    }

    /// Queues a request of the application. `inner` holds the options and payload that OSCORE
    /// protects. `lifetime` is at most 72 h (Section 4.5). The uplink is in the storage when the
    /// function returns.
    pub fn send(
        &mut self,
        now: Instant,
        binding: BindingId,
        code: u8,
        inner: &Body<'_>,
        lifetime: Option<Duration>,
    ) -> Result<UplinkId, Error> {
        self.core.send(now, binding, code, inner, lifetime)
    }

    /// Loads a blob (Section 7). `id` and `size` MUST come from an OSCORE-protected message of
    /// the server of this binding. The device loads one blob at a time.
    #[cfg(feature = "blob")]
    pub fn request_blob(
        &mut self,
        binding: BindingId,
        id: [u8; 16],
        size: u32,
    ) -> Result<(), Error> {
        if !self.core.loaded {
            return Err(Error::Storage);
        }
        self.core
            .start_blob(blob::Owner::Application, binding.0 as usize, id, size)?;
        self.core.touch();
        Ok(())
    }

    /// Ends the blob of [`Device::request_blob`].
    #[cfg(feature = "blob")]
    pub fn cancel_blob(&mut self) -> Result<(), Error> {
        if self
            .core
            .blob
            .job
            .is_some_and(|j| j.owner == blob::Owner::Application)
        {
            self.core.drop_blob()?;
            self.core.touch();
        }
        Ok(())
    }

    /// State of the firmware update (Appendix A).
    #[cfg(feature = "fw-update")]
    pub fn fw_state(&self) -> courier_core::fw::FwState {
        self.core.fw.state
    }

    /// Sequence number of the confirmed image. 0 if the device recorded none.
    #[cfg(feature = "fw-update")]
    pub fn fw_confirmed_sequence(&self) -> u64 {
        self.core.fw.confirmed_sequence()
    }

    /// Reports the result of a trial boot, after the first event of the new boot.
    ///
    /// For [`TrialResult::Passed`] confirm the image to the bootloader first, then call this
    /// function. In the other order a power loss between both leaves a device that recorded the
    /// new sequence number and runs the previous image. `Passed` returns [`Error::Invalid`]
    /// before the reboot into the new image, and in a boot in which
    /// [`Application::fw_new_image_runs`] returned `Some(false)`.
    #[cfg(feature = "fw-update")]
    pub fn fw_trial_result(&mut self, result: TrialResult) -> Result<(), Error> {
        self.core.fw_trial_result(result)?;
        self.core.touch();
        Ok(())
    }

    /// Records sequence number and manifest digest of the image that the manufacturer installed.
    #[cfg(feature = "fw-update")]
    pub fn fw_set_running(&mut self, sequence: u64, digest: [u8; 32]) -> Result<(), Error> {
        self.core.fw_set_running(sequence, digest)
    }
}
