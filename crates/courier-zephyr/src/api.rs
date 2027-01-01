//! Exported functions: what the stack offers to the platform.
//!
//! The declarations are in `include/courier/courier_rs.h`. An application does not call
//! these functions. It uses `courier/courier.h`, whose implementation adds the thread and the
//! locking.
//!
//! Common rules:
//!
//! - Every function returns 0 or a positive value on success and a negative `E_*` value on
//!   failure.
//! - `now_ms` is the monotonic time since the boot in milliseconds. It never decreases.
//! - A pointer with a length of 0 may be null. Every other pointer must be valid for the
//!   stated length for the duration of the call. The stack keeps no pointer after a call.
//! - A call while another call runs returns [`E_BUSY`].
#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use crate::app::PortApp;
use crate::instance::{self, State};
use crate::port::{PortBle, PortRng, PortStorage, Request};
use core::ffi::c_int;
use courier_core::cbor::{HomeRecord, ServerName};
use courier_core::coap::{BodyBuilder, OPT_CONTENT_FORMAT, OPT_URI_PATH};
use courier_core::consts::{ADV_INTERVAL_IDLE_MAX_US, ADV_INTERVAL_IDLE_MIN_US, KID_I_LEN};
use courier_device::{
    BindingId, Body, Config, Device, DeviceState, Duration, Error, Event, Identity, Instant,
    Profile,
};
use courier_security::cred::{StaticKey, CRED_MAX};
use rand_core::RngCore;
use zeroize::Zeroize;

/// Version of this interface. The C side compares it at start.
pub const ABI_VERSION: u32 = 3;

/// A value from the caller is invalid, or a pointer is null.
pub const E_INVALID: c_int = -1;
/// Another call is in progress.
pub const E_BUSY: c_int = -2;
/// The function does not fit the state: not initialized, not booted, or no identity.
pub const E_STATE: c_int = -3;
/// The persistent storage failed.
pub const E_STORAGE: c_int = -4;
/// The uplink queue or the binding table is full.
pub const E_FULL: c_int = -5;
/// The message or the buffer of the caller is too small or too large.
pub const E_SIZE: c_int = -6;
/// The binding does not exist.
pub const E_NO_BINDING: c_int = -7;
/// The device already has an identity. It is never replaced.
pub const E_EXISTS: c_int = -8;

/// Event kinds of [`courier_rs_event`].
pub const EV_TICK: u8 = 0;
pub const EV_BOOT: u8 = 1;
pub const EV_CONNECTED: u8 = 2;
pub const EV_NOTIFICATIONS_ENABLED: u8 = 3;
pub const EV_MTU_CHANGED: u8 = 4;
pub const EV_FRAME: u8 = 5;
pub const EV_DISCONNECTED: u8 = 6;
pub const EV_CLAIM_ACTION: u8 = 7;

/// Largest path of [`courier_rs_body_build`] in segments.
const PATH_SEGMENTS: usize = 8;

/// Static configuration. Layout shared with C (`struct courier_rs_config`).
#[repr(C)]
pub struct RsConfig {
    /// 0 = Profile L, 1 = Profile S (placeholder UUID, Section 10).
    pub profile: u8,
    /// 1 = the device takes part in blob transfer.
    pub blob: u8,
    /// Hours without a verified response after which a 4.01 starts a recovery, 1 to 24 (Section
    /// 8.5). 0 selects the default of 24.
    pub recovery_after_401_h: u8,
    pub reserved: u8,
    /// Interval of the control request in seconds. 0 selects the default of 24 h.
    pub control_interval_s: u32,
    /// Advertising interval in microseconds while no uplink waits, 100000 to 10240000. 0 selects
    /// the default of 1285 ms.
    pub adv_interval_idle_us: u32,
}

/// State for diagnostics. Layout shared with C (`struct courier_rs_status`).
#[repr(C)]
pub struct RsStatus {
    /// 0 idle, 1 waiting, 2 ready, 3 connected (Section 4.5).
    pub state: u8,
    pub has_identity: u8,
    /// Bit n is set if binding n exists.
    pub bindings: u8,
    /// Bit n is set if binding n has an active security context.
    pub active: u8,
    pub connection_budget: u8,
    pub reserved: [u8; 3],
    /// EID counter, or `u32::MAX` before the start.
    pub eid_counter: u32,
}

fn error(e: Error) -> c_int {
    match e {
        Error::NoBinding => E_NO_BINDING,
        Error::NoFreeBinding | Error::QueueFull => E_FULL,
        Error::TooLarge => E_SIZE,
        Error::Storage => E_STORAGE,
        Error::Invalid => E_INVALID,
        Error::Busy => E_BUSY,
    }
}

/// Turns a pointer and a length from C into a slice. `None` for a null pointer with a length
/// above 0.
///
/// # Safety
///
/// If `len` is not 0 and `p` is not null, `p` must be valid for reads of `len` bytes for the
/// lifetime `'a`, and the memory must not change in that time.
unsafe fn bytes<'a>(p: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if p.is_null() || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: `p` is not null and, by the contract of this function, valid for `len` bytes.
    Some(unsafe { core::slice::from_raw_parts(p, len) })
}

/// As [`bytes`], for a buffer that the stack writes.
///
/// # Safety
///
/// If `len` is not 0 and `p` is not null, `p` must be valid for reads and writes of `len`
/// bytes for the lifetime `'a`, and no other reference to the memory may exist in that time.
unsafe fn bytes_mut<'a>(p: *mut u8, len: usize) -> Option<&'a mut [u8]> {
    if len == 0 {
        return Some(&mut []);
    }
    if p.is_null() || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: `p` is not null and, by the contract of this function, valid and exclusive for
    // `len` bytes.
    Some(unsafe { core::slice::from_raw_parts_mut(p, len) })
}

/// Runs `f` on the initialized instance.
fn with_state(f: impl FnOnce(&mut State) -> c_int) -> c_int {
    match instance::with(|s| s.map(f)) {
        Ok(Some(r)) => r,
        Ok(None) => E_STATE,
        Err(instance::Busy) => E_BUSY,
    }
}

fn run(state: &mut State, now_ms: u64, event: Event<'_>) {
    if event == Event::Boot {
        state.booted = true;
    }
    state
        .device
        .handle(Instant(now_ms), event, &mut PortBle, &mut PortApp);
}

/// Returns [`ABI_VERSION`].
#[no_mangle]
pub extern "C" fn courier_rs_abi_version() -> u32 {
    ABI_VERSION
}

/// Returns the static memory of the instance in bytes, for diagnostics.
#[no_mangle]
pub extern "C" fn courier_rs_instance_size() -> usize {
    instance::SIZE
}

/// Creates the instance. A second call returns [`E_STATE`].
///
/// # Safety
///
/// `config` must be null or point to a valid `RsConfig`.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_init(config: *const RsConfig) -> c_int {
    // SAFETY: by the contract of this function the pointer is null or valid.
    let Some(c) = (unsafe { config.as_ref() }) else {
        return E_INVALID;
    };
    let profile = match c.profile {
        0 => Profile::L,
        1 => Profile::S,
        _ => return E_INVALID,
    };
    let default = Config::default();
    let config = Config {
        profile,
        blob: c.blob != 0,
        control_interval: if c.control_interval_s != 0 {
            Duration::from_secs(u64::from(c.control_interval_s))
        } else {
            default.control_interval
        },
        recovery_after_401: match c.recovery_after_401_h {
            0 => default.recovery_after_401,
            h @ 1..=24 => Duration::from_hours(u64::from(h)),
            _ => return E_INVALID,
        },
        adv_interval_idle_us: match c.adv_interval_idle_us {
            0 => default.adv_interval_idle_us,
            us @ ADV_INTERVAL_IDLE_MIN_US..=ADV_INTERVAL_IDLE_MAX_US => us,
            _ => return E_INVALID,
        },
    };
    let created = instance::create(|| State {
        device: Device::new(config, PortStorage, PortRng),
        booted: false,
    });
    match created {
        Ok(true) => 0,
        Ok(false) => E_STATE,
        Err(instance::Busy) => E_BUSY,
    }
}

/// Gives one event to the state machine. `EV_BOOT` must be the first event.
///
/// `att_mtu` is used by `EV_NOTIFICATIONS_ENABLED` and `EV_MTU_CHANGED`. `data` holds the
/// attribute value of `EV_FRAME`.
///
/// # Safety
///
/// `data` must be valid for reads of `len` bytes, or `len` must be 0.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_event(
    now_ms: u64,
    kind: u8,
    att_mtu: u16,
    data: *const u8,
    len: usize,
) -> c_int {
    // SAFETY: by the contract of this function `data` is valid for `len` bytes.
    let Some(data) = (unsafe { bytes(data, len) }) else {
        return E_INVALID;
    };
    let event = match kind {
        EV_TICK => Event::Tick,
        EV_BOOT => Event::Boot,
        EV_CONNECTED => Event::Connected,
        EV_NOTIFICATIONS_ENABLED => Event::NotificationsEnabled { att_mtu },
        EV_MTU_CHANGED => Event::MtuChanged { att_mtu },
        EV_FRAME => Event::Frame(data),
        EV_DISCONNECTED => Event::Disconnected,
        EV_CLAIM_ACTION => Event::ClaimAction,
        _ => return E_INVALID,
    };
    with_state(|s| {
        if !s.booted && event != Event::Boot {
            return E_STATE;
        }
        run(s, now_ms, event);
        0
    })
}

/// Writes the time of the next `EV_TICK` to `out_ms`. Returns 1 if a deadline exists and 0 if
/// the machine needs no tick.
///
/// # Safety
///
/// `out_ms` must be null or valid for the write of one `u64`.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_next_deadline(out_ms: *mut u64) -> c_int {
    // SAFETY: by the contract of this function the pointer is null or valid.
    let Some(out) = (unsafe { out_ms.as_mut() }) else {
        return E_INVALID;
    };
    with_state(|s| match s.device.next_deadline() {
        Some(t) => {
            *out = t.0;
            1
        }
        None => 0,
    })
}

/// Builds the inner options and the payload of a message: one Uri-Path option per segment of
/// `path` (segments separated by `/`, no leading `/`), an optional Content-Format, the payload.
/// A negative `content_format` adds no option. Returns the length.
///
/// This function uses no state and takes no guard.
///
/// # Safety
///
/// `out` must be valid for writes of `cap` bytes. `path` and `payload` must be valid for reads
/// of their lengths. A pointer with a length of 0 may be null.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_body_build(
    out: *mut u8,
    cap: usize,
    path: *const u8,
    path_len: usize,
    content_format: i32,
    payload: *const u8,
    payload_len: usize,
) -> isize {
    // SAFETY: by the contract of this function `out` is valid for writes of `cap` bytes.
    let out = unsafe { bytes_mut(out, cap) };
    // SAFETY: by the contract of this function `path` is valid for `path_len` bytes.
    let path = unsafe { bytes(path, path_len) };
    // SAFETY: by the contract of this function `payload` is valid for `payload_len` bytes.
    let payload = unsafe { bytes(payload, payload_len) };
    let (Some(out), Some(path), Some(payload)) = (out, path, payload) else {
        return E_INVALID as isize;
    };
    let Ok(path) = core::str::from_utf8(path) else {
        return E_INVALID as isize;
    };
    let mut segments = heapless::Vec::<&str, PATH_SEGMENTS>::new();
    for s in path.split('/') {
        if s.is_empty() || segments.push(s).is_err() {
            return E_INVALID as isize;
        }
    }
    let mut b = BodyBuilder::new(out).path(&segments);
    if let Ok(cf) = u32::try_from(content_format) {
        b = b.option_uint(OPT_CONTENT_FORMAT, cf);
    }
    match b.payload(payload) {
        Ok(n) => n as isize,
        Err(_) => E_SIZE as isize,
    }
}

/// Writes the Uri-Path of a request as text, segments joined with `/`, without a terminator.
/// Returns the length. A path that does not fit, is no UTF-8, or has an empty segment, a `/` or a
/// NUL inside a segment gives a negative value.
///
/// This function uses no state and takes no guard. A callback may call it.
///
/// # Safety
///
/// `request` must point to the `Request` of a running callback. `out` must be valid for writes
/// of `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_request_path(
    request: *const Request,
    out: *mut u8,
    cap: usize,
) -> isize {
    // SAFETY: by the contract of this function `request` is null or points to a valid `Request`.
    let Some(request) = (unsafe { request.as_ref() }) else {
        return E_INVALID as isize;
    };
    // SAFETY: by the contract of this function the option pointer of the request describes
    // the options of the running callback, which stay valid and unchanged during this call.
    let options = unsafe { bytes(request.options, request.options_len) };
    // SAFETY: by the contract of this function `out` is valid for `cap` bytes.
    let (Some(options), Some(out)) = (options, unsafe { bytes_mut(out, cap) }) else {
        return E_INVALID as isize;
    };
    let Ok(body) = Body::parse(options) else {
        return E_INVALID as isize;
    };
    let mut n = 0usize;
    for (_, segment) in body.options().filter(|(number, _)| *number == OPT_URI_PATH) {
        // The application compares the path as a C string. A NUL would end it early, and an
        // empty segment would give a second spelling of the same path.
        if core::str::from_utf8(segment).is_err()
            || segment.is_empty()
            || segment.iter().any(|b| *b == b'/' || *b == 0)
        {
            return E_INVALID as isize;
        }
        let sep = usize::from(n != 0);
        let Some(dst) = out.get_mut(n..n + sep + segment.len()) else {
            return E_SIZE as isize;
        };
        if sep == 1 {
            dst[0] = b'/';
        }
        dst[sep..].copy_from_slice(segment);
        n += sep + segment.len();
    }
    n as isize
}

/// Queues a request of the application. `body` holds inner options and payload, as
/// [`courier_rs_body_build`] writes them. `lifetime_s` 0 selects the default of 72 h. The uplink
/// is in the storage when the function returns. Writes the handle to `id_out`.
///
/// # Safety
///
/// `body` must be valid for reads of `len` bytes. `id_out` must be null or valid for the write
/// of one `u32`.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_send(
    now_ms: u64,
    binding: u8,
    code: u8,
    body: *const u8,
    len: usize,
    lifetime_s: u32,
    id_out: *mut u32,
) -> c_int {
    // SAFETY: by the contract of this function `body` is valid for `len` bytes.
    let Some(body) = (unsafe { bytes(body, len) }) else {
        return E_INVALID;
    };
    let Ok(body) = Body::parse(body) else {
        return E_INVALID;
    };
    let lifetime = (lifetime_s != 0).then(|| Duration::from_secs(u64::from(lifetime_s)));
    let mut id = 0u32;
    let r = with_state(|s| {
        if !s.booted {
            return E_STATE;
        }
        match s
            .device
            .send(Instant(now_ms), BindingId(binding), code, &body, lifetime)
        {
            Ok(u) => {
                id = u.0;
                0
            }
            Err(e) => error(e),
        }
    });
    // SAFETY: by the contract of this function the pointer is null or valid.
    if let (0, Some(out)) = (r, unsafe { id_out.as_mut() }) {
        *out = id;
    }
    r
}

/// Creates the identity of the device: a static P-256 key pair, a random `kid_I` and `CRED_I`
/// with the subject name `subject`. The private key goes to the storage port and nowhere else.
///
/// If `claim_code_out` is not null, the device gets the claim permission (Section 8.7). The
/// function writes the 16 bytes of the new claim code there. The device stores only the hash.
/// With a null pointer the device has no claim permission.
///
/// Returns [`E_EXISTS`] if the device has an identity. An identity is never replaced.
///
/// # Safety
///
/// `subject` must be valid for reads of `subject_len` bytes. `claim_code_out` must be null or
/// valid for writes of 16 bytes.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_identity_create(
    now_ms: u64,
    subject: *const u8,
    subject_len: usize,
    claim_code_out: *mut u8,
) -> c_int {
    // SAFETY: by the contract of this function `subject` is valid for `subject_len` bytes.
    let Some(subject) = (unsafe { bytes(subject, subject_len) }) else {
        return E_INVALID;
    };
    let Ok(subject) = core::str::from_utf8(subject) else {
        return E_INVALID;
    };
    let mut code = [0u8; 16];
    let r = with_state(|s| {
        if !s.booted {
            return E_STATE;
        }
        if s.device.credential().is_some() {
            return E_EXISTS;
        }
        let mut rng = PortRng;
        let mut kid = [0u8; KID_I_LEN];
        rng.fill_bytes(&mut kid);
        rng.fill_bytes(&mut code);
        let static_key = StaticKey::generate(&mut rng);
        let mut cred = [0u8; CRED_MAX];
        let Ok(n) = static_key.ccs(subject, &kid, &mut cred) else {
            return E_SIZE;
        };
        let Ok(cred_i) = heapless::Vec::from_slice(&cred[..n]) else {
            return E_SIZE;
        };
        let identity = Identity {
            static_key,
            cred_i,
            claim_code_hash: courier_core::ids::sha256(&code),
            claim_permission: !claim_code_out.is_null(),
        };
        if let Err(e) = s.device.provision_identity(&identity) {
            return error(e);
        }
        // The machine loads the new identity with the next event.
        run(s, now_ms, Event::Tick);
        if s.device.credential().is_some() {
            0
        } else {
            E_STORAGE
        }
    });
    // SAFETY: by the contract of this function the pointer is null or valid for 16 bytes.
    if let (0, Some(out)) = (r, unsafe { bytes_mut(claim_code_out, 16) }) {
        if !claim_code_out.is_null() {
            out.copy_from_slice(&code);
        }
    }
    code.zeroize();
    r
}

/// Copies `CRED_I` to `out`. Returns the length. `CRED_I` is public data.
///
/// # Safety
///
/// `out` must be valid for writes of `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_credential(out: *mut u8, cap: usize) -> isize {
    // SAFETY: by the contract of this function `out` is valid for `cap` bytes.
    let Some(out) = (unsafe { bytes_mut(out, cap) }) else {
        return E_INVALID as isize;
    };
    let mut n = 0isize;
    let r = with_state(|s| match s.device.credential() {
        None => E_STATE,
        Some(c) => match out.get_mut(..c.len()) {
            Some(dst) => {
                dst.copy_from_slice(c);
                n = c.len() as isize;
                0
            }
            None => E_SIZE,
        },
    });
    if r == 0 {
        n
    } else {
        r as isize
    }
}

/// Creates a binding to a server: the developer path for the home record of Section 5.6.
/// `name` is the server name, `cred_r` the credential of the server (a CCS), `version` the
/// version of the home record. Writes the index of the binding to `binding_out`. The next
/// event starts the handshake.
///
/// # Safety
///
/// `name` and `cred_r` must be valid for reads of their lengths. `binding_out` must be null or
/// valid for the write of one byte.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_bind(
    now_ms: u64,
    name: *const u8,
    name_len: usize,
    cred_r: *const u8,
    cred_r_len: usize,
    version: u64,
    binding_out: *mut u8,
) -> c_int {
    // SAFETY: the contract of this function covers the first credential. The second is absent.
    unsafe {
        courier_rs_bind2(
            now_ms,
            name,
            name_len,
            cred_r,
            cred_r_len,
            core::ptr::null(),
            0,
            version,
            binding_out,
        )
    }
}

/// Like `courier_rs_bind`, with a second credential that the device accepts (Section 5.6). The
/// server can use it when its first key is lost. Without one, `reserve` is null and `reserve_len` is
/// 0. A binding that exists gets a reserve only through a home record of its server (Section 8.6).
///
/// # Safety
///
/// As for `courier_rs_bind`. `reserve` must be null or valid for reads of `reserve_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_bind2(
    now_ms: u64,
    name: *const u8,
    name_len: usize,
    cred_r: *const u8,
    cred_r_len: usize,
    reserve: *const u8,
    reserve_len: usize,
    version: u64,
    binding_out: *mut u8,
) -> c_int {
    // SAFETY: by the contract of this function `name` is valid for `name_len` bytes.
    let name = unsafe { bytes(name, name_len) };
    // SAFETY: by the contract of this function `cred_r` is valid for `cred_r_len` bytes.
    let cred_r = unsafe { bytes(cred_r, cred_r_len) };
    let (Some(name), Some(cred_r)) = (name, cred_r) else {
        return E_INVALID;
    };
    let reserve = if reserve.is_null() {
        // A length without a pointer is a mistake: the caller believes that a reserve exists.
        if reserve_len != 0 {
            return E_INVALID;
        }
        None
    } else {
        // SAFETY: by the contract of this function `reserve` is valid for `reserve_len` bytes.
        match unsafe { bytes(reserve, reserve_len) } {
            // Two equal credentials are a mistake of the caller: there is no reserve then.
            Some(r) if r != cred_r => Some(r),
            _ => return E_INVALID,
        }
    };
    let Some(name) = core::str::from_utf8(name)
        .ok()
        .and_then(|n| ServerName::new(n).ok())
    else {
        return E_INVALID;
    };
    let mut home = HomeRecord {
        version,
        name,
        cred_r: heapless::Vec::new(),
    };
    for c in core::iter::once(cred_r).chain(reserve) {
        let Ok(c) = heapless::Vec::from_slice(c) else {
            return E_SIZE;
        };
        if home.cred_r.push(c).is_err() {
            return E_SIZE;
        }
    }
    let mut binding = 0u8;
    let r = with_state(|s| {
        if !s.booted {
            return E_STATE;
        }
        match s.device.provision_binding(Instant(now_ms), &home) {
            Ok(b) => {
                binding = b.0;
                run(s, now_ms, Event::Tick);
                0
            }
            Err(e) => error(e),
        }
    });
    // SAFETY: by the contract of this function the pointer is null or valid.
    if let (0, Some(out)) = (r, unsafe { binding_out.as_mut() }) {
        *out = binding;
    }
    r
}

/// Changes `recovery_after_401_h` of `RsConfig`: 1 to 24 hours. The device forgets the value in a
/// restart.
#[no_mangle]
pub extern "C" fn courier_rs_set_recovery_after_401(hours: u8) -> c_int {
    if !(1..=24).contains(&hours) {
        return E_INVALID;
    }
    with_state(|s| {
        s.device
            .set_recovery_after_401(Duration::from_hours(u64::from(hours)));
        0
    })
}

/// Writes the state for diagnostics.
///
/// # Safety
///
/// `out` must be null or valid for the write of one `RsStatus`.
#[no_mangle]
pub unsafe extern "C" fn courier_rs_status(out: *mut RsStatus) -> c_int {
    // SAFETY: by the contract of this function the pointer is null or valid.
    let Some(out) = (unsafe { out.as_mut() }) else {
        return E_INVALID;
    };
    with_state(|s| {
        let d = &s.device;
        let (mut bindings, mut active) = (0u8, 0u8);
        for b in 0..courier_device::limits::BINDINGS as u8 {
            bindings |= u8::from(d.home(BindingId(b)).is_some()) << b;
            active |= u8::from(d.is_active(BindingId(b))) << b;
        }
        *out = RsStatus {
            state: match d.state() {
                DeviceState::Idle => 0,
                DeviceState::Waiting => 1,
                DeviceState::Ready => 2,
                DeviceState::Connected => 3,
            },
            has_identity: u8::from(d.credential().is_some()),
            bindings,
            active,
            connection_budget: d.connection_budget(),
            reserved: [0; 3],
            eid_counter: d.eid_counter().unwrap_or(u32::MAX),
        };
        0
    })
}

/// Reports the result of the local test after a trial boot (Appendix A, rule 3). `passed` is
/// 1 if the new image runs and its test passed.
#[cfg(feature = "fw-update")]
#[no_mangle]
pub extern "C" fn courier_rs_fw_trial_result(passed: u8) -> c_int {
    use courier_device::TrialResult;
    with_state(|s| {
        let r = if passed == 1 {
            TrialResult::Passed
        } else {
            TrialResult::Failed
        };
        s.device.fw_trial_result(r).map_or_else(error, |()| 0)
    })
}

/// Records the sequence number of the image that the manufacturer installed. Offers with this
/// number or a lower one are rejected from then on. A number that is not above the recorded one
/// changes nothing. During an update the function returns [`E_INVALID`].
#[cfg(feature = "fw-update")]
#[no_mangle]
pub extern "C" fn courier_rs_fw_set_running(sequence: u64) -> c_int {
    with_state(|s| {
        if !s.booted {
            return E_STATE;
        }
        if sequence <= s.device.fw_confirmed_sequence() {
            return 0;
        }
        // The digest of the manifest is not known to the image itself.
        s.device
            .fw_set_running(sequence, [0; 32])
            .map_or_else(error, |()| 0)
    })
}

/// State of the firmware update, 0 to 8 as in `fw-status` (Appendix A).
#[cfg(feature = "fw-update")]
#[no_mangle]
pub extern "C" fn courier_rs_fw_state() -> c_int {
    with_state(|s| s.device.fw_state() as c_int)
}
