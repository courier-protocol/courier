//! Port functions: what the platform provides to the stack.
//!
//! The Zephyr module implements each `courier_port_*` function in C
//! (`src/port_*.c` of the repository courier-zephyr). The declarations here and in
//! `include/courier/courier_rs.h` must stay equal. The module `abi` and
//! `src/abi_check.c` hold the sizes and offsets of the shared structures as numbers. Each
//! side fails to build if it differs from them.
//!
//! Requirements for an implementation:
//!
//! - `courier_port_storage_store` returns after the record is durable. A power loss leaves the
//!   old record or the new record, never a mixture and never an empty record.
//! - `courier_port_random` fills the buffer from a cryptographically secure generator, or
//!   returns a negative value. It never returns 0 with predictable bytes.
//! - The functions are called from the thread that calls the `courier_rs_*` functions. They do
//!   not call back into `courier_rs_*`.
#![allow(unsafe_code)]

use core::ffi::c_int;
use courier_core::io::{Advertising, BlePeripheral, Storage, StorageKey};
use rand_core::{CryptoRng, RngCore};

/// Reason codes of `courier_port_fatal`.
pub const FATAL_PANIC: c_int = 1;
/// The random number generator failed. The stack does not continue with weak random numbers.
pub const FATAL_RANDOM: c_int = 2;

/// Largest number of advertising sets in one call (`info` has at most 8 entries), with the
/// wake advertisement.
pub const ADV_SETS_MAX: usize = courier_core::consts::INFO_ENTRIES_MAX + 1;

/// One advertising set. Layout shared with C (`struct courier_adv_set`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AdvSet {
    /// Complete advertising data.
    pub data: [u8; 31],
    pub len: u8,
    /// 1 for `ADV_IND`, 0 for `ADV_NONCONN_IND`.
    pub connectable: u8,
    pub reserved: [u8; 3],
    /// Advertising interval in microseconds.
    pub interval_us: u32,
}

/// One request of the server for the application. Layout shared with C
/// (`struct courier_rs_request`). All pointers are valid only during the call.
#[repr(C)]
pub struct Request {
    pub binding: u8,
    /// CoAP code of the request.
    pub code: u8,
    pub reserved: [u8; 2],
    /// Inner options in the CoAP encoding, without the payload marker.
    pub options: *const u8,
    pub options_len: usize,
    pub payload: *const u8,
    pub payload_len: usize,
}

/// Response of the application. Layout shared with C (`struct courier_rs_response`).
#[repr(C)]
pub struct Response {
    /// CoAP code of the response. The stack sets 5.00 before the call.
    pub code: u8,
    pub reserved: [u8; 3],
    /// Buffer for inner options and payload in the CoAP encoding.
    pub buf: *mut u8,
    pub cap: usize,
    /// Bytes that the application wrote.
    pub len: usize,
}

/// Trust anchors of the firmware update. Layout shared with C (`struct courier_fw_trust`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwTrust {
    pub vendor_id: [u8; 16],
    pub class_id: [u8; 16],
    /// Public keys of the authors: P-256 points in the uncompressed SEC1 encoding.
    pub author_keys: [[u8; 65]; 2],
    /// Number of valid entries in `author_keys`.
    pub author_key_count: u8,
}

/// A verified manifest for the update callbacks. Layout shared with C
/// (`struct courier_fw_manifest`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwManifestC {
    pub sequence: u64,
    pub digest: [u8; 32],
    pub image_digest: [u8; 32],
    pub image_size: u32,
    pub blob_size: u32,
    pub blob_id: [u8; 16],
    /// 1 if the blob is encrypted with A128CTR.
    pub encrypted: u8,
    pub reserved: [u8; 7],
}

extern "C" {
    fn courier_port_random(buf: *mut u8, len: usize) -> c_int;
    fn courier_port_fatal(reason: c_int) -> !;

    /// Returns 0 and sets `*len`, 1 if the record does not exist, a negative value on failure.
    /// A record longer than `cap` is a failure.
    fn courier_port_storage_load(
        area: u8,
        id: u32,
        buf: *mut u8,
        cap: usize,
        len: *mut usize,
    ) -> c_int;
    fn courier_port_storage_store(area: u8, id: u32, data: *const u8, len: usize) -> c_int;
    /// Removing a record that does not exist is no failure.
    fn courier_port_storage_remove(area: u8, id: u32) -> c_int;

    /// `count` is 0 to stop advertising.
    fn courier_port_ble_advertise(sets: *const AdvSet, count: usize) -> c_int;
    fn courier_port_ble_rotate_address() -> c_int;
    fn courier_port_ble_notify(frame: *const u8, len: usize) -> c_int;
    fn courier_port_ble_disconnect() -> c_int;

    /// Returns the Echo lifetime in seconds that the resource requires, or 0 for none.
    fn courier_port_app_freshness(request: *const Request) -> u32;
    fn courier_port_app_request(request: *const Request, response: *mut Response);
    /// `status` is 0 with a verified response, 1 if the uplink expired.
    fn courier_port_app_uplink_done(
        id: u32,
        status: c_int,
        code: u8,
        payload: *const u8,
        payload_len: usize,
    );
    /// `event`: 0 created, 1 context active, 2 deleted.
    fn courier_port_app_binding_event(binding: u8, event: u8);
}

#[cfg(feature = "blob")]
extern "C" {
    /// Stores a verified block. Returns 0 when the block is durable.
    fn courier_port_app_blob_block(
        id: *const u8,
        offset: u32,
        data: *const u8,
        len: usize,
    ) -> c_int;
    fn courier_port_app_blob_complete(binding: u8, id: *const u8);
}

#[cfg(feature = "fw-update")]
extern "C" {
    /// Fills the trust anchors. Returns 0, or a negative value if the device has none.
    fn courier_port_fw_trust(out: *mut FwTrust) -> c_int;
    /// Size of the place for a new image. 0 if the device cannot store one.
    fn courier_port_fw_image_max() -> u32;
    /// Reads from slot 0 (running image) or 1 (new image). A range outside the slot is a failure.
    fn courier_port_fw_read(slot: u8, offset: u32, buf: *mut u8, len: usize) -> c_int;
    /// Writes to slot 1. Returns 0 when the bytes are durable. `offset` is a multiple of 256.
    fn courier_port_fw_write(offset: u32, data: *const u8, len: usize) -> c_int;
    /// Gives slot 1 to the bootloader for a trial boot, if `image_ok` is 1. Requests a reset in
    /// both cases. The reset comes after the running call has returned.
    fn courier_port_fw_install(manifest: *const FwManifestC, image_ok: u8);
    fn courier_port_fw_restore_previous();
}

/// Ends the firmware with a reset. Never returns.
pub fn fatal(reason: c_int) -> ! {
    // SAFETY: the function takes a plain integer and never returns.
    unsafe { courier_port_fatal(reason) }
}

/// The CSPRNG of the platform. A failure ends in a reset: the traits of `rand_core` 0.6 give
/// `fill_bytes` no error path, and weak random numbers would make keys predictable.
#[derive(Clone, Copy, Default)]
pub struct PortRng;

impl PortRng {
    fn fill(buf: &mut [u8]) -> Result<(), ()> {
        // SAFETY: the pointer and the length describe `buf`, which is valid and exclusive for
        // the duration of the call. The callee writes at most `len` bytes.
        let r = unsafe { courier_port_random(buf.as_mut_ptr(), buf.len()) };
        if r == 0 {
            Ok(())
        } else {
            Err(())
        }
    }
}

impl CryptoRng for PortRng {}
impl RngCore for PortRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if Self::fill(dest).is_err() {
            fatal(FATAL_RANDOM)
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// Error of a port function: the negative value that it returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortError(pub c_int);

/// The persistent store of the platform.
#[derive(Clone, Copy, Default)]
pub struct PortStorage;

impl Storage for PortStorage {
    type Error = PortError;

    fn load(&mut self, key: StorageKey, buf: &mut [u8]) -> Result<Option<usize>, PortError> {
        let mut len = 0usize;
        // SAFETY: `buf` is valid and exclusive for the call, the callee writes at most
        // `buf.len()` bytes. `len` is a valid place for one `usize`.
        let r = unsafe {
            courier_port_storage_load(
                key.area as u8,
                key.id,
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
            )
        };
        match r {
            // A length above the buffer is a defect of the port. It is no record.
            0 if len <= buf.len() => Ok(Some(len)),
            1 => Ok(None),
            0 => Err(PortError(-1)),
            e => Err(PortError(e)),
        }
    }

    fn store(&mut self, key: StorageKey, value: &[u8]) -> Result<(), PortError> {
        // SAFETY: the pointer and the length describe `value`, which is valid for the call.
        // The callee only reads.
        let r = unsafe {
            courier_port_storage_store(key.area as u8, key.id, value.as_ptr(), value.len())
        };
        if r == 0 {
            Ok(())
        } else {
            Err(PortError(r))
        }
    }

    fn remove(&mut self, key: StorageKey) -> Result<(), PortError> {
        // SAFETY: the function takes plain integers.
        let r = unsafe { courier_port_storage_remove(key.area as u8, key.id) };
        if r == 0 {
            Ok(())
        } else {
            Err(PortError(r))
        }
    }
}

/// The Bluetooth peripheral of the platform.
#[derive(Clone, Copy, Default)]
pub struct PortBle;

fn check(r: c_int) -> Result<(), PortError> {
    if r == 0 {
        Ok(())
    } else {
        Err(PortError(r))
    }
}

impl BlePeripheral for PortBle {
    type Error = PortError;

    fn advertise(&mut self, sets: &[Advertising]) -> Result<(), PortError> {
        let mut out = [AdvSet {
            data: [0; 31],
            len: 0,
            connectable: 0,
            reserved: [0; 3],
            interval_us: 0,
        }; ADV_SETS_MAX];
        let count = sets.len().min(ADV_SETS_MAX);
        for (o, s) in out.iter_mut().zip(sets) {
            o.data = s.data;
            o.len = s.len.min(31);
            o.connectable = s.connectable as u8;
            o.interval_us = s.interval_us;
        }
        // SAFETY: `out` holds `ADV_SETS_MAX` initialized sets and `count` is not larger. The
        // callee copies what it needs before it returns.
        check(unsafe { courier_port_ble_advertise(out.as_ptr(), count) })
    }

    fn rotate_address(&mut self) -> Result<(), PortError> {
        // SAFETY: the function takes no argument.
        check(unsafe { courier_port_ble_rotate_address() })
    }

    fn notify(&mut self, frame: &[u8]) -> Result<(), PortError> {
        // SAFETY: the pointer and the length describe `frame`, which is valid for the call.
        // The callee copies the frame before it returns.
        check(unsafe { courier_port_ble_notify(frame.as_ptr(), frame.len()) })
    }

    fn disconnect(&mut self) -> Result<(), PortError> {
        // SAFETY: the function takes no argument.
        check(unsafe { courier_port_ble_disconnect() })
    }
}

/// Safe wrappers of the application callbacks, for the module `app`.
pub(crate) mod app {
    use super::*;

    pub fn freshness(request: &Request) -> u32 {
        // SAFETY: `request` is a valid reference. Its pointers describe slices that outlive the
        // call (see `app::PortApp`). The callee only reads.
        unsafe { courier_port_app_freshness(request) }
    }

    /// Calls the application. Returns the code and the number of bytes written to `buf`, at
    /// most `buf.len()`.
    pub fn request(request: &Request, buf: &mut [u8]) -> (u8, usize) {
        let mut response = Response {
            code: courier_core::coap::CODE_INTERNAL_ERROR,
            reserved: [0; 3],
            buf: buf.as_mut_ptr(),
            cap: buf.len(),
            len: 0,
        };
        // SAFETY: `request` and `response` are valid for the call. `response.buf` points to
        // `buf` with `cap` bytes, exclusive for the call. The callee writes at most `cap` bytes.
        unsafe { courier_port_app_request(request, &mut response) };
        (response.code, response.len)
    }

    pub fn uplink_done(id: u32, status: c_int, code: u8, payload: &[u8]) {
        // SAFETY: the pointer and the length describe `payload`, valid for the call. The
        // callee only reads.
        unsafe { courier_port_app_uplink_done(id, status, code, payload.as_ptr(), payload.len()) }
    }

    pub fn binding_event(binding: u8, event: u8) {
        // SAFETY: the function takes plain integers.
        unsafe { courier_port_app_binding_event(binding, event) }
    }

    #[cfg(feature = "blob")]
    pub fn blob_block(id: &[u8; 16], offset: u32, data: &[u8]) -> bool {
        // SAFETY: `id` points to 16 bytes, `data` is described by pointer and length. Both are
        // valid for the call. The callee only reads.
        unsafe { courier_port_app_blob_block(id.as_ptr(), offset, data.as_ptr(), data.len()) == 0 }
    }

    #[cfg(feature = "blob")]
    pub fn blob_complete(binding: u8, id: &[u8; 16]) {
        // SAFETY: `id` points to 16 bytes that are valid for the call.
        unsafe { courier_port_app_blob_complete(binding, id.as_ptr()) }
    }

    #[cfg(feature = "fw-update")]
    pub fn fw_trust() -> Option<FwTrust> {
        let mut t = FwTrust {
            vendor_id: [0; 16],
            class_id: [0; 16],
            author_keys: [[0; 65]; 2],
            author_key_count: 0,
        };
        // SAFETY: `t` is a valid, exclusive place for one `FwTrust`.
        let r = unsafe { courier_port_fw_trust(&mut t) };
        (r == 0).then_some(t)
    }

    #[cfg(feature = "fw-update")]
    pub fn fw_image_max() -> u32 {
        // SAFETY: the function takes no argument.
        unsafe { courier_port_fw_image_max() }
    }

    #[cfg(feature = "fw-update")]
    pub fn fw_read(slot: u8, offset: u32, buf: &mut [u8]) -> bool {
        // SAFETY: the pointer and the length describe `buf`, which is valid and exclusive for
        // the call. The callee writes at most `len` bytes.
        unsafe { courier_port_fw_read(slot, offset, buf.as_mut_ptr(), buf.len()) == 0 }
    }

    #[cfg(feature = "fw-update")]
    pub fn fw_write(offset: u32, data: &[u8]) -> bool {
        // SAFETY: the pointer and the length describe `data`, which is valid for the call. The
        // callee only reads.
        unsafe { courier_port_fw_write(offset, data.as_ptr(), data.len()) == 0 }
    }

    #[cfg(feature = "fw-update")]
    pub fn fw_install(m: &FwManifestC, image_ok: bool) {
        // SAFETY: `m` is a valid reference for the call.
        unsafe { courier_port_fw_install(m, u8::from(image_ok)) }
    }

    #[cfg(feature = "fw-update")]
    pub fn fw_restore_previous() {
        // SAFETY: the function takes no argument.
        unsafe { courier_port_fw_restore_previous() }
    }
}
