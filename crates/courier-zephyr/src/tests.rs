//! Host tests of the C interface. The port functions are mocks in this file.
//!
//! The instance is one static object. All steps that use it are in one test function.
//!
//! Safety of the calls in the tests: every pointer that a test passes describes a live local
//! value of the stated length, or is null where the interface permits null. The lint for the
//! comment per block is therefore off in this module. The mocks keep their comments.
#![allow(unsafe_code)]
#![allow(
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block
)]

use crate::api::*;
use crate::port::{AdvSet, PortRng, Request, Response};
use core::ffi::c_int;
use courier_core::cbor::ServerName;
use courier_core::coap::{Body, CODE_CHANGED, CODE_POST};
use courier_core::Instant;
use courier_gateway::{
    Action, BleAddr, ConnId, Event, Gateway, NetError, NetRequest, NetResponse, NetResult,
};
use courier_security::cred::{self, StaticKey};
use courier_server::{Server, SyncReply};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Mutex;

static STORE: Mutex<BTreeMap<(u8, u32), Vec<u8>>> = Mutex::new(BTreeMap::new());
static ADV: Mutex<Vec<AdvSet>> = Mutex::new(Vec::new());
static NESTED: Mutex<Vec<c_int>> = Mutex::new(Vec::new());
/// Notifications of the device, and its wish to end the connection.
static FRAMES: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());
static HANG_UP: AtomicBool = AtomicBool::new(false);
static RNG: Mutex<u64> = Mutex::new(0x9e37_79b9_7f4a_7c15);

/// Test generator. Predictable. Never use outside of tests.
#[no_mangle]
extern "C" fn courier_port_random(buf: *mut u8, len: usize) -> c_int {
    // SAFETY: the stack passes a valid buffer of `len` bytes.
    let buf = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let mut s = RNG.lock().unwrap();
    for b in buf {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *b = (*s >> 24) as u8;
    }
    0
}

#[no_mangle]
extern "C" fn courier_port_fatal(reason: c_int) -> ! {
    panic!("courier_port_fatal({reason})");
}

#[no_mangle]
extern "C" fn courier_port_storage_load(
    area: u8,
    id: u32,
    buf: *mut u8,
    cap: usize,
    len: *mut usize,
) -> c_int {
    match STORE.lock().unwrap().get(&(area, id)) {
        None => 1,
        Some(v) if v.len() > cap => -1,
        Some(v) => {
            // SAFETY: the stack passes a buffer of `cap` bytes and a valid place for the
            // length. The record is not longer than `cap`.
            unsafe {
                core::ptr::copy_nonoverlapping(v.as_ptr(), buf, v.len());
                *len = v.len();
            }
            0
        }
    }
}

#[no_mangle]
extern "C" fn courier_port_storage_store(area: u8, id: u32, data: *const u8, len: usize) -> c_int {
    // SAFETY: the stack passes a valid buffer of `len` bytes.
    let v = unsafe { core::slice::from_raw_parts(data, len) }.to_vec();
    STORE.lock().unwrap().insert((area, id), v);
    0
}

#[no_mangle]
extern "C" fn courier_port_storage_remove(area: u8, id: u32) -> c_int {
    STORE.lock().unwrap().remove(&(area, id));
    0
}

#[no_mangle]
extern "C" fn courier_port_ble_advertise(sets: *const AdvSet, count: usize) -> c_int {
    // SAFETY: the stack passes `count` valid sets.
    let sets = unsafe { core::slice::from_raw_parts(sets, count) };
    *ADV.lock().unwrap() = sets.to_vec();
    // A port function must not call the stack. This one tries, and the test checks the refusal.
    let mut status = core::mem::MaybeUninit::<RsStatus>::uninit();
    // SAFETY: the pointer is valid for one `RsStatus`.
    let nested = unsafe { courier_rs_status(status.as_mut_ptr()) };
    NESTED.lock().unwrap().push(nested);
    0
}

#[no_mangle]
extern "C" fn courier_port_ble_rotate_address() -> c_int {
    0
}

#[no_mangle]
extern "C" fn courier_port_ble_notify(frame: *const u8, len: usize) -> c_int {
    // SAFETY: the stack passes a valid buffer of `len` bytes.
    let frame = unsafe { core::slice::from_raw_parts(frame, len) }.to_vec();
    FRAMES.lock().unwrap().push_back(frame);
    0
}

#[no_mangle]
extern "C" fn courier_port_ble_disconnect() -> c_int {
    HANG_UP.store(true, Relaxed);
    0
}

#[no_mangle]
extern "C" fn courier_port_app_freshness(_request: *const Request) -> u32 {
    0
}

#[no_mangle]
extern "C" fn courier_port_app_request(_request: *const Request, _response: *mut Response) {}

#[no_mangle]
extern "C" fn courier_port_app_uplink_done(
    _id: u32,
    _status: c_int,
    _code: u8,
    _payload: *const u8,
    _len: usize,
) {
}

#[no_mangle]
extern "C" fn courier_port_app_binding_event(_binding: u8, _event: u8) {}

#[cfg(feature = "blob")]
#[no_mangle]
extern "C" fn courier_port_app_blob_block(
    _id: *const u8,
    _offset: u32,
    _data: *const u8,
    _len: usize,
) -> c_int {
    -1
}

#[cfg(feature = "blob")]
#[no_mangle]
extern "C" fn courier_port_app_blob_complete(_binding: u8, _id: *const u8) {}

#[cfg(feature = "fw-update")]
mod fw {
    use crate::image;
    use crate::port::{FwManifestC, FwTrust};
    use core::ffi::c_int;
    use courier_core::fw::FetchArgs;
    use courier_device::{FwKey, FwManifest};
    use std::sync::Mutex;

    const SLOT: usize = 16 * 1024;
    /// The two slots. The tests of this module use them one after the other.
    static SLOTS: Mutex<[Vec<u8>; 2]> = Mutex::new([Vec::new(), Vec::new()]);
    static ONE_TEST: Mutex<()> = Mutex::new(());

    #[no_mangle]
    extern "C" fn courier_port_fw_trust(_out: *mut FwTrust) -> c_int {
        -1
    }
    #[no_mangle]
    extern "C" fn courier_port_fw_image_max() -> u32 {
        SLOT as u32
    }
    #[no_mangle]
    extern "C" fn courier_port_fw_read(slot: u8, offset: u32, buf: *mut u8, len: usize) -> c_int {
        let slots = SLOTS.lock().unwrap();
        let from = offset as usize;
        let Some(data) = slots[slot as usize].get(from..from.saturating_add(len)) else {
            return -1;
        };
        // SAFETY: the stack passes a valid buffer of `len` bytes.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), buf, len) };
        0
    }
    #[no_mangle]
    extern "C" fn courier_port_fw_write(offset: u32, data: *const u8, len: usize) -> c_int {
        assert_eq!(offset % 256, 0);
        // SAFETY: the stack passes a valid buffer of `len` bytes.
        let data = unsafe { core::slice::from_raw_parts(data, len) };
        let mut slots = SLOTS.lock().unwrap();
        let from = offset as usize;
        match slots[1].get_mut(from..from.saturating_add(len)) {
            Some(d) => d.copy_from_slice(data),
            None => return -1,
        }
        0
    }
    #[no_mangle]
    extern "C" fn courier_port_fw_install(_m: *const FwManifestC, _image_ok: u8) {}
    #[no_mangle]
    extern "C" fn courier_port_fw_restore_previous() {}

    fn manifest(image: &[u8]) -> FwManifest {
        FwManifest {
            sequence: 1,
            digest: [0; 32],
            image_digest: courier_core::ids::sha256(image),
            image_size: image.len() as u32,
            fetch: FetchArgs {
                blob_id: [0; 16],
                size: image.len() as u32,
                counter: None,
            },
        }
    }

    /// An MCUboot image: header of 32 bytes, code, protected TLVs of 8 bytes, TLVs of 40 bytes.
    fn image(code: usize) -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[..4].copy_from_slice(&0x96f3_b83du32.to_le_bytes());
        b[8..10].copy_from_slice(&32u16.to_le_bytes());
        b[10..12].copy_from_slice(&8u16.to_le_bytes());
        b[12..16].copy_from_slice(&(code as u32).to_le_bytes());
        b.extend((0..code).map(|i| (i * 7) as u8));
        b.extend([0x08, 0x69, 8, 0, 1, 2, 3, 4]);
        b.extend([0x07, 0x69, 40, 0]);
        b.extend([5; 36]);
        b
    }

    /// The blocks arrive encrypted and in any order. The plaintext reaches the slot.
    #[test]
    fn blocks_are_decrypted_and_verified() {
        let _one = ONE_TEST.lock().unwrap();
        let plain = image(9001);
        let m = manifest(&plain);
        // The counter overflows into the upper half within the image.
        let key = courier_suit::author::ContentKey {
            cek: [3; 16],
            counter: [0xff; 16],
        };
        let blob = courier_suit::author::Payload::new(&plain, Some(&key))
            .unwrap()
            .blob;
        assert_ne!(blob, plain);
        let k = FwKey {
            cek: key.cek,
            counter: key.counter,
        };
        SLOTS.lock().unwrap()[1] = vec![0xff; SLOT];
        for unit in [2usize, 0, 1] {
            assert!(!image::matches(image::NEW, &m));
            let from = unit * 4096;
            let block = &blob[from..blob.len().min(from + 4096)];
            assert!(image::store_block(from as u32, block, Some(&k)));
        }
        assert!(image::matches(image::NEW, &m));
        assert_eq!(SLOTS.lock().unwrap()[1][..plain.len()], plain);
        // Without the key, or behind the end of the slot.
        assert!(image::store_block(0, &blob[..4096], None));
        assert!(!image::matches(image::NEW, &m));
        assert!(!image::store_block(SLOT as u32 - 256, &[0; 512], None));
        // A size above the slot is no match and no panic.
        let mut large = m;
        large.image_size = u32::MAX;
        assert!(!image::matches(image::NEW, &large));
        large.image_size = 0;
        assert!(!image::matches(image::NEW, &large));
    }

    /// The digest of the running image covers the bytes that the manifest covers, without the
    /// rest of the slot.
    #[test]
    fn digest_of_the_running_image() {
        let _one = ONE_TEST.lock().unwrap();
        let plain = image(1000);
        let mut slot = plain.clone();
        slot.resize(SLOT, 0xff);
        SLOTS.lock().unwrap()[0] = slot.clone();
        let m = manifest(&plain);
        assert!(image::matches(image::RUNNING, &m));
        assert_eq!(image::running_digest().unwrap(), m.image_digest[..8]);
        // Damaged headers: no digest, no panic.
        for (at, value) in [
            (0usize, [0u8; 4]),
            (8, [0xff; 4]),
            (12, [0xff; 4]),
            (1040, [0; 4]),
        ] {
            let mut bad = slot.clone();
            bad[at..at + 4].copy_from_slice(&value);
            SLOTS.lock().unwrap()[0] = bad;
            assert_eq!(image::running_digest(), None, "{at}");
        }
        SLOTS.lock().unwrap()[0].clear();
        assert_eq!(image::running_digest(), None);
    }
}

fn status() -> RsStatus {
    let mut s = core::mem::MaybeUninit::<RsStatus>::uninit();
    // SAFETY: the pointer is valid for one `RsStatus`, and the function initializes it when it
    // returns 0.
    unsafe {
        assert_eq!(courier_rs_status(s.as_mut_ptr()), 0);
        s.assume_init()
    }
}

fn event(now: u64, kind: u8) -> c_int {
    // SAFETY: a null pointer with length 0 is permitted.
    unsafe { courier_rs_event(now, kind, 0, core::ptr::null(), 0) }
}

#[test]
fn life_cycle_through_the_c_interface() {
    assert_eq!(courier_rs_abi_version(), ABI_VERSION);
    assert!(courier_rs_instance_size() > 0);

    // Nothing works before the initialization.
    assert_eq!(event(0, EV_BOOT), E_STATE);
    let config = RsConfig {
        profile: 0,
        blob: 0,
        recovery_after_401_h: 25,
        reserved: 0,
        control_interval_s: 0,
        adv_interval_idle_us: 0,
    };
    // SAFETY: the pointer describes a live value.
    assert_eq!(unsafe { courier_rs_init(&config) }, E_INVALID);
    for us in [99_999, 10_240_001] {
        let config = RsConfig {
            recovery_after_401_h: 4,
            adv_interval_idle_us: us,
            ..config
        };
        // SAFETY: the pointer describes a live value.
        assert_eq!(unsafe { courier_rs_init(&config) }, E_INVALID, "{us} us");
    }
    let config = RsConfig {
        recovery_after_401_h: 4,
        adv_interval_idle_us: 417_500,
        ..config
    };
    // SAFETY (all blocks of this test): the pointers describe live local values of the stated
    // length.
    unsafe {
        assert_eq!(courier_rs_init(core::ptr::null()), E_INVALID);
        assert_eq!(courier_rs_init(&config), 0);
        assert_eq!(courier_rs_init(&config), E_STATE);
    }

    // The first event is the boot.
    assert_eq!(event(0, EV_TICK), E_STATE);
    assert_eq!(event(0, 99), E_INVALID);
    assert_eq!(event(10, EV_BOOT), 0);
    let s = status();
    assert_eq!((s.has_identity, s.bindings, s.active), (0, 0, 0));
    assert!(
        ADV.lock().unwrap().is_empty(),
        "no identity, no advertising"
    );

    // The device creates its own key. Only the credential is readable.
    let mut cred_i = [0u8; 200];
    unsafe {
        assert_eq!(
            courier_rs_credential(cred_i.as_mut_ptr(), cred_i.len()),
            E_STATE as isize
        );
        let subject = b"dev-1";
        assert_eq!(
            courier_rs_identity_create(20, subject.as_ptr(), subject.len(), core::ptr::null_mut()),
            0
        );
        assert_eq!(
            courier_rs_identity_create(21, subject.as_ptr(), subject.len(), core::ptr::null_mut()),
            E_EXISTS
        );
    }
    let n = unsafe { courier_rs_credential(cred_i.as_mut_ptr(), cred_i.len()) };
    assert!(n > 0);
    let info_len = n as usize;
    let info = cred::parse(&cred_i[..n as usize]).expect("CRED_I is a CCS");
    assert_eq!(info.kid.len(), 8);
    assert_eq!(
        unsafe { courier_rs_credential(cred_i.as_mut_ptr(), 10) },
        E_SIZE as isize
    );
    assert_eq!(status().has_identity, 1);
    // The identity record exists, and the credential does not contain the private key.
    let record = STORE
        .lock()
        .unwrap()
        .get(&(1, 0))
        .cloned()
        .expect("identity record");
    let private = &record[..32];
    assert!(!cred_i.windows(32).any(|w| w == private));

    // Binding to a server.
    let mut rng = crate::port::PortRng;
    let server = StaticKey::generate(&mut rng);
    let mut cred_r = [0u8; 190];
    let cred_r_len = server.ccs("iot.example.com", &[1], &mut cred_r).unwrap();
    let name = b"iot.example.com";
    let mut binding = 0xffu8;
    let reserve_key = StaticKey::generate(&mut rng);
    let (mut reserve, reserve_len);
    reserve = [0u8; 190];
    unsafe {
        assert_eq!(
            courier_rs_bind(
                30,
                b"x".as_ptr(),
                1,
                cred_r.as_ptr(),
                cred_r_len,
                1,
                &mut binding
            ),
            E_INVALID
        );
        assert_eq!(
            courier_rs_bind(
                30,
                name.as_ptr(),
                name.len(),
                cred_r.as_ptr(),
                3,
                1,
                &mut binding
            ),
            E_INVALID
        );
        // The binding gets a reserve credential. A bad reserve changes nothing.
        let n = reserve_key.ccs("reserve", &[2], &mut reserve).unwrap();
        reserve_len = n;
        let first = &cred_r[..cred_r_len];
        assert_eq!(
            courier_rs_bind2(
                30,
                name.as_ptr(),
                name.len(),
                first.as_ptr(),
                first.len(),
                core::ptr::null(),
                7,
                1,
                &mut binding,
            ),
            E_INVALID,
            "a length without a pointer"
        );
        for (second, want) in [
            (first, E_INVALID),
            (&reserve[..n - 1], E_INVALID),
            (&reserve[..0], E_INVALID),
            (&reserve[..n], 0),
        ] {
            assert_eq!(status().bindings, 0);
            let r = courier_rs_bind2(
                30,
                name.as_ptr(),
                name.len(),
                first.as_ptr(),
                first.len(),
                second.as_ptr(),
                second.len(),
                1,
                &mut binding,
            );
            assert_eq!(r, want, "{} bytes", second.len());
        }
    }
    assert_eq!(courier_rs_set_recovery_after_401(0), E_INVALID);
    assert_eq!(courier_rs_set_recovery_after_401(25), E_INVALID);
    assert_eq!(courier_rs_set_recovery_after_401(24), 0);
    assert_eq!(binding, 0);
    assert_eq!(status().bindings, 1);

    // A call from inside a running call is refused.
    let nested = NESTED.lock().unwrap().clone();
    assert!(
        !nested.is_empty() && nested.iter().all(|r| *r == E_BUSY),
        "{nested:?}"
    );

    // The device advertises for the handshake and wants a tick.
    let adv = ADV.lock().unwrap().clone();
    assert!(!adv.is_empty());
    assert!(adv.iter().all(|a| a.interval_us > 0));
    // The entry with its payload, and the wake advertisement while an uplink waits.
    let wake = courier_core::adv::WAKE_LEN;
    assert!(adv
        .iter()
        .all(|a| a.len == 31 || usize::from(a.len) == wake));
    assert!(adv.iter().any(|a| a.len == 31));
    let mut deadline = 0u64;
    assert_eq!(unsafe { courier_rs_next_deadline(&mut deadline) }, 1);
    assert!(deadline >= 30);

    // An uplink of the application is accepted and stored.
    let mut body = [0u8; 64];
    let path = b"telemetry/t";
    let n = unsafe {
        courier_rs_body_build(
            body.as_mut_ptr(),
            body.len(),
            path.as_ptr(),
            path.len(),
            60,
            b"\x01".as_ptr(),
            1,
        )
    };
    assert!(n > 0);
    let mut id = u32::MAX;
    unsafe {
        assert_eq!(
            courier_rs_send(40, 0, CODE_POST, body.as_ptr(), n as usize, 0, &mut id),
            0
        );
        assert_eq!(
            courier_rs_send(40, 3, CODE_POST, body.as_ptr(), n as usize, 0, &mut id),
            E_NO_BINDING
        );
        assert_eq!(
            courier_rs_send(40, 0, CODE_POST, core::ptr::null(), 5, 0, &mut id),
            E_INVALID
        );
    }
    assert_ne!(id, u32::MAX);

    // The stored record has both credentials.
    let (first, second) = (&cred_r[..cred_r_len], &reserve[..reserve_len]);
    let has = |part: &[u8]| {
        let store = STORE.lock().unwrap();
        store
            .values()
            .any(|v| v.windows(part.len()).any(|w| w == part))
    };
    assert!(has(first) && has(second));

    // The device makes a handshake with the first key. Then the server has only the reserve key
    // and no context: the device returns with a second handshake.
    let mut now = 1_000;
    let mut a = Peer::new(server, first, &cred_i[..info_len]);
    assert!(a.run(&mut now, 600_000), "no handshake with the first key");
    assert_eq!(status().active, 1);
    assert_eq!(courier_rs_set_recovery_after_401(1), 0);
    let mut b = Peer::new(reserve_key, second, &cred_i[..info_len]);
    let n = unsafe { courier_rs_send(now, 0, CODE_POST, body.as_ptr(), n as usize, 0, &mut id) };
    assert_eq!(n, 0);
    assert!(
        b.run(&mut now, 6 * 3_600_000),
        "no handshake with the reserve key"
    );
}

struct PeerApp;

impl courier_server::Application for PeerApp {
    fn uplink(
        &mut self,
        _: Instant,
        _: courier_server::UplinkRequest<'_>,
    ) -> courier_server::AppResponse {
        courier_server::AppResponse {
            code: CODE_CHANGED,
            body: Vec::new(),
        }
    }
    fn downlink_done(
        &mut self,
        _: Instant,
        _: courier_server::RequestHandle,
        _: courier_server::DownlinkResult<'_>,
    ) {
    }
}

/// A gateway and a server beside the device of the C interface.
struct Peer {
    gateway: Gateway<PortRng>,
    server: Server<PortRng>,
    device: courier_server::DeviceId,
    conn: Option<ConnId>,
    conns: u64,
}

impl Peer {
    fn new(static_key: StaticKey, cred_r: &[u8], cred_i: &[u8]) -> Peer {
        let name = ServerName::new("iot.example.com").unwrap();
        let identity = courier_server::Identity {
            static_key,
            cred_r: cred_r.to_vec(),
        };
        let mut server = Server::new(courier_server::Config::new(name), identity, PortRng);
        let device = server.add_device(cred_i).unwrap();
        Peer {
            gateway: Gateway::new(courier_gateway::Config::default(), PortRng),
            server,
            device,
            conn: None,
            conns: 0,
        }
    }

    /// Runs until the server has a context of the device. The clock is virtual.
    fn run(&mut self, now: &mut u64, limit: u64) -> bool {
        let end = *now + limit;
        self.gateway_event(*now, Event::Online(true));
        while *now < end {
            *now += 100;
            assert_eq!(event(*now, EV_TICK), 0);
            self.server.tick(Instant::from_millis(*now), &mut PeerApp);
            self.gateway_event(*now, Event::Tick);
            if self.conn.is_none() {
                let sets = ADV.lock().unwrap().clone();
                for (i, s) in sets.iter().enumerate() {
                    self.gateway_event(
                        *now,
                        Event::Advertisement {
                            addr: BleAddr([i as u8; 6]),
                            data: &s.data[..usize::from(s.len)],
                            rssi: None,
                            connectable: s.connectable == 1,
                        },
                    );
                }
            }
            self.link(*now);
            if self.server.device_status(&self.device).unwrap().has_context {
                self.hang_up(*now);
                return true;
            }
        }
        false
    }

    /// Moves the notifications of the device to the gateway.
    fn link(&mut self, now: u64) {
        while let Some(conn) = self.conn {
            let Some(data) = FRAMES.lock().unwrap().pop_front() else {
                break;
            };
            self.gateway_event(now, Event::Frame { conn, data: &data });
        }
        if HANG_UP.swap(false, Relaxed) {
            self.hang_up(now);
        }
    }

    fn hang_up(&mut self, now: u64) {
        FRAMES.lock().unwrap().clear();
        if let Some(conn) = self.conn.take() {
            assert_eq!(event(now, EV_DISCONNECTED), 0);
            self.gateway_event(now, Event::Disconnected { conn });
        }
    }

    fn gateway_event(&mut self, now: u64, e: Event<'_>) {
        let mut actions = Vec::new();
        self.gateway
            .handle(Instant::from_millis(now), e, &mut actions);
        for action in actions {
            match action {
                Action::Connect { addr } => {
                    self.conns += 1;
                    let conn = ConnId(self.conns);
                    self.conn = Some(conn);
                    assert_eq!(event(now, EV_CONNECTED), 0);
                    unsafe {
                        let r = courier_rs_event(
                            now,
                            EV_NOTIFICATIONS_ENABLED,
                            247,
                            core::ptr::null(),
                            0,
                        );
                        assert_eq!(r, 0);
                    }
                    let att_mtu = 247;
                    self.gateway_event(
                        now,
                        Event::Connected {
                            addr,
                            conn,
                            att_mtu,
                        },
                    );
                }
                Action::Write { conn, frame, .. } => {
                    let r =
                        unsafe { courier_rs_event(now, EV_FRAME, 0, frame.as_ptr(), frame.len()) };
                    assert_eq!(r, 0);
                    self.gateway_event(now, Event::WritesDone { conn });
                }
                Action::Disconnect { .. } => self.hang_up(now),
                Action::Cancel { .. } => {}
                Action::Net { id, request } => {
                    let result = self.net(now, request);
                    self.gateway_event(now, Event::Net { id, result });
                }
            }
        }
    }

    fn net(&mut self, now: u64, request: NetRequest) -> NetResult {
        match request {
            NetRequest::Consent { .. } => Ok(NetResponse::Consent(self.server.consent())),
            NetRequest::Sync { body, .. } => {
                let b = body.encode().unwrap();
                let source = std::net::Ipv4Addr::LOCALHOST.into();
                let now = Instant::from_millis(now);
                match self.server.sync(now, source, &b, &mut PeerApp) {
                    SyncReply::Ok(r) => Ok(NetResponse::Sync(r)),
                    _ => Err(NetError::Rejected),
                }
            }
            _ => Err(NetError::Failed),
        }
    }
}

#[test]
fn body_and_path_helpers() {
    let mut body = [0u8; 64];
    let path = b"a/bc";
    // SAFETY (all blocks of this test): the pointers describe live local values of the stated
    // length.
    let n = unsafe {
        courier_rs_body_build(
            body.as_mut_ptr(),
            body.len(),
            path.as_ptr(),
            path.len(),
            60,
            b"xyz".as_ptr(),
            3,
        )
    };
    assert!(n > 0);
    let parsed = Body::parse(&body[..n as usize]).unwrap();
    assert!(parsed.path_is(&["a", "bc"]));
    assert_eq!(parsed.option_uint(12), Some(60));
    assert_eq!(parsed.payload(), b"xyz");

    let request = Request {
        binding: 0,
        code: CODE_POST,
        reserved: [0; 2],
        options: parsed.options_raw().as_ptr(),
        options_len: parsed.options_raw().len(),
        payload: core::ptr::null(),
        payload_len: 0,
    };
    let mut out = [0u8; 16];
    let m = unsafe { courier_rs_request_path(&request, out.as_mut_ptr(), out.len()) };
    assert_eq!(&out[..m as usize], b"a/bc");
    assert_eq!(
        unsafe { courier_rs_request_path(&request, out.as_mut_ptr(), 3) },
        E_SIZE as isize
    );

    // Review finding: these Uri-Path options reached the application as "identify". Each
    // entry is a list of raw options: one option with a NUL, and an empty segment before or
    // after the name.
    for raw in [
        &b"\xbaidentify\0x"[..],
        b"\xb0\x08identify",
        b"\xb8identify\x00",
        b"\xb1a\x02b/",
    ] {
        assert!(Body::parse(raw).is_ok(), "{raw:?}");
        let request = Request {
            options: raw.as_ptr(),
            options_len: raw.len(),
            ..request
        };
        assert_eq!(
            unsafe { courier_rs_request_path(&request, out.as_mut_ptr(), out.len()) },
            E_INVALID as isize,
            "{raw:?}"
        );
    }

    for bad in [&b"/a"[..], b"a//b", b"a/", b"1/2/3/4/5/6/7/8/9"] {
        let r = unsafe {
            courier_rs_body_build(
                body.as_mut_ptr(),
                body.len(),
                bad.as_ptr(),
                bad.len(),
                -1,
                core::ptr::null(),
                0,
            )
        };
        assert_eq!(r, E_INVALID as isize, "{bad:?}");
    }
    let r = unsafe {
        courier_rs_body_build(
            body.as_mut_ptr(),
            2,
            path.as_ptr(),
            path.len(),
            -1,
            core::ptr::null(),
            0,
        )
    };
    assert_eq!(r, E_SIZE as isize);
}
