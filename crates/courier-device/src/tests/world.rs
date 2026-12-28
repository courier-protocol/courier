//! Test world: driver, storage with failures, gateway and server.

use crate::*;
use courier_core::cbor::{CtlDown, CtlUp, Info};
use courier_core::coap::*;
use courier_core::consts::*;
use courier_core::frame::Segmenter;
use courier_core::io::StorageKey;
use courier_core::{adv, ids};
use courier_security::cred::StaticKey;
use courier_security::edhoc::{IdCred, ResponderSession};
use courier_security::index::DownlinkKind;
use courier_security::server::{self, ServerContexts};
use courier_security::ticket::verify_combined;
use courier_security::{transport, SetId};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::vec::Vec;

pub const MIN: Duration = Duration::from_mins(1);
pub const HOUR: Duration = Duration::from_hours(1);
pub const B0: BindingId = BindingId(0);
pub const B1: BindingId = BindingId(1);
pub const CODE_CLAIM: [u8; 16] = *b"0123456789abcdef";

pub fn ms(v: u64) -> Duration {
    Duration::from_millis(v)
}
/// `d` minus `v` milliseconds.
pub fn less(d: Duration, v: u64) -> Duration {
    ms(d.as_millis() - v)
}
pub fn hours(v: u64) -> Duration {
    Duration::from_hours(v)
}

// --- Storage ------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loss {
    /// The write did not happen.
    Before,
    /// The write is durable, but nothing after it.
    After,
}

#[derive(Clone, Default)]
pub struct Flash {
    pub records: BTreeMap<StorageKey, Vec<u8>>,
    pub writes: usize,
    /// Power loss at this write. Every later access fails until the reboot.
    pub loss: Option<(usize, Loss)>,
    pub dead: bool,
    /// Every write fails, reads work.
    pub full: bool,
    /// The removal of an existing record of this area fails. Other writes work.
    pub stuck: Option<courier_core::io::Area>,
    /// This write fails and changes nothing. The memory works after it.
    pub fail_once: Option<usize>,
}

impl Flash {
    fn write(&mut self, f: impl FnOnce(&mut BTreeMap<StorageKey, Vec<u8>>)) -> Result<(), ()> {
        if self.dead || self.full {
            return Err(());
        }
        self.writes += 1;
        if self.fail_once.is_some_and(|at| at + 1 == self.writes) {
            return Err(());
        }
        match self.loss {
            Some((at, kind)) if at + 1 == self.writes => {
                self.dead = true;
                if kind == Loss::After {
                    f(&mut self.records);
                }
                Err(())
            }
            _ => {
                f(&mut self.records);
                Ok(())
            }
        }
    }
}

impl Storage for Flash {
    type Error = ();
    fn load(&mut self, key: StorageKey, buf: &mut [u8]) -> Result<Option<usize>, ()> {
        if self.dead {
            return Err(());
        }
        let Some(v) = self.records.get(&key) else {
            return Ok(None);
        };
        buf.get_mut(..v.len()).ok_or(())?.copy_from_slice(v);
        Ok(Some(v.len()))
    }
    fn store(&mut self, key: StorageKey, value: &[u8]) -> Result<(), ()> {
        let v = value.to_vec();
        self.write(|r| {
            r.insert(key, v);
        })
    }
    fn remove(&mut self, key: StorageKey) -> Result<(), ()> {
        if self.stuck == Some(key.area) && self.records.contains_key(&key) {
            return Err(());
        }
        self.write(|r| {
            r.remove(&key);
        })
    }
}

// --- Driver -------------------------------------------------------------------------------

#[derive(Default)]
pub struct Ble {
    pub frames: Vec<Vec<u8>>,
    /// The advertisements with a payload.
    pub sets: Vec<Advertising>,
    /// The device also sends the wake advertisement.
    pub wake: bool,
    /// Number of accepted calls with at least one set.
    pub adv_calls: usize,
    pub address: u32,
    /// Address at the time of the last advertisement.
    pub adv_address: u32,
    pub disconnect: bool,
    pub fail_notify: bool,
    pub fail_adv: bool,
    pub fail_rotate: bool,
}

impl BlePeripheral for Ble {
    type Error = ();
    fn advertise(&mut self, sets: &[Advertising]) -> Result<(), ()> {
        if self.fail_adv {
            return Err(());
        }
        let wake = |s: &&Advertising| courier_core::adv::is_wake(&s.data[..s.len as usize]);
        self.wake = sets.iter().any(|s| wake(&s));
        self.sets = sets.iter().filter(|s| !wake(s)).copied().collect();
        if !sets.is_empty() {
            self.adv_calls += 1;
            self.adv_address = self.address;
        }
        Ok(())
    }
    fn rotate_address(&mut self) -> Result<(), ()> {
        assert!(
            self.sets.is_empty(),
            "the address changed while the device advertises"
        );
        if self.fail_rotate {
            return Err(());
        }
        self.address += 1;
        Ok(())
    }
    fn notify(&mut self, frame: &[u8]) -> Result<(), ()> {
        if self.fail_notify {
            return Err(());
        }
        self.frames.push(frame.to_vec());
        Ok(())
    }
    fn disconnect(&mut self) -> Result<(), ()> {
        self.disconnect = true;
        Ok(())
    }
}

// --- Application --------------------------------------------------------------------------

/// Code and payload of a response, `None` after the lifetime.
pub type Done = Option<(u8, Vec<u8>)>;

#[cfg_attr(not(feature = "blob"), allow(dead_code))]
pub struct App {
    pub done: Vec<(UplinkId, Done)>,
    pub requests: Vec<(BindingId, Vec<u8>)>,
    pub events: Vec<(BindingId, BindingEvent)>,
    pub freshness: Freshness,
    /// Overrides the response.
    pub answer: Option<AppResponse>,
    pub blocks: BTreeMap<u32, Vec<u8>>,
    pub blob_done: Vec<[u8; 16]>,
    pub refuse_blocks: bool,
    #[cfg(feature = "fw-update")]
    pub manifests: BTreeMap<Vec<u8>, FwManifest>,
    #[cfg(feature = "fw-update")]
    pub image_ok: bool,
    #[cfg(feature = "fw-update")]
    pub fw_log: Vec<&'static str>,
    /// The product cannot go back to the previous image after a confirmation.
    #[cfg(feature = "fw-update")]
    pub no_restore: bool,
    /// Answer of `fw_new_image_runs` without a product.
    #[cfg(feature = "fw-update")]
    pub new_image_runs: Option<bool>,
    #[cfg(feature = "fw-update")]
    pub keys: Vec<Option<[u8; 16]>>,
    /// A product with two image slots and signed manifests, in place of `manifests`.
    #[cfg(feature = "suit")]
    pub product: Option<super::suit::Product>,
}

impl Default for App {
    fn default() -> Self {
        App {
            done: Vec::new(),
            requests: Vec::new(),
            events: Vec::new(),
            freshness: Freshness::None,
            answer: None,
            blocks: BTreeMap::new(),
            blob_done: Vec::new(),
            refuse_blocks: false,
            #[cfg(feature = "fw-update")]
            manifests: BTreeMap::new(),
            #[cfg(feature = "fw-update")]
            image_ok: true,
            #[cfg(feature = "fw-update")]
            fw_log: Vec::new(),
            #[cfg(feature = "fw-update")]
            no_restore: false,
            #[cfg(feature = "fw-update")]
            new_image_runs: None,
            #[cfg(feature = "fw-update")]
            keys: Vec::new(),
            #[cfg(feature = "suit")]
            product: None,
        }
    }
}

impl Application for App {
    fn freshness(&mut self, _: BindingId, _: u8, _: &Body<'_>) -> Freshness {
        self.freshness
    }
    fn request(
        &mut self,
        b: BindingId,
        _: u8,
        request: &Body<'_>,
        response: &mut [u8],
    ) -> AppResponse {
        self.requests.push((b, request.payload().to_vec()));
        if let Some(a) = self.answer {
            return a;
        }
        let mut p = b"did:".to_vec();
        p.extend_from_slice(request.payload());
        let len = BodyBuilder::new(response).payload(&p).unwrap();
        AppResponse {
            code: CODE_CONTENT,
            len,
        }
    }
    fn uplink_done(&mut self, id: UplinkId, result: UplinkResult<'_>) {
        self.done.push((
            id,
            match result {
                UplinkResult::Response { code, body } => Some((code, body.payload().to_vec())),
                UplinkResult::Expired => None,
            },
        ));
    }
    fn binding_event(&mut self, b: BindingId, e: BindingEvent) {
        self.events.push((b, e));
    }
    #[cfg(feature = "blob")]
    fn blob_block(&mut self, _: &[u8; 16], offset: u32, data: &[u8]) -> bool {
        if !self.refuse_blocks {
            assert!(
                self.blocks.insert(offset, data.to_vec()).is_none(),
                "a block arrived twice"
            );
        }
        !self.refuse_blocks
    }
    #[cfg(feature = "blob")]
    fn blob_complete(&mut self, _: BindingId, id: &[u8; 16]) {
        self.blob_done.push(*id);
    }
    #[cfg(feature = "fw-update")]
    fn fw_verify_manifest(&mut self, envelope: &[u8]) -> Result<FwManifest, (u64, i32)> {
        #[cfg(feature = "suit")]
        if let Some(p) = self.product.as_mut() {
            return p.verify(envelope);
        }
        self.manifests.get(envelope).cloned().ok_or((0, 77))
    }
    #[cfg(feature = "fw-update")]
    fn fw_block(&mut self, _: &FwManifest, offset: u32, data: &[u8], key: Option<&FwKey>) -> bool {
        #[cfg(feature = "suit")]
        if let Some(p) = self.product.as_mut() {
            return p.write(offset, data, key);
        }
        self.keys.push(key.map(|k| k.cek));
        self.blocks.insert(offset, data.to_vec());
        true
    }
    #[cfg(feature = "fw-update")]
    fn fw_image_ok(&mut self, _m: &FwManifest) -> bool {
        #[cfg(feature = "suit")]
        if let Some(p) = self.product.as_mut() {
            return p.image_ok(_m);
        }
        self.image_ok
    }
    #[cfg(feature = "fw-update")]
    fn fw_install(&mut self, _m: &FwManifest) {
        #[cfg(feature = "suit")]
        if let Some(p) = self.product.as_mut() {
            p.install(_m);
        }
        self.fw_log.push("install");
    }
    #[cfg(feature = "fw-update")]
    fn fw_image_max(&mut self) -> u32 {
        #[cfg(feature = "suit")]
        if self.product.is_some() {
            return super::suit::SLOT as u32;
        }
        u32::MAX
    }
    #[cfg(feature = "fw-update")]
    fn fw_new_image_runs(&mut self, _m: &FwManifest) -> Option<bool> {
        #[cfg(feature = "suit")]
        if let Some(p) = self.product.as_mut() {
            return Some(p.runs(_m));
        }
        self.new_image_runs
    }
    #[cfg(feature = "fw-update")]
    fn fw_can_restore(&mut self) -> bool {
        !self.no_restore
    }
    #[cfg(feature = "fw-update")]
    fn fw_restore_previous(&mut self) {
        self.fw_log.push("restore");
    }
    #[cfg(feature = "fw-update")]
    fn fw_running_digest(&mut self) -> Option<[u8; 8]> {
        Some([9; 8])
    }
}

// --- Server -------------------------------------------------------------------------------

pub struct Srv {
    pub name: ServerName,
    pub key: StaticKey,
    pub cred_r: Vec<u8>,
    pub cred_i: Vec<u8>,
    pub rng: ChaCha20Rng,
    pub ctx: ServerContexts,
    /// (SHA-256(message_1), message_2, session, creation)
    sessions: Vec<([u8; 32], Vec<u8>, ResponderSession, Instant)>,
    combined: Vec<([u8; 32], Vec<u8>)>,
    /// `ctl-down` for the next control request.
    pub ctl: CtlDown,
    pub ctl_ups: Vec<CtlUp>,
    /// Payloads of application uplinks.
    pub got: Vec<Vec<u8>>,
    pub statuses: Vec<Vec<u8>>,
    /// Downlink requests that a gateway delivers.
    pub outbox: Vec<Vec<u8>>,
    open: Vec<([u8; 8], SetId, u32)>,
    /// Verified responses: code, payload, Echo value.
    pub answers: Vec<(u8, Vec<u8>, Option<Vec<u8>>)>,
    /// A key update request gets this protected error.
    pub refuse_key_update: bool,
    /// Answers uplinks of an unknown context with 4.01.
    pub lost: bool,
    pub copies: usize,
    /// The server is a tool for the local claim: `CRED_R` travels by value.
    pub tool: bool,
}

fn ok(_: &server::Commit<'_>) -> Result<(), Infallible> {
    Ok(())
}

pub fn body(path: &[&str], cf: Option<u16>, echo: Option<&[u8]>, payload: &[u8]) -> Vec<u8> {
    let mut b = std::vec![0u8; payload.len() + 128];
    let mut w = BodyBuilder::new(&mut b).path(path);
    if let Some(cf) = cf {
        w = w.option_uint(OPT_CONTENT_FORMAT, cf as u32);
    }
    if let Some(e) = echo {
        w = w.option(OPT_ECHO, e);
    }
    let n = w.payload(payload).unwrap();
    b.truncate(n);
    b
}

impl Srv {
    pub fn new(name: &str, seed: u64, cred_i: &[u8]) -> Srv {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let key = StaticKey::generate(&mut rng);
        let mut c = [0u8; 190];
        let n = key.ccs(name, &[0x0a], &mut c).unwrap();
        Srv {
            name: ServerName::new(name).unwrap(),
            key,
            cred_r: c[..n].to_vec(),
            cred_i: cred_i.to_vec(),
            rng,
            ctx: ServerContexts::new(),
            sessions: Vec::new(),
            combined: Vec::new(),
            ctl: CtlDown::default(),
            ctl_ups: Vec::new(),
            got: Vec::new(),
            statuses: Vec::new(),
            outbox: Vec::new(),
            open: Vec::new(),
            answers: Vec::new(),
            refuse_key_update: false,
            lost: false,
            copies: 0,
            tool: false,
        }
    }

    pub fn home(&self, version: u64) -> HomeRecord {
        let mut cred_r = heapless::Vec::new();
        cred_r
            .push(heapless::Vec::from_slice(&self.cred_r).unwrap())
            .unwrap();
        HomeRecord {
            version,
            name: self.name.clone(),
            cred_r,
        }
    }

    /// Identifies the context set CUR.
    pub fn cur(&self) -> courier_core::ids::Eid {
        self.ctx.set(server::Role::Cur).unwrap().1.eid(0)
    }

    /// The server lost its database.
    pub fn lose_contexts(&mut self) {
        self.ctx = ServerContexts::new();
        self.sessions.clear();
        self.combined.clear();
        self.open.clear();
    }

    pub fn message_2(&mut self, now: Instant, m1: &[u8], by_value: bool) -> Vec<u8> {
        let id = ids::sha256(m1);
        if let Some(s) = self.sessions.iter().find(|s| s.0 == id) {
            self.copies += 1;
            return s.1.clone();
        }
        let mut c_r = [0u8; 4];
        self.rng.fill_bytes(&mut c_r);
        let mut m2 = [0u8; 256];
        let private = *self.key.private_bytes();
        let (s, n) = ResponderSession::start(
            &mut self.rng,
            m1,
            &private,
            &self.cred_r,
            by_value,
            c_r,
            &mut m2,
        )
        .unwrap();
        self.sessions.push((id, m2[..n].to_vec(), s, now));
        m2[..n].to_vec()
    }

    /// Handles one uplink. Returns the response for the device.
    pub fn uplink(&mut self, now: Instant, bytes: &[u8]) -> Option<Vec<u8>> {
        let msg = Message::parse(bytes).unwrap();
        if is_response(msg.code) {
            self.response(&msg);
            return None;
        }
        let (mut w, mut p, mut out) = ([0u8; 1400], [0u8; 1400], [0u8; 1400]);
        if transport::is_combined(&msg) {
            let hash = msg.req_hash().unwrap();
            if let Some((_, rest)) = self.combined.iter().find(|c| c.0 == hash) {
                self.copies += 1;
                let n = assemble(&mut out, CODE_CHANGED, msg.token, rest).unwrap();
                return Some(out[..n].to_vec());
            }
            let c_r = transport::split_combined(&msg).unwrap().c_r.to_vec();
            let i = self
                .sessions
                .iter()
                .position(|s| s.2.c_r()[..] == c_r[..])?;
            let cred_i = self.cred_i.clone();
            let lookup = |id: IdCred<'_>| {
                if let IdCred::Value(v) = id {
                    // {14: cred}: the content is the credential.
                    assert!(v == cred_i, "CRED_I by value");
                }
                heapless::Vec::from_slice(&cred_i).ok()
            };
            let (hs, plain, mut ticket) = verify_combined(
                &self.sessions[i].2,
                &mut self.rng,
                &msg,
                lookup,
                &mut w,
                &mut p,
            )
            .ok()?;
            assert!(plain.body.path_is(&CTL_URI_PATH));
            self.ctl_ups
                .push(CtlUp::decode(plain.body.payload()).unwrap());
            self.ctx.install_next(&hs, self.sessions[i].3, ok).ok()?;
            let r = self.ctl_response();
            let n = ticket
                .respond(CODE_CHANGED, &Body::parse(&r).unwrap(), &mut out)
                .unwrap();
            let (_, _, rest) = split(&out[..n]).unwrap();
            self.combined.push((hash, rest.to_vec()));
            return Some(out[..n].to_vec());
        }
        if msg.oscore_option().is_none() {
            let m1 = transport::parse_message_1_body(msg.code, &msg.body)
                .unwrap()
                .to_vec();
            let m2 = self.message_2(now, &m1, self.tool);
            let n = transport::message_2_response(msg.token, &m2, &mut out).unwrap();
            return Some(out[..n].to_vec());
        }
        match self
            .ctx
            .receive_request(now, &msg, &mut w, &mut p, &mut out, ok)
            .unwrap()
        {
            server::Received::Process {
                mut ticket,
                request,
                ..
            } => {
                let payload = request.body.payload().to_vec();
                let (code, r) = if request.body.path_is(&CTL_URI_PATH) {
                    let up = CtlUp::decode(&payload).unwrap();
                    self.ctl_ups.push(up);
                    (CODE_CHANGED, self.ctl_response())
                } else if request.body.path_is(&EDHOC_URI_PATH) {
                    if self.refuse_key_update {
                        (0xa0, Vec::new())
                    } else {
                        let m2 = self.message_2(now, &payload[1..], false);
                        (CODE_CHANGED, body(&[], Some(CF_EDHOC), None, &m2))
                    }
                } else if request.body.path_is(&FW_URI_PATH) {
                    self.statuses.push(payload);
                    (CODE_CHANGED, Vec::new())
                } else {
                    self.got.push(payload.clone());
                    (
                        CODE_CONTENT,
                        body(&[], None, None, &[b"ok:", &payload[..]].concat()),
                    )
                };
                let n = self
                    .ctx
                    .respond(&mut ticket, code, &Body::parse(&r).unwrap(), &mut out)
                    .unwrap();
                Some(out[..n].to_vec())
            }
            server::Received::Answer { len } => {
                self.copies += 1;
                Some(out[..len].to_vec())
            }
            server::Received::Pending | server::Received::Discard(_) => {
                self.lost.then(|| plain(CODE_UNAUTHORIZED, msg.token, &[]))
            }
        }
    }

    fn ctl_response(&mut self) -> Vec<u8> {
        let mut c = [0u8; 600];
        let n = core::mem::take(&mut self.ctl).encode(&mut c).unwrap();
        body(&[], Some(CF_CBOR), None, &c[..n])
    }

    pub fn request_body(&mut self, code: u8, b: &[u8]) -> Vec<u8> {
        let mut token = [0u8; 8];
        self.rng.fill_bytes(&mut token);
        let mut out = [0u8; 1400];
        let body = Body::parse(b).unwrap();
        let p = self
            .ctx
            .protect_request(DownlinkKind::Normal, &token, code, &body, &mut out, ok)
            .unwrap();
        self.open.push((token, p.set, p.index));
        out[..p.len].to_vec()
    }

    /// Protects a request to an application resource.
    pub fn request(&mut self, payload: &[u8], echo: Option<&[u8]>) -> Vec<u8> {
        self.request_body(CODE_POST, &body(&["x"], None, echo, payload))
    }

    pub fn control(&mut self, ctl: &CtlDown) -> Vec<u8> {
        let mut c = [0u8; 600];
        let n = ctl.encode(&mut c).unwrap();
        self.request_body(
            CODE_POST,
            &body(&CTL_URI_PATH, Some(CF_CBOR), None, &c[..n]),
        )
    }

    fn response(&mut self, msg: &Message<'_>) {
        let Some(&(_, set, index)) = self.open.iter().find(|o| o.0 == msg.token) else {
            return;
        };
        let (mut w, mut p) = ([0u8; 1400], [0u8; 1400]);
        let r = self
            .ctx
            .verify_response(set, index, msg, &mut w, &mut p)
            .unwrap();
        self.answers.push((
            r.code,
            r.body.payload().to_vec(),
            r.body.option(OPT_ECHO).map(|e| e.to_vec()),
        ));
    }
}

// --- World --------------------------------------------------------------------------------

/// A frame or message from the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    Msg {
        entry: u8,
        num: u8,
        bytes: Vec<u8>,
    },
    Ack(u8),
    End,
    Want {
        entry: u8,
        id: [u8; 16],
        first: u16,
        bitmap: Vec<u8>,
    },
}

pub type Dev = Device<Flash, ChaCha20Rng>;

pub struct World {
    pub dev: Dev,
    pub ble: Ble,
    pub app: App,
    /// Uptime of the device.
    pub now: Instant,
    /// Clock of the server at uptime 0.
    pub base: Duration,
    pub out: Vec<Out>,
    pub info: Option<Info>,
    pub mtu: u16,
    connected: bool,
    rx: Reassembler<1152>,
    next_out: u8,
    next_in: u8,
    unacked: usize,
    seed: u64,
    pub ticks: usize,
    /// EIDs per address: an address never shows two values of one entry kind.
    pub eids: BTreeMap<u32, Vec<Vec<u8>>>,
    pub config: Config,
    last_sets: Vec<Advertising>,
}

pub fn identity(permission: bool) -> Identity {
    let static_key = StaticKey::from_private(&[7; 32]).unwrap();
    let mut c = [0u8; 190];
    let n = static_key
        .ccs("dev", &[1, 2, 3, 4, 5, 6, 7, 8], &mut c)
        .unwrap();
    Identity {
        static_key,
        cred_i: heapless::Vec::from_slice(&c[..n]).unwrap(),
        claim_code_hash: ids::sha256(&CODE_CLAIM),
        claim_permission: permission,
    }
}

pub fn server(name: &str) -> Srv {
    Srv::new(
        name,
        name.len() as u64 * 1000 + name.as_bytes()[0] as u64,
        &identity(true).cred_i,
    )
}

impl World {
    /// A device with an identity, without a binding.
    pub fn bare(permission: bool) -> World {
        let config = Config {
            blob: true,
            ..Config::default()
        };
        let mut w = World {
            dev: Device::new(
                config.clone(),
                Flash::default(),
                ChaCha20Rng::seed_from_u64(1),
            ),
            ble: Ble::default(),
            app: App::default(),
            now: Instant::from_millis(1000),
            base: hours(1000),
            out: Vec::new(),
            info: None,
            mtu: 247,
            connected: false,
            rx: Reassembler::new(),
            next_out: 0,
            next_in: 0,
            unacked: 0,
            seed: 1,
            ticks: 0,
            eids: BTreeMap::new(),
            config,
            last_sets: Vec::new(),
        };
        w.dev.provision_identity(&identity(permission)).unwrap();
        w
    }

    /// A device whose first handshake is not done yet.
    pub fn fresh(srv: &Srv) -> World {
        let mut w = World::bare(true);
        w.ev(Event::Boot);
        assert_eq!(w.dev.provision_binding(w.now, &srv.home(1)), Ok(B0));
        w.tick();
        w
    }

    /// A device with an active context and an empty queue.
    pub fn active(srv: &mut Srv) -> World {
        let mut w = World::fresh(srv);
        w.online(&mut [srv]);
        assert!(w.dev.is_active(B0));
        assert_eq!(w.dev.state(), DeviceState::Idle);
        w.app.events.clear();
        // The server compares creation times of handshake sessions. A second one is never in the
        // same millisecond.
        w.advance(ms(1000));
        w
    }

    pub fn srv_now(&self) -> Instant {
        self.now + self.base
    }

    pub fn flash(&mut self) -> &mut Flash {
        self.dev.storage_mut()
    }

    /// Sends one event and collects the output of the device.
    pub fn ev(&mut self, e: Event<'_>) {
        self.dev.handle(self.now, e, &mut self.ble, &mut self.app);
        for f in core::mem::take(&mut self.ble.frames) {
            assert!(f.len() <= courier_core::frame::max_frame_len(self.mtu));
            match Frame::parse(&f).unwrap() {
                Frame::Ack { num } => self.out.push(Out::Ack(num)),
                Frame::End => self.out.push(Out::End),
                Frame::BlobWant {
                    entry,
                    blob_id,
                    first,
                    bitmap,
                } => self.out.push(Out::Want {
                    entry,
                    id: blob_id,
                    first,
                    bitmap: bitmap.to_vec(),
                }),
                m @ (Frame::MsgFirst { .. } | Frame::MsgNext { .. }) => {
                    match self.rx.push(&m, 1152) {
                        Reassembly::Complete { entry, num } => {
                            assert_eq!(num, self.next_out, "message numbers count from 0");
                            self.next_out = (num + 1) & 15;
                            self.unacked += 1;
                            assert!(self.unacked <= UNACKED_MAX);
                            let bytes = self.rx.message().unwrap().to_vec();
                            self.out.push(Out::Msg { entry, num, bytes });
                        }
                        Reassembly::Pending => {}
                        Reassembly::Discarded => panic!("the device broke a message"),
                    }
                }
                f => panic!("unexpected frame {f:?}"),
            }
        }
        for s in &self.ble.sets {
            let (_, p) = adv::parse(&s.data[..s.len as usize]).unwrap();
            let v = self.eids.entry(self.ble.adv_address).or_default();
            if !v.iter().any(|e| e == p.eid.as_slice()) {
                v.push(p.eid.as_slice().to_vec());
            }
        }
    }

    pub fn tick(&mut self) {
        self.ev(Event::Tick);
    }

    /// Moves the time and sends Tick at every deadline. A connection that the device ends is
    /// closed at once.
    pub fn advance(&mut self, d: Duration) {
        let target = self.now + d;
        let mut same = 0;
        while let Some(t) = self.dev.next_deadline().filter(|t| *t <= target) {
            same = if t <= self.now { same + 1 } else { 0 };
            assert!(
                same < 5,
                "the device asks for the same time again and again"
            );
            self.now = self.now.max(t);
            self.ticks += 1;
            self.tick();
            self.link();
        }
        self.now = target;
    }

    /// Ends the connection if the device asked for it.
    pub fn link(&mut self) -> bool {
        if core::mem::take(&mut self.ble.disconnect) && self.connected {
            self.drop_link();
            return true;
        }
        false
    }

    pub fn drop_link(&mut self) {
        self.connected = false;
        self.ev(Event::Disconnected);
    }

    pub fn is_connected(&self) -> bool {
        self.connected
    }

    pub fn connectable(&self) -> bool {
        !self.ble.sets.is_empty() && self.ble.sets.iter().all(|s| s.connectable)
    }

    pub fn flags(&self) -> Vec<bool> {
        self.ble
            .sets
            .iter()
            .map(|s| {
                adv::parse(&s.data[..s.len as usize])
                    .unwrap()
                    .1
                    .flags
                    .data_ready
            })
            .collect()
    }

    pub fn interval(&self) -> u32 {
        self.ble.sets[0].interval_us
    }

    /// Connects without enabling notifications.
    pub fn connect_only(&mut self) {
        assert!(!self.connected);
        self.connected = true;
        self.ble.disconnect = false;
        (self.next_out, self.next_in, self.unacked) = (0, 0, 0);
        self.rx.reset();
        self.out.clear();
        self.info = None;
        let advertised = self.ble.sets.clone();
        self.ev(Event::Connected);
        assert!(
            self.ble.sets.is_empty() || self.ble.disconnect,
            "advertising stops in a session"
        );
        self.last_sets = advertised;
    }

    /// Connects and reads `info`, which must list every advertised entry.
    pub fn connect(&mut self) {
        self.connect_only();
        let mtu = self.mtu;
        self.ev(Event::NotificationsEnabled { att_mtu: mtu });
        let Out::Msg {
            entry: 254,
            num: 0,
            bytes,
        } = self.out.remove(0)
        else {
            panic!("info comes first")
        };
        let info = Info::decode(&bytes).unwrap();
        for s in &self.last_sets {
            let (_, p) = adv::parse(&s.data[..s.len as usize]).unwrap();
            assert!(
                info.find_advertised(&p.hint[..3], &p.eid).is_some(),
                "info has the advertised entry"
            );
        }
        self.info = Some(info);
    }

    pub fn frame(&mut self, f: &Frame<'_>) {
        let mut b = [0u8; 512];
        let n = f.encode(&mut b).unwrap();
        self.ev(Event::Frame(&b[..n]));
    }

    pub fn ack(&mut self, num: u8) {
        self.unacked -= 1;
        self.frame(&Frame::Ack { num });
    }

    pub fn nack(&mut self, num: u8, reason: u8) {
        self.unacked -= 1;
        self.frame(&Frame::Nack { num, reason });
    }

    /// Sends one message to the device. Returns its number.
    pub fn downlink(&mut self, entry: u8, bytes: &[u8]) -> u8 {
        let num = self.next_in;
        self.next_in = (num + 1) & 15;
        let mut s = Segmenter::new(bytes, entry, num, self.mtu).unwrap();
        let mut b = [0u8; 512];
        while let Some(n) = s.next_frame(&mut b) {
            self.ev(Event::Frame(&b[..n]));
        }
        num
    }

    pub fn take(&mut self) -> Vec<Out> {
        core::mem::take(&mut self.out)
    }

    /// The messages in the output, without CTRL frames.
    pub fn take_msgs(&mut self) -> Vec<(u8, u8, Vec<u8>)> {
        self.take()
            .into_iter()
            .filter_map(|o| match o {
                Out::Msg { entry, num, bytes } => Some((entry, num, bytes)),
                _ => None,
            })
            .collect()
    }

    pub fn entry_of(&self, name: &ServerName) -> Option<u8> {
        self.info
            .as_ref()?
            .entries
            .iter()
            .position(|e| e.name == *name)
            .map(|i| i as u8)
    }

    /// A complete session with an online gateway. Returns the uplinks.
    pub fn online(&mut self, srvs: &mut [&mut Srv]) -> Vec<Vec<u8>> {
        self.connect();
        self.serve(srvs)
    }

    /// A session with an offline gateway that delivers messages for one entry.
    pub fn deliver(&mut self, entry: u8, msgs: &[Vec<u8>]) -> Vec<Vec<u8>> {
        self.connect();
        for m in msgs {
            self.downlink(entry, m);
        }
        self.serve(&mut [])
    }

    /// Lets the time pass with an online session every 6 hours.
    pub fn live(&mut self, d: Duration, srvs: &mut [&mut Srv]) {
        let end = self.now + d;
        while !self.now.reached(end) {
            self.advance(end.since(self.now).min(hours(6)));
            self.online(srvs);
        }
    }

    /// Continues a session until the device disconnects.
    pub fn serve(&mut self, srvs: &mut [&mut Srv]) -> Vec<Vec<u8>> {
        let mut seen = Vec::new();
        self.ack(0);
        for s in srvs.iter_mut() {
            for m in core::mem::take(&mut s.outbox) {
                if let Some(e) = self.entry_of(&s.name) {
                    self.downlink(e, &m);
                }
            }
        }
        for _ in 0..50 {
            let mut end = false;
            for o in self.take() {
                match o {
                    Out::Msg { entry, num, bytes } => {
                        end = false;
                        self.ack(num);
                        seen.push(bytes.clone());
                        let entries = &self.info.as_ref().unwrap().entries;
                        let name = entries.get(entry as usize).map(|e| e.name.clone());
                        let now = self.srv_now();
                        let srv = srvs
                            .iter_mut()
                            .find(|s| name.as_ref().map_or(s.tool, |n| s.name == *n));
                        if let Some(r) = srv.and_then(|s| s.uplink(now, &bytes)) {
                            self.downlink(entry, &r);
                        }
                    }
                    Out::End => end = true,
                    // The gateway does not offer blob transfer (Section 7.5).
                    Out::Want { id, .. } => self.frame(&Frame::BlobStatus {
                        blob_id: id,
                        state: 3,
                    }),
                    Out::Ack(_) => {}
                }
            }
            if self.link() {
                return seen;
            }
            if end && self.out.is_empty() {
                self.frame(&Frame::End);
            }
            if self.link() {
                return seen;
            }
        }
        panic!("the session did not end")
    }

    /// A session with an offline gateway that sends ACK for every uplink.
    pub fn offline(&mut self) -> Vec<Vec<u8>> {
        self.online(&mut [])
    }

    pub fn send(&mut self, b: BindingId, payload: &[u8]) -> UplinkId {
        let id = self.try_send(b, payload, None).unwrap();
        self.tick();
        id
    }

    pub fn try_send(
        &mut self,
        b: BindingId,
        payload: &[u8],
        life: Option<Duration>,
    ) -> Result<UplinkId, Error> {
        let inner = body(&["r"], None, None, payload);
        self.dev
            .send(self.now, b, CODE_POST, &Body::parse(&inner).unwrap(), life)
    }

    /// Loses the RAM. The uptime starts at 0 again.
    pub fn reboot(&mut self) {
        let mut flash = core::mem::take(self.flash());
        flash.dead = false;
        flash.loss = None;
        self.boot_with(flash);
    }

    pub fn boot_with(&mut self, flash: Flash) {
        self.seed += 1;
        self.dev = Device::new(
            self.config.clone(),
            flash,
            ChaCha20Rng::seed_from_u64(self.seed),
        );
        self.base = Duration::from_millis(self.base.as_millis() + self.now.as_millis());
        self.now = Instant::ZERO;
        self.connected = false;
        self.ble.disconnect = false;
        self.ble.sets.clear();
        self.ble.frames.clear();
        self.out.clear();
        self.ev(Event::Boot);
    }
}

/// Token of a message.
pub fn token(m: &[u8]) -> Vec<u8> {
    Message::parse(m).unwrap().token.to_vec()
}

/// An unprotected message.
pub fn plain(code: u8, token: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = std::vec![token.len() as u8, code];
    m.extend_from_slice(token);
    m.extend_from_slice(body);
    m
}
