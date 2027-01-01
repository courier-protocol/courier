//! Tests of the server with devices that use the device side of `courier-security`.

use super::*;
use crate::store::StoreError;
use crate::EffectFailed;
use crate::Location;
use courier_core::cbor::ServerName;
use courier_core::coap::{
    CODE_BAD_REQUEST, CODE_CHANGED, CODE_CONFLICT, CODE_CONTENT, CODE_POST, CODE_UNAUTHORIZED,
};
use courier_core::io::{Storage, StorageKey};
use courier_core::sync::SyncResponse;
use courier_security::cred::{StaticKey, CRED_MAX};
use courier_security::device::{self, DeviceContexts};
use courier_security::edhoc::{Accept, Handshake, InitiatorSession};
use courier_security::index::UplinkClass;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::cell::RefCell;
use std::rc::Rc;

const T0: Instant = Instant::from_millis(1_000_000_000);
const HOUR: Duration = Duration::from_hours(1);
const GW: &str = "192.0.2.1";
const GW2: &str = "198.51.100.1";

// --- Store with faults ----------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// The transaction has no effect.
    Lost,
    /// The transaction takes effect, but the server gets an error.
    Unclear,
}

/// What the application writes inside a transaction: the uplinks.
type AppLog = Vec<(DeviceId, Vec<u8>)>;

#[derive(Default)]
struct Inner {
    mem: MemoryStore,
    /// Durable writes of the application.
    app: AppLog,
    /// The last commit reported a failure and took effect.
    unclear: bool,
    commits: usize,
    /// Faults from the first to before the second commit number.
    fault: Option<(usize, usize, Fault)>,
    load_fails: bool,
    loads: usize,
    /// Changes by all instances.
    changes: usize,
    /// The commit with this number panics.
    panic_at: Option<usize>,
}

/// A store that two servers can share. The number counts the changes of the store that this
/// instance knows.
#[derive(Default)]
struct TestStore(Rc<RefCell<Inner>>, usize);

impl Clone for TestStore {
    fn clone(&self) -> Self {
        TestStore(self.0.clone(), 0)
    }
}

impl Store for TestStore {
    type Tx = AppLog;
    fn is_current(&mut self) -> Result<bool, StoreError> {
        Ok(self.0.borrow().changes == self.1)
    }
    fn transact<T>(
        &mut self,
        body: &mut crate::store::Body<'_, AppLog, T>,
    ) -> Result<T, StoreError> {
        let mut log = AppLog::new();
        let (ops, result) = body(&mut log)?;
        let written = self.commit(&ops);
        let mut s = self.0.borrow_mut();
        if written.is_ok() || s.unclear {
            s.app.extend(log);
        }
        written.map(|()| result)
    }
    fn load(&mut self) -> Result<Vec<(Key, Value)>, StoreError> {
        let mut s = self.0.borrow_mut();
        self.1 = s.changes;
        s.loads += 1;
        if s.load_fails {
            return Err(StoreError::Failed("test".into()));
        }
        s.mem.load()
    }
    fn commit(&mut self, ops: &[Op]) -> Result<(), StoreError> {
        let mut s = self.0.borrow_mut();
        let n = s.commits;
        s.commits += 1;
        // Another instance wrote before: this one stays behind.
        if s.changes == self.1 {
            self.1 += 1;
        }
        s.changes += 1;
        if s.panic_at == Some(n) {
            drop(s);
            panic!("test panic of the store");
        }
        match s.fault {
            Some((from, to, f)) if (from..to).contains(&n) => {
                s.unclear = f == Fault::Unclear;
                if s.unclear {
                    if let Err(e) = s.mem.commit(ops) {
                        s.unclear = false;
                        return Err(e);
                    }
                }
                Err(StoreError::Failed("test".into()))
            }
            _ => {
                s.unclear = false;
                s.mem.commit(ops)
            }
        }
    }
}

impl TestStore {
    fn count(&self, f: impl Fn(&Key) -> bool) -> usize {
        self.0.borrow().mem.keys().filter(|k| f(k)).count()
    }
    fn fail(&self, count: usize, f: Fault) {
        let mut s = self.0.borrow_mut();
        let n = s.commits;
        s.fault = Some((n, n.saturating_add(count), f));
    }
    fn heal(&self) {
        self.0.borrow_mut().fault = None;
    }
}

// --- Application ----------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, Clone)]
enum Done {
    Response(u8, Vec<u8>),
    Abandoned,
    Deleted,
}

struct App {
    transactional: bool,
    /// Effects of the application that is not transactional.
    effects: AppLog,
    /// The effect cannot be written.
    effect_fails: bool,
    /// The next calls panic.
    panics: usize,
    /// Each answer has the number of the call. Two answers to one request are then different.
    different: bool,
    /// Answer of `admits`.
    room: bool,
    /// Calls with an uplink, also those whose transaction failed.
    calls: usize,
    durable: Vec<UplinkHandle>,
    done: Vec<(RequestHandle, Done)>,
    sightings: Vec<(DeviceId, Sighting)>,
    answer: AppResponse,
    /// Respond later.
    later: bool,
    handles: Vec<UplinkHandle>,
}

impl App {
    fn answer(&mut self, request: &[u8], h: UplinkHandle) -> UplinkReply {
        self.calls += 1;
        self.handles.push(h);
        if self.panics > 0 {
            self.panics -= 1;
            panic!("test panic of the application");
        }
        let mut a = self.answer.clone();
        if self.different {
            a.body = payload(format!("{request:?} {}", self.calls).as_bytes());
        }
        if self.later {
            UplinkReply::Later
        } else {
            UplinkReply::Now(a)
        }
    }
    fn new() -> App {
        App {
            transactional: true,
            effects: vec![],
            effect_fails: false,
            panics: 0,
            different: false,
            room: true,
            calls: 0,
            durable: vec![],
            done: vec![],
            sightings: vec![],
            answer: AppResponse {
                code: CODE_CONTENT,
                body: payload(b"ok"),
            },
            later: false,
            handles: vec![],
        }
    }
}

/// Both kinds in one type, so that a test can choose.
impl Handler<AppLog> for App {
    fn transactional(&self) -> bool {
        self.transactional
    }
    fn admits(&mut self, _: Instant, _: &DeviceId) -> bool {
        self.room
    }
    fn uplink_done(&mut self, _: Instant, h: UplinkHandle) {
        self.durable.push(h);
    }
    fn uplink(
        &mut self,
        _: Instant,
        r: UplinkRequest<'_>,
        h: UplinkHandle,
        tx: Option<&mut AppLog>,
    ) -> Result<UplinkReply, EffectFailed> {
        assert_eq!(tx.is_some(), self.transactional);
        // Without `tx` the effect is in the memory of the application.
        let log = tx.unwrap_or(&mut self.effects);
        log.push((r.device.clone(), r.body.payload().to_vec()));
        if self.effect_fails {
            self.calls += 1;
            return Err(EffectFailed);
        }
        Ok(self.answer(r.body.payload(), h))
    }
    fn downlink_done(&mut self, _: Instant, h: RequestHandle, r: DownlinkResult<'_>) {
        self.done.push((
            h,
            match r {
                DownlinkResult::Response { code, body } => {
                    Done::Response(code, body.payload().to_vec())
                }
                DownlinkResult::Abandoned => Done::Abandoned,
                DownlinkResult::ContextDeleted => Done::Deleted,
            },
        ));
    }
    fn sighting(&mut self, _: Instant, d: &DeviceId, s: &Sighting) {
        self.sightings.push((d.clone(), s.clone()));
    }
}

// --- Messages -------------------------------------------------------------------------------

fn body(f: impl FnOnce(BodyBuilder<'_>) -> Result<usize, coap::CoapError>) -> Vec<u8> {
    let mut b = vec![0; 2048];
    let n = f(BodyBuilder::new(&mut b)).unwrap();
    b.truncate(n);
    b
}
fn payload(p: &[u8]) -> Vec<u8> {
    body(|b| b.payload(p))
}
fn ctl_body(ctl: &CtlUp) -> Vec<u8> {
    let (mut c, mut out) = ([0; 64], [0; 128]);
    let n = ctl.encode(&mut c).unwrap();
    let n = transport::control_body(&c[..n], &mut out).unwrap();
    out[..n].to_vec()
}
/// The same message with another token.
fn retoken(m: &[u8], token: &[u8]) -> Vec<u8> {
    let (code, _, rest) = coap::split(m).unwrap();
    with_token(code, token, rest).unwrap()
}
/// The same message with one changed bit in its last byte.
fn damage(m: &[u8]) -> Vec<u8> {
    let mut m = m.to_vec();
    *m.last_mut().unwrap() ^= 1;
    m
}
fn token(m: &[u8]) -> Vec<u8> {
    coap::split(m).unwrap().1.to_vec()
}
fn rest(m: &[u8]) -> Vec<u8> {
    coap::split(m).unwrap().2.to_vec()
}

// --- Device ---------------------------------------------------------------------------------

#[derive(Default)]
struct Flash(BTreeMap<StorageKey, Vec<u8>>);

impl Storage for Flash {
    type Error = ();
    fn load(&mut self, key: StorageKey, buf: &mut [u8]) -> Result<Option<usize>, ()> {
        Ok(self.0.get(&key).map(|v| {
            buf[..v.len()].copy_from_slice(v);
            v.len()
        }))
    }
    fn store(&mut self, key: StorageKey, value: &[u8]) -> Result<(), ()> {
        self.0.insert(key, value.to_vec());
        Ok(())
    }
    fn remove(&mut self, key: StorageKey) -> Result<(), ()> {
        self.0.remove(&key);
        Ok(())
    }
}

/// An uplink of the test device: slot and bytes.
#[derive(Clone)]
struct Up {
    slot: Slot,
    msg: Vec<u8>,
}

struct Dev {
    id: DeviceId,
    key: StaticKey,
    cred: Vec<u8>,
    ctx: DeviceContexts,
    flash: Flash,
    rng: ChaCha20Rng,
    n: u32,
    ctl: CtlUp,
    /// Payloads of executed downlink requests.
    executed: Vec<Vec<u8>>,
    /// Response to downlink requests.
    answer: (u8, Vec<u8>),
}

impl Dev {
    fn new(seed: u8) -> Dev {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let key = StaticKey::generate(&mut rng);
        let kid = [seed, 1, 2, 3, 4, 5, 6, 7];
        let mut cred = vec![0; CRED_MAX];
        let n = key.ccs("dev", &kid, &mut cred).unwrap();
        cred.truncate(n);
        let mut flash = Flash::default();
        let ctx = DeviceContexts::create(0, &mut flash).unwrap();
        Dev {
            id: DeviceId(kid.to_vec()),
            key,
            cred,
            ctx,
            flash,
            rng,
            n: 1000,
            ctl: CtlUp {
                home_version: 1,
                max_msg: Some(1152),
                ..Default::default()
            },
            executed: vec![],
            answer: (CODE_CHANGED, payload(b"done")),
        }
    }

    fn eid(&self) -> Eid {
        self.eid_at(self.n)
    }
    fn eid_at(&self, n: u32) -> Eid {
        self.ctx.current_keys().unwrap().eid(n)
    }

    fn message_1(&mut self) -> (InitiatorSession, Vec<u8>) {
        let mut m1 = [0; 256];
        let (s, n) = InitiatorSession::start(&mut self.rng, 0, &mut m1).unwrap();
        (s, m1[..n].to_vec())
    }

    fn message_3(
        &mut self,
        s: &InitiatorSession,
        m2: &[u8],
        cred_r: &[u8],
    ) -> (Handshake, Vec<u8>) {
        let mut m3 = [0; 256];
        let (h, n) = s
            .process_message_2(
                &mut self.rng,
                m2,
                self.key.private_bytes(),
                &self.cred,
                false,
                Accept::Pinned(&[cred_r]),
                &mut m3,
            )
            .unwrap();
        (h, m3[..n].to_vec())
    }

    /// The combined request with any inner request.
    fn combine(&self, h: &Handshake, m3: &[u8], code: u8, inner: &[u8]) -> Vec<u8> {
        let (mut p, mut out) = ([0; 512], [0; 1024]);
        let n = h
            .base_context()
            .unwrap()
            .protect_request(code, &Body::parse(inner).unwrap(), &mut p)
            .unwrap();
        let n = transport::combined_request(&[0xc0, 0xde], m3, &p[..n], &mut out).unwrap();
        out[..n].to_vec()
    }

    fn combined(&mut self, h: &Handshake, m3: &[u8]) -> Vec<u8> {
        self.ctx.install_pending(h, &mut self.flash).unwrap();
        self.combine(
            h,
            m3,
            CODE_POST,
            &ctl_body(&CtlUp {
                n: self.n,
                ..self.ctl.clone()
            }),
        )
    }

    /// Verifies the response to the combined request. Returns the `ctl-down`.
    fn activate(&mut self, now: Instant, response: &[u8]) -> CtlDown {
        let (mut w, mut p) = ([0; 2048], [0; 2048]);
        let msg = Message::parse(response).unwrap();
        let r = self
            .ctx
            .complete_handshake(now, &msg, &mut w, &mut p, &mut self.flash)
            .unwrap();
        assert_eq!(r.code, CODE_CHANGED);
        CtlDown::decode(r.body.payload()).unwrap()
    }

    fn up(&mut self, code: u8, inner: &[u8]) -> Up {
        let mut out = [0; 2048];
        let mut t = [0u8; 2];
        self.rng.fill_bytes(&mut t);
        let u = self
            .ctx
            .protect_request(
                UplinkClass::Protocol,
                &t,
                code,
                &Body::parse(inner).unwrap(),
                &mut out,
                &mut self.flash,
            )
            .unwrap();
        Up {
            slot: (u.set, u.index),
            msg: out[..u.len].to_vec(),
        }
    }
    fn data(&mut self, p: &[u8]) -> Up {
        self.up(CODE_POST, &body(|b| b.path(&["d"]).payload(p)))
    }
    fn ctl(&mut self) -> Up {
        let ctl = CtlUp {
            n: self.n,
            ..self.ctl.clone()
        };
        self.up(CODE_POST, &ctl_body(&ctl))
    }

    fn open(&mut self, u: &Up, response: &[u8]) -> Option<(u8, Vec<u8>)> {
        assert_eq!(token(&u.msg), token(response));
        let (mut w, mut p) = ([0; 2048], [0; 2048]);
        let msg = Message::parse(response).unwrap();
        let r = self
            .ctx
            .verify_response(u.slot.0, u.slot.1, &msg, &mut w, &mut p, &mut self.flash)
            .ok()?;
        Some((r.code, r.body.payload().to_vec()))
    }

    /// Handles a downlink request and returns the response message.
    fn receive(&mut self, now: Instant, m: &[u8]) -> Option<Vec<u8>> {
        let (mut w, mut p, mut out) = ([0; 2048], [0; 2048], [0; 2048]);
        let msg = Message::parse(m).unwrap();
        match self
            .ctx
            .receive_request(now, &msg, &mut w, &mut p, &mut out, &mut self.flash)
            .unwrap()
        {
            device::Received::Execute {
                mut ticket,
                request,
            } => {
                self.executed.push(request.body.payload().to_vec());
                let (code, inner) = self.answer.clone();
                let b = Body::parse(&inner).unwrap();
                let r = self
                    .ctx
                    .respond(&mut ticket, code, &b, &mut out, &mut self.flash)
                    .unwrap();
                Some(out[..r.len].to_vec())
            }
            device::Received::Answer { len, .. } => Some(out[..len].to_vec()),
            device::Received::Discard(_) => None,
        }
    }
}

// --- World ----------------------------------------------------------------------------------

type Srv = Server<ChaCha20Rng, TestStore>;

struct World {
    s: Srv,
    store: TestStore,
    app: App,
    now: Instant,
    gw: IpAddr,
}

fn identity(seed: u8) -> Identity {
    let static_key = StaticKey::generate(&mut ChaCha20Rng::from_seed([seed; 32]));
    let mut cred_r = vec![0; CRED_MAX];
    let n = static_key
        .ccs("iot.example.com", &[seed], &mut cred_r)
        .unwrap();
    cred_r.truncate(n);
    Identity { static_key, cred_r }
}

fn config(f: impl FnOnce(&mut Config)) -> Config {
    let mut c = Config::new(ServerName::new("iot.example.com").unwrap());
    c.limits.sync_burst = 1_000_000;
    f(&mut c);
    c
}

/// One uplink of a sync response.
#[derive(Debug, PartialEq, Eq, Clone)]
struct Ans {
    status: UpStatus,
    msg: Option<Vec<u8>>,
}

impl World {
    fn new() -> World {
        World::with(|_| {})
    }
    fn with(f: impl FnOnce(&mut Config)) -> World {
        let store = TestStore::default();
        let s = Server::open(
            config(f),
            identity(0x0a),
            ChaCha20Rng::from_seed([99; 32]),
            store.clone(),
        )
        .unwrap();
        World {
            s,
            store,
            app: App::new(),
            now: T0,
            gw: GW.parse().unwrap(),
        }
    }
    /// Uplinks that the application stored.
    fn app_log(&self) -> AppLog {
        self.store.0.borrow().app.clone()
    }
    fn restart(&mut self) {
        let mut seed = [0u8; 32];
        self.s.rng.fill_bytes(&mut seed);
        let (c, i) = (self.s.config.clone(), self.s.identity.clone());
        self.s = Server::open(c, i, ChaCha20Rng::from_seed(seed), self.store.clone()).unwrap();
    }
    fn at(&mut self, d: Duration) {
        self.now = self.now + d;
    }
    fn from(&mut self, gw: &str) {
        self.gw = gw.parse().unwrap();
    }

    fn sync(&mut self, r: &SyncRequest) -> SyncResponse {
        match self.try_sync(r) {
            SyncReply::Ok(r) => r,
            other => panic!("{other:?}"),
        }
    }
    fn try_sync(&mut self, r: &SyncRequest) -> SyncReply {
        let reply = self
            .s
            .sync(self.now, self.gw, &r.encode().unwrap(), &mut self.app);
        if let SyncReply::Ok(x) = &reply {
            // Every response obeys the format and answers each uplink.
            assert_eq!(&SyncResponse::decode(&x.encode().unwrap()).unwrap(), x);
            assert_eq!(x.results.len(), r.uplinks.len());
            let sum: usize = x.downlinks.iter().map(|d| d.msg.len()).sum();
            assert!(sum <= r.downlink_budget() as usize);
        }
        self.check();
        reply
    }

    fn uplinks(&mut self, eid: Eid, msgs: &[&[u8]]) -> SyncResponse {
        let uplinks = msgs
            .iter()
            .map(|m| Uplink {
                eid,
                age: Some(0),
                msg: m.to_vec(),
            })
            .collect();
        self.sync(&SyncRequest {
            uplinks,
            ..Default::default()
        })
    }
    /// Sends one uplink and takes the response to it.
    fn up(&mut self, eid: Eid, msg: &[u8]) -> Ans {
        let r = self.uplinks(eid, &[msg]);
        let id = msg_id(msg);
        assert_eq!(r.results[0].msg_id, id);
        let mut own = r
            .downlinks
            .into_iter()
            .filter(|d| d.response_to == Some(id));
        let d = own.next();
        assert!(own.next().is_none());
        if let Some(d) = &d {
            assert_eq!(d.tags, [eid.tag()], "only the reported EID");
        }
        Ans {
            status: r.results[0].status,
            msg: d.map(|d| d.msg),
        }
    }
    fn sight(&mut self, eid: Eid, carry: Option<u32>) -> SyncResponse {
        self.sync(&SyncRequest {
            sightings: vec![sighting(eid)],
            carry_time: carry,
            ..Default::default()
        })
    }

    fn m2(&mut self, d: &mut Dev) -> (InitiatorSession, Vec<u8>, Vec<u8>) {
        let (s, m1) = d.message_1();
        let mut out = [0; 256];
        let n = transport::message_1_request(&[0xaa, 0xbb], &m1, &mut out).unwrap();
        let request = out[..n].to_vec();
        let a = self.up(courier_core::ids::eid_hs(&m1), &request);
        let r = a.msg.unwrap();
        let msg = Message::parse(&r).unwrap();
        assert_eq!(msg.token, [0xaa, 0xbb]);
        let m2 = transport::parse_message_2_body(msg.code, &msg.body)
            .unwrap()
            .to_vec();
        (s, m2, request)
    }

    /// A device up to the combined request.
    fn combined(&mut self, d: &mut Dev) -> Vec<u8> {
        let (s, m2, _) = self.m2(d);
        let (h, m3) = d.message_3(&s, &m2, &self.s.identity.cred_r.clone());
        d.combined(&h, &m3)
    }

    /// First handshake and the control request that activates the set.
    fn enrol(&mut self, seed: u8) -> Dev {
        let mut d = Dev::new(seed);
        assert_eq!(self.s.add_device(&d.cred), Ok(d.id.clone()));
        self.handshake(&mut d);
        d
    }
    fn handshake(&mut self, d: &mut Dev) {
        let m = self.combined(d);
        let a = self.up(eid(1), &m);
        d.activate(self.now, &a.msg.unwrap());
        self.control(d);
    }
    fn control(&mut self, d: &mut Dev) {
        let u = d.ctl();
        let a = self.up(d.eid(), &u.msg);
        assert_eq!(d.open(&u, &a.msg.unwrap()).unwrap().0, CODE_CHANGED);
    }
    /// Key update up to the verified response to the combined request.
    fn key_update(&mut self, d: &mut Dev) {
        let m = self.key_update_combined(d);
        let a = self.up(eid(1), &m);
        d.activate(self.now, &a.msg.unwrap());
    }
    fn key_update_combined(&mut self, d: &mut Dev) -> Vec<u8> {
        let (s, m1) = d.message_1();
        let u = d.up(CODE_POST, &m1_body(&m1));
        let a = self.up(d.eid(), &u.msg);
        let (code, m2) = d.open(&u, &a.msg.unwrap()).unwrap();
        assert_eq!(code, CODE_CHANGED);
        let (h, m3) = d.message_3(&s, &m2, &self.s.identity.cred_r.clone());
        d.combined(&h, &m3)
    }

    fn send(&mut self, d: &Dev, p: &[u8]) -> Result<RequestHandle, Error> {
        self.s.send_request(
            self.now,
            &d.id,
            CODE_POST,
            &payload(p),
            SendOptions::default(),
        )
    }

    /// The search indexes and the store agree with the state of the devices.
    fn check(&self) {
        let s = &self.s;
        assert_eq!(s.handles.len(), s.tokens.len());
        assert_eq!(
            s.handles.len(),
            s.devices.values().map(|d| d.requests.len()).sum::<usize>()
        );
        assert_eq!(
            s.kids.values().map(|v| v.len()).sum::<usize>(),
            s.devices.values().map(|d| d.kids.len()).sum::<usize>()
        );
        for (key, d) in &s.devices {
            for (set, i) in &d.processed {
                assert!(d.contexts.processed(*set, *i).is_some());
            }
            assert!(d.kids.values().all(|k| s.kids[k].contains(key)));
        }
        if s.db.stale || self.store.0.borrow().fault.is_some() {
            return;
        }
        let n = |f: fn(&Key) -> bool| self.store.count(f);
        assert_eq!(n(|k| matches!(k, Key::Session(_))), s.sessions.len());
        assert_eq!(n(|k| matches!(k, Key::Retained(_))), s.retained.len());
        assert_eq!(n(|k| matches!(k, Key::Request(_))), s.handles.len());
        assert_eq!(
            n(|k| matches!(k, Key::Uplink { .. })),
            s.devices.values().map(|d| d.processed.len()).sum::<usize>()
        );
        assert_eq!(n(|k| matches!(k, Key::Device(_))), s.devices.len());
    }
}

fn eid(b: u8) -> Eid {
    Eid::full([b; 8])
}
fn sighting(eid: Eid) -> Sighting {
    Sighting {
        eid,
        age: Some(0),
        rssi: None,
        location: None,
    }
}
fn m1_body(m1: &[u8]) -> Vec<u8> {
    let mut b = [0; 256];
    let n = transport::message_1_body(m1, &mut b).unwrap();
    b[..n].to_vec()
}
const DONE: Ans = Ans {
    status: UpStatus::Done,
    msg: None,
};
const KEEP: Ans = Ans {
    status: UpStatus::Keep,
    msg: None,
};
const FOLLOWS: Ans = Ans {
    status: UpStatus::ResponseFollows,
    msg: None,
};

// --- First handshake ------------------------------------------------------------------------

#[test]
fn first_handshake_with_copies() {
    let mut w = World::new();
    let mut d = Dev::new(1);
    w.s.add_device(&d.cred).unwrap();
    let (s, m2, m1_request) = w.m2(&mut d);
    // Copies of message_1 get the stored message_2 with their own token.
    let copy = w.up(eid(9), &retoken(&m1_request, &[7, 7, 7])).msg.unwrap();
    assert_eq!(token(&copy), [7, 7, 7]);
    let m = Message::parse(&copy).unwrap();
    assert_eq!(
        transport::parse_message_2_body(m.code, &m.body).unwrap(),
        m2
    );
    assert_eq!(w.s.sessions.len(), 1);

    let (h, m3) = d.message_3(&s, &m2, &w.s.identity.cred_r.clone());
    let request = d.combined(&h, &m3);
    assert!(!w.s.device_status(&d.id).unwrap().has_context);
    let answer = w.up(eid(1), &request).msg.unwrap();
    assert_eq!(d.activate(w.now, &answer), CtlDown::default());

    // Section 5.4 with C_R in place of the index.
    let copy = w.up(eid(2), &retoken(&request, &[1])).msg.unwrap();
    assert_eq!((token(&copy), rest(&copy)), (vec![1], rest(&answer)));
    assert_eq!(w.up(eid(2), &damage(&request)), DONE);
    // message_1 again: the same message_2, no second session.
    assert!(w.up(eid(2), &m1_request).msg.is_some());
    assert_eq!(w.s.sessions.len(), 1);

    // The server protects downlinks only after an uplink with an index.
    assert_eq!(w.send(&d, b"x"), Err(Error::NoContext));
    w.control(&mut d);
    let status = w.s.device_status(&d.id).unwrap();
    assert!(status.has_context);
    assert_eq!((status.message_limit, status.home_version), (1152, Some(1)));
    w.send(&d, b"x").unwrap();

    // The record of the combined request ends after 96 h, also in the store.
    w.at(HOUR);
    w.restart();
    assert_eq!(w.up(eid(3), &request).msg.unwrap(), answer);
    w.at(Duration::from_hours(95));
    assert_eq!(w.up(eid(3), &request), DONE);
    assert_eq!(w.s.sessions.len(), 0);
}

#[test]
fn unknown_and_revoked_devices_cannot_complete() {
    let mut w = World::new();
    let mut d = Dev::new(1);
    let m = w.combined(&mut d);
    assert_eq!(w.up(eid(1), &m), DONE);
    // The session stays. After the credential is added, the same request verifies.
    w.s.add_device(&d.cred).unwrap();
    assert!(w.up(eid(1), &m).msg.is_some());

    let mut e = Dev::new(2);
    w.s.add_device(&e.cred).unwrap();
    let m = w.combined(&mut e);
    w.s.remove_device(&e.id).unwrap();
    assert_eq!(w.up(eid(1), &m), DONE);
}

/// Section 8.3: a changed copy that arrives first does not end the handshake.
#[test]
fn changed_combined_request_keeps_the_session() {
    let mut w = World::new();
    let mut d = Dev::new(1);
    w.s.add_device(&d.cred).unwrap();
    let m = w.combined(&mut d);
    let from = m.len() - Message::parse(&m).unwrap().body.payload().len();
    for i in [from, from + 1, from + 5, from + 30, m.len() - 1] {
        let mut bad = m.clone();
        bad[i] ^= 0x01;
        assert_eq!(w.up(eid(1), &bad), DONE, "byte {i}");
    }
    let mut cut = m.clone();
    cut.truncate(from + 20);
    assert_eq!(w.up(eid(1), &cut), DONE);
    let a = w.up(eid(1), &m);
    d.activate(w.now, &a.msg.unwrap());
}

#[test]
fn failed_combined_requests_per_prefix_and_hour() {
    let mut w = World::new();
    let mut d = Dev::new(1);
    w.s.add_device(&d.cred).unwrap();
    let m = w.combined(&mut d);
    for _ in 0..16 {
        assert_eq!(w.up(eid(1), &damage(&m)), DONE);
    }
    // The 17th is not looked at, also if it is genuine. The gateway keeps it.
    w.from("192.0.2.200");
    assert_eq!(w.up(eid(1), &m), KEEP);
    w.at(Duration::from_millis(3_599_999));
    assert_eq!(w.up(eid(1), &m), KEEP);
    // Another prefix is not affected.
    w.from(GW2);
    assert_eq!(w.up(eid(1), &damage(&m)), DONE);
    // One hour after the failures the first prefix is free again.
    w.from(GW);
    w.at(Duration::from_millis(1));
    assert!(w.up(eid(1), &m).msg.is_some());
}

#[test]
fn failed_combined_requests_in_total() {
    let mut w = World::with(|c| {
        c.limits.failed_combined_total = 5;
        c.limits.failed_combined_per_prefix_hour = 1000;
    });
    let mut d = Dev::new(1);
    w.s.add_device(&d.cred).unwrap();
    let m = w.combined(&mut d);
    for i in 0..4 {
        assert_eq!(w.up(eid(1), &damage(&m)), DONE);
        // The count survives a restart.
        if i % 2 == 0 {
            w.restart();
        }
        assert!(w.s.sessions.len() <= 1);
    }
    assert_eq!(w.up(eid(1), &damage(&m)), DONE);
    assert_eq!(w.s.sessions.len(), 0);
    assert_eq!(w.up(eid(1), &m), DONE);
    // The limit of Section 8.3 is a MUST. A setting cannot raise it.
    w.s.config.limits.failed_combined_total = u32::MAX;
    assert_eq!(w.s.failure_limit(), 1 << 20);
    w.s.config.limits.failed_combined_total = 0;
    assert_eq!(w.s.failure_limit(), 1);
}

/// The stored number of failures is never below the real one, with few writes.
#[test]
fn failure_reservation_is_durable() {
    let mut w = World::with(|c| {
        c.limits.failed_combined_total = 8 * 1024;
        c.limits.failed_combined_per_prefix_hour = u32::MAX;
    });
    let mut d = Dev::new(1);
    w.s.add_device(&d.cred).unwrap();
    let m = w.combined(&mut d);
    let stored = |w: &World| {
        let s = w.store.0.borrow();
        let v = s
            .mem
            .keys()
            .find(|k| matches!(k, Key::Session(_)))
            .map(|k| s.mem.get(k).unwrap().clone())
            .unwrap();
        match Session::decode(&v).unwrap().state {
            SessionState::Pending { failures, .. } => failures,
            _ => panic!(),
        }
    };
    let before = w.store.0.borrow().commits;
    for real in 1..=20 {
        w.up(eid(1), &damage(&m));
        assert!(stored(&w) >= real);
    }
    assert!(w.store.0.borrow().commits - before <= 3);
    // A failed reservation stops the verification.
    while stored(&w)
        > w.s
            .sessions
            .get(
                &w.s.sessions
                    .find(&Message::parse(&m).unwrap().oscore_option().unwrap()[2..])
                    .unwrap(),
            )
            .map(|e| match e.session.state {
                SessionState::Pending { failures, .. } => failures,
                _ => 0,
            })
            .unwrap()
    {
        w.up(eid(1), &damage(&m));
    }
    w.store.fail(1, Fault::Lost);
    assert_eq!(w.up(eid(1), &m), KEEP);
    w.store.heal();
    assert!(w.up(eid(1), &m).msg.is_some());
}

/// Section 8.3: a combined request that a gateway held back does not replace a newer set.
#[test]
fn order_rule_for_sessions() {
    let mut w = World::new();
    let mut d = Dev::new(1);
    w.s.add_device(&d.cred).unwrap();
    let old = w.combined(&mut d);
    let new = w.combined(&mut d); // same millisecond
    let a = w.up(eid(1), &new);
    d.activate(w.now, &a.msg.unwrap());
    w.control(&mut d);
    let sessions = w.s.sessions.len();
    assert_eq!(w.up(eid(1), &old), DONE);
    // The stale session is deleted, and the active set still works.
    assert_eq!(w.s.sessions.len(), sessions - 1);
    w.control(&mut d);
}

#[test]
fn combined_request_with_another_inner_request() {
    let mut w = World::new();
    let mut d = Dev::new(1);
    w.s.add_device(&d.cred).unwrap();
    let ctl = |n| {
        ctl_body(&CtlUp {
            n,
            ..Default::default()
        })
    };
    let cases = [
        (
            CODE_POST,
            body(|b| b.path(&["d"]).payload(b"x")),
            coap::CODE_NOT_FOUND,
        ),
        (1, ctl(1), coap::CODE_METHOD_NOT_ALLOWED),
        (
            CODE_POST,
            body(|b| {
                b.path(&c::CTL_URI_PATH)
                    .option_uint(12, 60)
                    .payload(&[0xa0])
            }),
            CODE_BAD_REQUEST,
        ),
    ];
    for (code, inner, want) in cases {
        let (s, m2, _) = w.m2(&mut d);
        let (h, m3) = d.message_3(&s, &m2, &w.s.identity.cred_r.clone());
        let m = d.combine(&h, &m3, code, &inner);
        let r = w.up(eid(1), &m).msg.unwrap();
        let r = Message::parse(&r).unwrap();
        let (mut a, mut b) = ([0; 256], [0; 256]);
        let got = h.base_context().unwrap().unprotect_response(
            r.oscore_option().unwrap(),
            r.body.payload(),
            &mut a,
            &mut b,
        );
        assert_eq!(got.unwrap().code, want);
        // The application never sees a request under the base context.
        assert!(w.app_log().is_empty());
    }
}

#[test]
fn pending_sessions_limits_and_expiry() {
    let mut w = World::with(|c| {
        c.limits.sessions_per_prefix = 2;
        c.limits.sessions_total = 3;
    });
    let mut d = Dev::new(1);
    w.s.add_device(&d.cred).unwrap();
    let first = w.combined(&mut d);
    let second = w.combined(&mut d);
    let third = w.combined(&mut d);
    assert_eq!(w.s.sessions.len(), 2);
    assert_eq!(w.up(eid(1), &first), DONE); // evicted
    w.from(GW2);
    w.combined(&mut d);
    w.from("203.0.113.1");
    w.combined(&mut d); // evicts `second` of the largest prefix
    assert_eq!(w.s.sessions.len(), 3);
    assert_eq!(w.up(eid(1), &second), DONE);
    w.at(Duration::from_millis(96 * 3_600_000 - 1000));
    w.restart();
    assert_eq!(w.s.sessions.len(), 3);
    let end = w.s.next_deadline().unwrap();
    assert_eq!(end.since(T0).as_secs(), 96 * 3600);
    w.now = end + Duration::from_secs(1);
    w.s.tick(w.now, &mut w.app);
    assert_eq!(w.s.sessions.len(), 0);
    assert_eq!(w.s.next_deadline(), None);
    assert_eq!(w.up(eid(1), &third), DONE);
}

#[test]
fn handshakes_per_sync() {
    let mut w = World::with(|c| c.limits.handshakes_per_sync = 2);
    let mut d = Dev::new(1);
    let requests: Vec<Vec<u8>> = (0..3)
        .map(|_| {
            let (_, m1) = d.message_1();
            let mut out = [0; 256];
            let n = transport::message_1_request(&[1, 2], &m1, &mut out).unwrap();
            out[..n].to_vec()
        })
        .collect();
    let list: Vec<&[u8]> = requests.iter().map(|r| &r[..]).collect();
    let status = |r: &SyncResponse| r.results.iter().map(|r| r.status as u8).collect::<Vec<_>>();
    assert_eq!(status(&w.uplinks(eid(1), &list)), [0, 0, 1]);
    // Copies cost no handshake, so the third one gets its turn.
    assert_eq!(status(&w.uplinks(eid(1), &list)), [0, 0, 0]);
}

#[test]
fn malformed_message_1() {
    let mut w = World::new();
    let mut d = Dev::new(1);
    let (_, m1) = d.message_1();
    let send = |w: &mut World, m1: &[u8]| {
        let mut out = [0; 512];
        let n = transport::message_1_request(&[1, 2], m1, &mut out).unwrap();
        w.up(eid(1), &out[..n])
    };
    let mut method = m1.clone();
    method[0] = 0;
    let mut suite = m1.clone();
    suite[1] = 0;
    for bad in [&method, &suite, &m1[..36].to_vec(), &vec![0u8; 37]] {
        assert_eq!(send(&mut w, bad), DONE);
    }
    assert_eq!(w.s.sessions.len(), 0);
    assert!(send(&mut w, &m1).msg.is_some());
}

// --- Uplinks --------------------------------------------------------------------------------

#[test]
fn uplink_is_processed_once() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let u = d.data(b"21.5");
    // A copy with a changed token arrives first (Section 5.1).
    let a = w.up(d.eid(), &retoken(&u.msg, &[9, 9])).msg.unwrap();
    let b = w.up(eid(7), &u.msg).msg.unwrap();
    assert_eq!(d.open(&u, &b), Some((CODE_CONTENT, b"ok".to_vec())));
    assert_eq!(rest(&a), rest(&b));
    assert_eq!(w.up(d.eid(), &damage(&u.msg)), DONE);
    // The same message twice in one request gives one response.
    let r = w.uplinks(d.eid(), &[&u.msg, &u.msg]);
    assert_eq!((r.results.len(), r.downlinks.len()), (2, 1));
    w.restart();
    assert_eq!(w.up(d.eid(), &u.msg).msg.unwrap(), b);
    assert_eq!(w.app_log(), [(d.id.clone(), b"21.5".to_vec())]);
}

#[test]
fn stored_response_lives_96_h() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let u = d.data(b"1");
    let a = w.up(d.eid(), &u.msg).msg.unwrap();
    w.at(Duration::from_millis(96 * 3_600_000 - 1));
    assert_eq!(w.up(eid(1), &u.msg).msg.unwrap(), a);
    w.at(Duration::from_millis(1));
    // The index stays processed. The server does not process the copy again. It discards the
    // copy without a response (Section 5.4, step 2), also without the 4.01 for an unknown
    // context, and also after a restart.
    assert_eq!(w.up(eid(1), &u.msg), DONE);
    assert_eq!(w.app_log().len(), 1);
    assert_eq!(w.store.count(|k| matches!(k, Key::Uplink { .. })), 0);
    w.restart();
    assert_eq!(w.up(eid(1), &u.msg), DONE);
    // A request with a `kid` that the server does not know gets the 4.01 (Section 8.5).
    let mut other = Dev::new(9);
    w.s.add_device(&other.cred).unwrap();
    let mut w2 = World::new();
    w2.s.add_device(&other.cred).unwrap();
    w2.handshake(&mut other);
    let foreign = other.data(b"2");
    let hint = w.up(eid(1), &foreign.msg);
    assert_eq!(
        Message::parse(&hint.msg.unwrap()).unwrap().code,
        CODE_UNAUTHORIZED
    );
}

#[test]
fn rejected_uplinks_get_status_0() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let good = d.data(b"x");
    let mut out = [0; 256];
    let n = coap::assemble(
        &mut out,
        CODE_POST,
        &[1],
        &body(|b| b.path(&["d"]).payload(b"plain")),
    )
    .unwrap();
    let unprotected = out[..n].to_vec();
    let edhoc_only = with_token(
        CODE_POST,
        &[1],
        &body(|b| b.option(coap::OPT_EDHOC, &[]).payload(b"x")),
    )
    .unwrap();
    let short_kid = with_token(
        CODE_POST,
        &[1],
        &body(|b| b.option(9, &[9, 0, 1, 2]).payload(&[0; 20])),
    )
    .unwrap();
    let other_piv = with_token(
        CODE_POST,
        &[1],
        &body(|b| b.option(9, &[9, 1, 1, 2, 3, 4, 5, 6, 7]).payload(&[0; 20])),
    )
    .unwrap();
    let response = with_token(
        CODE_CHANGED,
        &[1; 8],
        &body(|b| b.option(9, &[]).payload(&[0; 20])),
    )
    .unwrap();
    let empty = with_token(0, &[1; 8], &[]).unwrap();
    let c_r = with_token(
        CODE_POST,
        &[1],
        &body(|b| {
            b.option(9, &[9, 0, 1, 2, 3, 4])
                .option(21, &[])
                .payload(&[0x41, 1, 2])
        }),
    )
    .unwrap();
    for m in [
        &vec![0xff; 40],
        &unprotected,
        &edhoc_only,
        &short_kid,
        &other_piv,
        &response,
        &empty,
        &c_r,
        &damage(&good.msg),
    ] {
        assert_eq!(w.up(d.eid(), m), DONE, "{m:02x?}");
    }
    assert!(w.app_log().is_empty());
    assert!(w.up(d.eid(), &good.msg).msg.is_some());
}

#[test]
fn unknown_context_gets_a_hint_without_state() {
    let m = with_token(
        CODE_POST,
        &[5, 6],
        &body(|b| b.option(9, &[9, 0, 1, 2, 3, 4, 5, 6, 7]).payload(&[0; 20])),
    )
    .unwrap();
    let mut w = World::new();
    let r = w.uplinks(eid(1), &[&m]);
    assert_eq!(r.results[0].status, UpStatus::Done);
    assert_eq!(r.downlinks[0].msg, [2, CODE_UNAUTHORIZED, 5, 6]);
    assert!(!r.downlinks[0].wake);
    w.s.config.unknown_context_hint = false;
    assert_eq!(w.up(eid(1), &m), DONE);
}

/// Section 8.4: two contexts with the same `kid`. The server tries each of them.
#[test]
fn equal_kids_of_two_devices() {
    let mut w = World::new();
    let mut a = w.enrol(1);
    let b = w.enrol(2);
    let u = a.data(b"a");
    let kid: [u8; 7] = Message::parse(&u.msg).unwrap().oscore_option().unwrap()[2..]
        .try_into()
        .unwrap();
    // Put the other device in front of the search.
    w.s.kids
        .get_mut(&kid)
        .unwrap()
        .insert(0, to_key(&b.id).unwrap());
    let r = w.s.sync(
        w.now,
        w.gw,
        &SyncRequest {
            uplinks: vec![Uplink {
                eid: eid(1),
                age: None,
                msg: u.msg,
            }],
            ..Default::default()
        }
        .encode()
        .unwrap(),
        &mut w.app,
    );
    assert!(matches!(r, SyncReply::Ok(r) if r.downlinks.len() == 1));
    assert_eq!(w.app_log()[0].0, a.id);
}

#[test]
fn unusable_application_response_becomes_5_00() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let bad = [
        AppResponse {
            code: CODE_POST,
            body: vec![],
        },
        AppResponse {
            code: CODE_CONTENT,
            body: vec![0xff],
        },
        AppResponse {
            code: CODE_CONTENT,
            body: body(|b| b.option(9, &[1]).payload(b"x")),
        },
        AppResponse {
            code: CODE_CONTENT,
            body: payload(&[0; 1152]),
        },
        AppResponse {
            code: CODE_CONTENT,
            body: payload(&vec![0; 1900]),
        },
    ];
    for a in bad {
        w.app.answer = a;
        let u = d.data(b"x");
        let r = w.up(d.eid(), &u.msg).msg.unwrap();
        assert_eq!(d.open(&u, &r), Some((coap::CODE_INTERNAL_ERROR, vec![])));
    }
    // The largest response that fits: 1152 bytes with a 2-byte token.
    w.app.answer = AppResponse {
        code: CODE_CONTENT,
        body: payload(&[0; 1152 - 4 - 1 - 1 - 1 - 1 - 8]),
    };
    let u = d.data(b"x");
    let r = w.up(d.eid(), &u.msg).msg.unwrap();
    assert_eq!(r.len(), 1152);
    assert_eq!(d.open(&u, &r).unwrap().0, CODE_CONTENT);
}

#[test]
fn limit_of_stored_responses() {
    let mut w = World::with(|c| c.limits.responses_per_device = 3);
    let mut d = w.enrol(1); // one control request
    let (a, b, c) = (d.data(b"a"), d.data(b"b"), d.data(b"c"));
    assert!(w.up(d.eid(), &a.msg).msg.is_some());
    assert!(w.up(d.eid(), &b.msg).msg.is_some());
    assert_eq!(w.up(d.eid(), &c.msg), KEEP);
    assert!(
        w.up(d.eid(), &a.msg).msg.is_some(),
        "copies still get their response"
    );
    assert_eq!(w.app_log().len(), 2);
    w.at(Duration::from_hours(96));
    assert!(w.up(d.eid(), &c.msg).msg.is_some());
}

#[test]
fn response_later() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    w.app.later = true;
    let u = d.data(b"slow");
    assert_eq!(w.up(d.eid(), &u.msg), FOLLOWS);
    assert_eq!(w.up(eid(1), &retoken(&u.msg, &[1])), FOLLOWS);
    assert_eq!(w.app_log().len(), 1);
    assert!(w.sight(d.eid(), None).downlinks.is_empty());
    let h = w.app.handles[0];
    let answer = AppResponse {
        code: CODE_CONTENT,
        body: payload(b"late"),
    };
    w.s.respond(w.now, h, answer.clone()).unwrap();
    assert_eq!(
        w.s.respond(w.now, h, answer.clone()),
        Err(Error::UnknownRequest)
    );
    // The late response survives a restart. It goes into one sync response for the device.
    w.restart();
    assert!(w.sight(eid(1), None).downlinks.is_empty());
    d.n += 1;
    let r = w.sight(d.eid(), None).downlinks;
    assert_eq!(
        (r.len(), r[0].response_to, &r[0].tags),
        (1, Some(msg_id(&u.msg)), &vec![d.eid().tag()])
    );
    assert_eq!(
        d.open(&u, &r[0].msg),
        Some((CODE_CONTENT, b"late".to_vec()))
    );
    assert!(w.sight(d.eid(), None).downlinks.is_empty());
    w.restart();
    assert!(w.sight(d.eid(), None).downlinks.is_empty());
    // Copies get it any time.
    assert_eq!(w.up(eid(1), &u.msg).msg.unwrap(), r[0].msg);

    // After a restart the server cannot respond any more. No response follows.
    let u = d.data(b"lost");
    assert_eq!(w.up(d.eid(), &u.msg), FOLLOWS);
    w.restart();
    assert_eq!(w.up(d.eid(), &u.msg), DONE);
    assert_eq!(
        w.s.respond(w.now, w.app.handles[1], answer),
        Err(Error::UnknownRequest)
    );
}

#[test]
fn copy_and_sighting_give_a_late_response_once() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    w.app.later = true;
    let u = d.data(b"slow");
    w.up(d.eid(), &u.msg);
    w.s.respond(
        w.now,
        w.app.handles[0],
        AppResponse {
            code: CODE_CONTENT,
            body: vec![],
        },
    )
    .unwrap();
    let r = w.uplinks(d.eid(), &[&u.msg]);
    assert_eq!(r.downlinks.len(), 1);
    assert!(w.sight(d.eid(), None).downlinks.is_empty());
}

#[test]
fn control_resource_rejections() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let ctl = [0xa2, 1, 5, 2, 1];
    let path = c::CTL_URI_PATH;
    let cases = [
        (
            1,
            body(|b| b.path(&path).option_uint(12, 60).payload(&ctl)),
            coap::CODE_METHOD_NOT_ALLOWED,
        ),
        (
            CODE_POST,
            body(|b| b.path(&path).payload(&ctl)),
            coap::CODE_UNSUPPORTED_FORMAT,
        ),
        (
            CODE_POST,
            body(|b| b.path(&path).option_uint(12, 0).payload(&ctl)),
            coap::CODE_UNSUPPORTED_FORMAT,
        ),
        (
            CODE_POST,
            body(|b| b.path(&path).option_uint(12, 60).payload(&ctl[..4])),
            CODE_BAD_REQUEST,
        ),
        (
            CODE_POST,
            body(|b| b.path(&path).option_uint(12, 60).finish()),
            CODE_BAD_REQUEST,
        ),
        (
            CODE_POST,
            body(|b| {
                b.path(&path)
                    .option_uint(12, 60)
                    .option(17, &[0])
                    .payload(&ctl)
            }),
            coap::CODE_BAD_OPTION,
        ),
        (
            CODE_POST,
            body(|b| b.path(&c::EDHOC_URI_PATH).payload(&[0xf5, 1, 2])),
            CODE_BAD_REQUEST,
        ),
        (
            1,
            body(|b| b.path(&c::EDHOC_URI_PATH).finish()),
            coap::CODE_METHOD_NOT_ALLOWED,
        ),
        (CODE_CHANGED, payload(b"x"), CODE_BAD_REQUEST),
    ];
    let sessions = w.s.sessions.len();
    for (code, inner, want) in cases {
        let u = d.up(code, &inner);
        let r = w.up(d.eid(), &u.msg).msg.unwrap();
        assert_eq!(d.open(&u, &r).unwrap().0, want, "{inner:02x?}");
    }
    assert!(w.app_log().is_empty());
    assert_eq!(w.s.sessions.len(), sessions);
    // Paths next to the control resource belong to the application.
    let u = d.up(
        CODE_POST,
        &body(|b| b.path(&[".well-known", "courier", "fw"]).payload(b"s")),
    );
    w.up(d.eid(), &u.msg);
    assert_eq!(w.app_log().len(), 1);
}

// --- EID window -----------------------------------------------------------------------------

#[test]
fn sightings_resolve_inside_the_window() {
    let mut w = World::new();
    let d = w.enrol(1); // n = 1000
    let known = |w: &mut World, n: u32| {
        let before = w.app.sightings.len();
        w.sight(d.eid_at(n), None);
        w.app.sightings.len() > before
    };
    assert!(!known(&mut w, 903));
    assert!(known(&mut w, 904));
    assert!(!known(&mut w, 1033));
    // A false age and an old EID do not move the window.
    let old = Sighting {
        age: Some(u32::MAX),
        rssi: Some(-40),
        ..sighting(d.eid_at(910))
    };
    w.sync(&SyncRequest {
        sightings: vec![old.clone()],
        ..Default::default()
    });
    assert_eq!(w.app.sightings.last(), Some(&(d.id.clone(), old)));
    assert!(!known(&mut w, 903) && !known(&mut w, 1033));
    // A resolved EID raises it, also after a restart.
    assert!(known(&mut w, 1032));
    w.restart();
    assert!(known(&mut w, 1064));
    assert!(!known(&mut w, 1064 - 97));
    // Time raises the upper edge: ceil(1.02 x 24 h / 900 s) = 98.
    w.at(Duration::from_hours(24));
    assert!(!known(&mut w, 1064 + 98 + 33));
    assert!(known(&mut w, 1064 + 98 + 32));
    // The 6-byte form resolves too.
    let short = d.eid_at(1190).truncated();
    w.sight(short, None);
    assert_eq!(w.app.sightings.last().unwrap().1.eid, short);
}

#[test]
fn search_after_a_verified_uplink() {
    let mut w = World::new();
    let mut d = w.enrol(1); // n = 1000
    w.send(&d, b"x").unwrap();
    d.n = 1000 + 4096;
    assert!(w.sight(d.eid(), None).downlinks.is_empty());
    let u = d.data(b"1");
    // A changed uplink causes no search.
    w.up(d.eid(), &damage(&u.msg));
    assert!(w.sight(d.eid(), None).downlinks.is_empty());
    let r = w.uplinks(d.eid(), &[&u.msg]);
    assert_eq!(r.downlinks.len(), 2, "the response and the pending request");
    assert_eq!(w.sight(d.eid(), None).downlinks.len(), 1);
    // One value further is outside of the search. A copy does not search either.
    d.n += 4097;
    let u = d.data(b"2");
    assert_eq!(w.uplinks(d.eid(), &[&u.msg]).downlinks.len(), 1);
    d.n -= 1;
    assert_eq!(w.uplinks(d.eid(), &[&u.msg]).downlinks.len(), 1);
    // The n of a control request always helps.
    d.n += 100_000;
    let u = d.ctl();
    assert_eq!(w.uplinks(d.eid(), &[&u.msg]).downlinks.len(), 2);
}

#[test]
fn ambiguous_short_eid_is_no_evidence() {
    let mut w = World::new();
    let a = w.enrol(1);
    let b = w.enrol(2);
    w.send(&a, b"a").unwrap();
    w.send(&b, b"b").unwrap();
    // Give device b an entry with the EID of device a.
    let shared = a.eid_at(1005);
    let m = Match {
        device: to_key(&b.id).unwrap(),
        set: SetId(0),
        n: 1010,
    };
    let mut covers = Vec::new();
    let keys = a.ctx.current_keys().unwrap().clone();
    w.s.eids.update(
        m.device,
        &mut covers,
        [(SetId(77), &keys)].into_iter(),
        Some((1005, 1005)),
    );
    let evidence = |w: &World| {
        w.s.devices
            .values()
            .map(|d| d.profile.evidence.unwrap())
            .collect::<Vec<_>>()
    };
    let before = evidence(&w);
    w.app.sightings.clear();
    let r = w.sight(shared, Some(86_400));
    assert_eq!(r.downlinks.len(), 2);
    assert!(r.downlinks.iter().all(|d| d.tags == [shared.tag()]));
    assert_eq!(evidence(&w), before);
    assert!(w.app.sightings.is_empty());
}

// --- Downlinks ------------------------------------------------------------------------------

#[test]
fn downlink_until_the_verified_response() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let h = w.send(&d, b"on").unwrap();
    assert_eq!(w.s.device_status(&d.id).unwrap().open_requests, 1);
    assert!(w.sight(eid(1), None).downlinks.is_empty());
    let first = w.sight(d.eid(), None).downlinks.remove(0);
    assert_eq!(
        (
            first.tags.as_slice(),
            first.ttl,
            first.wake,
            first.response_to
        ),
        (&[d.eid().tag()][..], 86_400, true, None)
    );
    assert_eq!(token(&first.msg).len(), 8);
    // Another gateway, another EID, a restart: the same bytes.
    w.from(GW2);
    d.n += 1;
    w.restart();
    let again = w.sight(d.eid(), None).downlinks.remove(0);
    assert_eq!(again.msg, first.msg);

    let r = d.receive(w.now, &first.msg).unwrap();
    // Forged responses do not complete it: changed bytes, a wrong token, no protection.
    let plain = with_token(CODE_CHANGED, &token(&r), &payload(b"done")).unwrap();
    for bad in [damage(&r), retoken(&r, &[0; 8]), retoken(&r, &[1]), plain] {
        assert_eq!(w.up(d.eid(), &bad), DONE);
        assert_eq!(w.sight(d.eid(), None).downlinks.len(), 1);
    }
    assert!(w.app.done.is_empty());
    let reply = w.uplinks(d.eid(), &[&r]);
    assert!(reply.downlinks.is_empty());
    assert_eq!(
        w.app.done,
        [(h, Done::Response(CODE_CHANGED, b"done".to_vec()))]
    );
    // A copy of the response has no effect.
    assert_eq!(w.up(d.eid(), &r), DONE);
    assert_eq!(w.app.done.len(), 1);
    w.restart();
    assert!(w.sight(d.eid(), None).downlinks.is_empty());
    assert_eq!(w.s.device_status(&d.id).unwrap().open_requests, 0);
}

#[test]
fn one_downlink_carries_all_reported_eids_of_a_device() {
    let mut w = World::new();
    let d = w.enrol(1);
    w.send(&d, b"x").unwrap();
    w.app.sightings.clear();
    let r = w.sync(&SyncRequest {
        sightings: vec![
            sighting(d.eid()),
            sighting(d.eid_at(1001)),
            sighting(d.eid()),
        ],
        ..Default::default()
    });
    assert_eq!(r.downlinks.len(), 1);
    assert_eq!(r.downlinks[0].tags, [d.eid().tag(), d.eid_at(1001).tag()]);
    assert_eq!(w.app.sightings.len(), 2);
}

#[test]
fn send_request_refusals() {
    let mut w = World::new();
    let mut d = Dev::new(1);
    let o = SendOptions::default();
    assert_eq!(w.send(&d, b"x"), Err(Error::UnknownDevice));
    assert_eq!(
        w.s.send_request(T0, &DeviceId(vec![1]), CODE_POST, &[], o),
        Err(Error::UnknownDevice)
    );
    w.s.add_device(&d.cred).unwrap();
    assert_eq!(w.send(&d, b"x"), Err(Error::NoContext));
    d.ctl.max_msg = None;
    w.handshake(&mut d);
    assert_eq!(
        w.s.send_request(w.now, &d.id, CODE_CHANGED, &[], o),
        Err(Error::Format)
    );
    assert_eq!(
        w.s.send_request(w.now, &d.id, CODE_POST, &[0xff], o),
        Err(Error::Format)
    );
    let outer = body(|b| b.option(9, &[]).finish());
    assert_eq!(
        w.s.send_request(w.now, &d.id, CODE_POST, &outer, o),
        Err(Error::Format)
    );
    // Without a limit in `ctl-up` the device takes 512 bytes. The check is exact.
    let max = 512 - (2 + 8 + 10 + 1 + 1 + 1 + 8);
    assert_eq!(w.send(&d, &vec![0; max + 1]), Err(Error::TooLarge));
    w.send(&d, &vec![0; max]).unwrap();
    assert_eq!(w.sight(d.eid(), None).downlinks[0].msg.len(), 512);
    // The refused requests used no index and no slot.
    for _ in 0..3 {
        w.send(&d, b"x").unwrap();
    }
    assert_eq!(w.send(&d, b"x"), Err(Error::TooManyOpen));
    assert_eq!(w.s.device_status(&d.id).unwrap().open_requests, 4);
}

#[test]
fn abandoned_requests() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let handles: Vec<_> = (0..4u8).map(|i| w.send(&d, &[i]).unwrap()).collect();
    let msgs: Vec<_> = w
        .sight(d.eid(), None)
        .downlinks
        .into_iter()
        .map(|d| d.msg)
        .collect();
    assert_eq!(msgs.len(), 4);
    w.s.abandon(w.now, handles[0]).unwrap();
    assert_eq!(w.s.abandon(w.now, handles[0]), Err(Error::UnknownRequest));
    assert_eq!(
        w.s.abandon(w.now, RequestHandle(1)),
        Err(Error::UnknownRequest)
    );
    w.restart();
    assert_eq!(w.sight(d.eid(), None).downlinks.len(), 3);
    w.send(&d, &[4]).unwrap();
    // A gateway still delivers the abandoned one. The response is verified and reported.
    let r = d.receive(w.now, &msgs[0]).unwrap();
    w.up(d.eid(), &r);
    assert_eq!(
        w.app.done,
        [(handles[0], Done::Response(CODE_CHANGED, b"done".to_vec()))]
    );
    // The device executes in index order. It answers the lower index with 4.09.
    let r = d.receive(w.now, &msgs[2]).unwrap();
    w.up(d.eid(), &r);
    let r = d.receive(w.now, &msgs[1]).unwrap();
    w.up(d.eid(), &r);
    assert_eq!(
        w.app.done[2],
        (handles[1], Done::Response(CODE_CONFLICT, vec![]))
    );
    assert_eq!(d.executed, [vec![0], vec![2]]);
}

/// Section 8.4: indexes up to A + 31, and A + 32 only for a key update request.
#[test]
fn downlink_index_window() {
    let mut w = World::with(|c| c.limits.abandoned_per_device = 5);
    let mut d = w.enrol(1);
    let mut last = None;
    for i in 0..31 {
        let h = w.send(&d, &[i]).unwrap_or_else(|e| panic!("{i}: {e}"));
        if i == 30 {
            last = Some(w.sight(d.eid(), None).downlinks[0].msg.clone());
        }
        w.s.abandon(w.now, h).unwrap();
    }
    // A = -1. The indexes 0 to 30 are for all requests, 31 = A + 32 only for `rekey`.
    assert_eq!(w.send(&d, b"x"), Err(Error::IndexWindow));
    assert_eq!(w.s.handles.len(), 5);
    let r = d.receive(w.now, &last.unwrap()).unwrap();
    w.up(d.eid(), &r);
    w.send(&d, b"x").unwrap();
}

#[test]
fn echo_repeats_the_request() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let inner = body(|b| {
        b.path(&["lock"])
            .option(coap::OPT_ECHO, b"old")
            .option(258, &[2])
            .payload(b"open")
    });
    let h =
        w.s.send_request(w.now, &d.id, CODE_POST, &inner, SendOptions::default())
            .unwrap();
    let m = w.sight(d.eid(), None).downlinks[0].msg.clone();
    d.answer = (
        CODE_UNAUTHORIZED,
        body(|b| b.option(coap::OPT_ECHO, b"fresh").finish()),
    );
    let r = d.receive(w.now, &m).unwrap();
    // The repetition leaves in the same sync response.
    let again = w.uplinks(d.eid(), &[&r]).downlinks;
    assert_eq!(again.len(), 1);
    assert_ne!(token(&again[0].msg), token(&m));
    assert!(w.app.done.is_empty());
    // The new request carries the new Echo value and the other options.
    let want = body(|b| {
        b.path(&["lock"])
            .option(coap::OPT_ECHO, b"fresh")
            .option(258, &[2])
            .payload(b"open")
    });
    assert_eq!(
        w.s.devices
            .values()
            .next()
            .unwrap()
            .requests
            .values()
            .next()
            .unwrap()
            .inner,
        want
    );
    d.answer = (CODE_CHANGED, vec![]);
    let r = d.receive(w.now, &again[0].msg).unwrap();
    w.up(d.eid(), &r);
    assert_eq!(w.app.done, [(h, Done::Response(CODE_CHANGED, vec![]))]);

    // A device that always asks again gets 3 repetitions. A 4.01 without Echo ends at once.
    let h = w.send(&d, b"x").unwrap();
    d.answer = (
        CODE_UNAUTHORIZED,
        body(|b| b.option(coap::OPT_ECHO, b"e").finish()),
    );
    let before = d.executed.len();
    while let Some(m) = w.sight(d.eid(), None).downlinks.pop() {
        let r = d.receive(w.now, &m.msg).unwrap();
        w.up(d.eid(), &r);
    }
    assert_eq!(d.executed.len() - before, 1 + 3);
    assert_eq!(
        w.app.done[1],
        (h, Done::Response(CODE_UNAUTHORIZED, vec![]))
    );
    for bad in [
        vec![],
        body(|b| b.option(coap::OPT_ECHO, &[]).finish()),
        body(|b| b.option(coap::OPT_ECHO, &[1; 41]).finish()),
    ] {
        let n = w.app.done.len();
        w.send(&d, b"x").unwrap();
        d.answer = (CODE_UNAUTHORIZED, bad);
        let m = w.sight(d.eid(), None).downlinks.pop().unwrap();
        let r = d.receive(w.now, &m.msg).unwrap();
        w.up(d.eid(), &r);
        assert_eq!(w.app.done.len(), n + 1);
    }
}

#[test]
fn offline_tags_cover_the_carry_time() {
    let mut w = World::new();
    let d = w.enrol(1);
    w.send(&d, b"x").unwrap();
    let tags = |w: &mut World, age, carry, n| {
        let s = Sighting {
            age,
            ..sighting(d.eid_at(n))
        };
        let r = w.sync(&SyncRequest {
            sightings: vec![s],
            carry_time: Some(carry),
            ..Default::default()
        });
        r.downlinks[0].tags.clone()
    };
    let expect = |from: u32, to: u32| (from..=to).map(|n| d.eid_at(n).tag()).collect::<Vec<_>>();
    assert_eq!(tags(&mut w, Some(0), 0, 1000), expect(1000, 1000));
    // n' + ceil((age + carry) / 900) + 2.
    assert_eq!(tags(&mut w, Some(1), 900, 1000), expect(1000, 1004));
    assert_eq!(tags(&mut w, None, 900, 1000), expect(1000, 1003));
    w.from(GW2);
    // 98 tags at most, for the longest carry time and for a false age.
    assert_eq!(
        tags(&mut w, Some(u32::MAX), 86_400, 1000),
        expect(1000, 1097)
    );
    // The setting per device reduces the cover or disables the path.
    w.s.set_offline_cover(&d.id, Some(1800)).unwrap();
    assert_eq!(tags(&mut w, Some(0), 86_400, 1000), expect(1000, 1004));
    w.from("203.0.113.5");
    w.s.set_offline_cover(&d.id, Some(0)).unwrap();
    assert_eq!(tags(&mut w, Some(0), 86_400, 1000), expect(1000, 1000));
    w.s.set_offline_cover(&d.id, None).unwrap();
    w.s.config.offline_delivery_default = false;
    assert_eq!(tags(&mut w, Some(0), 86_400, 1000), expect(1000, 1000));
    // An EID 97 values below the newest evidence gives nothing.
    w.s.config.offline_delivery_default = true;
    let r = w.sight(d.eid_at(903), Some(86_400));
    assert!(r.downlinks.is_empty());
    // Profile L: tags of the 6-byte form.
    let r = w.sight(d.eid_at(1000).truncated(), Some(900));
    assert_eq!(
        r.downlinks[0].tags,
        (1000..=1003)
            .map(|n| d.eid_at(n).truncated().tag())
            .collect::<Vec<_>>()
    );
}

#[test]
fn offline_copies_are_limited() {
    let mut w = World::new();
    let d = w.enrol(1);
    w.send(&d, b"x").unwrap();
    let copy = |w: &mut World, gw: &str| {
        w.from(gw);
        let r = w.sight(d.eid(), Some(3600));
        assert_eq!(r.downlinks.len(), 1, "the online path always works");
        r.downlinks[0].tags.len() > 1
    };
    assert!(copy(&mut w, "192.0.2.1") && copy(&mut w, "192.0.2.2"));
    assert!(!copy(&mut w, "192.0.2.3"));
    w.restart();
    assert!(!copy(&mut w, "192.0.2.4"));
    for (i, gw) in ["198.51.100.1", "203.0.113.1", "2001:db8:1::1"]
        .iter()
        .enumerate()
    {
        w.at(Duration::from_secs(i as u64));
        assert!(copy(&mut w, gw) && copy(&mut w, gw), "{gw}");
        assert!(!copy(&mut w, gw));
    }
    assert!(!copy(&mut w, "2001:db8:2::1"), "8 copies in 6 h");
    // A second message has its own limit.
    w.send(&d, b"y").unwrap();
    let r = w.sight(d.eid(), Some(3600));
    assert_eq!(
        r.downlinks
            .iter()
            .map(|d| d.tags.len() > 1)
            .collect::<Vec<_>>(),
        [false, true]
    );
    // The first two copies of the first message are 6 h old.
    w.from("192.0.2.1");
    w.now = T0 + Duration::from_millis(6 * 3_600_000 - 1);
    assert_eq!(w.sight(d.eid(), Some(3600)).downlinks[0].tags.len(), 1);
    w.at(Duration::from_millis(1));
    assert!(w.sight(d.eid(), Some(3600)).downlinks[0].tags.len() > 1);
}

// --- Budget and size ------------------------------------------------------------------------

#[test]
fn downlink_budget() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    w.app.answer = AppResponse {
        code: CODE_CONTENT,
        body: payload(&[0; 1000]),
    };
    let ups: Vec<_> = (0..5u8).map(|i| d.data(&[i])).collect();
    let uplinks: Vec<_> = ups
        .iter()
        .map(|u| Uplink {
            eid: d.eid(),
            age: None,
            msg: u.msg.clone(),
        })
        .collect();
    let r = w.sync(&SyncRequest {
        uplinks: uplinks.clone(),
        downlink_budget: Some(3000),
        ..Default::default()
    });
    // The server does not look at an uplink while a response of 1152 bytes does not fit.
    assert_eq!(
        r.results.iter().map(|r| r.status as u8).collect::<Vec<_>>(),
        [0, 0, 1, 1, 1]
    );
    assert_eq!((r.downlinks.len(), w.app_log().len()), (2, 2));
    let r = w.sync(&SyncRequest {
        uplinks: uplinks[2..].to_vec(),
        ..Default::default()
    });
    assert_eq!((r.downlinks.len(), w.app_log().len()), (3, 5));
    // A budget that is smaller than the response: accepted, and stored for a copy.
    let r = w.sync(&SyncRequest {
        uplinks: uplinks[..1].to_vec(),
        downlink_budget: Some(100),
        ..Default::default()
    });
    assert_eq!(
        (r.results[0].status, r.downlinks.len()),
        (UpStatus::ResponseFollows, 0)
    );

    // Requests that do not fit stay pending.
    for i in 0..4 {
        w.send(&d, &[i; 500]).unwrap();
    }
    let r = w.sync(&SyncRequest {
        sightings: vec![sighting(d.eid())],
        downlink_budget: Some(1100),
        ..Default::default()
    });
    assert_eq!(r.downlinks.len(), 2);
    w.s.config.limits.downlink_bytes = 600;
    assert_eq!(w.sight(d.eid(), None).downlinks.len(), 1);
    w.s.config.limits.downlink_bytes = 60_000;
    w.s.config.limits.response_bytes = 32 + 9 * 98 + 531;
    assert_eq!(w.sight(d.eid(), Some(86_400)).downlinks.len(), 1);
}

#[test]
fn sync_rejections() {
    let mut w = World::with(|c| {
        c.limits.sync_burst = 3;
        c.limits.syncs_per_minute = 6;
    });
    let mut sync =
        |now: Instant, ip: &str, b: &[u8]| w.s.sync(now, ip.parse().unwrap(), b, &mut w.app);
    let good = SyncRequest::default().encode().unwrap();
    assert_eq!(sync(T0, GW, &[0xa1, 0x00, 0x02]), SyncReply::Rejected);
    assert_eq!(sync(T0, GW, b"garbage"), SyncReply::Rejected);
    match sync(T0, GW, &good) {
        SyncReply::Ok(r) => assert_eq!(
            r,
            SyncResponse {
                sighting_interval: Some(900),
                ..Default::default()
            }
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        sync(T0, GW, &good),
        SyncReply::Overloaded { retry_after_s: 10 }
    );
    assert!(matches!(sync(T0, GW2, &good), SyncReply::Ok(_)));
    assert!(matches!(
        sync(T0 + Duration::from_secs(10), GW, &good),
        SyncReply::Ok(_)
    ));
    // A body of 65536 bytes is accepted: one unknown key with a byte string.
    let mut big = vec![0xa2, 0x00, 0x01, 0x18, 99, 0x59, 0xff, 0xf8];
    big.resize(65_536, 0);
    assert!(matches!(sync(T0, GW2, &big), SyncReply::Ok(_)));
    big.push(0);
    assert_eq!(sync(T0, GW2, &big), SyncReply::TooLarge);
}

// --- Key update, PREV, release --------------------------------------------------------------

#[test]
fn key_update_steps() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let before = d.data(b"before");
    let first = w.send(&d, b"1").unwrap();
    let (old_eid, old_n) = (d.eid(), d.n);
    w.at(HOUR);
    let role = |w: &World, r| {
        w.s.devices
            .values()
            .next()
            .unwrap()
            .contexts
            .set(r)
            .map(|(id, _)| id.0)
    };
    w.key_update(&mut d);
    assert_eq!(
        (role(&w, Role::Next), role(&w, Role::Cur)),
        (Some(1), Some(0))
    );
    // The server still protects with the old set, and resolves the EIDs of both.
    w.send(&d, b"2").unwrap();
    assert_eq!(w.sight(old_eid, None).downlinks.len(), 2);
    let new_eid = d.eid_at(old_n);
    let msgs = w.sight(new_eid, None).downlinks;
    assert_eq!(msgs.len(), 2);
    w.control(&mut d);
    assert_eq!(
        (
            role(&w, Role::Next),
            role(&w, Role::Cur),
            role(&w, Role::Prev)
        ),
        (None, Some(1), Some(0))
    );
    // Messages under PREV still work in both directions.
    let a = w.up(d.eid(), &before.msg).msg.unwrap();
    assert!(d.open(&before, &a).is_some());
    let r = d.receive(w.now, &msgs[0].msg).unwrap();
    w.up(d.eid(), &r);
    assert_eq!(w.app.done.len(), 1);
    assert_eq!(w.app.done[0].0, first);

    // PREV ends 96 h later. Its open request is reported. The response to `before` was stored
    // in the same hour, so it ends at the same time.
    w.at(Duration::from_millis(96 * 3_600_000 - 1));
    assert_eq!(w.sight(old_eid, None).downlinks.len(), 1);
    assert_eq!(role(&w, Role::Prev), Some(0));
    w.at(Duration::from_millis(1));
    assert_eq!(w.s.next_deadline(), Some(w.now));
    w.s.tick(w.now, &mut w.app);
    assert_eq!(role(&w, Role::Prev), None);
    assert_eq!(w.app.done[1].1, Done::Deleted);
    assert!(w.s.retained.is_empty());
    assert!(w.s.eids.resolve(&old_eid).is_empty() && !w.s.eids.resolve(&new_eid).is_empty());
    w.restart();
    w.check();
}

/// Section 5.4: 96 h also for a request that PREV processed shortly before its end, and for a
/// PREV that a second key update deletes.
#[test]
fn responses_outlive_their_context_set() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let (late, never) = (d.data(b"late"), d.data(b"never"));
    w.key_update(&mut d);
    w.control(&mut d);
    w.at(Duration::from_hours(95));
    let a = w.up(eid(1), &late.msg).msg.unwrap();
    w.at(Duration::from_hours(2));
    assert_eq!(
        w.up(eid(1), &retoken(&late.msg, &[3])).msg.unwrap(),
        retoken(&a, &[3])
    );
    w.restart();
    assert_eq!(w.up(eid(1), &late.msg).msg.unwrap(), a);
    assert_eq!(w.s.retained.len(), 1);
    // A request that was never processed is not accepted under the deleted set.
    assert_eq!(
        Message::parse(&w.up(eid(1), &never.msg).msg.unwrap())
            .unwrap()
            .code,
        CODE_UNAUTHORIZED
    );
    w.at(Duration::from_hours(94));
    assert_eq!(
        Message::parse(&w.up(eid(1), &late.msg).msg.unwrap())
            .unwrap()
            .code,
        CODE_UNAUTHORIZED
    );
    assert_eq!(w.s.retained.len(), 0);

    // Two key updates in a short time: the second one deletes the older PREV.
    let u = d.data(b"x");
    let a = w.up(d.eid(), &u.msg).msg.unwrap();
    for _ in 0..2 {
        w.at(Duration::from_secs(1));
        d.ctx
            .expire(w.now + Duration::from_hours(97), &mut d.flash)
            .unwrap();
        w.key_update(&mut d);
        w.control(&mut d);
    }
    assert!(!w.s.retained.is_empty());
    w.restart();
    assert_eq!(w.up(eid(1), &u.msg).msg.unwrap(), a);
    assert_eq!(w.app_log().len(), 2);
}

#[test]
fn key_update_names_the_same_device() {
    let mut w = World::new();
    let mut a = w.enrol(1);
    let mut b = w.enrol(2);
    let (s, m1) = a.message_1();
    let u = a.up(CODE_POST, &m1_body(&m1));
    let r = w.up(a.eid(), &u.msg).msg.unwrap();
    let (_, m2) = a.open(&u, &r).unwrap();
    // An unprotected copy of this message_1 is another session with another message_2. It
    // does not disclose or change the session of the key update.
    let mut out = [0; 256];
    let n = transport::message_1_request(&[1, 2], &m1, &mut out).unwrap();
    let copy = w.up(eid(1), &out[..n]).msg.unwrap();
    let msg = Message::parse(&copy).unwrap();
    let copy_m2 = transport::parse_message_2_body(msg.code, &msg.body).unwrap();
    assert_ne!(copy_m2, m2.as_slice());
    // Another device that knows message_1 cannot use the session. Its own key update with
    // these bytes is another session with another message_2.
    let u = b.up(CODE_POST, &m1_body(&m1));
    let r = w.up(b.eid(), &u.msg).msg.unwrap();
    let (code, m2_b) = b.open(&u, &r).unwrap();
    assert_eq!(code, CODE_CHANGED);
    assert_ne!(m2_b, m2);
    let (h, m3) = b.message_3(&s, &m2, &w.s.identity.cred_r.clone());
    let m = b.combine(&h, &m3, CODE_POST, &ctl_body(&CtlUp::default()));
    assert_eq!(w.up(eid(1), &m), DONE);
    let (h, m3) = a.message_3(&s, &m2, &w.s.identity.cred_r.clone());
    let m = a.combined(&h, &m3);
    assert!(w.up(eid(1), &m).msg.is_some());
}

#[test]
fn key_update_sessions_per_device() {
    let mut w = World::with(|c| c.limits.key_updates_per_device = 2);
    let mut d = w.enrol(1);
    let all: Vec<_> = (0..4).map(|_| w.key_update_combined(&mut d)).collect();
    assert_eq!(w.s.sessions.len(), 1 + 2);
    assert_eq!(w.up(eid(1), &all[1]), DONE); // evicted
                                             // The newest one creates NEXT and ends the older session.
    let a = w.up(eid(1), &all[3]).msg.unwrap();
    d.activate(w.now, &a);
    assert_eq!(w.s.sessions.len(), 2);
    assert_eq!(w.up(eid(1), &all[2]), DONE);
    w.control(&mut d);
}

#[test]
fn completed_handshakes_per_device() {
    let mut w = World::with(|c| c.limits.handshakes_per_device = 2);
    let mut d = w.enrol(1);
    w.key_update(&mut d);
    w.control(&mut d);
    let m = w.combined(&mut d);
    assert_eq!(w.up(eid(1), &m), KEEP);
    w.control(&mut d);
    w.at(Duration::from_hours(48));
    assert_eq!(w.up(eid(1), &m), KEEP);
    // After 96 h the older records are gone. The session of `m` ends at the same time.
    w.at(Duration::from_hours(48));
    let m = w.combined(&mut d);
    assert!(w.up(eid(1), &m).msg.is_some());
}

#[test]
fn release_deletes_the_contexts() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let u = d.data(b"x");
    let a = w.up(d.eid(), &u.msg).msg.unwrap();
    let h = w.send(&d, b"y").unwrap();
    let eid_now = d.eid();
    w.key_update_combined(&mut d); // an unfinished key update
    d.ctl.release = true;
    let r = d.ctl();
    let answer = w.up(eid_now, &r.msg).msg.unwrap();
    assert_eq!(d.open(&r, &answer).unwrap().0, CODE_CHANGED);
    assert!(!w.s.device_status(&d.id).unwrap().has_context);
    assert_eq!(w.app.done, [(h, Done::Deleted)]);
    assert_eq!(w.store.count(|k| matches!(k, Key::Contexts(_))), 0);
    assert!(w.s.pending_key_updates(to_key(&d.id).unwrap()).is_empty());
    let sightings = w.app.sightings.len();
    w.sight(eid_now, None);
    assert_eq!(w.app.sightings.len(), sightings);
    // The stored responses stay for 96 h.
    w.restart();
    assert_eq!(w.up(eid(1), &r.msg).msg.unwrap(), answer);
    assert_eq!(w.up(eid(1), &u.msg).msg.unwrap(), a);
    w.at(Duration::from_hours(96));
    w.up(eid(1), &r.msg);
    assert_eq!(w.s.retained.len(), 0);
    // The device can bind itself again.
    d.ctl.release = false;
    w.handshake(&mut d);
    w.send(&d, b"z").unwrap();
}

/// SPEC-GAP of `release_device`: a gateway held a `release` back.
#[test]
fn release_under_prev_deletes_nothing() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    d.ctl.release = true;
    let old = d.ctl();
    d.ctl.release = false;
    w.handshake(&mut d);
    assert!(w.up(d.eid(), &old.msg).msg.is_some());
    assert!(w.s.device_status(&d.id).unwrap().has_context);
    w.control(&mut d);
}

/// One server has two names, and the device moves from one to the other (Section 8.6). It sends
/// the `release` under the old set, before it uses the new one.
#[test]
fn release_before_the_first_use_of_a_new_set_keeps_it() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let h = w.send(&d, b"y").unwrap();
    d.ctl.release = true;
    let old = d.ctl();
    let old_eid = d.eid();
    d.ctl.release = false;
    let m = w.combined(&mut d);
    let a = w.up(eid(1), &m);
    d.activate(w.now, &a.msg.unwrap());
    let r = w.up(old_eid, &old.msg).msg.unwrap();
    assert_eq!(d.open(&old, &r).unwrap().0, CODE_CHANGED);
    // The request of the old binding ends, and the server cannot send until the first use.
    assert_eq!(w.app.done, [(h, Done::Deleted)]);
    assert!(!w.s.device_status(&d.id).unwrap().has_context);
    assert_eq!(w.send(&d, b"y"), Err(Error::NoContext));
    w.check();
    w.restart();
    // A copy of the release changes nothing.
    assert_eq!(rest(&w.up(old_eid, &old.msg).msg.unwrap()), rest(&r));
    // The new set works without another handshake, also long after the release.
    w.at(Duration::from_hours(95));
    w.control(&mut d);
    w.at(Duration::from_hours(300));
    let u = d.data(b"x");
    let a = w.up(d.eid(), &u.msg).msg.unwrap();
    assert!(d.open(&u, &a).is_some());
    w.send(&d, b"y").unwrap();
    w.check();
}

/// The device leaves the server while a key update is open: the server has NEXT, and the device
/// did not get the response to the combined request.
#[test]
fn release_with_an_open_key_update() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let h = w.send(&d, b"y").unwrap();
    let eid_now = d.eid();
    let m = w.key_update_combined(&mut d);
    assert!(w.up(eid(1), &m).msg.is_some());
    d.ctl.release = true;
    let r = d.ctl();
    let answer = w.up(eid_now, &r.msg).msg.unwrap();
    assert_eq!(d.open(&r, &answer).unwrap().0, CODE_CHANGED);
    assert_eq!(w.app.done, [(h, Done::Deleted)]);
    let key = to_key(&d.id).unwrap();
    let sets = |w: &World| w.s.devices[&key].contexts.key_sets().count();
    assert_eq!(sets(&w), 1);
    w.restart();
    w.at(Duration::from_hours(95));
    w.sync(&SyncRequest::default());
    assert_eq!(sets(&w), 1);
    w.at(Duration::from_hours(1));
    w.sync(&SyncRequest::default());
    assert_eq!(sets(&w), 0);
    let status = w.s.device_status(&d.id).unwrap();
    assert!(!status.has_context && status.open_requests == 0);
    w.check();
    // The device can bind itself again. The new set has no end, also if it replaces a NEXT that
    // had one.
    d.ctl.release = false;
    w.handshake(&mut d);
    let m = w.combined(&mut d);
    w.up(eid(1), &m);
    d.ctl.release = true;
    let r = d.ctl();
    assert!(w.up(d.eid(), &r.msg).msg.is_some());
    d.ctl.release = false;
    w.at(HOUR);
    let m = w.combined(&mut d);
    let a = w.up(eid(1), &m);
    d.activate(w.now, &a.msg.unwrap());
    w.at(Duration::from_hours(200));
    w.sync(&SyncRequest::default());
    w.control(&mut d);
    w.send(&d, b"z").unwrap();
}

#[test]
fn control_requests_and_home_record() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let new = identity(0x0b);
    let cred = heapless::Vec::from_slice(&new.cred_r).unwrap();
    let home = |version| HomeRecord {
        version,
        name: ServerName::new("iot.example.com").unwrap(),
        cred_r: heapless::Vec::from_slice(std::slice::from_ref(&cred)).unwrap(),
    };
    assert_eq!(
        w.s.set_home_record(&d.id, Some(home(1))),
        Err(Error::OldHomeRecord)
    );
    let bad = HomeRecord {
        cred_r: heapless::Vec::from_slice(&[heapless::Vec::from_slice(&[1; 9]).unwrap()]).unwrap(),
        ..home(2)
    };
    assert_eq!(
        w.s.set_home_record(&d.id, Some(bad)),
        Err(Error::Credential)
    );
    w.s.set_home_record(&d.id, Some(home(2))).unwrap();
    w.restart();

    // In the response to a control request.
    let u = d.ctl();
    let r = w.up(d.eid(), &u.msg).msg.unwrap();
    let down = CtlDown::decode(&d.open(&u, &r).unwrap().1).unwrap();
    assert_eq!(
        down,
        CtlDown {
            rekey: false,
            home: Some(home(2)),
            claim_code: None
        }
    );
    // As a request, with `rekey`. The response shows the adopted version.
    let h =
        w.s.send_control(w.now, &d.id, true, SendOptions::default())
            .unwrap();
    let m = w.sight(d.eid(), None).downlinks.remove(0);
    let mut ctl = [0; 64];
    let n = CtlUp {
        n: 5000,
        home_version: 2,
        max_msg: Some(600),
        ..Default::default()
    }
    .encode(&mut ctl)
    .unwrap();
    d.answer = (
        CODE_CHANGED,
        body(|b| b.option_uint(12, 60).payload(&ctl[..n])),
    );
    let r = d.receive(w.now, &m.msg).unwrap();
    assert_eq!(
        CtlDown::decode(d.executed.last().unwrap()).unwrap(),
        CtlDown {
            rekey: true,
            home: Some(home(2)),
            claim_code: None
        }
    );
    w.up(d.eid(), &r);
    assert_eq!(w.app.done[0].0, h);
    let s = w.s.device_status(&d.id).unwrap();
    assert_eq!((s.home_version, s.message_limit), (Some(2), 600));
    // The n of a response is no evidence.
    assert!(w.sight(d.eid_at(5000), None).downlinks.is_empty());
    assert_eq!(
        w.s.devices
            .values()
            .next()
            .unwrap()
            .profile
            .evidence
            .unwrap()
            .low,
        1000
    );
    // The device has the record. It is not sent again.
    d.ctl.home_version = 2;
    let u = d.ctl();
    let r = w.up(d.eid(), &u.msg).msg.unwrap();
    assert_eq!(
        CtlDown::decode(&d.open(&u, &r).unwrap().1),
        Ok(CtlDown::default())
    );
    w.s.send_control(w.now, &d.id, false, SendOptions::default())
        .unwrap();
    let m = w.sight(d.eid(), None).downlinks.remove(0);
    d.receive(w.now, &m.msg).unwrap();
    assert_eq!(d.executed.last().unwrap(), &[0xa0]);

    // The server changes its key: new handshakes use the new credential.
    assert_eq!(
        w.s.set_identity(Identity {
            static_key: identity(3).static_key,
            cred_r: new.cred_r.clone()
        }),
        Err(Error::Credential)
    );
    w.s.set_identity(new).unwrap();
    w.key_update(&mut d);
    w.control(&mut d);
}

/// Section 5.1: no message above the limit of the device.
#[test]
fn home_record_that_does_not_fit() {
    let mut w = World::new();
    let mut d = Dev::new(1);
    d.ctl.max_msg = None;
    w.s.add_device(&d.cred).unwrap();
    let name = format!("{}.{}", "a".repeat(49), "b".repeat(50));
    let home = |subject: usize| {
        let mut cred = [0; CRED_MAX];
        let n = identity(5)
            .static_key
            .ccs(&"s".repeat(subject), &[5], &mut cred)
            .unwrap();
        let cred = heapless::Vec::from_slice(&cred[..n]).unwrap();
        let cred_r = heapless::Vec::from_slice(&[cred.clone(), cred]).unwrap();
        Some(HomeRecord {
            version: 7,
            name: ServerName::new(&name).unwrap(),
            cred_r,
        })
    };
    // Two credentials of 190 bytes: the response leaves the record out.
    w.s.set_home_record(&d.id, home(105)).unwrap();
    let m = w.combined(&mut d);
    let a = w.up(eid(1), &m).msg.unwrap();
    assert_eq!(d.activate(w.now, &a), CtlDown::default());
    let ask = |w: &mut World, d: &mut Dev| {
        let u = d.ctl();
        let r = w.up(d.eid(), &u.msg).msg.unwrap();
        CtlDown::decode(&d.open(&u, &r).unwrap().1)
            .unwrap()
            .home
            .is_some()
    };
    assert!(!ask(&mut w, &mut d));
    // The record of Appendix B has 537 bytes as a request and fits only into a response.
    w.s.set_home_record(&d.id, home(100)).unwrap();
    assert!(ask(&mut w, &mut d));
    assert_eq!(
        w.s.send_control(w.now, &d.id, false, SendOptions::default()),
        Err(Error::TooLarge)
    );
    d.ctl.max_msg = Some(1024);
    w.s.set_home_record(&d.id, home(105)).unwrap();
    assert!(ask(&mut w, &mut d));
    w.s.send_control(w.now, &d.id, false, SendOptions::default())
        .unwrap();
}

/// The last index is free only for a key update request.
#[test]
fn rekey_uses_the_reserved_index() {
    let mut w = World::new();
    let d = w.enrol(1);
    let mut sent = 0;
    let end = loop {
        match w.send(&d, b"x") {
            Ok(h) => w.s.abandon(w.now, h).unwrap(),
            Err(e) => break e,
        }
        sent += 1;
        assert!(sent < 100);
    };
    assert_eq!(end, Error::IndexWindow);
    let h =
        w.s.send_control(w.now, &d.id, true, SendOptions::default())
            .unwrap();
    w.s.abandon(w.now, h).unwrap();
    assert_eq!(
        w.s.send_control(w.now, &d.id, true, SendOptions::default()),
        Err(Error::IndexWindow)
    );
}

// --- Devices --------------------------------------------------------------------------------

#[test]
fn device_list() {
    let mut w = World::new();
    let d = w.enrol(1);
    assert_eq!(w.s.add_device(&d.cred), Ok(d.id.clone()));
    // The same kid_I with another key, a kid of another length, garbage.
    let mut cred = [0; CRED_MAX];
    let key = Dev::new(9).key;
    let n = key.ccs("dev", &d.id.0, &mut cred).unwrap();
    assert_eq!(w.s.add_device(&cred[..n]), Err(Error::Credential));
    let n = key.ccs("dev", &[1, 2, 3], &mut cred).unwrap();
    assert_eq!(w.s.add_device(&cred[..n]), Err(Error::Credential));
    assert_eq!(w.s.add_device(&[0; 40]), Err(Error::Credential));
    assert!(w.s.device_status(&d.id).unwrap().has_context);
    let bad = Identity {
        cred_r: d.cred.clone(),
        ..identity(1)
    };
    assert!(matches!(
        Server::open(
            config(|_| {}),
            bad,
            ChaCha20Rng::from_seed([0; 32]),
            MemoryStore::new()
        ),
        Err(Error::Credential)
    ));
}

#[test]
fn removed_device_leaves_nothing() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let other = w.enrol(2);
    w.send(&d, b"x").unwrap();
    w.key_update(&mut d);
    w.control(&mut d);
    let late = d.data(b"x");
    w.at(HOUR);
    w.up(d.eid(), &late.msg);
    w.key_update_combined(&mut d);
    w.s.remove_device(&d.id).unwrap();
    assert_eq!(w.s.remove_device(&d.id), Err(Error::UnknownDevice));
    w.check();
    let id = to_key(&d.id).unwrap();
    assert_eq!(w.store.count(|k| matches!(k, Key::Device(x) | Key::Contexts(x) | Key::Uplink { device: x, .. } if *x == id)), 0);
    assert!(w.s.eids.resolve(&d.eid()).is_empty());
    assert!(w.s.kids.values().flatten().all(|k| *k != id));
    assert!(w
        .s
        .timers
        .iter()
        .chain(&w.s.eid_timers)
        .all(|(_, k)| *k != id));
    let u = d.data(b"after");
    assert_eq!(
        Message::parse(&w.up(d.eid(), &u.msg).msg.unwrap())
            .unwrap()
            .code,
        CODE_UNAUTHORIZED
    );
    assert!(w.s.device_status(&other.id).unwrap().has_context);
}

#[test]
fn consent_body() {
    let w = World::with(|c| c.blobs = true);
    let b = w.s.consent();
    assert!(b.accepts(&ServerName::new("iot.example.com").unwrap()));
    assert_eq!(b.validity, Some(86_400));
    assert_eq!(b.blobs, cfg!(feature = "blob"));
    b.encode().unwrap();
}

// --- Storage --------------------------------------------------------------------------------

/// Observes everything that leaves the server and finds the reuse of a key and nonce: two
/// different responses to one request, or two different requests under one `kid`.
#[derive(Default)]
struct Wire {
    responses: HashMap<[u8; 32], BTreeSet<Vec<u8>>>,
    requests: HashMap<Vec<u8>, BTreeSet<Vec<u8>>>,
}

impl Wire {
    fn see(&mut self, uplinks: &[Uplink], r: &SyncResponse) {
        for d in &r.downlinks {
            let m = Message::parse(&d.msg).unwrap();
            match d.response_to {
                Some(_) if m.oscore_option().is_none() => {}
                Some(id) => {
                    let u = uplinks.iter().find(|u| msg_id(&u.msg) == id);
                    // A late response arrives without its uplink.
                    let Some(u) = u else { continue };
                    let hash = Message::parse(&u.msg).unwrap().req_hash().unwrap();
                    self.responses
                        .entry(hash)
                        .or_default()
                        .insert(m.rest.to_vec());
                }
                None => {
                    self.requests
                        .entry(m.oscore_option().unwrap().to_vec())
                        .or_default()
                        .insert(m.rest.to_vec());
                }
            }
        }
    }
    fn check(&self) {
        assert!(
            self.responses
                .values()
                .chain(self.requests.values())
                .all(|v| v.len() == 1),
            "key and nonce used twice"
        );
    }
}

/// A device that repeats everything until it is complete, against a server with a storage fault
/// at one commit. Returns the number of commits.
fn faulty_run(at: usize, fault: Fault, crash: bool, transactional: bool) -> usize {
    let mut w = World::new();
    w.app.transactional = transactional;
    w.app.different = true;
    let mut d = Dev::new(1);
    w.s.add_device(&d.cred).unwrap();
    let base = w.store.0.borrow().commits;
    w.store.0.borrow_mut().fault = Some((base + at, base + at + 1, fault));
    let mut wire = Wire::default();
    let ctx = format!("commit {at}, {fault:?}, crash {crash}, transactional {transactional}");

    // Sends an uplink until it has a response. Returns `None` if the response is lost for good.
    let mut offer = |w: &mut World, d: &mut Dev, eid: Eid, msg: &[u8]| -> Option<Vec<u8>> {
        for _ in 0..8 {
            let uplinks = vec![Uplink {
                eid,
                age: None,
                msg: msg.to_vec(),
            }];
            let failed = w.store.0.borrow().commits;
            let reply = w.try_sync(&SyncRequest {
                uplinks: uplinks.clone(),
                sightings: vec![],
                ..Default::default()
            });
            if let SyncReply::Ok(r) = reply {
                wire.see(&uplinks, &r);
                wire.check();
                let mut answer = None;
                for x in &r.downlinks {
                    if x.response_to == Some(msg_id(msg)) {
                        answer = Some(x.msg.clone());
                    } else if x.response_to.is_none() {
                        if let Some(resp) = d.receive(w.now, &x.msg) {
                            let r = Uplink {
                                eid,
                                age: None,
                                msg: resp,
                            };
                            w.try_sync(&SyncRequest {
                                uplinks: vec![r],
                                ..Default::default()
                            });
                        }
                    }
                }
                if answer.is_some() {
                    return answer;
                }
            }
            let hit = (failed..w.store.0.borrow().commits).contains(&(base + at));
            if crash && hit {
                w.restart();
            }
            w.at(Duration::from_secs(1));
        }
        None
    };

    let (s, m1) = d.message_1();
    let mut out = [0; 256];
    let n = transport::message_1_request(&[1, 2], &m1, &mut out).unwrap();
    let r = offer(&mut w, &mut d, eid(1), &out[..n]).expect(&ctx);
    let r = Message::parse(&r).unwrap();
    let (h, m3) = d.message_3(&s, r.body.payload(), &w.s.identity.cred_r.clone());
    let m = d.combined(&h, &m3);
    let r = offer(&mut w, &mut d, eid(1), &m).expect(&ctx);
    d.activate(w.now, &r);
    let mut lost = 0;
    for i in 0..4u8 {
        let u = if i == 0 { d.ctl() } else { d.data(&[i]) };
        let here = d.eid();
        match offer(&mut w, &mut d, here, &u.msg) {
            Some(r) => assert!(d.open(&u, &r).is_some(), "{ctx}"),
            None => lost += 1,
        }
        // The application repeats a send that failed.
        for _ in 0..3 {
            if w.send(&d, &[0x80 + i]).is_ok() {
                break;
            }
        }
    }
    let log = if transactional {
        w.app_log()
    } else {
        w.app.effects.clone()
    };
    let got: Vec<_> = log.into_iter().map(|(_, p)| p).collect();
    if transactional {
        // The record, the effect of the application and the response are one write (Section 5.4),
        // so no fault and no crash loses one of them.
        assert_eq!(lost, 0, "{ctx}: lost responses");
        assert_eq!(got, [[1], [2], [3]], "{ctx}: uplinks of the application");
        // Each effect has its report. Only a crash can take a report away.
        w.store.heal();
        w.s.tick(w.now, &mut w.app);
        let reports: BTreeSet<_> = w.app.durable.iter().map(|h| (h.set, h.index)).collect();
        assert_eq!(reports.len(), w.app.durable.len(), "{ctx}: reported twice");
        assert!(
            reports.len() + usize::from(crash) >= got.len(),
            "{ctx}: no report"
        );
    } else {
        // At most once. One fault loses at most one uplink.
        let once: BTreeSet<_> = got.iter().collect();
        assert_eq!(once.len(), got.len(), "{ctx}: processed twice");
        assert!(lost <= 1 && got.len() + 1 >= 3, "{ctx}: {lost} {got:?}");
        assert!(w.app.durable.is_empty(), "{ctx}");
    }
    let unique: BTreeSet<_> = d.executed.iter().collect();
    assert_eq!(unique.len(), d.executed.len(), "{ctx}: executed twice");
    let commits = w.store.0.borrow().commits - base;
    w.store.heal();
    w.sync(&SyncRequest::default());
    commits
}

#[test]
fn storage_faults_never_reuse_a_nonce() {
    for fault in [Fault::Lost, Fault::Unclear] {
        for (crash, transactional) in [(false, true), (true, true), (false, false), (true, false)] {
            let mut at = 0;
            while at < faulty_run(at, fault, crash, transactional) {
                at += 1;
            }
            assert!(at > 15, "{at} fault points");
        }
    }
}

/// The first uplink of a new context set ends the old PREV with its stored responses. If the
/// write fails, all of this is as before, and the device can offer the uplink again.
#[test]
fn a_failed_write_takes_the_request_back() {
    for role_change in [false, true] {
        let mut w = World::new();
        let mut d = w.enrol(1);
        let old = d.data(b"old");
        let old_answer = w.up(d.eid(), &old.msg).msg.unwrap();
        let key = to_key(&d.id).unwrap();
        if role_change {
            // NEXT, CUR and PREV exist at the same time.
            w.at(Duration::from_secs(1));
            w.key_update(&mut d);
            let u = d.data(b"second set");
            w.up(d.eid(), &u.msg);
            w.at(Duration::from_secs(1));
            let m = w.combined(&mut d);
            let a = w.up(eid(1), &m).msg.unwrap();
            d.activate(w.now, &a);
        }
        let snapshot = |w: &World| {
            let dev = &w.s.devices[&key];
            let slots: Vec<_> = dev.processed.iter().copied().collect();
            let records: Vec<_> = slots
                .iter()
                .map(|s| dev.contexts.processed(s.0, s.1).cloned())
                .collect();
            (dev.contexts.to_bytes(), slots, records, w.s.retained.len())
        };
        let before = snapshot(&w);
        let u = d.data(b"new");
        w.store.fail(1, Fault::Lost);
        assert_eq!(w.up(d.eid(), &u.msg), KEEP);
        assert_eq!(snapshot(&w), before, "role change {role_change}");
        w.store.heal();
        let a = w.up(d.eid(), &u.msg).msg.unwrap();
        assert!(d.open(&u, &a).is_some());
        assert_ne!(snapshot(&w), before);
        // The response of the ended set is still there, now without the set.
        assert_eq!(
            rest(&w.up(eid(1), &old.msg).msg.unwrap()),
            rest(&old_answer)
        );
        assert_eq!(w.app_log().iter().filter(|(_, p)| p == b"new").count(), 1);
        assert_eq!(
            w.app.calls,
            w.app_log().len() + 1,
            "one call without effect"
        );
    }
}

/// An application that does not declare itself transactional never gets an uplink twice.
#[test]
fn an_uplink_reaches_a_simple_application_at_most_once() {
    for fault in [Fault::Lost, Fault::Unclear] {
        let mut w = World::new();
        let mut d = w.enrol(1);
        w.app.transactional = false;
        let u = d.data(b"x");
        // The write of the record fails: the application does not see the uplink.
        w.store.fail(1, fault);
        assert_eq!(w.up(d.eid(), &u.msg), KEEP);
        assert!(w.app.effects.is_empty());
        w.store.heal();
        let mut answers = Vec::new();
        for _ in 0..3 {
            answers.extend(w.up(d.eid(), &u.msg).msg);
        }
        // Unclear: the record is there, so the uplink is lost for the application.
        let calls = usize::from(fault == Fault::Lost);
        assert_eq!(w.app.effects.len(), calls, "{fault:?}");
        assert_eq!(answers.is_empty(), calls == 0, "{fault:?}");
        // The write of the response fails: the server writes it with the next transaction.
        let u = d.data(b"y");
        let n = w.store.0.borrow().commits;
        w.store.0.borrow_mut().fault = Some((n + 1, n + 2, fault));
        let first = w.up(d.eid(), &u.msg).msg.unwrap();
        w.at(Duration::from_secs(1));
        assert_eq!(rest(&w.up(d.eid(), &u.msg).msg.unwrap()), rest(&first));
        w.restart();
        assert_eq!(rest(&w.up(d.eid(), &u.msg).msg.unwrap()), rest(&first));
        assert_eq!(w.app.effects.len(), calls + 1, "{fault:?}");
    }
}

/// The effect of a transactional application fails inside the transaction.
#[test]
fn a_failed_effect_takes_the_uplink_back() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let commits = w.store.0.borrow().commits;
    w.app.effect_fails = true;
    let u = d.data(b"x");
    for _ in 0..3 {
        assert_eq!(w.up(d.eid(), &u.msg), KEEP);
    }
    assert_eq!(w.store.0.borrow().commits, commits);
    assert!(w.app_log().is_empty() && w.app.durable.is_empty());
    // An error of the application is no doubt about the store: the server continues at once.
    assert_ne!(w.s.next_deadline(), Some(w.now + Duration::from_secs(1)));
    w.app.effect_fails = false;
    let a = w.up(d.eid(), &u.msg).msg.unwrap();
    assert!(d.open(&u, &a).is_some());
    assert_eq!((w.app_log().len(), w.app.durable.len()), (1, 1));
}

/// The store reports an error, and the write took effect. The application learns it without
/// another uplink.
#[test]
fn an_unknown_result_is_reported_later() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    for (fault, reports) in [(Fault::Unclear, 1), (Fault::Lost, 1)] {
        let u = d.data(b"x");
        w.store.fail(1, fault);
        assert_eq!(w.up(d.eid(), &u.msg), KEEP);
        assert!(w.app.durable.len() < 2);
        w.store.heal();
        assert_eq!(w.s.next_deadline(), Some(w.now + Duration::from_secs(1)));
        w.at(Duration::from_secs(1));
        w.s.tick(w.now, &mut w.app);
        w.s.tick(w.now, &mut w.app);
        assert_eq!(w.app.durable.len(), reports, "{fault:?}");
    }
}

/// After a panic of the application the server works with the state of the store.
#[test]
fn a_panic_of_the_application() {
    for transactional in [true, false] {
        let mut w = World::new();
        let mut d = w.enrol(1);
        w.app.transactional = transactional;
        let u = d.data(b"boom");
        let eid = d.eid();
        w.app.panics = 1;
        let call = std::panic::AssertUnwindSafe(|| w.up(eid, &u.msg));
        assert!(std::panic::catch_unwind(call).is_err());
        // A body that the server refuses at once does not hide the panic.
        assert_eq!(
            w.s.sync(w.now, w.gw, &[0xff], &mut w.app),
            SyncReply::Rejected
        );
        let a = w.up(d.eid(), &u.msg);
        if transactional {
            assert!(d.open(&u, &a.msg.unwrap()).is_some());
            assert_eq!(w.app_log().len(), 1);
        } else {
            assert_eq!((a.msg, w.app.effects.len()), (None, 1), "at most once");
        }
        let v = d.data(b"next");
        assert!(w.up(d.eid(), &v.msg).msg.is_some());
    }
}

/// An uplink that ends the application every time does not cause a load of the store for ever.
#[test]
fn an_uplink_that_panics_twice_ends() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let u = d.data(b"boom");
    w.app.panics = usize::MAX;
    for _ in 0..2 {
        let eid = d.eid();
        let call = std::panic::AssertUnwindSafe(|| w.up(eid, &u.msg));
        assert!(std::panic::catch_unwind(call).is_err());
    }
    let a = w.up(d.eid(), &u.msg).msg.unwrap();
    assert_eq!(d.open(&u, &a), Some((coap::CODE_INTERNAL_ERROR, vec![])));
    assert_eq!((w.app.calls, w.app.durable.len()), (2, 0));
    // The copy gets the stored response, also after a restart.
    assert_eq!(rest(&w.up(d.eid(), &u.msg).msg.unwrap()), rest(&a));
    w.restart();
    assert_eq!(rest(&w.up(d.eid(), &u.msg).msg.unwrap()), rest(&a));
    assert!(w.app_log().is_empty());
    w.app.panics = 0;
    let v = d.data(b"next");
    assert!(w.up(d.eid(), &v.msg).msg.is_some());
}

/// A panic inside of `send_request` or `respond`, here of the storage.
#[test]
fn a_panic_outside_of_a_sync() {
    for respond in [false, true] {
        let mut w = World::new();
        let mut d = w.enrol(1);
        w.app.later = true;
        let u = d.data(b"slow");
        w.up(d.eid(), &u.msg);
        w.app.later = false;
        let n = w.store.0.borrow().commits;
        w.store.0.borrow_mut().panic_at = Some(n);
        let handle = w.app.handles[0];
        let call = std::panic::AssertUnwindSafe(|| {
            if respond {
                w.s.respond(w.now, handle, w.app.answer.clone())
            } else {
                w.send(&d, b"x").map(|_| ())
            }
        });
        assert!(std::panic::catch_unwind(call).is_err());
        let loads = w.store.0.borrow().loads;
        w.send(&d, b"y").unwrap();
        assert_eq!(w.store.0.borrow().loads, loads + 1, "respond {respond}");
    }
}

/// The two kinds of an application as a user of this crate writes them.
#[test]
fn both_kinds_of_an_application() {
    #[derive(Default)]
    struct Simple(usize);
    impl crate::Application for Simple {
        fn uplink(&mut self, _: Instant, _: UplinkRequest<'_>) -> AppResponse {
            self.0 += 1;
            failed()
        }
        fn downlink_done(&mut self, _: Instant, _: RequestHandle, _: DownlinkResult<'_>) {}
    }
    #[derive(Default)]
    struct Whole(usize);
    impl crate::TransactionalApplication<AppLog> for Whole {
        fn uplink_in(
            &mut self,
            _: Instant,
            r: UplinkRequest<'_>,
            _: UplinkHandle,
            tx: &mut AppLog,
        ) -> Result<UplinkReply, EffectFailed> {
            tx.push((r.device.clone(), r.body.payload().to_vec()));
            Ok(UplinkReply::Now(failed()))
        }
        fn uplink_done(&mut self, _: Instant, _: UplinkHandle) {
            self.0 += 1;
        }
        fn downlink_done(&mut self, _: Instant, _: RequestHandle, _: DownlinkResult<'_>) {}
    }
    let mut w = World::new();
    let mut d = w.enrol(1);
    let (mut simple, mut whole) = (Simple::default(), crate::Transactional(Whole::default()));
    for (text, first) in [(b"a", true), (b"b", false)] {
        let u = Uplink {
            eid: d.eid(),
            age: None,
            msg: d.data(text).msg,
        };
        let r = SyncRequest {
            uplinks: vec![u],
            ..Default::default()
        };
        let r = r.encode().unwrap();
        let reply = if first {
            w.s.sync(w.now, w.gw, &r, &mut simple)
        } else {
            w.s.sync(w.now, w.gw, &r, &mut whole)
        };
        assert!(matches!(reply, SyncReply::Ok(b) if b.downlinks.len() == 1));
    }
    assert_eq!((simple.0, whole.0 .0, w.app_log().len()), (1, 1, 1));
}

/// A write for a message of the protocol fails. The memory is then ahead of the store, and the
/// server loads its state before it answers a copy.
#[test]
fn a_failed_write_of_a_protocol_message() {
    for fault in [Fault::Lost, Fault::Unclear] {
        let mut w = World::new();
        let mut d = w.enrol(1);
        let c = d.ctl();
        w.store.fail(1, fault);
        assert_eq!(w.up(d.eid(), &c.msg), KEEP, "{fault:?}");
        w.store.heal();
        let key = to_key(&d.id).unwrap();
        let a = w.up(d.eid(), &c.msg).msg.unwrap();
        assert!(d.open(&c, &a).is_some(), "{fault:?}");
        assert_eq!(w.s.devices[&key].stored.as_deref().map(|v| v.to_vec()), {
            let mut store = w.store.clone();
            let all = store.load().unwrap();
            let own = all.into_iter().find(|(k, _)| *k == Key::Contexts(key));
            own.map(|(_, v)| v.to_vec())
        });
        w.restart();
        assert_eq!(
            rest(&w.up(d.eid(), &c.msg).msg.unwrap()),
            rest(&a),
            "{fault:?}"
        );
    }
}

#[test]
fn an_application_without_room() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let stored = w.store.0.borrow().commits;
    w.app.room = false;
    let u = d.data(b"x");
    assert_eq!(w.up(d.eid(), &u.msg), KEEP);
    assert_eq!((w.app.calls, w.store.0.borrow().commits), (0, stored));
    // Control and handshake messages do not need the room.
    let c = d.ctl();
    assert!(w.up(d.eid(), &c.msg).msg.is_some());
    w.key_update(&mut d);
    w.app.room = true;
    let a = w.up(d.eid(), &u.msg).msg.unwrap();
    assert!(d.open(&u, &a).is_some(), "the index was not used up");
}

/// A device that filled its cache can still send control messages, up to a limit of their own.
#[test]
fn control_messages_have_room_of_their_own() {
    let mut w = World::with(|c| c.limits.responses_per_device = 1);
    let mut d = w.enrol(1);
    let u = d.data(b"x");
    assert_eq!(w.up(d.eid(), &u.msg), KEEP);
    let mut taken = 0;
    for _ in 0..80 {
        let c = d.ctl();
        match w.up(d.eid(), &c.msg).msg {
            Some(a) => assert!(d.open(&c, &a).is_some()),
            None => break,
        }
        taken += 1;
    }
    assert_eq!(taken, 64);
}

#[test]
fn storage_outage_refuses_syncs() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let u = d.data(b"x");
    w.store.fail(usize::MAX, Fault::Lost);
    assert_eq!(w.up(d.eid(), &u.msg), KEEP);
    assert!(w.app_log().is_empty());
    assert_eq!(w.send(&d, b"x"), Err(Error::Storage));
    assert_eq!(w.s.add_device(&Dev::new(2).cred), Err(Error::Storage));
    assert_eq!(w.s.remove_device(&d.id), Err(Error::Storage));
    // A write that waits in the backlog stops all processing.
    let (_, m1) = d.message_1();
    let mut out = [0; 256];
    let n = transport::message_1_request(&[1, 2], &m1, &mut out).unwrap();
    assert_eq!(w.up(eid(1), &out[..n]), KEEP);
    let r = SyncRequest {
        sightings: vec![sighting(d.eid())],
        ..Default::default()
    };
    assert_eq!(w.try_sync(&r), SyncReply::Overloaded { retry_after_s: 60 });
    assert_eq!(w.s.next_deadline(), Some(w.now + Duration::from_secs(1)));
    w.store.heal();
    assert!(w.up(eid(1), &out[..n]).msg.is_some());
    assert!(w.up(d.eid(), &u.msg).msg.is_some());
}

/// A store that reports a failure after it wrote the data does not end the waiting uplinks.
#[test]
fn waiting_uplinks_survive_a_reload() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    w.app.later = true;
    let u = d.data(b"slow");
    w.up(d.eid(), &u.msg);
    w.store.fail(1, Fault::Unclear);
    assert_eq!(w.send(&d, b"x"), Err(Error::Storage));
    w.store.heal();
    assert_eq!(w.send(&d, b"x"), Err(Error::Storage)); // finds the conflict
    w.send(&d, b"x").unwrap();
    assert_eq!(w.s.device_status(&d.id).unwrap().open_requests, 1);
    w.s.respond(
        w.now,
        w.app.handles[0],
        AppResponse {
            code: CODE_CONTENT,
            body: payload(b"r"),
        },
    )
    .unwrap();
    let a = w.up(eid(1), &u.msg).msg.unwrap();
    assert_eq!(d.open(&u, &a), Some((CODE_CONTENT, b"r".to_vec())));
}

/// An instance with an old state does not tell a device that its context is lost.
#[test]
fn an_old_instance_sends_no_4_01() {
    let mut a = World::new();
    let mut d = a.enrol(1);
    let s = Server::open(
        config(|_| {}),
        identity(0x0a),
        ChaCha20Rng::from_seed([5; 32]),
        a.store.clone(),
    )
    .unwrap();
    let mut b = World {
        s,
        store: a.store.clone(),
        app: App::new(),
        now: a.now,
        gw: a.gw,
    };
    a.at(Duration::from_secs(1));
    a.key_update(&mut d);
    let u = d.data(b"x");
    let first = a.up(d.eid(), &u.msg).msg.unwrap();
    assert!(d.open(&u, &first).is_some());
    // The instance `b` does not know the new set yet.
    b.now = a.now;
    assert_eq!(b.up(d.eid(), &u.msg), KEEP);
    assert_eq!(rest(&b.up(d.eid(), &u.msg).msg.unwrap()), rest(&first));
    assert!(b.app_log().len() == 1 && b.app.calls == 0);
    // The server that is sure of its state answers.
    a.s.remove_device(&d.id).unwrap();
    let v = d.data(b"y");
    let r = a.up(d.eid(), &v.msg).msg.unwrap();
    assert_eq!(Message::parse(&r).unwrap().code, CODE_UNAUTHORIZED);
}

/// Two servers on one store. The second one loads its state again and never answers with other
/// bytes.
#[test]
fn second_instance_on_the_same_store() {
    let mut a = World::new();
    let mut d = a.enrol(1);
    let s = Server::open(
        config(|_| {}),
        identity(0x0a),
        ChaCha20Rng::from_seed([5; 32]),
        a.store.clone(),
    )
    .unwrap();
    let mut b = World {
        s,
        store: a.store.clone(),
        app: App::new(),
        now: a.now,
        gw: a.gw,
    };
    b.app.answer = AppResponse {
        code: CODE_CONTENT,
        body: payload(b"other"),
    };
    let u = d.data(b"x");
    let first = a.up(d.eid(), &u.msg).msg.unwrap();
    let again = |w: &mut World, m: &[u8]| {
        let r = SyncRequest {
            uplinks: vec![Uplink {
                eid: eid(1),
                age: None,
                msg: m.to_vec(),
            }],
            ..Default::default()
        };
        match w.s.sync(w.now, w.gw, &r.encode().unwrap(), &mut w.app) {
            SyncReply::Ok(r) => (
                r.results[0].status,
                r.downlinks.first().map(|d| d.msg.clone()),
            ),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(again(&mut b, &u.msg), (UpStatus::Keep, None));
    assert_eq!(again(&mut b, &u.msg), (UpStatus::Done, Some(first)));
    assert_eq!(b.app_log().len(), 1, "only the uplink that `a` stored");
    assert_eq!((b.app.calls, b.app.durable.len()), (1, 0));
    // The same for the downlink index: `a` is stale now or fails, never both get one index.
    b.s.send_request(
        b.now,
        &d.id,
        CODE_POST,
        &payload(b"b"),
        SendOptions::default(),
    )
    .unwrap();
    assert_eq!(a.send(&d, b"a"), Err(Error::Storage));
    a.send(&d, b"a").unwrap();
    assert_eq!(a.s.device_status(&d.id).unwrap().open_requests, 2);
    // The state cannot be loaded: the server processes nothing.
    b.store.0.borrow_mut().load_fails = true;
    assert_eq!(b.send(&d, b"b"), Err(Error::Storage));
    assert_eq!(b.send(&d, b"b"), Err(Error::Storage));
}

#[test]
fn malformed_records() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let u = d.data(b"x");
    w.up(d.eid(), &u.msg);
    w.send(&d, b"x").unwrap();
    let key = to_key(&d.id).unwrap();
    let put = |w: &World, key: Key, v: &[u8]| {
        w.store
            .0
            .borrow_mut()
            .mem
            .commit(&[Op::Put {
                key,
                value: Zeroizing::new(v.to_vec()),
            }])
            .unwrap();
    };
    // A damaged uplink record: the response is gone, and the uplink is not processed again.
    put(
        &w,
        Key::Uplink {
            device: key,
            set: 0,
            index: 1,
        },
        b"?",
    );
    put(
        &w,
        Key::Uplink {
            device: [7; 8],
            set: 0,
            index: 1,
        },
        b"?",
    );
    put(
        &w,
        Key::Session(crate::store::SessionKey {
            device: None,
            message_1: [1; 32],
        }),
        b"?",
    );
    put(&w, Key::Retained([1; 32]), b"?");
    put(&w, Key::Request(1), b"?");
    w.restart();
    w.check();
    assert_ne!(w.up(d.eid(), &u.msg).msg.map(|m| m[1]), Some(CODE_CHANGED));
    assert_eq!(w.app_log().len(), 1);
    assert_eq!(w.sight(d.eid(), None).downlinks.len(), 1);
    // A request without its record frees its index slot.
    let request = *w
        .store
        .0
        .borrow()
        .mem
        .keys()
        .find(|k| matches!(k, Key::Request(_)))
        .unwrap();
    w.store
        .0
        .borrow_mut()
        .mem
        .commit(&[Op::Delete { key: request }])
        .unwrap();
    w.restart();
    assert_eq!(w.s.device_status(&d.id).unwrap().open_requests, 0);
    // Damaged contexts are deleted, never replaced by a fresh state of the same keys.
    put(&w, Key::Contexts(key), b"?");
    w.restart();
    w.check();
    assert!(!w.s.device_status(&d.id).unwrap().has_context);
    w.handshake(&mut d);
    // A damaged device record needs the operator.
    put(&w, Key::Device(key), b"?");
    let r = Server::open(
        config(|_| {}),
        identity(1),
        ChaCha20Rng::from_seed([5; 32]),
        w.store.clone(),
    );
    assert!(matches!(r, Err(Error::Storage)));
}

#[test]
fn backup_keeps_only_the_devices() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    w.send(&d, b"x").unwrap();
    let u = d.data(b"x");
    w.s = Server::open_backup(
        config(|_| {}),
        identity(0x0a),
        ChaCha20Rng::from_seed([5; 32]),
        w.store.clone(),
    )
    .unwrap();
    assert_eq!(w.store.count(|_| true), 1);
    assert_eq!(
        Message::parse(&w.up(d.eid(), &u.msg).msg.unwrap())
            .unwrap()
            .code,
        CODE_UNAUTHORIZED
    );
    w.handshake(&mut d);
    w.send(&d, b"x").unwrap();
}

#[test]
fn memory_store_server() {
    let mut s = Server::new(config(|_| {}), identity(1), ChaCha20Rng::from_seed([1; 32]));
    s.add_device(&Dev::new(1).cred).unwrap();
    assert_eq!(s.store().len(), 1);
    assert_eq!(s.into_store().keys().count(), 1);
}

// --- Malformed input ------------------------------------------------------------------------

/// Changed genuine messages and random bytes cause no panic, no execution and no loss of state.
#[test]
fn mutated_input() {
    let mut w = World::with(|c| c.limits.failed_combined_per_prefix_hour = u32::MAX);
    let mut d = w.enrol(1);
    w.send(&d, b"x").unwrap();
    let down = w.sight(d.eid(), None).downlinks.remove(0).msg;
    let response = d.receive(w.now, &down).unwrap();
    let uplink = d.data(b"x");
    let mut e = Dev::new(2);
    w.s.add_device(&e.cred).unwrap();
    let combined = w.combined(&mut e);
    let (_, m1) = e.message_1();
    let mut out = [0; 256];
    let n = transport::message_1_request(&[1, 2], &m1, &mut out).unwrap();
    let genuine = [
        uplink.msg.clone(),
        response.clone(),
        combined.clone(),
        out[..n].to_vec(),
    ];
    let mut rng = ChaCha20Rng::from_seed([42; 32]);
    let mut msgs = Vec::new();
    for g in &genuine {
        for i in 0..g.len() {
            let mut m = g.clone();
            m[i] ^= 1 << (rng.next_u32() % 8);
            msgs.push(m);
            msgs.push(g[..i.max(4)].to_vec());
        }
    }
    for _ in 0..500 {
        let mut m = vec![0; 4 + (rng.next_u32() % 100) as usize];
        rng.fill_bytes(&mut m);
        m[0] &= 0x0f;
        msgs.push(m);
    }
    // A changed token or outer code can still give a genuine request, which is the rule of
    // Section 5.4. The application processes it once.
    for chunk in msgs.chunks(40) {
        let list: Vec<&[u8]> = chunk.iter().map(|m| &m[..]).collect();
        w.uplinks(d.eid(), &list);
    }
    assert!(w.app_log().len() <= 1);
    assert!(w.up(d.eid(), &uplink.msg).msg.is_some());
    assert_eq!(w.app_log().len(), 1);
    w.up(d.eid(), &response);
    assert_eq!(w.app.done.len(), 1);
    assert!(w.up(eid(1), &combined).msg.is_some());

    let r = SyncRequest {
        sightings: vec![Sighting {
            location: Some(Location {
                lat: 1,
                lon: 2,
                accuracy: None,
            }),
            ..sighting(d.eid())
        }],
        uplinks: vec![Uplink {
            eid: d.eid(),
            age: Some(1),
            msg: uplink.msg,
        }],
        downlink_budget: Some(100),
        carry_time: Some(100),
    };
    let good = r.encode().unwrap();
    for i in 0..good.len() {
        for bit in 0..8 {
            let mut b = good.clone();
            b[i] ^= 1 << bit;
            w.s.sync(w.now, w.gw, &b, &mut w.app);
        }
        w.s.sync(w.now, w.gw, &good[..i], &mut w.app);
    }
    w.check();
}

#[cfg(feature = "blob")]
#[test]
fn blob_resources() {
    use courier_core::blob::{block_hash, unit_len, verify_block};
    let mut w = World::with(|c| c.blobs = true);
    let data: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
    let r = w.s.add_blob(data.clone()).unwrap();
    assert_eq!(r.size, 9000);
    let map = w.s.blob_map(&r.id).unwrap();
    assert_eq!(block_hash(map), r.id);
    assert_eq!(Some(map.len() as u32), unit_len(r.size, 0));
    for (i, b) in data.chunks(4096).enumerate() {
        assert!(verify_block(map, i as u32, b));
    }
    assert_eq!(w.s.blob_data(&r.id), Some(&data[..]));
    assert_eq!(w.s.blob_map(&[0; 16]), None);
    assert_eq!(w.s.add_blob(vec![]), Err(Error::TooLarge));
    assert_eq!(w.s.add_blob(vec![0; (1 << 20) + 1]), Err(Error::TooLarge));
    assert!(w.s.remove_blob(&r.id) && !w.s.remove_blob(&r.id));
    // A server whose `consent` offers no blobs serves none.
    let mut w = World::with(|c| c.blobs = false);
    let r = w.s.add_blob(data).unwrap();
    assert_eq!(w.s.blob_map(&r.id), None);
}

/// Review finding: a registered device sends the `message_1` of another device as its own key
/// update. The unprotected handshake of the other device still gets its `message_2`
/// (Section 8.3).
#[test]
fn foreign_key_update_does_not_block_message_1() {
    let mut w = World::new();
    let mut attacker = w.enrol(1);
    let mut victim = Dev::new(2);
    w.s.add_device(&victim.cred).unwrap();
    let (s, m1) = victim.message_1();
    let u = attacker.up(CODE_POST, &m1_body(&m1));
    let r = w.up(attacker.eid(), &u.msg).msg.unwrap();
    assert_eq!(attacker.open(&u, &r).unwrap().0, CODE_CHANGED);
    // An honest gateway brings the genuine message_1 from another address, 71 h later.
    w.from(GW2);
    w.at(Duration::from_hours(71));
    let mut out = [0; 256];
    let n = transport::message_1_request(&[0xaa, 0xbb], &m1, &mut out).unwrap();
    let hs = courier_core::ids::eid_hs(&m1);
    let a = w.up(hs, &out[..n]).msg.expect("message_2 for the victim");
    // A copy gets the same stored message_2.
    assert_eq!(w.up(hs, &out[..n]).msg.unwrap(), a);
    // The victim completes its handshake with this message_2.
    let msg = Message::parse(&a).unwrap();
    let m2 = transport::parse_message_2_body(msg.code, &msg.body)
        .unwrap()
        .to_vec();
    let (h, m3) = victim.message_3(&s, &m2, &w.s.identity.cred_r.clone());
    let m = victim.combined(&h, &m3);
    assert!(w.up(hs, &m).msg.is_some());
}

/// Key updates of two devices with the same `message_1` are two sessions.
#[test]
fn key_updates_with_the_same_message_1_are_separate() {
    let mut w = World::new();
    let mut a = w.enrol(1);
    let mut b = w.enrol(2);
    let (_s, m1) = a.message_1();
    let u = b.up(CODE_POST, &m1_body(&m1));
    let r = w.up(b.eid(), &u.msg).msg.unwrap();
    assert_eq!(b.open(&u, &r).unwrap().0, CODE_CHANGED);
    let u = a.up(CODE_POST, &m1_body(&m1));
    let r = w.up(a.eid(), &u.msg).msg.unwrap();
    assert_eq!(a.open(&u, &r).unwrap().0, CODE_CHANGED);
}

/// A gateway reports an uplink of device a with the EID of device b. The EID is no evidence for
/// the window of device a (Section 3.3).
#[test]
fn eid_of_another_device_is_no_evidence_for_the_sender() {
    let mut w = World::new();
    let mut a = w.enrol(1); // n = 1000
    let b = w.enrol(2);
    let key = to_key(&a.id).unwrap();
    let before = w.s.devices[&key].profile.evidence.unwrap();
    let u = a.data(b"1");
    let r = w.up(b.eid_at(1030), &u.msg);
    assert!(r.msg.is_some(), "the uplink itself is processed");
    assert_eq!(w.s.devices[&key].profile.evidence.unwrap(), before);
    // The own EID with the same counter value is evidence.
    let u = a.data(b"2");
    w.up(a.eid_at(1030), &u.msg);
    assert_ne!(w.s.devices[&key].profile.evidence.unwrap(), before);
}

/// Section 8.3: when the server creates NEXT, it deletes the older key update sessions of the
/// device. A newer session stays and can replace NEXT.
#[test]
fn newer_key_update_session_survives_an_older_one() {
    let mut w = World::new();
    let mut d = w.enrol(1);
    let all: Vec<_> = (0..3).map(|_| w.key_update_combined(&mut d)).collect();
    assert_eq!(w.s.sessions.len(), 1 + 3);
    // The middle one creates NEXT. The oldest session ends, the newest one stays.
    assert!(w.up(eid(1), &all[1]).msg.is_some());
    assert_eq!(w.s.sessions.len(), 1 + 2);
    assert_eq!(w.up(eid(1), &all[0]), DONE);
    assert!(w.up(eid(1), &all[2]).msg.is_some());
}

/// Section 8.3: the default limit is 1000 pending sessions of unprotected handshakes per source
/// prefix. Session 1001 removes the oldest one of the prefix.
#[test]
fn default_limit_of_1000_pending_sessions_per_prefix() {
    assert_eq!(crate::Limits::default().sessions_per_prefix, 1000);
    let mut w = World::with(|c| {
        // The limits of the sync rate are not the subject.
        c.limits.sync_burst = 100_000;
        c.limits.handshakes_per_sync = 100_000;
    });
    let mut d = Dev::new(1);
    let request = |d: &mut Dev| {
        let (_, m1) = d.message_1();
        let mut out = [0; 256];
        let n = transport::message_1_request(&[1], &m1, &mut out).unwrap();
        (courier_core::ids::eid_hs(&m1), out[..n].to_vec())
    };
    let first = request(&mut d);
    let m2 = w.up(first.0, &first.1).msg.unwrap();
    for _ in 1..1000 {
        let r = request(&mut d);
        assert!(w.up(r.0, &r.1).msg.is_some());
    }
    assert_eq!(w.s.sessions.len(), 1000);
    // The oldest session is still there: a copy gets the stored message_2.
    assert_eq!(w.up(first.0, &first.1).msg.unwrap(), m2);
    let r = request(&mut d);
    assert!(w.up(r.0, &r.1).msg.is_some());
    assert_eq!(w.s.sessions.len(), 1000);
    // The oldest session ended: its message_1 creates a new session with another message_2.
    assert_ne!(w.up(first.0, &first.1).msg.unwrap(), m2);
}

// --- Observer -------------------------------------------------------------------------------

type Seen<T> = std::sync::Arc<std::sync::Mutex<Vec<T>>>;
/// `message_1_hash`; device, `C_I`, `C_R`; stored form of the keys.
#[cfg(feature = "keylog")]
type Keys = ([u8; 32], [Vec<u8>; 3], [u8; 56]);

#[derive(Clone, Default)]
struct Observer {
    syncs: Seen<(Instant, IpAddr, Vec<u8>, SyncReply)>,
    #[cfg(feature = "keylog")]
    keys: Seen<Keys>,
}

impl Tap for Observer {
    fn sync(&mut self, now: Instant, source: IpAddr, body: &[u8], reply: &SyncReply) {
        let call = (now, source, body.to_vec(), reply.clone());
        self.syncs.lock().unwrap().push(call);
    }
    #[cfg(feature = "keylog")]
    fn context_set(&mut self, _: Instant, k: &crate::KeyExport<'_>) {
        let ids = [k.device.to_vec(), k.c_i.to_vec(), k.c_r.to_vec()];
        let keys = (*k.message_1_hash, ids, k.keys.to_bytes());
        self.keys.lock().unwrap().push(keys);
    }
}

#[test]
fn the_observer_sees_every_reply() {
    let mut w = World::with(|c| {
        c.limits.sync_burst = 2;
        c.limits.syncs_per_minute = 6;
    });
    let seen = Observer::default();
    assert!(w.s.set_tap(Some(Box::new(seen.clone()))).is_none());
    let good = SyncRequest::default().encode().unwrap();
    let calls = [
        (GW, good.clone()),
        (GW, b"garbage".to_vec()),
        (GW, good.clone()),
        (GW2, vec![0; 65_537]),
    ];
    let replies = calls.clone().map(|(ip, body)| {
        let ip = ip.parse().unwrap();
        (T0, ip, body.clone(), w.s.sync(T0, ip, &body, &mut w.app))
    });
    assert!(matches!(replies[0].3, SyncReply::Ok(_)));
    assert_eq!(replies[1].3, SyncReply::Rejected);
    assert!(matches!(replies[2].3, SyncReply::Overloaded { .. }));
    assert_eq!(replies[3].3, SyncReply::TooLarge);
    assert_eq!(*seen.syncs.lock().unwrap(), replies);
    assert!(w.s.set_tap(None).is_some());
}

#[cfg(feature = "keylog")]
#[test]
fn the_observer_gets_the_keys_of_each_stored_context_set() {
    let mut w = World::new();
    let seen = Observer::default();
    w.s.set_tap(Some(Box::new(seen.clone())));
    let mut d = Dev::new(1);
    w.s.add_device(&d.cred).unwrap();

    let (s, m2, request) = w.m2(&mut d);
    let message = Message::parse(&request).unwrap();
    let hash = sha256(transport::parse_message_1_body(message.code, &message.body).unwrap());
    let (h, m3) = d.message_3(&s, &m2, &w.s.identity.cred_r.clone());
    let combined = d.combined(&h, &m3);
    let mut bad = combined.clone();
    *bad.last_mut().unwrap() ^= 1;
    w.up(eid(1), &bad);
    assert!(seen.keys.lock().unwrap().is_empty(), "nothing is stored");

    let a = w.up(eid(1), &combined);
    let ids = [d.id.0.clone(), h.c_i.to_vec(), h.c_r.to_vec()];
    let first = [(hash, ids, h.keys.to_bytes())];
    assert_eq!(*seen.keys.lock().unwrap(), first);
    // A repeated request gets the stored response and gives no second report.
    w.up(eid(2), &combined);
    assert_eq!(seen.keys.lock().unwrap().len(), 1);

    d.activate(w.now, &a.msg.unwrap());
    w.control(&mut d);
    w.key_update(&mut d);
    let keys = seen.keys.lock().unwrap();
    assert_eq!(keys.len(), 2, "the key update has its own keys");
    assert_eq!(keys[1].1[0], d.id.0);
    assert_ne!(keys[1].2, first[0].2);
}

// --- Wait (Section 6.8) ---------------------------------------------------------------------

mod wait {
    use super::*;
    use courier_core::sync::{Near, WaitRequest};

    fn world() -> World {
        World::with(|c| c.wait = true)
    }

    impl World {
        fn wait(&mut self, near: &[(Eid, &[[u8; 8]])]) -> WaitReply {
            let near = near.iter().map(|(eid, held)| Near {
                eid: *eid,
                held: held.to_vec(),
            });
            let request = WaitRequest {
                near: near.collect(),
                downlink_budget: None,
            };
            let body = request.encode().unwrap();
            self.s.open_wait(self.now, self.gw, &body, &mut self.app)
        }
        fn open(&mut self, eid: Eid) -> WaitId {
            match self.wait(&[(eid, &[])]) {
                WaitReply::Open(id) => id,
                other => panic!("{other:?}"),
            }
        }
        fn answers(&mut self) -> Vec<(WaitId, SyncResponse)> {
            self.s.take_answers(self.now)
        }
        fn now(&mut self, near: &[(Eid, &[[u8; 8]])]) -> SyncResponse {
            match self.wait(near) {
                WaitReply::Now(r) => r,
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_request_ends_the_wait() {
        let mut w = world();
        let mut d = w.enrol(1);
        let other = w.enrol(2);
        let (id, _foreign) = (w.open(d.eid()), w.open(other.eid()));
        assert!(w.answers().is_empty());
        w.send(&d, b"call").unwrap();
        // The host looks at once.
        assert_eq!(w.s.next_deadline(), Some(Instant::ZERO));
        let a = w.answers();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, id);
        let r = &a[0].1;
        assert_eq!((r.results.len(), r.sighting_interval), (0, None));
        assert_eq!(r.downlinks.len(), 1);
        let down = &r.downlinks[0];
        assert_eq!(down.tags, [d.eid().tag()]);
        assert!(down.wake && down.response_to.is_none());
        assert_eq!(w.s.open_waits(), 1);
        assert!(!w.s.close_wait(id), "the answer closed it");
        // The same bytes as in a sync, and the device executes them once.
        assert_eq!(w.sight(d.eid(), None).downlinks[0].msg, down.msg);
        let answer = d.receive(w.now, &down.msg).unwrap();
        w.up(d.eid(), &answer);
        assert_eq!(w.app.done.len(), 1);
        assert_eq!(d.executed, [b"call".to_vec()]);
        // Nothing waits now.
        w.at(Duration::from_secs(60));
        assert!(w.answers().is_empty());
        w.open(d.eid());
    }

    #[test]
    fn a_pending_request_answers_at_once_unless_the_gateway_holds_it() {
        let mut w = world();
        let d = w.enrol(1);
        w.send(&d, b"x").unwrap();
        let r = w.now(&[(d.eid(), &[])]);
        let id = msg_id(&r.downlinks[0].msg);
        assert!(matches!(w.wait(&[(d.eid(), &[id])]), WaitReply::Open(_)));
        // The EID changed. The gateway needs the new tag and gets no other one.
        let new = d.eid_at(d.n + 1);
        let r = w.now(&[(d.eid(), &[id]), (new, &[])]);
        assert_eq!(r.downlinks[0].tags, [new.tag()]);
        // A second request ends the wait of a gateway that holds the first one.
        w.send(&d, b"y").unwrap();
        let a = w.answers();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].1.downlinks.len(), 1);
        assert_ne!(msg_id(&a[0].1.downlinks[0].msg), id);
    }

    #[test]
    fn a_wait_gives_no_more_than_a_sync() {
        let mut w = world();
        let mut d = w.enrol(1);
        let _other = w.enrol(2);
        w.send(&d, b"x").unwrap();
        // EIDs that the gateway did not hear, or that are outside of the window.
        for e in [eid(9), d.eid_at(d.n + 5000)] {
            assert!(matches!(w.wait(&[(e, &[])]), WaitReply::Open(_)));
        }
        // No late response: the server gives it once, to a sync.
        w.app.later = true;
        let u = d.data(b"later");
        assert_eq!(w.up(d.eid(), &u.msg).status, UpStatus::ResponseFollows);
        let h = *w.app.handles.last().unwrap();
        let answer = w.app.answer.clone();
        w.s.respond(w.now, h, answer).unwrap();
        let r = w.now(&[(d.eid(), &[])]);
        assert_eq!(r.downlinks.len(), 1);
        assert!(r.downlinks[0].response_to.is_none());
        let r = w.sight(d.eid(), None);
        assert_eq!(r.downlinks.len(), 2, "the sync still gives both");
        // A wait is no evidence and no sighting.
        w.app.sightings.clear();
        let low = |w: &World| w.s.devices[&to_key(&d.id).unwrap()].profile.evidence;
        let before = low(&w);
        w.now(&[(d.eid_at(d.n + 1), &[])]);
        assert_eq!(low(&w), before);
        assert!(w.app.sightings.is_empty());
        // A removed device and an abandoned request end everything.
        let id = w.open(eid(9));
        w.s.remove_device(&d.id).unwrap();
        assert!(matches!(w.wait(&[(d.eid(), &[])]), WaitReply::Open(_)));
        assert!(w.s.close_wait(id));
    }

    #[test]
    fn hostile_waits_delay_a_request_by_5_s_at_most() {
        let mut w = world();
        let d = w.enrol(1);
        let mut first = BTreeSet::new();
        for _ in 0..20 {
            let hostile: Vec<_> = (0..20).map(|_| w.open(d.eid())).collect();
            let honest = w.open(d.eid());
            let h = w.send(&d, b"x").unwrap();
            let a = w.answers();
            assert_eq!(a.len(), 1, "one gateway at first");
            first.insert(hostile.iter().position(|i| *i == a[0].0));
            let mut got = a[0].0 == honest;
            // The hostile gateways come again and take the request again.
            for _ in 0..4 {
                w.at(Duration::from_secs(1));
                w.now(&[(d.eid(), &[])]);
                got |= w.answers().iter().any(|x| x.0 == honest);
            }
            assert_eq!(w.s.next_deadline(), Some(w.now + Duration::from_secs(1)));
            w.at(Duration::from_secs(1));
            let all = w.answers();
            assert_eq!(all.len(), 20, "then all others at once");
            assert!(got || all.iter().any(|x| x.0 == honest));
            assert!(all.iter().all(|x| x.1.downlinks.len() == 1));
            w.s.abandon(w.now, h).unwrap();
            assert_eq!(w.s.open_waits(), 0);
            if first.len() > 3 {
                break;
            }
        }
        assert!(first.len() > 3, "the choice is random: {first:?}");
    }

    #[test]
    fn a_verified_response_or_the_end_of_the_request_keeps_the_others_waiting() {
        let mut w = world();
        let mut d = w.enrol(1);
        for end in ["response", "abandon", "sync"] {
            let ids = [w.open(d.eid()), w.open(d.eid())];
            let h = w.send(&d, b"x").unwrap();
            if end == "sync" {
                // A sync got the request first. It counts as the first gateway.
                assert_eq!(w.sight(d.eid(), None).downlinks.len(), 1);
                assert!(w.answers().is_empty());
                w.at(Duration::from_secs(5));
                assert_eq!(w.answers().len(), 2);
                continue;
            }
            let a = w.answers();
            assert_eq!(a.len(), 1);
            if end == "response" {
                let r = d.receive(w.now, &a[0].1.downlinks[0].msg).unwrap();
                w.up(d.eid(), &r);
            } else {
                w.s.abandon(w.now, h).unwrap();
            }
            w.at(Duration::from_secs(5));
            assert!(w.answers().is_empty(), "{end}");
            let closed = ids.iter().filter(|i| w.s.close_wait(**i)).count();
            assert_eq!(closed, 1);
        }
    }

    #[test]
    fn a_repetition_with_an_echo_value_counts_as_new() {
        let mut w = world();
        let mut d = w.enrol(1);
        let id = w.open(d.eid());
        w.send(&d, b"x").unwrap();
        let m = w.answers().remove(0).1.downlinks.remove(0).msg;
        d.answer = (
            CODE_UNAUTHORIZED,
            body(|b| b.option(coap::OPT_ECHO, &[7; 8]).finish()),
        );
        let r = d.receive(w.now, &m).unwrap();
        let WaitReply::Open(next) = w.wait(&[(d.eid(), &[msg_id(&m)])]) else {
            panic!("the gateway holds the request")
        };
        assert_ne!(id, next);
        // The sync that carries the response also carries the repetition.
        let got = w.uplinks(d.eid(), &[&r]);
        let again = got.downlinks.iter().find(|d| d.response_to.is_none());
        assert!(again.is_some_and(|a| a.msg != m));
        assert!(w.answers().is_empty());
        w.at(Duration::from_secs(5));
        assert_eq!(w.answers().len(), 1);
    }

    #[test]
    fn limits_of_open_waits() {
        let mut w = World::with(|c| {
            c.wait = true;
            c.limits.waits_total = 5;
            c.limits.waits_per_prefix = 3;
        });
        let d = w.enrol(1);
        let first = w.open(eid(1));
        w.open(eid(2));
        w.from("192.0.2.200");
        w.open(eid(3));
        let full = WaitReply::Overloaded { retry_after_s: 50 };
        assert_eq!(w.wait(&[(eid(4), &[])]), full, "same /24");
        w.from(GW2);
        w.open(eid(4));
        w.open(eid(5));
        w.from("203.0.113.9");
        assert_eq!(w.wait(&[(eid(6), &[])]), full, "in total");
        // A full server still gives what is pending.
        w.send(&d, b"x").unwrap();
        w.now(&[(d.eid(), &[])]);
        assert!(w.s.close_wait(first));
        w.open(eid(6));
        assert_eq!(w.s.open_waits(), 5);
        // The rate limit of the sync requests also counts wait requests.
        w.s.config.limits.sync_burst = 1;
        w.s.config.limits.syncs_per_minute = 1;
        w.from("203.0.113.77");
        w.wait(&[(eid(6), &[])]);
        let r = w.wait(&[(eid(6), &[])]);
        assert_eq!(r, WaitReply::Overloaded { retry_after_s: 60 });
    }

    #[test]
    fn rejected_waits_and_a_server_without_the_resource() {
        let mut w = world();
        assert!(w.s.consent().wait);
        let source = w.gw;
        for bad in [&b""[..], &[0xa1, 0, 1], &[0xff; 40]] {
            let r = w.s.open_wait(w.now, source, bad, &mut w.app);
            assert_eq!(r, WaitReply::Rejected);
        }
        let r = w.s.open_wait(w.now, source, &[0; 65_537], &mut w.app);
        assert_eq!(r, WaitReply::TooLarge);
        let mut w = World::new();
        assert!(!w.s.consent().wait, "off by default");
        assert_eq!(w.wait(&[(eid(1), &[])]), WaitReply::Rejected);
    }

    #[test]
    fn no_answer_before_the_record_is_durable() {
        let mut w = world();
        let d = w.enrol(1);
        let id = w.open(d.eid());
        // The index is written, the record of the request is not.
        {
            let mut s = w.store.0.borrow_mut();
            let n = s.commits;
            s.fault = Some((n + 1, usize::MAX, Fault::Lost));
        }
        w.send(&d, b"x").unwrap();
        assert!(w.answers().is_empty());
        assert!(matches!(
            w.wait(&[(d.eid(), &[])]),
            WaitReply::Overloaded { .. }
        ));
        w.store.heal();
        w.at(Duration::from_secs(1));
        let a = w.answers();
        assert_eq!((a.len(), a[0].0), (1, id));
    }
}
