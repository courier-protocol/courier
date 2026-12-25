//! Tests of the context sets of device and server against each other, with power loss.

extern crate std;

use crate::cred::{StaticKey, CRED_MAX};
use crate::device::{DeviceContexts, DeviceError, Discard, ProtectedUplink, Received, STORAGE_IDS};
use crate::edhoc::{Accept, Handshake, IdCred, InitiatorSession, ResponderSession, MESSAGE_MAX};
use crate::index::{DownlinkKind, UplinkClass};
use crate::keys::{ContextSet, SetId};
use crate::oscore::OscoreError;
use crate::server::{self, ProtectedDownlink, Role, ServerContexts, ServerError};
use crate::ticket::{verify_combined, CombinedError, TicketError};
use crate::transport;
use core::convert::Infallible;
use courier_core::coap::{
    Body, BodyBuilder, Message, CODE_CHANGED, CODE_CONFLICT, CODE_CONTENT, CODE_POST,
    CODE_UNAUTHORIZED, OPT_OSCORE,
};
use courier_core::io::{Area, Storage, StorageKey};
use courier_core::time::{Duration, Instant};
use rand_core::OsRng;
use std::collections::{BTreeMap, BTreeSet};
use std::vec::Vec;

/// When the power fails during a write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loss {
    /// The write did not happen.
    Before,
    /// The write is durable, but the device does not run any further.
    After,
}

/// Storage with an injected power loss at the n-th write. After the loss every access fails
/// until `reboot`.
#[derive(Clone, Default)]
struct Flash {
    records: BTreeMap<StorageKey, Vec<u8>>,
    writes: usize,
    loss: Option<(usize, Loss)>,
    dead: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PowerLoss;

impl Flash {
    fn reboot(&mut self) {
        self.dead = false;
        self.loss = None;
    }
    fn write(
        &mut self,
        f: impl FnOnce(&mut BTreeMap<StorageKey, Vec<u8>>),
    ) -> Result<(), PowerLoss> {
        if self.dead {
            return Err(PowerLoss);
        }
        let n = self.writes;
        self.writes += 1;
        match self.loss {
            Some((at, kind)) if at == n => {
                self.dead = true;
                if kind == Loss::After {
                    f(&mut self.records);
                }
                Err(PowerLoss)
            }
            _ => {
                f(&mut self.records);
                Ok(())
            }
        }
    }
}

impl Storage for Flash {
    type Error = PowerLoss;
    fn load(&mut self, key: StorageKey, buf: &mut [u8]) -> Result<Option<usize>, PowerLoss> {
        if self.dead {
            return Err(PowerLoss);
        }
        Ok(self.records.get(&key).map(|v| {
            buf[..v.len()].copy_from_slice(v);
            v.len()
        }))
    }
    fn store(&mut self, key: StorageKey, value: &[u8]) -> Result<(), PowerLoss> {
        let v = value.to_vec();
        self.write(|r| {
            r.insert(key, v);
        })
    }
    fn remove(&mut self, key: StorageKey) -> Result<(), PowerLoss> {
        self.write(|r| {
            r.remove(&key);
        })
    }
}

const BASE: u32 = 32;
const T0: Instant = Instant::from_millis(5_000_000);

fn hours(h: u64) -> Duration {
    Duration::from_hours(h)
}

fn payload(p: &[u8]) -> Vec<u8> {
    let mut b = std::vec![0u8; p.len() + 1];
    let n = BodyBuilder::new(&mut b).payload(p).unwrap();
    b.truncate(n);
    b
}

/// A handshake result without EDHOC.
fn handshake(seed: u8) -> Handshake {
    Handshake {
        keys: ContextSet::from_prk_exporter(&[seed; 32]).unwrap(),
        c_i: heapless::Vec::from_slice(&[0]).unwrap(),
        c_r: heapless::Vec::from_slice(&[seed, 2, 3, 4]).unwrap(),
        peer_cred: heapless::Vec::new(),
    }
}

fn ok(_: &server::Commit<'_>) -> Result<(), Infallible> {
    Ok(())
}

/// Response of the server to a combined request.
fn combined_response(hs: &Handshake) -> Vec<u8> {
    let mut out = std::vec![0u8; 64];
    let n = hs
        .base_context()
        .unwrap()
        .protect_response(CODE_CHANGED, &Body::EMPTY, &mut out)
        .unwrap();
    let mut m = std::vec![0x01, CODE_CHANGED, 0x77];
    m.extend_from_slice(&out[..n]);
    m
}

struct Dev {
    ctx: DeviceContexts,
    flash: Flash,
}

/// Owned form of `device::Received`.
#[derive(Debug, PartialEq, Eq)]
enum Got {
    /// Executed: the payload of the request, and the response message.
    Executed(Vec<u8>, Vec<u8>),
    Stored(Vec<u8>),
    Conflict(Vec<u8>),
    Discard(Discard),
}

impl Dev {
    fn new() -> Dev {
        let mut flash = Flash::default();
        let ctx = DeviceContexts::create(BASE, &mut flash).unwrap();
        Dev { ctx, flash }
    }

    fn with_set(seed: u8) -> Dev {
        let mut d = Dev::new();
        d.activate(seed, T0).unwrap();
        d
    }

    fn activate(&mut self, seed: u8, now: Instant) -> Result<SetId, DeviceError<PowerLoss>> {
        let hs = handshake(seed);
        let id = self.ctx.install_pending(&hs, &mut self.flash)?;
        self.complete(&hs, now)?;
        Ok(id)
    }

    fn complete(&mut self, hs: &Handshake, now: Instant) -> Result<(), DeviceError<PowerLoss>> {
        let m = combined_response(hs);
        let msg = Message::parse(&m).unwrap();
        let (mut w, mut p) = ([0u8; 128], [0u8; 128]);
        self.ctx
            .complete_handshake(now, &msg, &mut w, &mut p, &mut self.flash)
            .map(|_| ())
    }

    fn reboot(&mut self) {
        self.flash.reboot();
        self.ctx = DeviceContexts::load(BASE, &mut self.flash)
            .unwrap()
            .expect("state exists");
    }

    fn send(
        &mut self,
        class: UplinkClass,
        data: &[u8],
    ) -> Result<(ProtectedUplink, Vec<u8>), DeviceError<PowerLoss>> {
        let mut out = std::vec![0u8; 256];
        let body = payload(data);
        let u = self.ctx.protect_request(
            class,
            &[1, 2],
            CODE_POST,
            &Body::parse(&body).unwrap(),
            &mut out,
            &mut self.flash,
        )?;
        out.truncate(u.len);
        Ok((u, out))
    }

    fn verify(&mut self, u: &ProtectedUplink, m: &[u8]) -> Result<Vec<u8>, DeviceError<PowerLoss>> {
        let (mut w, mut p) = ([0u8; 256], [0u8; 256]);
        let msg = Message::parse(m).unwrap();
        self.ctx
            .verify_response(u.set, u.index, &msg, &mut w, &mut p, &mut self.flash)
            .map(|r| r.body.payload().to_vec())
    }

    /// Receives a request. If the device executes it, `answer` is the payload of the response.
    fn receive(
        &mut self,
        now: Instant,
        m: &[u8],
        answer: &[u8],
        log: &mut Vec<Vec<u8>>,
    ) -> Result<Got, DeviceError<PowerLoss>> {
        let (mut w, mut p, mut out) = ([0u8; 512], [0u8; 512], [0u8; 512]);
        let msg = Message::parse(m).unwrap();
        match self
            .ctx
            .receive_request(now, &msg, &mut w, &mut p, &mut out, &mut self.flash)?
        {
            Received::Execute {
                mut ticket,
                request,
            } => {
                let content = request.body.payload().to_vec();
                log.push(content.clone());
                let body = payload(answer);
                let r = self.ctx.respond(
                    &mut ticket,
                    CODE_CONTENT,
                    &Body::parse(&body).unwrap(),
                    &mut out,
                    &mut self.flash,
                )?;
                // A response that was not stored is not sent if the power is gone.
                if self.flash.dead {
                    return Err(DeviceError::Storage(PowerLoss));
                }
                Ok(Got::Executed(content, out[..r.len].to_vec()))
            }
            Received::Answer {
                len,
                conflict: false,
            } => Ok(Got::Stored(out[..len].to_vec())),
            Received::Answer {
                len,
                conflict: true,
            } => {
                if self.flash.dead {
                    return Err(DeviceError::Storage(PowerLoss));
                }
                Ok(Got::Conflict(out[..len].to_vec()))
            }
            Received::Discard(d) => Ok(Got::Discard(d)),
        }
    }
}

struct Srv(ServerContexts);

#[derive(Debug, PartialEq, Eq)]
enum SGot {
    Processed {
        content: Vec<u8>,
        response: Vec<u8>,
        activated: bool,
    },
    Stored(Vec<u8>),
    Pending,
    Discard(server::Discard),
}

impl Srv {
    fn new() -> Srv {
        Srv(ServerContexts::new())
    }
    fn next(&mut self, seed: u8, created: u64) -> Result<SetId, ServerError<Infallible>> {
        self.0
            .install_next(&handshake(seed), Instant::from_millis(created), ok)
    }
    /// A server whose set `seed` is CUR.
    fn with_set(seed: u8, dev: &mut Dev) -> Srv {
        let mut s = Srv::new();
        s.next(seed, 1).unwrap();
        let (u, m) = dev.send(UplinkClass::Protocol, b"ctl").unwrap();
        match s.receive(T0, &m, b"r") {
            SGot::Processed {
                response,
                activated: true,
                ..
            } => {
                dev.verify(&u, &response).unwrap();
            }
            other => panic!("{other:?}"),
        }
        s
    }
    fn receive(&mut self, now: Instant, m: &[u8], answer: &[u8]) -> SGot {
        let (mut w, mut p, mut out) = ([0u8; 512], [0u8; 512], [0u8; 512]);
        let msg = Message::parse(m).unwrap();
        match self
            .0
            .receive_request(now, &msg, &mut w, &mut p, &mut out, ok)
            .unwrap()
        {
            server::Received::Process {
                mut ticket,
                request,
                activated,
            } => {
                let content = request.body.payload().to_vec();
                let body = payload(answer);
                let n = self
                    .0
                    .respond(
                        &mut ticket,
                        CODE_CONTENT,
                        &Body::parse(&body).unwrap(),
                        &mut out,
                    )
                    .unwrap();
                SGot::Processed {
                    content,
                    response: out[..n].to_vec(),
                    activated,
                }
            }
            server::Received::Answer { len } => SGot::Stored(out[..len].to_vec()),
            server::Received::Pending => SGot::Pending,
            server::Received::Discard(d) => SGot::Discard(d),
        }
    }
    fn send(
        &mut self,
        kind: DownlinkKind,
        data: &[u8],
    ) -> Result<(ProtectedDownlink, Vec<u8>), ServerError<Infallible>> {
        let mut out = std::vec![0u8; 256];
        let body = payload(data);
        let d = self.0.protect_request(
            kind,
            &[9; 8],
            CODE_POST,
            &Body::parse(&body).unwrap(),
            &mut out,
            ok,
        )?;
        out.truncate(d.len);
        Ok((d, out))
    }
    fn verify(
        &mut self,
        d: &ProtectedDownlink,
        m: &[u8],
    ) -> Result<(u8, Vec<u8>), ServerError<Infallible>> {
        let (mut w, mut p) = ([0u8; 256], [0u8; 256]);
        let msg = Message::parse(m).unwrap();
        self.0
            .verify_response(d.set, d.index, &msg, &mut w, &mut p)
            .map(|r| (r.code, r.body.payload().to_vec()))
    }
}

/// The same message with another token.
fn with_token(m: &[u8], token: &[u8]) -> Vec<u8> {
    let tkl = (m[0] & 0x0f) as usize;
    let mut v = std::vec![token.len() as u8, m[1]];
    v.extend_from_slice(token);
    v.extend_from_slice(&m[2 + tkl..]);
    v
}

fn oscore_option(m: &[u8]) -> Vec<u8> {
    Message::parse(m)
        .unwrap()
        .body
        .option(OPT_OSCORE)
        .unwrap()
        .to_vec()
}

// --- Power loss -----------------------------------------------------------------------------

/// Section 8.4: no uplink index protects two messages, whatever write the power loss hits.
#[test]
fn power_loss_never_repeats_an_uplink_index() {
    let start = Dev::with_set(1);
    let first = start.flash.writes;
    let mut points = 0;
    for loss in [Loss::Before, Loss::After] {
        for at in first.. {
            let mut dev = Dev {
                ctx: DeviceContexts::load(BASE, &mut start.flash.clone())
                    .unwrap()
                    .unwrap(),
                flash: start.flash.clone(),
            };
            dev.flash.loss = Some((at, loss));
            // kid -> message that left the device
            let mut sent: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
            let mut highest = None;
            let mut reboots = 0;
            for k in 0u32..60 {
                // Every message has other content, so a repeated index would show.
                match dev.send(UplinkClass::Application, &k.to_be_bytes()) {
                    Ok((u, m)) => {
                        assert!(
                            Some(u.index) > highest,
                            "index {} after {highest:?}",
                            u.index
                        );
                        highest = Some(u.index);
                        assert!(
                            sent.insert(oscore_option(&m), m).is_none(),
                            "kid used twice"
                        );
                        dev.complete_index(&u);
                    }
                    Err(DeviceError::Storage(PowerLoss)) => {}
                    Err(e) => panic!("{e:?}"),
                }
                if dev.flash.dead {
                    reboots += 1;
                    dev.reboot();
                }
            }
            if reboots == 0 {
                break; // `at` is behind the last write of the scenario
            }
            points += 1;
        }
    }
    assert!(points >= 8, "{points} points");
}

impl Dev {
    /// Completes an uplink with a genuine response.
    fn complete_index(&mut self, u: &ProtectedUplink) {
        let keys = self.ctx.current_keys().unwrap().clone();
        let mut out = [0u8; 64];
        let n = crate::OscoreContext::derived(&keys, crate::Direction::Uplink, u.index)
            .protect_response(CODE_CHANGED, &Body::EMPTY, &mut out)
            .unwrap();
        let mut m = std::vec![0x02, CODE_CHANGED, 1, 2];
        m.extend_from_slice(&out[..n]);
        // A power loss in the write of U does not reject the response.
        assert_eq!(self.verify(u, &m), Ok(Vec::new()));
    }
}

/// The power fails after the reservation is stored and before the index is used, and again at
/// every later boot.
#[test]
fn power_loss_between_store_and_use() {
    let mut dev = Dev::with_set(1);
    let mut highest = None;
    for round in 0..10 {
        // The write succeeds, but the function returns no index.
        dev.flash.loss = Some((dev.flash.writes, Loss::After));
        assert_eq!(
            dev.send(UplinkClass::Protocol, b"lost").map(|_| ()),
            Err(DeviceError::Storage(PowerLoss))
        );
        dev.reboot();
        let (u, _) = dev.send(UplinkClass::Protocol, b"sent").unwrap();
        assert!(Some(u.index) > highest, "round {round}");
        highest = Some(u.index);
        dev.complete_index(&u);
        dev.reboot();
    }
    // Without a reboot the device can retry after a failed write. The index is the same,
    // because nothing left the function.
    let mut dev = Dev::with_set(1);
    let writes = dev.flash.writes;
    dev.flash.loss = Some((writes, Loss::Before));
    assert!(dev.send(UplinkClass::Protocol, b"x").is_err());
    dev.flash.reboot();
    assert_eq!(dev.send(UplinkClass::Protocol, b"x").unwrap().0.index, 0);
}

/// Sections 5.4 and 8.4: the device executes no request twice, and copies of one request never
/// get two different responses.
#[test]
fn power_loss_never_executes_a_downlink_twice() {
    let mut start = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut start);
    let requests: Vec<Vec<u8>> = (0..3u8)
        .map(|i| srv.send(DownlinkKind::Normal, &[i; 5]).unwrap().1)
        .collect();
    let first = start.flash.writes;
    let mut points = 0;
    for loss in [Loss::Before, Loss::After] {
        for at in first.. {
            let mut dev = Dev {
                ctx: DeviceContexts::load(BASE, &mut start.flash.clone())
                    .unwrap()
                    .unwrap(),
                flash: start.flash.clone(),
            };
            dev.flash.loss = Some((at, loss));
            let mut log = Vec::new();
            let mut responses: BTreeMap<usize, BTreeSet<Vec<u8>>> = BTreeMap::new();
            let mut reboots = 0;
            for round in 0..3u8 {
                for (i, m) in requests.iter().enumerate() {
                    // The answer differs per round: a second execution would show.
                    match dev.receive(T0, m, &[0x40 + round; 3], &mut log) {
                        Ok(Got::Executed(_, r) | Got::Stored(r) | Got::Conflict(r)) => {
                            responses.entry(i).or_default().insert(r);
                        }
                        Ok(Got::Discard(d)) => assert_eq!(d, Discard::NoResponse),
                        Err(e) => assert_eq!(e, DeviceError::Storage(PowerLoss)),
                    }
                    if dev.flash.dead {
                        reboots += 1;
                        dev.reboot();
                    }
                }
            }
            let unique: BTreeSet<_> = log.iter().collect();
            assert_eq!(
                unique.len(),
                log.len(),
                "executed twice: loss {loss:?} at {at}"
            );
            for (i, r) in &responses {
                assert_eq!(r.len(), 1, "two responses to request {i}");
            }
            // Execution order is the index order.
            assert!(log.windows(2).all(|w| w[0] < w[1]));
            if reboots == 0 {
                assert_eq!(log.len(), 3);
                break;
            }
            points += 1;
        }
    }
    assert_eq!(points, 2 * 2 * 3); // 3 requests, a record and a response each
}

/// Section 8.5: a power loss at any write of a key update leaves the old or the new set active,
/// both usable, and never a set with a wrong role.
#[test]
fn power_loss_during_key_update() {
    // CUR = set 1 with some used indexes, PREV expired.
    let mut start = Dev::with_set(1);
    for k in 0..5u8 {
        let (u, _) = start.send(UplinkClass::Application, &[k]).unwrap();
        start.complete_index(&u);
    }
    let first = start.flash.writes;
    let (mut old, mut new) = (0, 0);
    for loss in [Loss::Before, Loss::After] {
        for at in first.. {
            let mut dev = Dev {
                ctx: DeviceContexts::load(BASE, &mut start.flash.clone())
                    .unwrap()
                    .unwrap(),
                flash: start.flash.clone(),
            };
            dev.flash.loss = Some((at, loss));
            let hs = handshake(2);
            let result = dev
                .ctx
                .install_pending(&hs, &mut dev.flash)
                .and_then(|_| dev.complete(&hs, T0 + hours(1)))
                .and_then(|_| dev.ctx.expire(T0 + hours(98), &mut dev.flash));
            let lost = dev.flash.dead;
            dev.reboot();
            let keys = dev.ctx.current_keys().unwrap().clone();
            if keys == handshake(2).keys {
                new += 1;
                // The old set is PREV or was deleted after 96 h.
                assert!(dev.ctx.pending().is_none());
                // The new set starts at index 0.
                assert_eq!(dev.send(UplinkClass::Protocol, b"a").unwrap().0.index, 0);
            } else {
                old += 1;
                assert!(keys == handshake(1).keys);
                assert!(dev.ctx.previous().is_none());
                // The indexes of the old set continue.
                assert!(dev.send(UplinkClass::Protocol, b"a").unwrap().0.index >= 5);
                // The handshake can finish later: the response arrives again, or `message_2`.
                if dev.ctx.pending().is_none() {
                    dev.ctx.install_pending(&hs, &mut dev.flash).unwrap();
                }
                dev.complete(&hs, T0 + hours(1)).unwrap();
                assert!(*dev.ctx.current_keys().unwrap() == handshake(2).keys);
            }
            // After 96 h only one set is left in the storage.
            dev.ctx.expire(T0 + hours(98), &mut dev.flash).unwrap();
            dev.reboot();
            let stored = dev.flash.records.values().filter(|v| v.len() == 76).count();
            assert_eq!(
                (stored, dev.ctx.previous()),
                (1, None),
                "loss {loss:?} at {at}"
            );
            if !lost {
                assert_eq!(result, Ok(()));
                break;
            }
        }
    }
    assert!(old >= 8 && new >= 4, "old {old} new {new}");
}

// --- Duplicates, order, windows -------------------------------------------------------------

/// Section 5.4 in the device.
#[test]
fn device_duplicate_rule() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let mut log = Vec::new();
    let (d, m) = srv.send(DownlinkKind::Normal, b"open").unwrap();

    // A changed copy arrives first. It fails and does not block the genuine request.
    let mut bad = m.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        dev.receive(T0, &bad, b"r", &mut log),
        Ok(Got::Discard(Discard::Verify))
    );
    let Got::Executed(content, r) = dev.receive(T0, &m, b"r1", &mut log).unwrap() else {
        panic!()
    };
    assert_eq!(content, b"open");
    assert_eq!(srv.verify(&d, &r), Ok((CODE_CONTENT, b"r1".to_vec())));
    // A copy with another token gets the stored response with its own token, also after a
    // reboot. A changed outer code has no effect.
    dev.reboot();
    let mut copy = with_token(&m, &[7, 7, 7]);
    copy[1] = 0x05;
    assert_eq!(
        dev.receive(T0, &copy, b"r2", &mut log),
        Ok(Got::Stored(with_token(&r, &[7, 7, 7])))
    );
    // A copy with another payload gets nothing.
    assert_eq!(
        dev.receive(T0, &bad, b"r", &mut log),
        Ok(Got::Discard(Discard::OtherContent))
    );
    assert_eq!(log.len(), 1);

    // After 96 h the response is deleted and only the record stays.
    dev.ctx.expire(T0 + hours(95), &mut dev.flash).unwrap();
    assert!(matches!(
        dev.receive(T0 + hours(95), &m, b"r", &mut log),
        Ok(Got::Stored(_))
    ));
    assert_eq!(
        dev.receive(T0 + hours(96), &m, b"r", &mut log),
        Ok(Got::Discard(Discard::NoResponse))
    );
    let bodies = |f: &Flash| {
        f.records
            .keys()
            .filter(|k| k.area == Area::ResponseCache)
            .count()
    };
    assert_eq!(bodies(&dev.flash), 1);
    dev.ctx.expire(T0 + hours(96), &mut dev.flash).unwrap();
    assert_eq!(bodies(&dev.flash), 0);
    dev.reboot();
    assert_eq!(
        dev.receive(T0 + hours(97), &m, b"r", &mut log),
        Ok(Got::Discard(Discard::NoResponse))
    );
    let writes = dev.flash.writes;
    dev.ctx.expire(T0 + hours(97), &mut dev.flash).unwrap();
    assert_eq!(
        dev.flash.writes, writes,
        "an expired entry causes no further write"
    );

    // Messages without the exact option form.
    let mut long_piv = std::vec![0x01, CODE_POST, 0x55];
    let mut b = [0u8; 64];
    let mut opt = oscore_option(&m);
    opt[0] = 0x0a;
    opt.insert(1, 0);
    let n = BodyBuilder::new(&mut b)
        .option(OPT_OSCORE, &opt)
        .payload(&[0; 20])
        .unwrap();
    long_piv.extend_from_slice(&b[..n]);
    for bad in [&long_piv[..], &[0x00, CODE_POST], &r] {
        assert_eq!(
            dev.receive(T0, bad, b"r", &mut log),
            Ok(Got::Discard(Discard::Format))
        );
    }
    // Requests of another device.
    let mut other = Dev::with_set(9);
    let mut other_srv = Srv::with_set(9, &mut other);
    let (_, foreign) = other_srv.send(DownlinkKind::Normal, b"x").unwrap();
    assert_eq!(
        dev.receive(T0, &foreign, b"r", &mut log),
        Ok(Got::Discard(Discard::UnknownKid))
    );
}

/// Section 5.5: index order, 4.09 for a lower index, and the 4 stored responses.
#[test]
fn device_order_rule_and_cache_slots() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let mut log = Vec::new();
    let r: Vec<_> = (0..4u8)
        .map(|i| srv.send(DownlinkKind::Normal, &[i]).unwrap())
        .collect();
    assert!(matches!(
        dev.receive(T0, &r[2].1, b"2", &mut log),
        Ok(Got::Executed(..))
    ));
    let Ok(Got::Conflict(c)) = dev.receive(T0, &r[0].1, b"0", &mut log) else {
        panic!()
    };
    assert_eq!(srv.verify(&r[0].0, &c), Ok((CODE_CONFLICT, Vec::new())));
    // The 4.09 is stored for copies, also after a reboot.
    dev.reboot();
    assert_eq!(dev.receive(T0, &r[0].1, b"0", &mut log), Ok(Got::Stored(c)));
    assert!(matches!(
        dev.receive(T0, &r[3].1, b"3", &mut log),
        Ok(Got::Executed(..))
    ));
    assert!(matches!(
        dev.receive(T0, &r[1].1, b"1", &mut log),
        Ok(Got::Conflict(_))
    ));
    assert_eq!(log, [[2u8], [3]]);
    for (d, _) in &r {
        srv.0.abandon(d.set, d.index);
    }
    // Further requests replace the entries with the lowest indexes. Index 4 is below top - 4
    // and not processed: it is discarded.
    let late = srv.send(DownlinkKind::Normal, b"late").unwrap();
    srv.0.abandon(late.0.set, late.0.index);
    let mut more = Vec::new();
    for i in 5..9u8 {
        let s = srv.send(DownlinkKind::Normal, &[i]).unwrap();
        srv.0.abandon(s.0.set, s.0.index);
        assert!(matches!(
            dev.receive(T0, &s.1, &[i], &mut log),
            Ok(Got::Executed(..))
        ));
        more.push(s);
    }
    assert_eq!(
        dev.receive(T0, &late.1, b"", &mut log),
        Ok(Got::Discard(Discard::UnknownKid))
    );
    for (_, m) in &r {
        assert_eq!(
            dev.receive(T0, m, b"", &mut log),
            Ok(Got::Discard(Discard::UnknownKid))
        );
    }
    for (_, m) in &more {
        assert!(matches!(
            dev.receive(T0, m, b"", &mut log),
            Ok(Got::Stored(_))
        ));
    }
    assert_eq!(log.len(), 6);
}

/// The 4 highest processed indexes keep their responses also when they are far apart.
#[test]
fn device_cache_outlives_the_index_window() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let mut log = Vec::new();
    let mut all = Vec::new();
    for i in 0..30u8 {
        let s = srv.send(DownlinkKind::Normal, &[i]).unwrap();
        srv.0.abandon(s.0.set, s.0.index);
        all.push(s.1);
    }
    for i in [0usize, 9, 18, 27] {
        assert!(matches!(
            dev.receive(T0, &all[i], b"r", &mut log),
            Ok(Got::Executed(..))
        ));
    }
    for i in [0usize, 9, 18, 27] {
        assert!(
            matches!(dev.receive(T0, &all[i], b"r", &mut log), Ok(Got::Stored(_))),
            "index {i}"
        );
    }
    assert!(matches!(
        dev.receive(T0, &all[28], b"r", &mut log),
        Ok(Got::Executed(..))
    ));
    assert_eq!(
        dev.receive(T0, &all[0], b"r", &mut log),
        Ok(Got::Discard(Discard::UnknownKid))
    );
}

/// Section 5.4 in the server.
#[test]
fn server_duplicate_rule_and_window() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let (u, m) = dev.send(UplinkClass::Application, b"data").unwrap();
    let mut bad = m.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        srv.receive(T0, &bad, b"r"),
        SGot::Discard(server::Discard::Verify)
    );

    // A copy that arrives before the response exists.
    let (mut w, mut p, mut out) = ([0u8; 256], [0u8; 256], [0u8; 256]);
    let msg = Message::parse(&m).unwrap();
    let Ok(server::Received::Process {
        mut ticket,
        activated: false,
        ..
    }) = srv
        .0
        .receive_request(T0, &msg, &mut w, &mut p, &mut out, ok)
    else {
        panic!()
    };
    assert_eq!(srv.receive(T0, &m, b"other"), SGot::Pending);
    let n = srv
        .0
        .respond(&mut ticket, CODE_CHANGED, &Body::EMPTY, &mut out)
        .unwrap();
    let response = out[..n].to_vec();
    assert_eq!(
        srv.receive(T0, &with_token(&m, &[]), b"other"),
        SGot::Stored(with_token(&response, &[]))
    );
    assert_eq!(
        srv.receive(T0, &bad, b"r"),
        SGot::Discard(server::Discard::OtherContent)
    );
    // The ticket protects one response only.
    assert_eq!(
        srv.0
            .respond(&mut ticket, CODE_CONTENT, &Body::EMPTY, &mut out),
        Err(TicketError::Used)
    );
    // A response with a changed byte or of another request does not complete the uplink.
    let mut forged = response.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(
        dev.verify(&u, &forged),
        Err(DeviceError::Oscore(OscoreError::Verify))
    );
    let wrong = ProtectedUplink {
        index: u.index - 1,
        ..u
    };
    assert_eq!(
        dev.verify(&wrong, &response),
        Err(DeviceError::Oscore(OscoreError::Verify))
    );
    let unassigned = ProtectedUplink {
        index: u.index + 1,
        ..u
    };
    assert_eq!(
        dev.verify(&unassigned, &response),
        Err(DeviceError::UnknownRequest)
    );
    assert_eq!(
        dev.verify(&u, &[0x00, CODE_UNAUTHORIZED]),
        Err(DeviceError::Format)
    );
    assert_eq!(dev.verify(&u, &response), Ok(Vec::new()));

    // The stored response survives when the index leaves the window (T - 64), for 96 h.
    let mut skipped = None;
    for k in 0..100u8 {
        let (u, m) = dev.send(UplinkClass::Application, &[k]).unwrap();
        if k == 0 {
            skipped = Some((u, m));
            continue;
        }
        let SGot::Processed { response, .. } = srv.receive(T0 + hours(1), &m, b"") else {
            panic!()
        };
        dev.verify(&u, &response).unwrap();
    }
    assert_eq!(srv.receive(T0 + hours(95), &m, b""), SGot::Stored(response));
    let (su, sm) = skipped.unwrap();
    assert!(dev.ctx.uplink_expired(su.set, su.index));
    assert_eq!(
        srv.receive(T0, &sm, b""),
        SGot::Discard(server::Discard::UnknownKid)
    );
    assert_eq!(srv.0.next_deadline(), Some(T0 + hours(96)));
    assert!(!srv.0.expire(T0 + hours(95)));
    assert!(srv.0.expire(T0 + hours(96)));
    // The copy is out of the window now and causes no second processing.
    assert_eq!(
        srv.receive(T0 + hours(96), &m, b""),
        SGot::Discard(server::Discard::UnknownKid)
    );
}

/// A failed commit changes nothing, and a restored server continues without a second processing.
#[test]
fn server_commit_and_restore() {
    #[derive(Default)]
    struct Db {
        state: Vec<u8>,
        rows: BTreeMap<(SetId, u32), server::ProcessedUplink>,
    }
    impl Db {
        // The transaction that Section 5.4 needs for several instances.
        fn commit(&mut self, c: &server::Commit<'_>) -> Result<(), &'static str> {
            if self.state != c.previous {
                return Err("conflict");
            }
            self.state = c.state.to_vec();
            if let Some(u) = c.uplink {
                self.rows.insert((u.set, u.index), u.clone());
            }
            Ok(())
        }
    }
    let mut dev = Dev::with_set(1);
    let mut a = ServerContexts::new();
    let mut db = Db {
        state: a.to_bytes(),
        ..Default::default()
    };
    a.install_next(&handshake(1), Instant::from_millis(1), |c| db.commit(c))
        .unwrap();
    let mut b = ServerContexts::restore(&db.state, []).unwrap();

    let (u, m) = dev.send(UplinkClass::Protocol, b"once").unwrap();
    let msg = Message::parse(&m).unwrap();
    let (mut w, mut p, mut out) = ([0u8; 256], [0u8; 256], [0u8; 256]);
    // The write fails: the request is not processed, NEXT stays NEXT.
    let r = a.receive_request(T0, &msg, &mut w, &mut p, &mut out, |_| Err("disk"));
    assert_eq!(r.map(|_| ()).unwrap_err(), ServerError::Storage("disk"));
    assert!(a.set(Role::Cur).is_none() && a.set(Role::Next).is_some());
    // Two instances get the same request. Only the first one processes it.
    let Ok(server::Received::Process {
        mut ticket,
        activated,
        ..
    }) = a.receive_request(T0, &msg, &mut w, &mut p, &mut out, |c| db.commit(c))
    else {
        panic!()
    };
    assert!(activated);
    let r = b.receive_request(T0, &msg, &mut w, &mut p, &mut out, |c| db.commit(c));
    assert_eq!(r.map(|_| ()).unwrap_err(), ServerError::Storage("conflict"));
    let n = a
        .respond(&mut ticket, CODE_CHANGED, &Body::EMPTY, &mut out)
        .unwrap();
    let response = out[..n].to_vec();
    let row = a.processed(u.set, u.index).unwrap().clone();
    db.rows.insert((row.set, row.index), row);
    // A downlink index is stored before the bytes are released.
    let body = Body::EMPTY;
    let r = a.protect_request(
        DownlinkKind::Normal,
        &[1; 8],
        CODE_POST,
        &body,
        &mut out,
        |_| Err("disk"),
    );
    assert_eq!(r.unwrap_err(), ServerError::Storage("disk"));
    let d = a
        .protect_request(
            DownlinkKind::Normal,
            &[1; 8],
            CODE_POST,
            &body,
            &mut out,
            |c| db.commit(c),
        )
        .unwrap();
    assert_eq!(d.index, 0);

    // Restart.
    let mut c = Srv(ServerContexts::restore(&db.state, db.rows.values().cloned()).unwrap());
    assert_eq!(c.receive(T0, &m, b"second"), SGot::Stored(response));
    assert_eq!(c.0.open_requests().collect::<Vec<_>>(), [(d.set, 0)]);
    assert_eq!(c.send(DownlinkKind::Normal, b"").unwrap().0.index, 1);
    // Malformed states.
    assert_eq!(db.state.len(), server::STATE_LEN);
    assert!(ServerContexts::restore(&db.state[1..], []).is_none());
    let mut bad = db.state.clone();
    bad[0] = 9;
    assert!(ServerContexts::restore(&bad, []).is_none());
}

// --- Key update -----------------------------------------------------------------------------

/// Section 8.5: the table of steps, with a loss at each step.
#[test]
fn key_update_steps() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let mut log = Vec::new();
    assert!(!dev.ctx.key_update_due(T0 + hours(30 * 24 - 1)));
    assert!(dev.ctx.key_update_due(T0 + hours(30 * 24)));
    assert_eq!(dev.ctx.next_deadline(), Some(T0 + hours(30 * 24)));
    let t1 = T0 + hours(30 * 24);
    // An uplink and a downlink from before the update.
    let (old_u, old_m) = dev.send(UplinkClass::Application, b"old").unwrap();
    let (old_d, old_dm) = srv.send(DownlinkKind::Normal, b"old").unwrap();
    let (old_d2, old_dm2) = srv.send(DownlinkKind::Normal, b"old2").unwrap();

    // The combined request arrives: the server has NEXT and still protects with CUR.
    let hs = handshake(2);
    dev.ctx.install_pending(&hs, &mut dev.flash).unwrap();
    assert!(!dev.ctx.may_start_key_update());
    srv.next(2, 2).unwrap();
    let (d, dm) = srv.send(DownlinkKind::Normal, b"cur").unwrap();
    assert_eq!(d.set, srv.0.set(Role::Cur).unwrap().0);
    // The response is lost. Both sides still talk under the old set.
    assert!(matches!(
        dev.receive(t1, &old_dm, b"o", &mut log),
        Ok(Got::Executed(..))
    ));
    // A forged response does not activate the set.
    let mut forged = combined_response(&hs);
    *forged.last_mut().unwrap() ^= 1;
    let (mut w, mut p) = ([0u8; 128], [0u8; 128]);
    let r = dev.ctx.complete_handshake(
        t1,
        &Message::parse(&forged).unwrap(),
        &mut w,
        &mut p,
        &mut dev.flash,
    );
    assert_eq!(
        r.map(|_| ()).unwrap_err(),
        DeviceError::Oscore(OscoreError::Verify)
    );
    assert!(dev.ctx.pending().is_some());
    // The genuine response activates it.
    dev.complete(&hs, t1).unwrap();
    assert_eq!(dev.complete(&hs, t1), Err(DeviceError::NoContext));
    assert!(dev.ctx.previous().is_some() && !dev.ctx.may_start_key_update());

    // The server does not know that yet: its downlink under the old CUR still executes.
    assert!(matches!(
        dev.receive(t1, &dm, b"c", &mut log),
        Ok(Got::Executed(..))
    ));
    // The first indexed uplink activates the set in the server.
    let (u, m) = dev.send(UplinkClass::Protocol, b"ctl").unwrap();
    assert_eq!(u.index, 0);
    let SGot::Processed {
        response,
        activated: true,
        ..
    } = srv.receive(t1, &m, b"")
    else {
        panic!()
    };
    dev.verify(&u, &response).unwrap();
    assert!(srv.0.set(Role::Next).is_none());
    assert!(*srv.0.set(Role::Cur).unwrap().1 == handshake(2).keys);
    assert_eq!(srv.0.key_sets().count(), 2);
    // Messages under PREV still work: the old uplink with its response.
    let SGot::Processed {
        response,
        activated: false,
        ..
    } = srv.receive(t1, &old_m, b"ok")
    else {
        panic!()
    };
    assert_eq!(dev.verify(&old_u, &response), Ok(b"ok".to_vec()));

    // A request under the new CUR, then a held-back request under PREV: 4.09 (SPEC-GAP).
    let (_, new_dm) = srv.send(DownlinkKind::Normal, b"new").unwrap();
    assert!(matches!(
        dev.receive(t1, &new_dm, b"n", &mut log),
        Ok(Got::Executed(..))
    ));
    let Ok(Got::Conflict(c)) = dev.receive(t1, &old_dm2, b"", &mut log) else {
        panic!()
    };
    assert_eq!(srv.verify(&old_d2, &c).unwrap().0, CODE_CONFLICT);
    // An already executed request under PREV still gets its stored response.
    let Ok(Got::Stored(s)) = dev.receive(t1, &old_dm, b"", &mut log) else {
        panic!()
    };
    assert_eq!(srv.verify(&old_d, &s), Ok((CODE_CONTENT, b"o".to_vec())));
    assert_eq!(log, [&b"old"[..], b"cur", b"new"]);

    // 96 h later both sides delete PREV.
    assert_eq!(dev.ctx.next_deadline(), Some(t1 + hours(96)));
    dev.ctx.expire(t1 + hours(95), &mut dev.flash).unwrap();
    assert!(dev.ctx.previous().is_some());
    dev.reboot();
    dev.ctx.expire(t1 + hours(96), &mut dev.flash).unwrap();
    assert!(dev.ctx.previous().is_none());
    assert!(dev.ctx.uplink_expired(old_u.set, old_u.index));
    assert_eq!(
        dev.receive(t1 + hours(96), &old_dm, b"", &mut log),
        Ok(Got::Discard(Discard::UnknownKid))
    );
    assert!(srv.0.expire(t1 + hours(96)));
    assert_eq!(srv.0.key_sets().count(), 1);
    assert_eq!(
        srv.receive(t1 + hours(96), &old_m, b""),
        SGot::Discard(server::Discard::UnknownKid)
    );
}

/// SPEC-GAP in `receive_request`: a request under PREV after a request under CUR gets 4.09,
/// although its index is the highest one under PREV.
#[test]
fn order_rule_across_a_key_update() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let mut log = Vec::new();
    let (a, ma) = srv.send(DownlinkKind::Normal, b"a").unwrap();
    let (b, mb) = srv.send(DownlinkKind::Normal, b"b").unwrap();
    srv.next(2, 2).unwrap();
    dev.activate(2, T0).unwrap();
    let (_, m) = dev.send(UplinkClass::Protocol, b"ctl").unwrap();
    assert!(matches!(
        srv.receive(T0, &m, b""),
        SGot::Processed {
            activated: true,
            ..
        }
    ));
    let (_, mc) = srv.send(DownlinkKind::Normal, b"c").unwrap();
    // Before a request under CUR, a request under PREV executes.
    let Ok(Got::Executed(_, r)) = dev.receive(T0, &ma, b"", &mut log) else {
        panic!()
    };
    assert!(srv.verify(&a, &r).is_ok());
    assert!(matches!(
        dev.receive(T0, &mc, b"", &mut log),
        Ok(Got::Executed(..))
    ));
    let Ok(Got::Conflict(r)) = dev.receive(T0, &mb, b"", &mut log) else {
        panic!()
    };
    assert_eq!(srv.verify(&b, &r).unwrap().0, CODE_CONFLICT);
    assert_eq!(log, [b"a", b"c"]);
}

/// A cache slot is reused and the power fails before the new response is stored. The slot then
/// holds the response of the older request. The device must not send it for the new one.
#[test]
fn power_loss_before_the_response_is_stored_in_a_reused_slot() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let mut log = Vec::new();
    for i in 0..5u8 {
        let (d, m) = srv.send(DownlinkKind::Normal, &[i]).unwrap();
        srv.0.abandon(d.set, d.index);
        if i < 4 {
            assert!(matches!(
                dev.receive(T0, &m, &[i], &mut log),
                Ok(Got::Executed(..))
            ));
            continue;
        }
        // The record is stored, the response is not.
        dev.flash.loss = Some((dev.flash.writes + 1, Loss::Before));
        assert_eq!(
            dev.receive(T0, &m, &[i], &mut log),
            Err(DeviceError::Storage(PowerLoss))
        );
        dev.reboot();
        assert_eq!(
            dev.flash
                .records
                .keys()
                .filter(|k| k.area == Area::ResponseCache)
                .count(),
            4
        );
        assert_eq!(
            dev.receive(T0, &m, &[i], &mut log),
            Ok(Got::Discard(Discard::NoResponse))
        );
    }
    assert_eq!(log.len(), 5);
}

/// Section 8.3: an old combined request cannot replace a newer set.
#[test]
fn server_order_rule_for_sessions() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev); // session created at 1
    assert_eq!(srv.next(3, 1), Err(ServerError::StaleSession));
    srv.next(4, 10).unwrap();
    assert_eq!(srv.next(5, 9), Err(ServerError::StaleSession));
    assert_eq!(srv.next(5, 10), Err(ServerError::StaleSession));
    let id = srv.next(6, 11).unwrap();
    // The newer session replaced NEXT. CUR did not change.
    assert_eq!(srv.0.set(Role::Next).unwrap().0, id);
    assert!(*srv.0.set(Role::Cur).unwrap().1 == handshake(1).keys);
    // Without CUR the server protects no downlink.
    let mut fresh = Srv::new();
    fresh.next(1, 1).unwrap();
    assert_eq!(
        fresh.send(DownlinkKind::Normal, b"x").map(|_| ()),
        Err(ServerError::NoContext)
    );
}

/// Section 5.3: 4 open requests per binding, counted over CUR and PREV.
#[test]
fn server_limits_open_requests() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let old: Vec<_> = (0..3u8)
        .map(|i| srv.send(DownlinkKind::Normal, &[i]).unwrap().0)
        .collect();
    srv.next(2, 2).unwrap();
    dev.activate(2, T0).unwrap();
    let (_, m) = dev.send(UplinkClass::Protocol, b"ctl").unwrap();
    assert!(matches!(
        srv.receive(T0, &m, b""),
        SGot::Processed {
            activated: true,
            ..
        }
    ));
    srv.send(DownlinkKind::Normal, b"3").unwrap();
    assert_eq!(
        srv.send(DownlinkKind::Normal, b"4").map(|_| ()),
        Err(ServerError::Window)
    );
    assert!(srv.0.abandon(old[0].set, old[0].index));
    assert!(!srv.0.abandon(old[0].set, old[0].index));
    srv.send(DownlinkKind::Normal, b"4").unwrap();
}

/// Section 8.4: two contexts with the same `kid`. Each one is tried.
#[test]
fn equal_kids_in_two_sets() {
    // Two sets with the same K_kid and different OSCORE keys.
    let mut b = handshake(2).keys.to_bytes();
    b[40..].copy_from_slice(&handshake(1).keys.to_bytes()[40..]);
    let twin = Handshake {
        keys: ContextSet::from_bytes(&b),
        ..handshake(2)
    };

    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let mut log = Vec::new();
    let (_, prev_dm) = srv.send(DownlinkKind::Normal, b"prev").unwrap();
    dev.ctx.install_pending(&twin, &mut dev.flash).unwrap();
    let (old_u, old_m) = dev.send(UplinkClass::Application, b"old").unwrap(); // index 1 of set 1
    dev.complete(&twin, T0).unwrap();
    srv.0
        .install_next(&twin, Instant::from_millis(5), ok)
        .unwrap();
    let (_, m0) = dev.send(UplinkClass::Protocol, b"new0").unwrap();
    let (_, m1) = dev.send(UplinkClass::Protocol, b"new1").unwrap(); // index 1 of the twin
    assert_eq!(oscore_option(&old_m), oscore_option(&m1));
    assert!(matches!(
        srv.receive(T0, &m0, b""),
        SGot::Processed {
            activated: true,
            ..
        }
    ));
    let SGot::Processed { content, .. } = srv.receive(T0, &m1, b"") else {
        panic!()
    };
    assert_eq!(content, b"new1");
    // The `kid` of the old uplink equals that of a processed one in CUR. It is still found.
    let SGot::Processed {
        content, response, ..
    } = srv.receive(T0, &old_m, b"y")
    else {
        panic!()
    };
    assert_eq!(content, b"old");
    assert_eq!(dev.verify(&old_u, &response), Ok(b"y".to_vec()));
    // The device finds a request under PREV whose `kid` also exists in CUR.
    assert!(matches!(
        dev.receive(T0, &prev_dm, b"", &mut log),
        Ok(Got::Executed(..))
    ));
}

// --- Storage and limits ---------------------------------------------------------------------

/// Section 8.4, "Loss of state": a missing or changed record is an error, never a fresh state.
#[test]
fn device_corrupt_records() {
    assert!(DeviceContexts::load(BASE, &mut Flash::default())
        .unwrap()
        .is_none());
    let mut dev = Dev::with_set(1);
    dev.send(UplinkClass::Application, b"x").unwrap();
    let keys: Vec<_> = dev.flash.records.keys().copied().collect();
    assert_eq!(keys.len(), 4);
    for k in &keys {
        assert!(k.id >= BASE && k.id < BASE + STORAGE_IDS);
        let mut gone = dev.flash.clone();
        gone.records.remove(k);
        let r = DeviceContexts::load(BASE, &mut gone);
        if k.id == BASE {
            assert!(r.unwrap().is_none());
        } else {
            assert_eq!(r.map(|_| ()), Err(DeviceError::Corrupt), "{k:?}");
        }
        let mut short = dev.flash.clone();
        short.records.get_mut(k).unwrap().pop();
        assert_eq!(
            DeviceContexts::load(BASE, &mut short).map(|_| ()),
            Err(DeviceError::Corrupt)
        );
    }
    // Any change of the role record gives an error or a state, never a panic.
    let roles = dev.flash.records[&keys[0]].clone();
    for i in 0..roles.len() {
        for v in [0u8, 1, 2, 3, 0x7f, 0xff] {
            let mut f = dev.flash.clone();
            f.records.get_mut(&keys[0]).unwrap()[i] = v;
            let _ = DeviceContexts::load(BASE, &mut f);
        }
    }
    DeviceContexts::delete(BASE, &mut dev.flash).unwrap();
    assert!(dev.flash.records.is_empty());
}

#[test]
fn device_window_and_failed_calls_use_no_index() {
    let mut dev = Dev::new();
    assert_eq!(
        dev.send(UplinkClass::Protocol, b"x").map(|_| ()),
        Err(DeviceError::NoContext)
    );
    let mut dev = {
        dev.activate(1, T0).unwrap();
        dev
    };
    let mut out = [0u8; 256];
    let small = Body::EMPTY;
    let f = &mut dev.flash;
    // Too small buffer, wrong option, long token.
    let r = dev.ctx.protect_request(
        UplinkClass::Protocol,
        &[1],
        CODE_POST,
        &small,
        &mut out[..10],
        f,
    );
    assert_eq!(r, Err(DeviceError::Oscore(OscoreError::Space)));
    let mut b = [0u8; 8];
    let n = BodyBuilder::new(&mut b)
        .option(OPT_OSCORE, &[1])
        .finish()
        .unwrap();
    let r = dev.ctx.protect_request(
        UplinkClass::Protocol,
        &[1],
        CODE_POST,
        &Body::parse(&b[..n]).unwrap(),
        &mut out,
        f,
    );
    assert_eq!(r, Err(DeviceError::Oscore(OscoreError::Plaintext)));
    let r = dev.ctx.protect_request(
        UplinkClass::Protocol,
        &[1; 9],
        CODE_POST,
        &small,
        &mut out,
        f,
    );
    assert_eq!(r, Err(DeviceError::Format));
    for want in 0..56 {
        assert_eq!(
            dev.send(UplinkClass::Application, b"x").unwrap().0.index,
            want
        );
    }
    assert_eq!(
        dev.send(UplinkClass::Application, b"x").map(|_| ()),
        Err(DeviceError::Window)
    );
    assert_eq!(dev.send(UplinkClass::Protocol, b"x").unwrap().0.index, 56);
}

/// A response that does not fit leaves the ticket usable. A second response does not exist.
#[test]
fn ticket_answers_once() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let (d, m) = srv.send(DownlinkKind::Normal, b"q").unwrap();
    let (mut w, mut p, mut out) = ([0u8; 256], [0u8; 256], [0u8; 100]);
    let msg = Message::parse(&m).unwrap();
    let Ok(Received::Execute { mut ticket, .. }) =
        dev.ctx
            .receive_request(T0, &msg, &mut w, &mut p, &mut out, &mut dev.flash)
    else {
        panic!()
    };
    let big = payload(&[0; 200]);
    let big = Body::parse(&big).unwrap();
    let r = dev
        .ctx
        .respond(&mut ticket, CODE_CONTENT, &big, &mut out, &mut dev.flash);
    assert_eq!(
        r,
        Err(DeviceError::Ticket(TicketError::Oscore(OscoreError::Space)))
    );
    let r = dev
        .ctx
        .respond(
            &mut ticket,
            CODE_CHANGED,
            &Body::EMPTY,
            &mut out,
            &mut dev.flash,
        )
        .unwrap();
    assert!(r.stored);
    let first = out[..r.len].to_vec();
    let r = dev.ctx.respond(
        &mut ticket,
        CODE_CONTENT,
        &Body::EMPTY,
        &mut out,
        &mut dev.flash,
    );
    assert_eq!(r, Err(DeviceError::Ticket(TicketError::Used)));
    assert_eq!(srv.verify(&d, &first), Ok((CODE_CHANGED, Vec::new())));
    // A copy gets the first response.
    let mut log = Vec::new();
    assert_eq!(dev.receive(T0, &m, b"", &mut log), Ok(Got::Stored(first)));
}

/// Requests of any content must not panic and must not be executed.
#[test]
fn random_requests_do_not_panic() {
    let mut dev = Dev::with_set(1);
    let mut srv = Srv::with_set(1, &mut dev);
    let (_, m) = srv.send(DownlinkKind::Normal, b"genuine").unwrap();
    let option = oscore_option(&m);
    let mut seed = 77u64;
    let mut log = Vec::new();
    for round in 0..600usize {
        let mut ct = std::vec![0u8; round % 60 + 1];
        for b in &mut ct {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = seed as u8;
        }
        let mut opt = option.clone();
        if round % 3 == 0 {
            let at = round % opt.len();
            opt[at] ^= ct[0] | 1;
        }
        let mut b = [0u8; 128];
        let n = BodyBuilder::new(&mut b)
            .option(OPT_OSCORE, &opt)
            .payload(&ct)
            .unwrap();
        let mut msg = std::vec![0x00, CODE_POST];
        msg.extend_from_slice(&b[..n]);
        assert!(matches!(
            dev.receive(T0, &msg, b"", &mut log),
            Ok(Got::Discard(_))
        ));
        assert!(matches!(srv.receive(T0, &msg, b""), SGot::Discard(_)));
    }
    assert!(matches!(
        dev.receive(T0, &m, b"", &mut log),
        Ok(Got::Executed(..))
    ));
}

// --- Complete handshake ---------------------------------------------------------------------

/// Sections 8.2 and 8.3 with real EDHOC: changed copies of the combined request first, then the
/// genuine one, activation on both sides, and the control request under the new set.
#[test]
fn first_handshake_end_to_end() {
    let (dk, sk) = (
        StaticKey::generate(&mut OsRng),
        StaticKey::generate(&mut OsRng),
    );
    let kid_i = [1, 2, 3, 4, 5, 6, 7, 8];
    let (mut ci, mut cr) = ([0u8; CRED_MAX], [0u8; CRED_MAX]);
    let ni = dk.ccs("dev", &kid_i, &mut ci).unwrap();
    let nr = sk.ccs("srv", &[0x0a], &mut cr).unwrap();
    let (cred_i, cred_r) = (&ci[..ni], &cr[..nr]);
    let (mut m1, mut m2, mut m3) = ([0u8; 64], [0u8; MESSAGE_MAX], [0u8; MESSAGE_MAX]);
    let (isess, n1) = InitiatorSession::start(&mut OsRng, 0, &mut m1).unwrap();
    let c_r = [9, 8, 7, 6];
    let (rsess, n2) = ResponderSession::start(
        &mut OsRng,
        &m1[..n1],
        sk.private_bytes(),
        cred_r,
        false,
        c_r,
        &mut m2,
    )
    .unwrap();

    // Device: combined request.
    let mut dev = Dev::new();
    let (hs, n3) = isess
        .process_message_2(
            &mut OsRng,
            &m2[..n2],
            dk.private_bytes(),
            cred_i,
            false,
            Accept::Pinned(&[cred_r]),
            &mut m3,
        )
        .unwrap();
    let (mut inner, mut protected, mut combined) = ([0u8; 64], [0u8; 128], [0u8; 256]);
    let k = transport::control_body(&[0xa2, 1, 0, 2, 1], &mut inner).unwrap();
    let n = hs
        .base_context()
        .unwrap()
        .protect_request(
            CODE_POST,
            &Body::parse(&inner[..k]).unwrap(),
            &mut protected,
        )
        .unwrap();
    let n =
        transport::combined_request(&[5, 5], &m3[..n3], &protected[..n], &mut combined).unwrap();
    let combined = &combined[..n];
    dev.ctx.install_pending(&hs, &mut dev.flash).unwrap();
    assert!(dev.ctx.current().is_none());

    // Server. A change of any byte behind the token is refused, and the session survives.
    let lookup = |id: IdCred<'_>| {
        (id == IdCred::Kid(&kid_i)).then(|| heapless::Vec::from_slice(cred_i).unwrap())
    };
    let (mut w, mut p, mut out) = ([0u8; 256], [0u8; 256], [0u8; 256]);
    for i in 4..combined.len() {
        let mut bad = combined.to_vec();
        bad[i] ^= 1;
        if let Ok(msg) = Message::parse(&bad) {
            assert!(
                verify_combined(&rsess, &mut OsRng, &msg, lookup, &mut w, &mut p).is_err(),
                "byte {i}"
            );
        }
    }
    let (_, other) = {
        let mut o = [0u8; MESSAGE_MAX];
        let (s, _) = ResponderSession::start(
            &mut OsRng,
            &m1[..n1],
            sk.private_bytes(),
            cred_r,
            false,
            [1; 4],
            &mut o,
        )
        .unwrap();
        ((), s)
    };
    let msg = Message::parse(combined).unwrap();
    let r = verify_combined(&other, &mut OsRng, &msg, lookup, &mut w, &mut p);
    assert_eq!(r.map(|_| ()).unwrap_err(), CombinedError::OtherSession);
    let (srv_hs, plain, mut ticket) =
        verify_combined(&rsess, &mut OsRng, &msg, lookup, &mut w, &mut p).unwrap();
    assert_eq!(plain.body.payload(), &[0xa2, 1, 0, 2, 1]);
    assert_eq!(
        (ticket.origin(), ticket.req_hash()),
        (None, &msg.req_hash().unwrap())
    );
    let mut srv = Srv::new();
    srv.0.install_next(&srv_hs, T0, ok).unwrap();
    let n = ticket
        .respond(CODE_CHANGED, &Body::EMPTY, &mut out)
        .unwrap();
    assert_eq!(
        ticket.respond(CODE_CHANGED, &Body::EMPTY, &mut [0u8; 64]),
        Err(TicketError::Used)
    );

    // The device reboots before the response arrives. The set and its identifiers are stored.
    dev.reboot();
    let response = Message::parse(&out[..n]).unwrap();
    dev.ctx
        .complete_handshake(T0, &response, &mut w, &mut p, &mut dev.flash)
        .unwrap();
    assert!(dev.ctx.previous().is_none());
    let eid = dev.ctx.current_keys().unwrap().eid(3);
    assert!(srv.0.key_sets().any(|(_, k)| k.eid(3) == eid));
    let (u, m) = dev.send(UplinkClass::Protocol, b"ctl").unwrap();
    let kid = &oscore_option(&m)[2..];
    assert!(srv.0.accepted_uplinks().any(|(s, i)| srv
        .0
        .uplink_kid(s, i)
        .as_ref()
        .is_some_and(|k| k[..] == *kid)));
    let SGot::Processed {
        response,
        activated: true,
        ..
    } = srv.receive(T0, &m, b"")
    else {
        panic!()
    };
    dev.verify(&u, &response).unwrap();
    let (d, dm) = srv.send(DownlinkKind::Normal, b"hello").unwrap();
    let Ok(Got::Executed(c, r)) = dev.receive(T0, &dm, b"hi", &mut Vec::new()) else {
        panic!()
    };
    assert_eq!(c, b"hello");
    assert_eq!(srv.verify(&d, &r), Ok((CODE_CONTENT, b"hi".to_vec())));
    assert_eq!(srv.0.open_requests().count(), 0);
}
