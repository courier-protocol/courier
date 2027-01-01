//! Tests of the state machine with simulated time. No test sleeps.

use crate::cache::MsgId;
use crate::machine::{CONNECT_RETRY, CONNECT_TIMEOUT, HEARD_MAX, REQUEST_TIMEOUT};
use crate::*;
use courier_core::adv::{encode, AdvFlags, AdvPayload};
use courier_core::cbor::{Info, InfoEntry};
use courier_core::consts::*;
use courier_core::frame::{Frame, Reassembler, Reassembly, Segmenter};
use courier_core::ids::msg_id;
use courier_core::sync::{Downlink, Sighting, UpResult, UpStatus};
use rand_chacha::ChaCha8Rng;
use rand_core::{RngCore, SeedableRng};

const A: &str = "a.example.com";
const B: &str = "b.example.com";

fn name(s: &str) -> ServerName {
    ServerName::new(s).unwrap()
}
fn eid(i: u16) -> Eid {
    let b = i.to_be_bytes();
    Eid::full([b[0], b[1], 1, 2, 3, 4, 5, 6])
}
fn addr(i: u16) -> BleAddr {
    let b = i.to_be_bytes();
    BleAddr([0x40, 0, 0, 0, b[0], b[1]])
}
fn msg(i: u16, len: usize) -> Vec<u8> {
    let mut m = vec![0xa5; len];
    m[..2].copy_from_slice(&i.to_be_bytes());
    m
}

#[derive(Clone, Copy, Default)]
struct Flags {
    ready: bool,
    blob: bool,
    claim: bool,
}
const READY: Flags = Flags {
    ready: true,
    blob: false,
    claim: false,
};
const IDLE: Flags = Flags {
    ready: false,
    blob: false,
    claim: false,
};

fn adv_data(profile: Profile, server: &str, e: Eid, f: Flags) -> Vec<u8> {
    let flags = AdvFlags {
        claim: f.claim,
        blob_wanted: f.blob,
        data_ready: f.ready,
        ..AdvFlags::v1()
    };
    let p = AdvPayload::new(profile, flags, courier_core::ids::hint(server), e);
    let mut out = [0u8; 31];
    let n = encode(profile, &p, &mut out);
    out[..n].to_vec()
}

fn info(entries: &[(&str, Eid)]) -> Vec<u8> {
    let entries = entries
        .iter()
        .map(|(n, e)| InfoEntry {
            name: name(n),
            eid: *e,
        })
        .collect();
    let i = Info {
        entries,
        max_msg: 512,
        blob: false,
        claim: false,
    };
    let mut buf = [0u8; 1152];
    let n = i.encode(&mut buf).unwrap();
    buf[..n].to_vec()
}

fn consent(server: &str) -> NetResult {
    Ok(NetResponse::Consent(Consent {
        versions: vec![1],
        name: name(server),
        validity: None,
        blobs: false,
        wait: false,
    }))
}
fn down(tags: &[Eid], m: Vec<u8>) -> Downlink {
    Downlink {
        tags: tags.iter().map(Eid::tag).collect(),
        msg: m,
        ttl: 3600,
        wake: true,
        response_to: None,
    }
}
fn results(ids: &[(MsgId, UpStatus)]) -> Vec<UpResult> {
    ids.iter()
        .map(|(m, s)| UpResult {
            msg_id: *m,
            status: *s,
        })
        .collect()
}

struct Rig {
    g: Gateway<ChaCha8Rng>,
    now: Instant,
    /// Actions that no test statement took yet.
    out: Vec<Action>,
    rx: Reassembler<1152>,
}

impl Rig {
    fn new(config: Config) -> Rig {
        Rig {
            g: Gateway::new(config, ChaCha8Rng::seed_from_u64(1)),
            now: Instant::from_millis(1_000_000),
            out: vec![],
            rx: Reassembler::new(),
        }
    }
    fn online() -> Rig {
        let mut r = Rig::new(Config::default());
        r.ev(Event::Online(true));
        r
    }
    /// Online gateway that knows the names.
    fn with(names: &[&str]) -> Rig {
        Rig::with_config(Config::default(), names)
    }
    fn with_config(c: Config, names: &[&str]) -> Rig {
        let waits = c.wait;
        let mut r = Rig::new(c);
        let names = names
            .iter()
            .map(|n| SavedName {
                name: name(n),
                blobs: true,
                waits,
                valid_for: Duration::from_hours(24),
            })
            .collect();
        r.g.restore(
            r.now,
            Snapshot {
                names,
                ..Snapshot::default()
            },
            Duration::ZERO,
        );
        r.ev(Event::Online(true));
        r
    }
    fn ev(&mut self, e: Event<'_>) {
        self.g.handle(self.now, e, &mut self.out);
        self.g.check_invariants();
    }
    /// Moves the time forward and sends every tick that the machine asks for.
    fn run(&mut self, d: Duration) {
        let end = self.now.plus(d);
        let mut n = 0;
        while let Some(t) = self.g.next_deadline().filter(|t| *t <= end) {
            self.now = t;
            self.ev(Event::Tick);
            n += 1;
            assert!(n < 100_000, "busy loop");
        }
        self.now = end;
    }
    fn ms(&mut self, ms: u64) {
        self.run(Duration::from_millis(ms));
    }
    fn take(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.out)
    }
    fn hear(&mut self, i: u16, server: &str, e: Eid, f: Flags) {
        self.hear_as(Profile::L, i, server, e, f, true);
    }
    fn hear_as(&mut self, p: Profile, i: u16, server: &str, e: Eid, f: Flags, connectable: bool) {
        let data = adv_data(p, server, e, f);
        self.ev(Event::Advertisement {
            addr: addr(i),
            data: &data,
            rssi: Some(-60),
            connectable,
        });
    }
    fn connects(&mut self) -> Vec<BleAddr> {
        let mut v = vec![];
        self.out.retain(|a| match a {
            Action::Connect { addr } => {
                v.push(*addr);
                false
            }
            _ => true,
        });
        v
    }
    fn disconnects(&mut self) -> Vec<ConnId> {
        let mut v = vec![];
        self.out.retain(|a| match a {
            Action::Disconnect { conn } => {
                v.push(*conn);
                false
            }
            _ => true,
        });
        v
    }
    fn net(&mut self) -> Vec<(RequestId, NetRequest)> {
        let mut v = vec![];
        self.out.retain(|a| match a {
            Action::Net { id, request } => {
                v.push((*id, request.clone()));
                false
            }
            _ => true,
        });
        v
    }
    /// The only network request, which is a sync to `server`.
    fn sync(&mut self, server: &str) -> (RequestId, SyncRequest) {
        let mut v = self.net();
        assert_eq!(v.len(), 1, "{v:?}");
        match v.remove(0) {
            (id, NetRequest::Sync { name: n, body }) => {
                assert_eq!(n, name(server));
                // The body is valid under the rules that a server applies.
                assert_eq!(SyncRequest::decode(&body.encode().unwrap()).unwrap(), body);
                assert!(body.encode().unwrap().len() <= SYNC_BODY_MIN_ACCEPTED);
                (id, body)
            }
            x => panic!("{x:?}"),
        }
    }
    fn consent_request(&mut self, server: &str) -> RequestId {
        let mut v = self.net();
        assert_eq!(v.len(), 1, "{v:?}");
        let (id, r) = v.remove(0);
        assert_eq!(r, NetRequest::Consent { name: name(server) });
        id
    }
    fn reply(&mut self, id: RequestId, result: NetResult) {
        self.ev(Event::Net { id, result });
    }
    fn ok(&mut self, id: RequestId, r: SyncResponse) {
        self.reply(id, Ok(NetResponse::Sync(r)));
    }
    fn connected(&mut self, i: u16) -> ConnId {
        assert_eq!(self.connects(), [addr(i)]);
        self.ev(Event::Connected {
            addr: addr(i),
            conn: ConnId(i.into()),
            att_mtu: 247,
        });
        ConnId(i.into())
    }
    fn send(&mut self, conn: ConnId, entry: u8, num: u8, m: &[u8]) {
        let mut s = Segmenter::new(m, entry, num, 247).unwrap();
        let mut buf = [0u8; 512];
        while let Some(n) = s.next_frame(&mut buf) {
            let f = buf[..n].to_vec();
            self.ev(Event::Frame { conn, data: &f });
        }
    }
    fn frame(&mut self, conn: ConnId, f: Frame<'_>) {
        let mut buf = [0u8; 512];
        let n = f.encode(&mut buf).unwrap();
        self.ev(Event::Frame {
            conn,
            data: &buf[..n],
        });
    }
    /// Scan, connection and `info` with one entry.
    fn open(&mut self, i: u16, server: &str, e: Eid) -> ConnId {
        self.hear(i, server, e, READY);
        self.open_info(i, &[(server, e)])
    }
    fn open_info(&mut self, i: u16, entries: &[(&str, Eid)]) -> ConnId {
        let c = self.connected(i);
        self.send(c, ENTRY_INFO, 0, &info(entries));
        assert_eq!(self.frames(c), [Rx::Ack(0)]);
        c
    }
    /// Frames to the device, with MSG frames reassembled.
    fn frames(&mut self, conn: ConnId) -> Vec<Rx> {
        let mut v = vec![];
        let rx = &mut self.rx;
        self.out.retain(|a| match a {
            Action::Write { conn: c, frame } if *c == conn => {
                assert!(frame.len() <= 244);
                let f = Frame::parse(frame).unwrap();
                match f {
                    Frame::MsgFirst { .. } | Frame::MsgNext { .. } => {
                        if let Reassembly::Complete { entry, num } = rx.push(&f, 1152) {
                            v.push(Rx::Msg(entry, num, rx.message().unwrap().to_vec()));
                        }
                    }
                    Frame::Ack { num } => v.push(Rx::Ack(num)),
                    Frame::Nack { num, reason } => v.push(Rx::Nack(num, reason)),
                    Frame::End => v.push(Rx::End),
                    Frame::Wait { seconds } => v.push(Rx::Wait(seconds)),
                    Frame::BlobStatus { state, .. } => v.push(Rx::Blob(state)),
                    f => panic!("{f:?}"),
                }
                false
            }
            _ => true,
        });
        v
    }
    fn close(&mut self, conn: ConnId) {
        self.ev(Event::Disconnected { conn });
    }
    fn uplinks(&self) -> usize {
        self.g.snapshot(self.now).uplinks.len()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Rx {
    Ack(u8),
    Nack(u8, u8),
    End,
    Wait(u8),
    Blob(u8),
    Msg(u8, u8, Vec<u8>),
}

// --- Advertisements and connections (Sections 4.1, 4.6) -------------------------------------

#[test]
fn foreign_data_and_other_profiles_are_ignored() {
    let mut r = Rig::online();
    r.ev(Event::Advertisement {
        addr: addr(1),
        data: &[1, 2, 3],
        rssi: None,
        connectable: true,
    });
    r.hear_as(Profile::S, 1, A, eid(1), READY, true);
    assert_eq!(r.take(), []);
    let mut r = Rig::new(Config {
        profiles: vec![Profile::S],
        ..Config::default()
    });
    r.hear_as(Profile::L, 1, A, eid(1), READY, true);
    assert_eq!(r.take(), []);
    r.hear_as(Profile::S, 1, A, eid(1), READY, true);
    assert_eq!(r.connects(), [addr(1)]);
}

#[test]
fn not_connectable_gives_a_sighting_and_no_connection() {
    let mut r = Rig::with(&[A]);
    r.hear_as(Profile::L, 1, A, eid(1), READY, false);
    r.ms(2000);
    assert_eq!(r.connects(), []);
    assert_eq!(r.sync(A).1.sightings.len(), 1);
}

#[test]
fn known_hint_connects_only_for_data_ready() {
    let mut r = Rig::with(&[A]);
    r.hear(1, A, eid(1), IDLE);
    assert_eq!(r.connects(), []);
    r.hear(1, A, eid(1), Flags { blob: true, ..IDLE });
    assert_eq!(r.connects(), [], "no blob transfer");
    r.hear(1, A, eid(1), READY);
    assert_eq!(r.connects(), [addr(1)]);
    // A second advertisement during the attempt, also of another entry, starts nothing.
    r.hear(1, A, eid(1), READY);
    r.hear(1, A, eid(2), READY);
    assert_eq!(r.connects(), []);
}

#[test]
fn claim_flag_prevents_a_connection_except_for_the_claim_tool() {
    let claim = Flags {
        ready: true,
        blob: false,
        claim: true,
    };
    let mut r = Rig::with(&[A]);
    r.hear(1, A, eid(1), claim);
    r.hear(2, "unknown.example", eid(2), claim);
    assert_eq!(r.connects(), []);
    let mut r = Rig::new(Config {
        claim_tool: true,
        ..Config::default()
    });
    r.hear(
        1,
        A,
        eid(1),
        Flags {
            claim: true,
            ..IDLE
        },
    );
    assert_eq!(r.connects(), [addr(1)]);
}

#[test]
fn unknown_hint_limits() {
    let mut r = Rig::online();
    // 3 connections per hour and hint, with any EID and without DATA_READY.
    for i in 0..5 {
        r.hear(i, A, eid(i), if i % 2 == 0 { READY } else { IDLE });
        r.ev(Event::ConnectFailed { addr: addr(i) });
    }
    assert_eq!(r.connects().len(), 3);
    // 10 hints per hour in total: 9 more.
    for i in 10..30 {
        r.hear(i, &format!("n{i}.example"), eid(i), READY);
        r.ev(Event::ConnectFailed { addr: addr(i) });
    }
    assert_eq!(r.connects().len(), 9);
    // A hint among the 10 still has its own rest.
    r.hear(40, "n10.example", eid(40), READY);
    assert_eq!(r.connects(), [addr(40)]);
    r.ev(Event::ConnectFailed { addr: addr(40) });
    // The window slides.
    r.ms(3_599_999);
    r.hear(41, "x.example", eid(41), READY);
    assert_eq!(r.connects(), []);
    r.ms(1);
    r.hear(41, "x.example", eid(41), READY);
    assert_eq!(r.connects(), [addr(41)]);
}

#[test]
fn hint_becomes_known_only_with_a_valid_info() {
    let mut r = Rig::online();
    r.hear(1, A, eid(1), READY);
    let c = r.connected(1);
    r.send(c, ENTRY_INFO, 0, &[0xff, 0xff]);
    assert_eq!(r.disconnects(), [c]);
    r.hear(2, A, eid(2), IDLE);
    let c = r.connected(2); // still unknown: connects without DATA_READY
    r.send(c, ENTRY_INFO, 0, &info(&[(A, eid(2))]));
    r.close(c);
    r.hear(3, A, eid(3), IDLE);
    assert_eq!(r.connects(), []);
}

#[test]
fn hold_down_beats_data_ready_and_ends_after_60_s() {
    let mut r = Rig::with(&[A, B]);
    r.hear(1, A, eid(1), READY);
    let c = r.open_info(1, &[(A, eid(1)), (B, eid(2))]);
    r.close(c);
    r.ms(59_999);
    // The hold-down covers all entries of the device, also under another address.
    r.hear(1, A, eid(1), READY);
    r.hear(1, B, eid(2), READY);
    r.hear(9, A, eid(1), READY);
    assert_eq!(r.connects(), []);
    r.ms(1);
    r.hear(1, A, eid(1), READY);
    assert_eq!(r.connects(), [addr(1)]);
}

#[test]
fn new_downlink_ends_the_hold_down() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    r.close(c);
    r.ms(3000);
    let (id, _) = r.sync(A); // sighting
    r.hear(1, A, eid(1), IDLE);
    assert_eq!(r.connects(), []);
    // A downlink for another device changes nothing.
    r.ok(
        id,
        SyncResponse {
            downlinks: vec![down(&[eid(7).truncated()], msg(1, 20))],
            ..Default::default()
        },
    );
    r.hear(1, A, eid(1), IDLE);
    assert_eq!(r.connects(), []);
    r.hear(8, A, eid(8), IDLE);
    r.ms(2000);
    let (id, _) = r.sync(A);
    r.ok(
        id,
        SyncResponse {
            downlinks: vec![down(&[eid(1).truncated()], msg(2, 20))],
            ..Default::default()
        },
    );
    r.hear(1, A, eid(1), IDLE);
    let c = r.connected(1);
    r.send(c, ENTRY_INFO, 0, &info(&[(A, eid(1))]));
    assert_eq!(r.frames(c), [Rx::Ack(0), Rx::Msg(0, 0, msg(2, 20))]);
}

#[test]
fn downlink_from_before_the_session_does_not_end_the_hold_down() {
    let mut r = Rig::with(&[A]);
    store(&mut r, A, vec![down(&[eid(1).truncated()], msg(1, 20))]);
    r.hear(1, A, eid(1), IDLE);
    let c = r.connected(1);
    r.close(c); // the link failed before `info`, the downlink is not delivered
    r.ms(59_999);
    r.hear(1, A, eid(1), IDLE);
    assert_eq!(r.connects(), []);
    r.ms(1);
    r.hear(1, A, eid(1), IDLE);
    assert_eq!(r.connects(), [addr(1)]);
}

#[test]
fn response_after_the_end_of_the_session_wakes_the_device() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &msg(1, 20));
    r.close(c);
    let (id, _) = r.sync(A);
    r.take();
    // The server builds the tag from the 8-byte EID of `info`. The advertisement of Profile L
    // has 6 bytes.
    r.ok(
        id,
        SyncResponse {
            results: results(&[(msg_id(&msg(1, 20)), UpStatus::Done)]),
            downlinks: vec![down(&[eid(1)], msg(2, 20))],
            ..Default::default()
        },
    );
    r.hear(1, A, eid(1), IDLE);
    let c = r.connected(1);
    r.send(c, ENTRY_INFO, 0, &info(&[(A, eid(1))]));
    assert_eq!(r.frames(c), [Rx::Ack(0), Rx::Msg(0, 0, msg(2, 20))]);
}

#[test]
fn connection_attempts_have_a_limit_and_a_timeout() {
    let mut r = Rig::with_config(
        Config {
            max_connections: 2,
            ..Config::default()
        },
        &[A],
    );
    for i in 1..=3 {
        r.hear(i, A, eid(i), READY);
    }
    assert_eq!(r.connects(), [addr(1), addr(2)]);
    r.ev(Event::ConnectFailed { addr: addr(1) });
    r.hear(1, A, eid(1), READY); // pause after a failure
    r.hear(3, A, eid(3), READY);
    assert_eq!(r.connects(), [addr(3)]);
    r.run(CONNECT_TIMEOUT);
    // The driver gave no result: the attempts ended. A late connection is refused.
    r.ev(Event::Connected {
        addr: addr(2),
        conn: ConnId(9),
        att_mtu: 23,
    });
    assert_eq!(r.disconnects(), [ConnId(9)]);
    r.run(CONNECT_RETRY);
    r.hear(1, A, eid(1), READY);
    assert_eq!(r.connects(), [addr(1)]);
}

#[test]
fn failed_consent_stops_connections_for_data_ready() {
    let mut r = Rig::online();
    let c = r.open(1, A, eid(1));
    let id = r.consent_request(A);
    r.reply(id, Err(NetError::Connect));
    r.close(c);
    r.hear(2, A, eid(2), READY);
    assert_eq!(r.connects(), []);
    r.ms(5 * 60_000);
    r.hear(2, A, eid(2), READY);
    assert_eq!(r.connects(), [addr(2)]);
}

#[test]
fn full_uplink_limit_of_an_eid_stops_connections() {
    let mut r = Rig::with(&[A]);
    r.ev(Event::Online(false));
    let c = r.open(1, A, eid(1));
    for i in 0..9 {
        r.send(c, 0, 1 + i, &msg(i.into(), 20));
    }
    let f = r.frames(c);
    assert_eq!(f[..8], (1..9).map(Rx::Ack).collect::<Vec<_>>());
    assert_eq!(f[8], Rx::Nack(9, 1));
    r.close(c);
    r.ms(61_000);
    r.hear(1, A, eid(1), READY);
    assert_eq!(r.connects(), []);
    r.hear(1, A, eid(2), READY);
    assert_eq!(r.connects(), [addr(1)]);
}

// --- info and frames (Sections 4.2, 4.3) ----------------------------------------------------

#[test]
fn info_mismatch_and_wrong_first_message_disconnect() {
    let cases: Vec<(u8, Vec<u8>)> = vec![
        (ENTRY_INFO, info(&[(A, eid(2))])), // other EID
        (ENTRY_INFO, info(&[(B, eid(1))])), // other name
        (ENTRY_INFO, vec![]),               // empty
        (0, info(&[(A, eid(1))])),          // not marked as info
        (0, msg(1, 20)),                    // an uplink before info
    ];
    for (entry, m) in cases {
        let mut r = Rig::with(&[A, B]);
        r.hear(1, A, eid(1), READY);
        let c = r.connected(1);
        r.send(c, entry, 0, &m);
        assert_eq!(r.disconnects(), [c]);
        assert_eq!(
            (r.frames(c), r.uplinks(), r.g.session_count()),
            (vec![], 0, 0)
        );
        // Later frames of the connection have no effect.
        r.send(c, ENTRY_INFO, 1, &info(&[(A, eid(1))]));
        r.send(c, 0, 2, &msg(1, 20));
        assert_eq!((r.take(), r.uplinks()), (vec![], 0));
    }
}

#[test]
fn oversized_info_disconnects_and_missing_info_times_out() {
    let mut r = Rig::with(&[A]);
    r.hear(1, A, eid(1), READY);
    let c = r.connected(1);
    r.frame(
        c,
        Frame::MsgFirst {
            num: 0,
            entry: ENTRY_INFO,
            length: 1153,
            data: &[0; 9],
        },
    );
    assert_eq!(r.disconnects(), [c]);
    r.hear(2, A, eid(2), READY);
    let c = r.connected(2);
    r.ms(4999);
    assert_eq!(r.disconnects(), []);
    r.ms(1);
    assert_eq!(r.disconnects(), [c]);
}

#[test]
fn uplink_length_limits() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    for (num, len, ok) in [
        (1u8, 3usize, false),
        (2, 4, true),
        (3, 1152, true),
        (4, 0, false),
    ] {
        r.send(c, 0, num, &vec![num; len]);
        assert_eq!(
            r.frames(c),
            [if ok { Rx::Ack(num) } else { Rx::Nack(num, 1) }]
        );
    }
    r.frame(
        c,
        Frame::MsgFirst {
            num: 5,
            entry: 0,
            length: 1153,
            data: &[0; 200],
        },
    );
    r.frame(
        c,
        Frame::MsgNext {
            num: 5,
            data: &[0; 200],
        },
    );
    assert_eq!(r.frames(c), [Rx::Nack(5, 1)]);
    assert_eq!(r.uplinks(), 2);
}

#[test]
fn local_entries_and_unknown_entries_are_never_forwarded() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    r.send(c, ENTRY_CLAIM, 1, &msg(1, 20));
    r.send(c, ENTRY_INFO, 2, &info(&[(B, eid(1))]));
    r.send(c, 1, 3, &msg(2, 20));
    assert_eq!(
        r.frames(c),
        [Rx::Nack(1, 2), Rx::Nack(2, 2), Rx::Nack(3, 2)]
    );
    assert_eq!(r.uplinks(), 0);
    // The second info did not replace the first.
    r.send(c, 0, 4, &msg(3, 20));
    r.ms(100);
    let (_, body) = r.sync(A);
    assert_eq!(body.uplinks[0].msg, msg(3, 20));
}

#[test]
fn malformed_frames_and_blob_want() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    for f in [&[][..], &[0x41], &[0xc0, 1], &[0x7f], &[0x20, 0]] {
        r.ev(Event::Frame { conn: c, data: f });
    }
    // Frames of the other direction and an ACK for nothing.
    r.frame(c, Frame::Nack { num: 0, reason: 1 });
    r.frame(c, Frame::Wait { seconds: 3 });
    r.frame(c, Frame::Ack { num: 7 });
    assert_eq!(r.frames(c), []);
    r.frame(
        c,
        Frame::BlobWant {
            entry: 0,
            blob_id: [1; 16],
            first: 0,
            bitmap: &[0x80],
        },
    );
    assert_eq!(r.frames(c), [Rx::Blob(3)]);
    r.ev(Event::Frame {
        conn: ConnId(77),
        data: &[0x42],
    });
    assert_eq!(r.take(), []);
}

#[test]
fn sixteen_uplinks_per_session() {
    let mut r = Rig::with(&[A, B]);
    r.hear(1, A, eid(1), READY);
    let c = r.open_info(1, &[(A, eid(1)), (B, eid(2)), (A, eid(3))]);
    for i in 0..17u16 {
        r.send(c, (i % 3) as u8, (i as u8 + 1) & 15, &msg(i, 20));
    }
    let f = r.frames(c);
    assert_eq!(f.iter().filter(|x| matches!(x, Rx::Ack(_))).count(), 16);
    assert_eq!(f[16], Rx::Nack(1, 1));
}

// --- Sessions (Section 4.4) -----------------------------------------------------------------

#[test]
fn session_with_response_in_the_same_session() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    let up = msg(1, 300);
    r.send(c, 0, 1, &up);
    assert_eq!(r.frames(c), [Rx::Ack(1)]);
    assert_eq!(r.net(), []);
    // The device END ends the collection before 100 ms.
    r.frame(c, Frame::End);
    let (id, body) = r.sync(A);
    assert_eq!((body.sightings.len(), body.uplinks.len()), (0, 1));
    assert_eq!((&body.uplinks[0].msg, body.uplinks[0].eid), (&up, eid(1)));
    assert_eq!((body.downlink_budget, body.carry_time), (None, None));
    assert_eq!(r.frames(c), [], "no END while the sync is outstanding");
    let answer = msg(9, 500);
    let mut d = down(&[eid(1)], answer.clone());
    d.response_to = Some(msg_id(&up));
    r.ok(
        id,
        SyncResponse {
            results: results(&[(msg_id(&up), UpStatus::Done)]),
            downlinks: vec![d],
            ..Default::default()
        },
    );
    assert_eq!(r.frames(c), [Rx::Msg(0, 0, answer)]);
    assert_eq!(r.uplinks(), 0);
    // The MSG made both END void.
    r.frame(c, Frame::Ack { num: 0 });
    assert_eq!(r.frames(c), []);
    r.frame(c, Frame::End);
    assert_eq!(r.frames(c), [Rx::End]);
    r.ms(1999);
    assert_eq!(r.disconnects(), []);
    r.ms(1);
    assert_eq!(r.disconnects(), [c]);
}

#[test]
fn further_uplink_voids_the_end_of_the_gateway() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    r.frame(c, Frame::End);
    assert_eq!(r.frames(c), [Rx::End]);
    r.send(c, 0, 1, &msg(1, 20));
    r.frame(c, Frame::End);
    assert_eq!(r.frames(c), [Rx::Ack(1)]);
    let (id, _) = r.sync(A);
    r.ms(2500); // the disconnect timer of the void END does not run
    assert_eq!(r.disconnects(), []);
    r.ok(
        id,
        SyncResponse {
            results: results(&[(msg_id(&msg(1, 20)), UpStatus::Done)]),
            ..Default::default()
        },
    );
    assert_eq!(r.frames(c), [Rx::End]);
    // BLOB-WANT also makes END void.
    r.frame(
        c,
        Frame::BlobWant {
            entry: 0,
            blob_id: [1; 16],
            first: 0,
            bitmap: &[1],
        },
    );
    r.frame(c, Frame::End);
    assert_eq!(r.frames(c), [Rx::Blob(3), Rx::End]);
}

#[test]
fn collection_ends_after_100_ms_without_end() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &msg(1, 20));
    r.ms(60);
    r.send(c, 0, 2, &msg(2, 20));
    r.ms(39);
    assert_eq!(r.net(), []);
    r.ms(1);
    assert_eq!(r.sync(A).1.uplinks.len(), 2);
}

#[test]
fn wait_frames() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &msg(1, 20));
    r.frame(c, Frame::End);
    r.frames(c);
    r.ms(2999);
    assert_eq!(r.frames(c), []);
    r.ms(1);
    assert_eq!(r.frames(c), [Rx::Wait(10)]);
    // One WAIT extends the limit once. The next one follows a message to the device.
    r.ms(6000);
    assert_eq!(r.frames(c), []);
    r.send(c, 0, 2, &msg(2, 20));
    assert_eq!(r.frames(c), [Rx::Ack(2)]);
    r.ms(3000);
    assert_eq!(r.frames(c), [Rx::Wait(10)]);
    r.send(c, 0, 3, &msg(3, 20));
    assert_eq!(r.frames(c), [Rx::Ack(3)]);
    r.ms(10_000);
    assert_eq!(r.frames(c), [], "at most two WAIT in a session");
}

#[test]
fn no_wait_without_a_pending_answer_and_30_s_limit() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    r.ms(29_999);
    assert_eq!((r.frames(c), r.disconnects()), (vec![], vec![]));
    r.ms(1);
    assert_eq!(r.disconnects(), [c]);
}

#[test]
fn offline_gateway_ends_at_once_and_stores() {
    let mut r = Rig::with(&[A]);
    r.ev(Event::Online(false));
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &msg(1, 20));
    r.frame(c, Frame::End);
    assert_eq!(r.frames(c), [Rx::Ack(1), Rx::End]);
    r.close(c);
    r.ms(3_600_000);
    assert_eq!(r.net(), []);
    r.ev(Event::Online(true));
    let (_, body) = r.sync(A);
    assert_eq!(body.uplinks[0].age, Some(3600));
}

#[test]
fn unacked_window_of_8() {
    let mut r = Rig::with(&[A]);
    let e = eid(1);
    r.hear(1, A, e, IDLE);
    r.ms(2000);
    let (id, _) = r.sync(A);
    let ds = (0..10)
        .map(|i| down(&[e.truncated()], msg(i, 20)))
        .collect();
    r.ok(
        id,
        SyncResponse {
            downlinks: ds,
            ..Default::default()
        },
    );
    r.hear(1, A, e, IDLE);
    let c = r.connected(1);
    r.send(c, ENTRY_INFO, 0, &info(&[(A, e)]));
    let f = r.frames(c);
    assert_eq!(f.len(), 9); // ACK of info and 8 messages, in the order of arrival
    for i in 0..8u8 {
        assert_eq!(f[1 + i as usize], Rx::Msg(0, i, msg(i.into(), 20)));
    }
    r.frame(c, Frame::End);
    assert_eq!(r.frames(c), [], "no END while a downlink waits");
    r.frame(c, Frame::Ack { num: 3 });
    assert_eq!(r.frames(c), [Rx::Msg(0, 8, msg(8, 20))]);
    r.frame(c, Frame::Ack { num: 3 }); // a repeated ACK opens no place
    assert_eq!(r.frames(c), []);
    r.frame(c, Frame::Ack { num: 0 });
    assert_eq!(r.frames(c), [Rx::Msg(0, 9, msg(9, 20))]);
}

#[test]
fn mtu_change_applies_to_downlinks() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    r.ev(Event::MtuChanged {
        conn: c,
        att_mtu: 23,
    });
    r.send(c, 0, 1, &msg(1, 20));
    r.frame(c, Frame::End);
    r.frames(c);
    let (id, _) = r.sync(A);
    r.ok(
        id,
        SyncResponse {
            downlinks: vec![down(&[eid(1)], msg(2, 63))],
            ..Default::default()
        },
    );
    // Table of Section 4.3: 63 bytes need 4 segments.
    assert_eq!(r.out.len(), 4);
    assert_eq!(r.frames(c), [Rx::Msg(0, 0, msg(2, 63))]);
}

// --- Consent check (Section 6.1) ------------------------------------------------------------

#[test]
fn no_device_data_before_the_consent_check() {
    let mut r = Rig::online();
    let c = r.open(1, A, eid(1));
    let id = r.consent_request(A);
    r.send(c, 0, 1, &msg(1, 20));
    r.frame(c, Frame::End);
    assert_eq!(r.frames(c), [Rx::Ack(1)], "END waits for the check");
    r.ms(3000);
    assert_eq!(r.net(), []);
    assert_eq!(r.frames(c), [Rx::Wait(10)]);
    r.reply(id, consent(A));
    assert_eq!(r.sync(A).1.uplinks.len(), 1);
}

#[test]
fn consent_body_must_fit() {
    let body = |versions: Vec<u64>, n: &str| {
        Ok(NetResponse::Consent(Consent {
            versions,
            name: name(n),
            validity: None,
            blobs: true,
            wait: false,
        }))
    };
    for bad in [
        body(vec![1], B),
        body(vec![2], A),
        body(vec![], A),
        Ok(NetResponse::Sync(SyncResponse::default())),
        Err(NetError::Failed),
        Err(NetError::Overloaded {
            retry_after_s: Some(1),
        }),
    ] {
        let mut r = Rig::online();
        let c = r.open(1, A, eid(1));
        r.send(c, 0, 1, &msg(1, 20));
        let id = r.consent_request(A);
        r.reply(id, bad);
        r.frames(c);
        // The gateway does not serve the name now.
        r.send(c, 0, 2, &msg(2, 20));
        assert_eq!(r.frames(c), [Rx::Nack(2, 2)]);
        r.ms(299_000);
        assert_eq!(r.net(), []);
    }
    let mut r = Rig::online();
    r.open(1, A, eid(1));
    let id = r.consent_request(A);
    r.reply(id, body(vec![7, 1], A));
    r.ms(2000);
    r.sync(A);
}

#[test]
fn consent_failures_double_up_to_24_h() {
    let mut r = Rig::online();
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &msg(1, 20)); // the stored uplink asks for the check again
    let id = r.consent_request(A);
    r.close(c);
    r.reply(id, Err(NetError::Connect));
    let mut last = r.now;
    let mut waits = vec![];
    while waits.len() < 7 {
        r.run(Duration::from_secs(60));
        if let Some((id, NetRequest::Consent { .. })) = r.net().pop() {
            waits.push(r.now.since(last).as_secs() / 60);
            last = r.now;
            r.reply(id, Err(NetError::Connect));
        }
    }
    assert_eq!(waits, [5, 10, 20, 40, 80, 160, 320]);
    // After the uplink expired nothing asks for the name.
    assert_eq!(r.uplinks(), 1);
    r.run(Duration::from_hours(14));
    assert_eq!(r.uplinks(), 0);
    r.net();
    r.run(Duration::from_hours(72));
    assert_eq!(r.net(), []);
    let mut s = crate::server::Server::new([0; 4], r.now);
    (0..40).for_each(|_| s.check_failed(r.now));
    assert_eq!(s.failed_until, Some(r.now.plus(Duration::from_hours(24))));
}

#[test]
fn consent_validity_is_bounded_and_renewed_on_demand() {
    for (validity, secs) in [
        (None, 86_400),
        (Some(300), 300),
        (Some(1), 300),
        (Some(u32::MAX), 604_800),
    ] {
        let mut r = Rig::online();
        let c = r.open(1, A, eid(1));
        let id = r.consent_request(A);
        r.reply(
            id,
            Ok(NetResponse::Consent(Consent {
                versions: vec![1],
                name: name(A),
                validity,
                blobs: false,
                wait: false,
            })),
        );
        r.close(c);
        r.ms(secs * 1000 - 1);
        r.net();
        assert!(r.g.servers[&name(A)].passed(r.now));
        r.ms(1);
        assert_eq!(r.net(), [], "no renewal without demand");
        r.hear(2, A, eid(2), IDLE);
        r.consent_request(A);
    }
}

#[test]
fn ten_failed_checks_for_new_names_per_hour() {
    let mut r = Rig::new(Config::default());
    // Offline: 24 names wait, each with one uplink.
    let names: Vec<String> = (0..24).map(|i| format!("n{i}.example")).collect();
    for (i, chunk) in names.chunks(8).enumerate() {
        let i = i as u16;
        let entries: Vec<(&str, Eid)> = chunk
            .iter()
            .enumerate()
            .map(|(k, n)| (&n[..], eid(i * 8 + k as u16)))
            .collect();
        r.hear(i, &chunk[0], eid(i * 8), READY);
        let c = r.open_info(i, &entries);
        r.close(c);
    }
    assert_eq!(r.net(), []);
    r.ev(Event::Online(true));
    let first = r.net();
    assert_eq!(
        first.len(),
        10,
        "running checks count, because each can fail"
    );
    // The selection is random, not the order of the names.
    let picked: Vec<_> = first.iter().map(|(_, q)| format!("{q:?}")).collect();
    let mut sorted = picked.clone();
    sorted.sort();
    assert_ne!(picked, sorted);
    for (id, _) in first {
        r.reply(id, Err(NetError::Connect));
    }
    assert_eq!(r.net(), []);
    r.ms(3_599_999);
    assert_eq!(r.net(), []);
    r.ms(1);
    assert_eq!(r.net().len(), 10);
}

#[test]
fn thirty_checks_for_new_names_per_hour() {
    let mut r = Rig::new(Config::default());
    let names: Vec<String> = (0..40).map(|i| format!("n{i}.example")).collect();
    for (i, chunk) in names.chunks(8).enumerate() {
        let i = i as u16;
        let entries: Vec<(&str, Eid)> = chunk
            .iter()
            .enumerate()
            .map(|(k, n)| (&n[..], eid(i * 8 + k as u16)))
            .collect();
        r.hear(i, &chunk[0], eid(i * 8), READY);
        let c = r.open_info(i, &entries);
        r.close(c);
    }
    r.ev(Event::Online(true));
    let mut n = 0;
    loop {
        let q = r.net();
        let checks: Vec<_> = q
            .into_iter()
            .filter(|(_, q)| matches!(q, NetRequest::Consent { .. }))
            .collect();
        if checks.is_empty() {
            break;
        }
        for (id, q) in checks {
            let NetRequest::Consent { name } = q else {
                unreachable!()
            };
            n += 1;
            r.reply(id, consent(name.as_str()));
        }
    }
    assert_eq!(n, 30);
    r.ms(3_600_000);
    assert_eq!(
        r.net()
            .iter()
            .filter(|(_, q)| matches!(q, NetRequest::Consent { .. }))
            .count(),
        10
    );
}

#[test]
fn two_new_names_per_registrable_domain() {
    fn domain(n: &str) -> Option<&str> {
        n.ends_with("evil.example").then_some("evil.example")
    }
    let mut r = Rig::new(Config {
        registrable_domain: Some(domain),
        ..Config::default()
    });
    r.hear(1, "a.evil.example", eid(1), READY);
    let c = r.open_info(
        1,
        &[
            ("a.evil.example", eid(1)),
            ("b.evil.example", eid(2)),
            ("c.evil.example", eid(3)),
            ("good.example", eid(4)),
        ],
    );
    r.close(c);
    r.ev(Event::Online(true));
    let q = r.net();
    assert_eq!(q.len(), 3);
    assert!(q.iter().any(|(_, q)| *q
        == NetRequest::Consent {
            name: name("good.example")
        }));
    for (id, _) in q {
        r.reply(id, Err(NetError::Connect));
    }
    r.ms(3_600_000);
    assert_eq!(r.net().len(), 1);
}

#[test]
fn check_without_internet_is_no_failure_of_the_name() {
    let mut r = Rig::online();
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &msg(1, 20));
    let id = r.consent_request(A);
    r.reply(id, Err(NetError::Offline));
    r.send(c, 0, 2, &msg(2, 20));
    assert_eq!(r.frames(c), [Rx::Ack(1), Rx::Ack(2)]);
    r.ms(60_000);
    let id = r.consent_request(A);
    // The connection breaks during the check.
    r.ev(Event::Online(false));
    r.reply(id, Err(NetError::Connect));
    assert!(!r.g.servers[&name(A)].failed(r.now));
    r.ev(Event::Online(true));
    r.consent_request(A);
}

#[test]
fn at_most_4_names_per_hint() {
    // Names cannot be chosen with equal hints in a test, so the hints are set in the table.
    let mut r = Rig::online();
    let names = ["n0.example", "n1.example", "n2.example", "n3.example"];
    for (i, n) in names.iter().enumerate() {
        let mut s = crate::server::Server::new(name(A).hint(), Instant(10 - i as u64));
        s.check_passed(Instant(10 - i as u64), 86_400, false, false);
        r.g.servers.insert(name(n), s);
    }
    r.open(1, A, eid(1));
    let id = r.consent_request(A);
    r.reply(id, consent(A));
    assert!(
        !r.g.servers.contains_key(&name("n3.example")),
        "least recently used"
    );
    assert!(r.g.servers.contains_key(&name("n0.example")) && r.g.servers.contains_key(&name(A)));
    assert_eq!(r.g.servers.len(), 4);
}

#[test]
fn request_without_a_result_times_out() {
    let mut r = Rig::online();
    let c = r.open(1, A, eid(1));
    let id = r.consent_request(A);
    r.close(c);
    r.run(REQUEST_TIMEOUT);
    assert!(r.g.servers[&name(A)].failed(r.now));
    r.reply(id, consent(A)); // too late
    assert!(!r.g.servers[&name(A)].passed(r.now));
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &msg(1, 20));
    r.close(c);
    let (id, _) = r.sync(A);
    r.run(REQUEST_TIMEOUT);
    r.ok(
        id,
        SyncResponse {
            results: results(&[(msg_id(&msg(1, 20)), UpStatus::Done)]),
            ..Default::default()
        },
    );
    assert_eq!(r.uplinks(), 1);
    r.ms(60_000);
    assert_eq!(r.sync(A).1.uplinks.len(), 1);
}

// --- Sightings (Sections 6.2, 6.3) ----------------------------------------------------------

#[test]
fn sightings_are_collected_and_repeated_after_the_interval() {
    let mut r = Rig::with(&[A]);
    r.hear(1, A, eid(1), IDLE);
    r.ms(1500);
    r.hear(2, A, eid(2), IDLE);
    r.hear(1, A, eid(1), IDLE);
    r.ms(499);
    assert_eq!(r.net(), []);
    r.ms(1);
    let (id, body) = r.sync(A);
    assert_eq!(body.sightings.len(), 2);
    assert!(body
        .sightings
        .iter()
        .all(|s| s.rssi.is_none() && s.location.is_none()));
    assert_eq!(body.sightings[0].eid, eid(1).truncated());
    r.ok(
        id,
        SyncResponse {
            sighting_interval: Some(1200),
            ..Default::default()
        },
    );
    r.ms(1_197_999);
    r.hear(1, A, eid(1), IDLE);
    r.ms(1);
    assert_eq!(r.net(), []);
    r.ms(2000);
    assert_eq!(r.net(), [], "heard before the interval ended");
    r.hear(1, A, eid(1), IDLE);
    r.ms(2000);
    assert_eq!(r.sync(A).1.sightings.len(), 1);
}

#[test]
fn sighting_interval_has_a_lower_bound() {
    let mut r = Rig::with(&[A]);
    r.hear(1, A, eid(1), IDLE);
    r.ms(2000);
    let (id, _) = r.sync(A);
    r.ok(
        id,
        SyncResponse {
            sighting_interval: Some(0),
            ..Default::default()
        },
    );
    r.ms(57_000);
    r.hear(1, A, eid(1), IDLE);
    r.ms(2999);
    assert_eq!(r.net(), []);
    r.hear(1, A, eid(1), IDLE);
    r.ms(3000);
    r.hear(1, A, eid(1), IDLE);
    r.ms(2000);
    r.sync(A);
}

#[test]
fn rssi_and_location_only_after_info() {
    let c = Config {
        send_location: true,
        coarse_location: false,
        location_max_age: None,
        ..Config::default()
    };
    let here = Location {
        lat: 525_163,
        lon: -133_777,
        accuracy: Some(12),
    };
    let mut r = Rig::with_config(c, &[A, B]);
    r.ev(Event::Position(Some(fix(here, 0))));
    r.hear(1, A, eid(1), IDLE);
    r.ms(2000);
    let (id, body) = r.sync(A);
    let plain = Sighting {
        eid: eid(1).truncated(),
        age: Some(2),
        rssi: None,
        location: None,
    };
    assert_eq!(body.sightings, std::slice::from_ref(&plain));
    r.ok(id, SyncResponse::default());
    let c = r.open(1, A, eid(1));
    r.close(c);
    // With info the server gets the location once inside the interval.
    r.ms(2000);
    let (id, body) = r.sync(A);
    assert_eq!(body.sightings[0].location, Some(here));
    r.ok(id, SyncResponse::default());
    r.ms(900_000);
    r.net();
    r.hear(1, A, eid(1), IDLE);
    r.ms(2000);
    let (_, body) = r.sync(A);
    assert_eq!(
        body.sightings,
        [Sighting {
            rssi: Some(-60),
            location: Some(here),
            ..plain
        }]
    );
}

#[test]
fn location_is_off_by_default_and_rounded() {
    for (send, coarse, want) in [
        (false, true, None),
        (
            true,
            true,
            Some(Location {
                lat: 525_200,
                lon: -133_800,
                accuracy: None,
            }),
        ),
    ] {
        let c = Config {
            send_location: send,
            coarse_location: coarse,
            ..Config::default()
        };
        let mut r = Rig::with_config(c, &[A]);
        r.ev(Event::Position(Some(fix(HERE, 0))));
        let c = r.open(1, A, eid(1));
        r.close(c);
        r.ms(2000);
        assert_eq!(r.sync(A).1.sightings[0].location, want);
    }
    // A position outside the value range is not sent.
    let c = Config {
        send_location: true,
        ..Config::default()
    };
    let mut r = Rig::with_config(c, &[A]);
    let nowhere = Location {
        lat: i32::MIN,
        lon: i32::MAX,
        accuracy: None,
    };
    r.ev(Event::Position(Some(fix(nowhere, 0))));
    let c = r.open(1, A, eid(1));
    r.close(c);
    r.ms(2000);
    assert_eq!(r.sync(A).1.sightings[0].location, None);
}

/// An exact position in the test, with its age in seconds.
const HERE: Location = Location {
    lat: 525_163,
    lon: -133_777,
    accuracy: Some(12),
};
const HERE_COARSE: Location = Location {
    lat: 525_200,
    lon: -133_800,
    accuracy: None,
};
fn fix(location: Location, age_s: u64) -> Fix {
    Fix {
        location,
        age: Duration::from_secs(age_s),
    }
}
/// A phone: coarse for every server, exact for the named ones.
fn phone(exact: &[&str]) -> Config {
    Config {
        send_location: true,
        exact_location_for: exact.iter().map(|n| name(n)).collect(),
        ..Config::default()
    }
}
fn done(ups: &[Vec<u8>]) -> SyncResponse {
    let ids: Vec<_> = ups.iter().map(|m| (msg_id(m), UpStatus::Done)).collect();
    SyncResponse {
        results: results(&ids),
        ..Default::default()
    }
}

#[test]
fn precision_is_per_server() {
    let mut r = Rig::with_config(phone(&[A]), &[A, B]);
    r.hear(1, A, eid(1), READY);
    r.hear(1, B, eid(2), READY);
    r.open_info(1, &[(A, eid(1)), (B, eid(2))]);
    r.ev(Event::Position(Some(fix(HERE, 0))));
    let got: Vec<_> = r
        .net()
        .into_iter()
        .map(|(_, q)| match q {
            NetRequest::Sync { name, body } => (name, body.sightings[0].location),
            q => panic!("{q:?}"),
        })
        .collect();
    assert_eq!(
        got,
        [(name(A), Some(HERE)), (name(B), Some(HERE_COARSE))],
        "one request each, in the same step"
    );
}

#[test]
fn a_server_that_was_not_chosen_never_gets_exact() {
    let mut rng = ChaCha8Rng::seed_from_u64(7);
    let mut located = 0;
    for i in 0..1000u32 {
        let other = format!("n{}.example.com", rng.next_u32());
        let mut r = Rig::with_config(phone(&[A]), &[A, &other]);
        let location = Location {
            lat: (rng.next_u32() % 1_800_001) as i32 - 900_000,
            lon: (rng.next_u32() % 3_600_001) as i32 - 1_800_000,
            accuracy: (i % 4 != 0).then(|| rng.next_u32() >> (rng.next_u32() % 32)),
        };
        let early = i % 2 == 0;
        if early {
            r.ev(Event::Position(Some(fix(location, 0))));
        }
        r.hear(1, A, eid(1), READY);
        r.hear(1, &other, eid(2), READY);
        r.open_info(1, &[(A, eid(1)), (&other, eid(2))]);
        if !early {
            r.ev(Event::Position(Some(fix(location, 0))));
        }
        r.ms(3000);
        for (_, q) in r.net() {
            let NetRequest::Sync { name: n, body } = q else {
                panic!()
            };
            for l in body.sightings.iter().filter_map(|s| s.location) {
                if n == name(A) {
                    assert_eq!((l.lat, l.lon), (location.lat, location.lon));
                } else {
                    located += 1;
                    assert_eq!((l.lat % 100, l.lon % 100), (0, 0));
                    assert!(l.accuracy.is_none_or(|a| a >= 2000 && a % 1000 == 0));
                    assert_eq!(SyncRequest::decode(&body.encode().unwrap()).unwrap(), body);
                }
            }
        }
    }
    assert_eq!(located, 1000);
}

#[test]
fn location_off_sends_none() {
    let c = Config {
        send_location: false,
        ..phone(&[A])
    };
    let mut r = Rig::with_config(c, &[A]);
    r.ev(Event::Position(Some(fix(HERE, 0))));
    let c = r.open(1, A, eid(1));
    assert!(!r.g.wants_position());
    r.ev(Event::Position(Some(fix(HERE, 0))));
    r.close(c);
    r.ms(2000);
    assert_eq!(r.sync(A).1.sightings[0].location, None);
}

#[test]
fn a_stale_position_is_not_sent() {
    for (after, want) in [(31_000, None), (30_000, Some(HERE_COARSE))] {
        let mut r = Rig::with_config(phone(&[]), &[A]);
        r.ev(Event::Position(Some(fix(HERE, 0))));
        r.ms(after);
        let c = r.open(1, A, eid(1));
        r.close(c);
        r.ms(2000);
        assert_eq!(r.sync(A).1.sightings[0].location, want);
    }
    // The age of the position counts, not the time of the event. A measurement can be older than
    // the clock of the machine.
    for (age, want) in [(31, None), (30, Some(HERE_COARSE)), (1 << 40, None)] {
        let mut r = Rig::with_config(phone(&[]), &[A]);
        let c = r.open(1, A, eid(1));
        r.close(c);
        r.ev(Event::Position(Some(fix(HERE, age))));
        r.ms(2000);
        assert_eq!(r.sync(A).1.sightings[0].location, want);
    }
    // The position was measured 31 s after the last advertisement.
    let mut r = Rig::with_config(phone(&[]), &[A]);
    let c = r.open(1, A, eid(1));
    r.close(c);
    r.ms(31_000);
    r.sync(A);
    r.ev(Event::Tick);
    assert!(!r.g.wants_position());
    r.ev(Event::Position(Some(fix(HERE, 0))));
    assert_eq!(r.net(), []);
}

#[test]
fn an_offline_pickup_keeps_its_position_and_its_time() {
    let mut r = Rig::with_config(phone(&[]), &[A]);
    r.ev(Event::Online(false));
    let c = r.open(1, A, eid(1));
    r.close(c);
    assert!(r.g.take_position_request());
    r.ev(Event::Position(Some(fix(HERE, 0))));
    // The product stays near. The position belongs to the last reception within its 30 s.
    for _ in 0..3600 {
        r.ms(1000);
        r.hear(1, A, eid(1), IDLE);
        assert!(!r.g.take_position_request());
    }
    r.ev(Event::Online(true));
    let (id, body) = r.sync(A);
    assert_eq!(body.sightings.len(), 1);
    assert_eq!(body.sightings[0].location, Some(HERE_COARSE));
    assert_eq!(body.sightings[0].age, Some(3570));
    r.ok(id, SyncResponse::default());
    // The server did not get the last reception yet. It has no position.
    r.hear(1, A, eid(1), IDLE);
    r.ms(2000);
    let (id, body) = r.sync(A);
    assert_eq!(body.sightings[0].location, None);
    assert_eq!(body.sightings[0].age, Some(2));
    r.ok(id, SyncResponse::default());
    r.hear(1, A, eid(1), IDLE);
    r.ms(60_000);
    assert_eq!(r.net(), []);
}

#[test]
fn one_position_request_per_session() {
    // Heard each second for an hour. The app gives a position, none, or no answer.
    for answer in [Some(Some(fix(HERE, 0))), Some(None), None] {
        let mut r = Rig::with_config(phone(&[]), &[A]);
        r.ev(Event::Online(false));
        let mut asked = 0;
        for s in 0..3600 {
            if s % 1200 == 0 {
                let c = r.open(1, A, eid(1));
                r.close(c);
            }
            r.hear(1, A, eid(1), IDLE);
            if r.g.take_position_request() {
                asked += 1;
                answer.into_iter().for_each(|p| r.ev(Event::Position(p)));
            }
            r.ms(1000);
        }
        assert_eq!(asked, 3, "{answer:?}");
    }
}

#[test]
fn each_server_of_a_device_gets_the_position_of_the_pickup() {
    // The gateway connects after the first advertisement. The EID for A was not heard yet.
    let mut r = Rig::with_config(phone(&[A]), &[A, B]);
    r.hear(1, B, eid(2), READY);
    let c = r.open_info(1, &[(A, eid(1)), (B, eid(2))]);
    r.close(c);
    assert!(r.g.take_position_request());
    r.ev(Event::Position(Some(fix(HERE, 0))));
    let mut got = vec![];
    for _ in 0..600 {
        for (id, q) in r.net() {
            let NetRequest::Sync { name, body } = q else {
                panic!()
            };
            got.extend(
                body.sightings
                    .iter()
                    .map(|s| (name.clone(), s.rssi, s.location)),
            );
            r.ok(id, SyncResponse::default());
        }
        r.ms(1000);
        r.hear(1, A, eid(1), IDLE);
        r.hear(1, B, eid(2), IDLE);
        assert!(!r.g.take_position_request());
    }
    assert_eq!(
        got,
        [
            (name(A), Some(-60), Some(HERE)),
            (name(B), Some(-60), Some(HERE_COARSE))
        ]
    );
}

#[test]
fn a_position_after_the_pickup_goes_out_once() {
    let mut r = Rig::with_config(phone(&[]), &[A]);
    let c = r.open(1, A, eid(1));
    let up = msg(1, 20);
    r.send(c, 0, 1, &up);
    r.close(c);
    let (id, body) = r.sync(A);
    assert_eq!((body.uplinks.len(), body.sightings.len()), (1, 0));
    r.ok(id, done(&[up]));
    r.ev(Event::Position(Some(fix(HERE, 0))));
    let (id, body) = r.sync(A);
    assert_eq!((body.uplinks.len(), body.sightings.len()), (0, 1));
    assert_eq!(body.sightings[0].location, Some(HERE_COARSE));
    r.ok(id, SyncResponse::default());
    r.ev(Event::Position(Some(fix(HERE, 0))));
    r.hear(1, A, eid(1), IDLE);
    r.ms(20_000);
    assert_eq!(r.net(), []);
}

#[test]
fn a_failed_request_with_a_location_is_repeated_with_it() {
    let mut r = Rig::with_config(phone(&[]), &[A]);
    let c = r.open(1, A, eid(1));
    r.close(c);
    r.ev(Event::Position(Some(fix(HERE, 0))));
    let (id, _) = r.sync(A);
    r.reply(id, Err(NetError::Failed));
    r.ms(60_000);
    let (id, body) = r.sync(A);
    assert_eq!(body.sightings[0].location, Some(HERE_COARSE));
    // A server that rejects the item does not get it again with each advertisement.
    r.reply(id, Err(NetError::Rejected));
    r.hear(1, A, eid(1), IDLE);
    r.ms(5000);
    assert_eq!(r.net(), []);
}

#[test]
fn the_sighting_travels_with_the_uplink_if_it_has_a_location() {
    let mut r = Rig::with_config(phone(&[]), &[A]);
    r.ev(Event::Online(false));
    let c = r.open(1, A, eid(1));
    let up = msg(1, 20);
    r.send(c, 0, 1, &up);
    r.close(c);
    r.ev(Event::Position(Some(fix(HERE, 0))));
    r.run(Duration::from_hours(1));
    r.ev(Event::Online(true));
    let (id, body) = r.sync(A);
    assert_eq!((body.uplinks.len(), body.sightings.len()), (1, 1));
    assert_eq!(body.sightings[0].location, Some(HERE_COARSE));
    assert_eq!(body.sightings[0].age, Some(3600));
    // The request was too large. The parts go one after the other, and none is lost.
    r.reply(id, Err(NetError::TooLarge));
    let mut parts = vec![];
    for (_, q) in r.net() {
        let NetRequest::Sync { body, .. } = q else {
            panic!()
        };
        parts.push((body.uplinks.len(), body.sightings.len()));
        assert!(body.sightings.iter().all(|s| s.location.is_some()));
    }
    assert_eq!(parts, [(1, 0), (0, 1)]);
}

#[test]
fn a_position_before_the_pickup_needs_no_further_event() {
    // The server already got a sighting without location in this interval.
    let mut r = Rig::with_config(phone(&[]), &[A]);
    r.hear(1, A, eid(1), IDLE);
    r.ms(2000);
    let (id, body) = r.sync(A);
    assert_eq!(body.sightings[0].location, None);
    r.ok(id, SyncResponse::default());
    r.ev(Event::Position(Some(fix(HERE, 0))));
    assert_eq!(r.net(), []);
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &msg(1, 20));
    r.close(c);
    let (_, body) = r.sync(A);
    assert_eq!((body.uplinks.len(), body.sightings.len()), (1, 1));
    assert_eq!(body.sightings[0].location, Some(HERE_COARSE));
}

#[test]
fn position_none_deletes_attached_positions() {
    let mut r = Rig::with_config(phone(&[A]), &[A]);
    r.ev(Event::Online(false));
    let c = r.open(1, A, eid(1));
    r.close(c);
    r.ev(Event::Position(Some(fix(HERE, 0))));
    r.ev(Event::Position(None));
    r.ev(Event::Online(true));
    assert_eq!(r.sync(A).1.sightings[0].location, None);
}

#[test]
fn coarse_keeps_a_large_accuracy() {
    let cases = [
        (Some(3200), Some(4000)),
        (Some(1001), Some(2000)),
        (Some(1000), None),
        (Some(800), None),
        (None, None),
        (Some(u32::MAX), Some(4_294_967_000)),
    ];
    for (accuracy, want) in cases {
        let mut r = Rig::with_config(phone(&[]), &[A]);
        r.ev(Event::Position(Some(fix(Location { accuracy, ..HERE }, 0))));
        r.open(1, A, eid(1));
        r.ms(2000);
        let l = r.sync(A).1.sightings[0].location.unwrap();
        assert_eq!(l.accuracy, want);
    }
}

#[test]
fn a_fixed_position_does_not_expire() {
    let c = Config {
        location_max_age: None,
        ..phone(&[A])
    };
    let mut r = Rig::with_config(c, &[A]);
    r.ev(Event::Position(Some(fix(HERE, 0))));
    r.run(Duration::from_hours(100));
    r.g.servers.get_mut(&name(A)).unwrap().passed_until = Some(r.now.plus(Duration::from_hours(1)));
    r.open(1, A, eid(1));
    assert!(!r.g.wants_position());
    r.ms(2000);
    assert_eq!(r.sync(A).1.sightings[0].location, Some(HERE));
}

#[test]
fn wants_position_only_when_a_location_is_owed() {
    let mut r = Rig::with_config(phone(&[]), &[A]);
    r.hear(1, A, eid(1), READY);
    assert!(!r.g.wants_position(), "without info");
    let c = r.open_info(1, &[(A, eid(1))]);
    r.close(c);
    assert!(r.g.wants_position());
    r.ms(30_000);
    assert!(r.g.wants_position());
    r.ms(1);
    r.ev(Event::Tick);
    assert!(!r.g.wants_position(), "after 30 s");
    r.net();
    r.hear(1, A, eid(1), IDLE);
    assert!(!r.g.wants_position(), "heard again without a session");
    r.ms(60_000);
    let c = r.open(1, A, eid(1));
    r.close(c);
    assert!(r.g.wants_position());
    r.ev(Event::Position(Some(fix(HERE, 0))));
    assert!(!r.g.wants_position(), "located");
    r.net();
    r.ms(61_000);
    r.open(1, A, eid(1));
    assert!(!r.g.wants_position(), "located before");
}

#[test]
fn a_location_is_owed_again_after_the_interval_of_the_server() {
    let there = Location {
        lat: HERE.lat + 300,
        ..HERE
    };
    let interval = SyncResponse {
        sighting_interval: Some(180),
        ..Default::default()
    };
    let mut r = Rig::with_config(phone(&[A]), &[A]);
    let c = r.open(1, A, eid(1));
    r.close(c);
    r.ev(Event::Position(Some(fix(HERE, 0))));
    let (id, body) = r.sync(A);
    assert_eq!(body.sightings[0].location, Some(HERE));
    r.ok(id, interval.clone());

    // A session inside the interval asks for no position.
    r.ms(120_000);
    let c = r.open(1, A, eid(1));
    r.close(c);
    assert!(!r.g.wants_position(), "inside the interval");
    r.net();

    // After it the phone has no position. The old one does not go out again.
    r.ms(61_000);
    let c = r.open(1, A, eid(1));
    r.close(c);
    assert!(r.g.take_position_request(), "after the interval");
    r.ms(3000);
    for (id, q) in r.net() {
        let NetRequest::Sync { body, .. } = q else {
            panic!()
        };
        assert!(body.sightings.iter().all(|s| s.location.is_none()));
        r.ok(id, interval.clone());
    }

    // The next session gives one, although a sighting without location went out just now.
    r.ms(57_000);
    let c = r.open(1, A, eid(1));
    r.close(c);
    assert!(r.g.take_position_request());
    r.ev(Event::Position(Some(fix(there, 0))));
    let (id, body) = r.sync(A);
    assert_eq!(body.sightings[0].location, Some(there));
    assert_eq!(body.sightings[0].age, Some(0));
    r.ok(id, interval);
    r.ms(10_000);
    assert!(!r.g.wants_position());
    assert_eq!(r.net(), []);
}

#[test]
fn no_location_without_info() {
    let mut r = Rig::with_config(phone(&[A]), &[A]);
    r.hear(1, A, eid(1), IDLE);
    r.ev(Event::Position(Some(fix(HERE, 0))));
    assert_eq!(
        r.net(),
        [],
        "no further sighting before the collection ends"
    );
    r.ms(2000);
    let (id, body) = r.sync(A);
    assert_eq!(body.sightings[0].location, None);
    r.ok(id, SyncResponse::default());
    r.ev(Event::Position(Some(fix(HERE, 0))));
    r.ms(10_000);
    assert_eq!(r.net(), []);
}

#[test]
fn bodies_with_sightings_beside_uplinks_stay_below_65536_bytes() {
    let mut r = Rig::with_config(phone(&[A]), &[A]);
    r.ev(Event::Online(false));
    for d in 0..10 {
        let c = r.open(d, A, eid(d));
        for i in 0..8 {
            r.send(c, 0, i as u8 + 1, &msg(d * 8 + i, 1152));
        }
        r.close(c);
        r.take();
    }
    r.ev(Event::Position(Some(fix(HERE, 0))));
    r.ev(Event::Online(true));
    let (mut ups, mut seen) = (0, 0);
    for (_, q) in r.net() {
        let NetRequest::Sync { body, .. } = q else {
            panic!()
        };
        assert!(body.encode().unwrap().len() <= 65_536);
        ups += body.uplinks.len();
        seen += body.sightings.len();
        assert!(body.sightings.iter().all(|s| s.location == Some(HERE)));
    }
    assert_eq!((ups, seen), (80, 10));
}

#[test]
fn sightings_wait_for_the_internet_and_expire() {
    let mut r = Rig::with(&[A]);
    r.ev(Event::Online(false));
    r.hear(1, A, eid(1), IDLE);
    r.run(Duration::from_hours(23));
    r.hear(2, A, eid(2), IDLE);
    r.run(Duration::from_hours(2));
    assert_eq!(r.net(), []);
    r.ev(Event::Online(true));
    // The consent of 24 h ended. The check runs again before the sync.
    let id = r.consent_request(A);
    r.reply(id, consent(A));
    let (_, body) = r.sync(A);
    assert_eq!(body.sightings.len(), 1);
    assert_eq!(
        (body.sightings[0].eid, body.sightings[0].age),
        (eid(2).truncated(), Some(7200))
    );
}

#[test]
fn prepare_offline_repeats_sightings_with_the_carry_time() {
    let mut r = Rig::with(&[A]);
    r.hear(1, A, eid(1), IDLE);
    r.ms(2000);
    let (id, _) = r.sync(A);
    r.ok(id, SyncResponse::default());
    r.ev(Event::PrepareOffline {
        carry_time_s: 1_000_000,
    });
    let (_, body) = r.sync(A);
    assert_eq!((body.sightings.len(), body.carry_time), (1, Some(86_400)));
}

// --- Sync results (Section 6.4) -------------------------------------------------------------

/// A gateway with two uplinks in one running sync, and no session.
fn two_uplinks() -> (Rig, RequestId, [MsgId; 2]) {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &msg(1, 20));
    r.send(c, 0, 2, &msg(2, 20));
    r.close(c);
    let (id, body) = r.sync(A);
    assert_eq!(body.uplinks.len(), 2);
    r.take();
    (r, id, [msg_id(&msg(1, 20)), msg_id(&msg(2, 20))])
}

#[test]
fn status_0_1_2_and_missing_results() {
    let (mut r, id, m) = two_uplinks();
    r.ok(
        id,
        SyncResponse {
            results: results(&[(m[0], UpStatus::ResponseFollows), (m[1], UpStatus::Done)]),
            ..Default::default()
        },
    );
    assert_eq!(r.uplinks(), 0);

    let (mut r, id, m) = two_uplinks();
    // Status 1 for one, no result for the other, and a result for an unknown identifier.
    r.ok(
        id,
        SyncResponse {
            results: results(&[(m[0], UpStatus::Keep), ([9; 8], UpStatus::Done)]),
            ..Default::default()
        },
    );
    assert_eq!(r.uplinks(), 2);
    r.ms(59_999);
    assert_eq!(r.net(), []);
    r.ms(1);
    let (id, body) = r.sync(A);
    assert_eq!(body.uplinks.len(), 2);
    r.ok(id, SyncResponse::default());
    r.ms(119_999);
    assert_eq!(r.net(), []);
    r.ms(1);
    r.sync(A);
}

#[test]
fn failures_back_off_from_60_s_to_1_h() {
    for e in [NetError::Failed, NetError::Connect, NetError::Offline] {
        let (mut r, mut id, _) = two_uplinks();
        let mut waits = vec![];
        for _ in 0..8 {
            r.reply(id, Err(e.clone()));
            let start = r.now;
            loop {
                r.ms(1000);
                let mut q = r.net();
                if let Some((i, NetRequest::Sync { body, .. })) = q.pop() {
                    assert_eq!(body.uplinks.len(), 2);
                    id = i;
                    break;
                }
            }
            waits.push(r.now.since(start).as_secs());
        }
        assert_eq!(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600]);
    }
    // A body of another kind is a failure.
    let (mut r, id, _) = two_uplinks();
    r.reply(id, consent(A));
    r.ms(59_999);
    assert_eq!((r.net(), r.uplinks()), (vec![], 2));
}

#[test]
fn new_internet_connection_ends_the_backoff_but_not_retry_after() {
    let (mut r, id, _) = two_uplinks();
    r.reply(id, Err(NetError::Failed));
    r.ev(Event::Online(false));
    r.ev(Event::Online(true));
    let (id, _) = r.sync(A);
    r.reply(
        id,
        Err(NetError::Overloaded {
            retry_after_s: Some(500),
        }),
    );
    r.ev(Event::Online(false));
    r.ev(Event::Online(true));
    r.ms(499_999);
    assert_eq!(r.net(), []);
    r.ms(1);
    let (id, _) = r.sync(A);
    r.reply(
        id,
        Err(NetError::Overloaded {
            retry_after_s: None,
        }),
    );
    r.ms(59_999);
    assert_eq!(r.net(), []);
    r.ms(1);
    let (id, _) = r.sync(A);
    r.reply(
        id,
        Err(NetError::Overloaded {
            retry_after_s: Some(0),
        }),
    );
    assert_eq!(r.net(), []);
}

#[test]
fn rejected_request_is_split_into_items_with_a_new_check() {
    let (mut r, id, m) = two_uplinks();
    r.reply(id, Err(NetError::Rejected));
    let check = r.consent_request(A);
    r.reply(check, consent(A));
    let (id, body) = r.sync(A);
    assert_eq!((body.uplinks.len(), &body.uplinks[0].msg), (1, &msg(1, 20)));
    // Rejected alone: discarded. The next sync needs a check again.
    r.reply(id, Err(NetError::Rejected));
    assert_eq!(r.uplinks(), 1);
    let check = r.consent_request(A);
    r.reply(check, consent(A));
    let (id, body) = r.sync(A);
    assert_eq!(body.uplinks[0].msg, msg(2, 20));
    r.ok(
        id,
        SyncResponse {
            results: results(&[(m[1], UpStatus::Done)]),
            ..Default::default()
        },
    );
    assert_eq!(r.uplinks(), 0);

    // Sightings are items as well.
    let mut r = Rig::with(&[A]);
    r.hear(1, A, eid(1), IDLE);
    r.hear(2, A, eid(2), IDLE);
    r.ms(2000);
    let (id, _) = r.sync(A);
    r.reply(id, Err(NetError::Rejected));
    for _ in 0..2 {
        let check = r.consent_request(A);
        r.reply(check, consent(A));
        let (id, body) = r.sync(A);
        assert_eq!(body.sightings.len(), 1);
        r.reply(id, Err(NetError::Rejected));
    }
    r.ms(10_000);
    assert_eq!(r.net(), []);
}

#[test]
fn too_large_request_is_split() {
    let (mut r, id, _) = two_uplinks();
    r.reply(id, Err(NetError::TooLarge));
    let q = r.net();
    assert_eq!(q.len(), 2);
    for (id, q) in q {
        let NetRequest::Sync { body, .. } = q else {
            panic!()
        };
        assert_eq!(body.uplinks.len(), 1);
        r.reply(id, Err(NetError::TooLarge));
    }
    // A single item cannot be split. It waits.
    assert_eq!((r.net(), r.uplinks()), (vec![], 2));
}

#[test]
fn bodies_stay_below_65536_bytes() {
    let mut r = Rig::with(&[A]);
    r.ev(Event::Online(false));
    for d in 0..10 {
        let c = r.open(d, A, eid(d));
        for i in 0..8 {
            r.send(c, 0, i as u8 + 1, &msg(d * 8 + i, 1152));
        }
        r.close(c);
        r.take();
    }
    assert_eq!(r.uplinks(), 80);
    r.ev(Event::Online(true));
    let q = r.net();
    assert_eq!(q.len(), 2);
    let mut n = 0;
    for (_, q) in q {
        let NetRequest::Sync { body, .. } = q else {
            panic!()
        };
        assert!(body.encode().unwrap().len() <= 65_536);
        n += body.uplinks.len();
    }
    assert_eq!(n, 80);
}

#[test]
fn status_2_asks_twice_and_then_ends() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    let up = msg(1, 20);
    r.send(c, 0, 1, &up);
    r.frame(c, Frame::End);
    r.frames(c);
    let (id, _) = r.sync(A);
    let follows = SyncResponse {
        results: results(&[(msg_id(&up), UpStatus::ResponseFollows)]),
        ..Default::default()
    };
    r.ok(id, follows);
    for _ in 0..2 {
        assert_eq!(r.frames(c), []);
        r.ms(1999);
        assert_eq!(r.net(), []);
        r.ms(1);
        let (id, body) = r.sync(A);
        assert_eq!((body.uplinks.len(), body.sightings.len()), (0, 1));
        assert_eq!(body.sightings[0].eid, eid(1).truncated());
        assert_eq!(r.frames(c).iter().filter(|f| **f == Rx::End).count(), 0);
        r.ok(id, SyncResponse::default());
    }
    assert_eq!(r.frames(c), [Rx::End]);
    r.ms(20_000);
    assert_eq!(r.net(), []);
}

#[test]
fn response_after_status_2_reaches_the_session() {
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    let up = msg(1, 20);
    r.send(c, 0, 1, &up);
    r.frame(c, Frame::End);
    r.frames(c);
    let (id, _) = r.sync(A);
    r.ok(
        id,
        SyncResponse {
            results: results(&[(msg_id(&up), UpStatus::ResponseFollows)]),
            ..Default::default()
        },
    );
    r.ms(2000);
    let (id, _) = r.sync(A);
    let mut d = down(&[eid(500)], msg(2, 30));
    d.response_to = Some(msg_id(&up));
    r.ok(
        id,
        SyncResponse {
            downlinks: vec![d],
            ..Default::default()
        },
    );
    assert_eq!(r.frames(c), [Rx::Msg(0, 0, msg(2, 30))]);
    r.frame(c, Frame::Ack { num: 0 });
    r.frame(c, Frame::End);
    assert_eq!(r.frames(c), [Rx::End]);
    r.ms(1999);
    assert_eq!(r.net(), []);
}

// --- Downlinks (Section 6.4) ----------------------------------------------------------------

/// Stores downlinks of `server` through a sighting of a device that is not near.
fn store(r: &mut Rig, server: &str, ds: Vec<Downlink>) {
    let i = 60_000 + (r.now.as_millis() / 1000 % 5000) as u16;
    r.hear_as(Profile::L, i, server, eid(i), IDLE, false);
    r.ms(2000);
    let (id, _) = r.sync(server);
    r.ok(
        id,
        SyncResponse {
            downlinks: ds,
            ..Default::default()
        },
    );
}

#[test]
fn wake_connects_and_other_downlinks_wait() {
    let mut r = Rig::with(&[A]);
    let e = eid(1);
    let quiet = Downlink {
        wake: false,
        ..down(&[e.truncated()], msg(1, 20))
    };
    store(&mut r, A, vec![quiet]);
    r.hear(1, A, e, IDLE);
    assert_eq!(r.connects(), []);
    store(&mut r, A, vec![down(&[e.truncated()], msg(2, 20))]);
    r.hear(1, A, e, IDLE);
    let c = r.connected(1);
    assert_eq!(r.frames(c), [], "nothing before info");
    r.send(c, ENTRY_INFO, 0, &info(&[(A, e)]));
    assert_eq!(
        r.frames(c),
        [
            Rx::Ack(0),
            Rx::Msg(0, 0, msg(1, 20)),
            Rx::Msg(0, 1, msg(2, 20))
        ]
    );
}

#[test]
fn delivery_limits_per_session_and_eid() {
    let mut r = Rig::with(&[A]);
    let e = eid(1);
    let d = down(&[e.truncated(), eid(2).truncated()], msg(1, 20));
    store(&mut r, A, vec![d.clone()]);
    let mut n = 0;
    for _ in 0..6 {
        r.hear(1, A, e, IDLE);
        if r.connects() == [addr(1)] {
            r.ev(Event::Connected {
                addr: addr(1),
                conn: ConnId(1),
                att_mtu: 247,
            });
            r.send(ConnId(1), ENTRY_INFO, 0, &info(&[(A, e)]));
            assert_eq!(r.frames(ConnId(1)).len(), 2);
            // A further copy from the server is not sent again in this session.
            store(&mut r, A, vec![d.clone()]);
            assert_eq!(r.frames(ConnId(1)), []);
            n += 1;
            r.close(ConnId(1));
        }
        r.ms(60_000);
        r.net();
    }
    assert_eq!(n, 3);
    // Another EID of the device has its own count.
    r.hear(1, A, eid(2), IDLE);
    assert_eq!(r.connects(), [addr(1)]);
}

#[test]
fn ack_ends_the_reason_to_connect_and_keeps_the_downlink() {
    let mut r = Rig::with(&[A]);
    let e = eid(1);
    store(&mut r, A, vec![down(&[e.truncated()], msg(1, 20))]);
    r.hear(1, A, e, IDLE);
    let c = r.connected(1);
    r.send(c, ENTRY_INFO, 0, &info(&[(A, e)]));
    r.frames(c);
    r.frame(c, Frame::Ack { num: 0 });
    r.close(c);
    r.ms(61_000);
    r.net();
    r.hear(1, A, e, IDLE);
    assert_eq!(r.connects(), []);
    assert_eq!(r.g.snapshot(r.now).downlinks.len(), 1);
    // In a session for another reason the gateway sends it again: the ACK is not trusted.
    r.hear(1, A, e, READY);
    let c = r.connected(1);
    r.send(c, ENTRY_INFO, 0, &info(&[(A, e)]));
    assert_eq!(r.frames(c).len(), 2);
}

#[test]
fn wake_without_a_matching_info_is_bounded() {
    // A copied advertisement whose info never names the server.
    let mut r = Rig::with(&[A]);
    let e = eid(1);
    store(&mut r, A, vec![down(&[e.truncated()], msg(1, 20))]);
    let mut n = 0;
    for _ in 0..10 {
        r.hear(1, A, e, IDLE);
        if !r.connects().is_empty() {
            n += 1;
            r.ev(Event::Connected {
                addr: addr(1),
                conn: ConnId(1),
                att_mtu: 23,
            });
            r.close(ConnId(1));
        }
        r.ms(60_000);
        r.net();
    }
    assert_eq!(n, 3);
}

#[test]
fn downlink_above_the_device_limit_is_not_sent() {
    let mut r = Rig::with(&[A]);
    let e = eid(1);
    store(
        &mut r,
        A,
        vec![
            down(&[e.truncated()], msg(1, 513)),
            down(&[e.truncated()], msg(2, 512)),
        ],
    );
    r.hear(1, A, e, IDLE);
    let c = r.connected(1);
    r.send(c, ENTRY_INFO, 0, &info(&[(A, e)]));
    assert_eq!(r.frames(c), [Rx::Ack(0), Rx::Msg(0, 0, msg(2, 512))]);
    r.frame(c, Frame::Ack { num: 0 });
    r.close(c);
    r.ms(60_000);
    r.net();
    r.hear(1, A, e, IDLE);
    assert_eq!(r.connects(), []);
}

#[test]
fn downlink_ttl() {
    let mut r = Rig::with(&[A]);
    let e = eid(1);
    let ttl = |ttl, m| Downlink {
        ttl,
        ..down(&[e.truncated()], msg(m, 20))
    };
    store(&mut r, A, vec![ttl(100, 1), ttl(u32::MAX, 2), ttl(0, 3)]);
    r.ms(1);
    assert_eq!(r.g.snapshot(r.now).downlinks.len(), 2);
    r.ms(99_998);
    assert_eq!(r.g.snapshot(r.now).downlinks.len(), 2);
    r.ms(1);
    assert_eq!(r.g.snapshot(r.now).downlinks.len(), 1);
    r.ms(86_300_000);
    assert_eq!(r.g.snapshot(r.now).downlinks.len(), 0);
    r.hear(1, A, e, IDLE);
    assert_eq!(r.connects(), []);
}

#[test]
fn late_response_is_delivered_by_msg_id() {
    let mut r = Rig::with(&[A]);
    r.ev(Event::Online(false));
    let up = msg(1, 40);
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &up);
    assert_eq!(r.frames(c), [Rx::Ack(1)]);
    r.close(c);
    r.run(Duration::from_hours(3));
    r.ev(Event::Online(true));
    let (id, _) = r.sync(A);
    let mut d = down(&[eid(1)], msg(2, 30));
    d.response_to = Some(msg_id(&up));
    r.ok(
        id,
        SyncResponse {
            results: results(&[(msg_id(&up), UpStatus::Done)]),
            downlinks: vec![d],
            ..Default::default()
        },
    );
    // The EID changed many times. The device offers the same uplink again.
    let c = r.open(1, A, eid(12));
    assert_eq!(r.frames(c), []);
    r.send(c, 0, 1, &msg(5, 40)); // another uplink does not release the response
    assert_eq!(r.frames(c), [Rx::Ack(1)]);
    r.send(c, 0, 2, &up);
    assert_eq!(r.frames(c), [Rx::Ack(2), Rx::Msg(0, 0, msg(2, 30))]);
}

#[test]
fn downlink_budget_is_enforced() {
    // The share of one name is 25 % of the cache.
    let c = Config {
        cache_bytes: 8000,
        ..Config::default()
    };
    let mut r = Rig::with_config(c, &[A]);
    r.hear(1, A, eid(1), IDLE);
    r.ms(2000);
    let (id, body) = r.sync(A);
    assert_eq!(body.downlink_budget, Some(2000));
    let ds = (0..5)
        .map(|i| down(&[eid(1).truncated()], msg(i, 500)))
        .collect();
    r.ok(
        id,
        SyncResponse {
            downlinks: ds,
            ..Default::default()
        },
    );
    // Four fit into the budget, three into the share. The oldest one gave way.
    let kept: Vec<_> =
        r.g.snapshot(r.now)
            .downlinks
            .into_iter()
            .map(|d| d.msg[1])
            .collect();
    assert_eq!(kept, [1, 2, 3]);
    // Values that the CBOR decoder refuses do not enter the cache from another transport.
    r.hear(2, A, eid(2), IDLE);
    r.ms(2000);
    let (id, _) = r.sync(A);
    r.ok(
        id,
        SyncResponse {
            downlinks: vec![
                down(&[eid(1)], vec![0; 3]),
                down(&[eid(1)], vec![0; 1153]),
                down(&[], msg(9, 20)),
                down(&[eid(1); 99], msg(9, 20)),
            ],
            ..Default::default()
        },
    );
    assert_eq!(r.g.snapshot(r.now).downlinks.len(), 3);
}

// --- Isolation between servers (Sections 3.1, 6.2, 6.4) -------------------------------------

/// Two valid names whose hints share the first 3 bytes, which is a full match in Profile L.
fn colliding_names() -> (String, String) {
    let mut seen = std::collections::HashMap::new();
    for i in 0u32.. {
        let n = format!("n{i}.example");
        let h = courier_core::ids::hint(&n);
        if let Some(o) = seen.insert([h[0], h[1], h[2]], n.clone()) {
            return (o, n);
        }
    }
    unreachable!()
}

#[test]
fn uplink_goes_only_to_the_named_server() {
    let (a, b) = colliding_names();
    let mut r = Rig::with(&[&a, &b]);
    let c = r.open(1, &a, eid(1));
    r.send(c, 0, 1, &msg(1, 20));
    r.close(c);
    let (_, body) = r.sync(&a);
    assert_eq!(body.uplinks.len(), 1);
    // The other name of the hint gets the sighting, without RSSI and without the uplink.
    r.ms(2000);
    let (_, body) = r.sync(&b);
    assert_eq!((body.uplinks.len(), body.sightings.len()), (0, 1));
    assert_eq!(
        (body.sightings[0].rssi, body.sightings[0].location),
        (None, None)
    );
}

#[test]
fn entries_of_one_device_are_separate() {
    let mut r = Rig::with(&[A, B]);
    r.hear(1, A, eid(1), READY);
    let c = r.open_info(1, &[(A, eid(1)), (B, eid(2))]);
    r.send(c, 0, 1, &msg(1, 20));
    r.send(c, 1, 2, &msg(1, 20)); // the same bytes for the other server
    r.send(c, 1, 3, &msg(3, 20));
    r.frame(c, Frame::End);
    r.frames(c);
    let q = r.net();
    assert_eq!(q.len(), 2);
    for (id, q) in &q {
        let NetRequest::Sync { name: n, body } = q else {
            panic!()
        };
        let (count, e) = if *n == name(A) {
            (1, eid(1))
        } else {
            (2, eid(2))
        };
        assert_eq!(body.uplinks.len(), count);
        assert!(body.uplinks.iter().all(|u| u.eid == e) && body.sightings.is_empty());
        if *n == name(A) {
            // A result of server A does not delete the uplink of server B. A downlink of A
            // with the tag and the msg-id of entry B is not delivered to entry B.
            let mut d = down(&[eid(2), eid(2).truncated()], msg(66, 20));
            d.response_to = Some(msg_id(&msg(3, 20)));
            r.ok(
                *id,
                SyncResponse {
                    results: results(&[
                        (msg_id(&msg(1, 20)), UpStatus::Done),
                        (msg_id(&msg(3, 20)), UpStatus::Done),
                    ]),
                    downlinks: vec![d],
                    ..Default::default()
                },
            );
        }
    }
    assert_eq!(r.frames(c), []);
    let left = r.g.snapshot(r.now).uplinks;
    assert_eq!(left.len(), 2);
    assert!(left.iter().all(|u| u.name == name(B)));
}

#[test]
fn server_cannot_wake_devices_of_another_server() {
    let mut r = Rig::with(&[A, B]);
    store(&mut r, A, vec![down(&[eid(1).truncated()], msg(1, 20))]);
    r.hear(1, B, eid(1), IDLE);
    assert_eq!(r.connects(), []);
    r.hear(1, B, eid(1), READY);
    let c = r.connected(1);
    r.send(c, ENTRY_INFO, 0, &info(&[(B, eid(1))]));
    assert_eq!(r.frames(c), [Rx::Ack(0)]);
}

#[test]
fn failure_of_one_server_does_not_stop_another() {
    let (mut r, id, _) = two_uplinks();
    r.reply(
        id,
        Err(NetError::Overloaded {
            retry_after_s: Some(3600),
        }),
    );
    r.hear(5, B, eid(5), READY);
    let c = r.open_info(5, &[(B, eid(5))]);
    let id = r.consent_request(B);
    r.send(c, 0, 1, &msg(7, 20));
    r.reply(id, consent(B));
    r.ms(100);
    assert_eq!(r.sync(B).1.uplinks.len(), 1);
}

// --- Forwarding and caches (Sections 6.5, 6.7) ----------------------------------------------

#[test]
fn arbitrary_bytes_are_forwarded_unchanged() {
    let mut rng = ChaCha8Rng::seed_from_u64(5);
    let mut r = Rig::with(&[A]);
    let c = r.open(1, A, eid(1));
    let mut sent = vec![];
    for i in 0..8u8 {
        let mut m = vec![0u8; 4 + rng.next_u32() as usize % 1149];
        rng.fill_bytes(&mut m);
        r.send(c, 0, i + 1, &m);
        sent.push(m);
    }
    r.frame(c, Frame::End);
    let got: Vec<_> = r.sync(A).1.uplinks.into_iter().map(|u| u.msg).collect();
    assert_eq!(got, sent);
}

#[test]
fn uplink_ttl_is_24_h() {
    let mut r = Rig::with(&[A]);
    r.ev(Event::Online(false));
    let c = r.open(1, A, eid(1));
    r.send(c, 0, 1, &msg(1, 20));
    r.close(c);
    r.ms(86_399_999);
    assert_eq!(r.uplinks(), 1);
    r.ms(1);
    assert_eq!(r.uplinks(), 0);
    r.ev(Event::Online(true));
    assert!(r
        .net()
        .iter()
        .all(|(_, q)| matches!(q, NetRequest::Consent { .. })));
}

#[test]
fn identical_uplink_is_stored_once() {
    let mut r = Rig::with(&[A]);
    r.ev(Event::Online(false));
    for i in 1..3 {
        let c = r.open(i, A, eid(i));
        r.send(c, 0, 1, &msg(1, 20));
        assert_eq!(r.frames(c), [Rx::Ack(1)]);
        r.close(c);
    }
    assert_eq!(r.uplinks(), 1);
}

#[test]
fn full_share_gives_nack_1() {
    // Share of A: 25 % of 8000 bytes. One uplink of 372 bytes counts 500.
    let mut r = Rig::with_config(
        Config {
            cache_bytes: 8000,
            ..Config::default()
        },
        &[A],
    );
    r.ev(Event::Online(false));
    let c = r.open(1, A, eid(1));
    for i in 0..5 {
        r.send(c, 0, i + 1, &msg(i.into(), 372));
    }
    assert_eq!(
        r.frames(c),
        [
            Rx::Ack(1),
            Rx::Ack(2),
            Rx::Ack(3),
            Rx::Ack(4),
            Rx::Nack(5, 1)
        ]
    );
    // Names without a check share 10 %: one uplink.
    let c = r.open(2, B, eid(2));
    r.send(c, 0, 1, &msg(1, 372));
    r.send(c, 0, 2, &msg(2, 372));
    assert_eq!(r.frames(c), [Rx::Ack(1), Rx::Nack(2, 1)]);
}

#[test]
fn heard_table_is_bounded() {
    let mut r = Rig::with(&[A]);
    r.ev(Event::Online(false));
    for i in 0..HEARD_MAX as u16 + 50 {
        r.now = r.now.plus(Duration::from_millis(1));
        let data = adv_data(Profile::L, A, eid(i), IDLE);
        r.g.handle(
            r.now,
            Event::Advertisement {
                addr: addr(i),
                data: &data,
                rssi: None,
                connectable: false,
            },
            &mut r.out,
        );
    }
    r.g.check_invariants();
    r.ms(2000);
    r.ev(Event::Online(true));
    // At most 4 syncs to one server run at the same time.
    let q = r.net();
    assert_eq!(q.len(), 4);
    for (_, q) in q {
        let NetRequest::Sync { body, .. } = q else {
            panic!()
        };
        assert!(body.encode().unwrap().len() <= 65_536);
        assert!(!body.sightings.iter().any(|s| s.eid == eid(0).truncated()));
    }
}

#[test]
fn snapshot_and_restore() {
    let mut r = Rig::with(&[A]);
    store(&mut r, A, vec![down(&[eid(1).truncated()], msg(9, 20))]);
    r.ev(Event::Online(false));
    r.hear(1, A, eid(1), READY);
    let c = r.connected(1);
    r.send(c, ENTRY_INFO, 0, &info(&[(A, eid(1))]));
    r.send(c, 0, 1, &msg(1, 20));
    r.close(c);
    r.run(Duration::from_mins(10));
    let saved = r.g.snapshot(r.now);
    assert_eq!(
        (
            saved.names.len(),
            saved.uplinks.len(),
            saved.downlinks.len()
        ),
        (1, 1, 1)
    );
    assert_eq!(saved.uplinks[0].age, Duration::from_mins(10));
    assert_eq!(
        saved.downlinks[0].deliveries,
        [(eid(1).truncated(), 1, false)]
    );

    // The clock starts again at 0.
    let mut n = Rig::new(Config::default());
    n.now = Instant::ZERO;
    n.g.restore(n.now, saved.clone(), Duration::from_mins(20));
    n.g.check_invariants();
    assert_eq!(n.g.snapshot(n.now).uplinks[0].age, Duration::from_mins(30));
    assert_eq!(
        n.g.snapshot(n.now).downlinks[0].valid_for.as_secs(),
        3600 - 1800
    );
    n.ev(Event::Online(true));
    n.ms(100);
    let (_, body) = n.sync(A);
    assert_eq!(body.uplinks[0].age, Some(1800));
    n.run(Duration::from_mins(23 * 60 + 29));
    assert_eq!(n.uplinks(), 1);
    n.run(Duration::from_mins(1));
    assert_eq!(n.uplinks(), 0);

    // Too old, and content that breaks the limits.
    let mut n = Rig::new(Config::default());
    n.g.restore(n.now, saved.clone(), Duration::from_hours(24));
    assert_eq!(n.g.snapshot(n.now), Snapshot::default());
    let mut bad = saved;
    bad.uplinks[0].msg = vec![0; 2000];
    bad.downlinks[0].msg = vec![];
    n.g.restore(n.now, bad, Duration::ZERO);
    let s = n.g.snapshot(n.now);
    assert_eq!(
        (s.names.len(), s.uplinks.len(), s.downlinks.len()),
        (1, 0, 0)
    );
}

// --- Random events --------------------------------------------------------------------------

/// Random valid and malformed events. The invariants (bounded tables, correct accounting, a
/// deadline after the current time) hold after every event. Every sync follows a passed check
/// of its name and contains only uplinks that a device gave under this name.
#[test]
fn random_events_keep_the_invariants() {
    let names = [A, B, "c.example.com", "d.example.com", "e.example.com"];
    for seed in 0..30 {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let c = Config {
            cache_bytes: 20_000,
            wait: seed % 2 == 1,
            ..phone(&[A])
        };
        let mut r = Rig::new(c);
        let mut open: Vec<(ConnId, Vec<usize>, u8)> = vec![];
        let mut pending: Vec<(RequestId, NetRequest)> = vec![];
        let mut passed = std::collections::BTreeSet::new();
        let mut given = std::collections::BTreeSet::new();
        let mut next_conn = 0;
        let (mut syncs, mut waits) = (0, 0);
        for _ in 0..3000 {
            let x = rng.next_u32() as usize;
            let k = x / 1000;
            match x % 14 {
                0..=2 => {
                    let i = (k % 12) as u16;
                    let f = Flags {
                        ready: !k.is_multiple_of(3),
                        blob: k.is_multiple_of(5),
                        claim: k.is_multiple_of(31),
                    };
                    r.hear(i, names[i as usize % 5], eid(i), f);
                }
                3 if k.is_multiple_of(4) => {
                    let f = (!k.is_multiple_of(5)).then(|| fix(HERE, (k % 40) as u64));
                    r.ev(Event::Position(f));
                    r.g.wants_position();
                }
                3 => r.ms((k % 5000) as u64),
                4 => r.ms((k % 400_000) as u64),
                5 => r.ev(Event::Online(!k.is_multiple_of(4))),
                6 => {
                    let mut junk = vec![0u8; k % 40];
                    rng.fill_bytes(&mut junk);
                    let conn = ConnId((k % 8) as u64);
                    r.ev(Event::Frame { conn, data: &junk });
                    r.ev(Event::Advertisement {
                        addr: addr(99),
                        data: &junk,
                        rssi: None,
                        connectable: true,
                    });
                }
                7 | 8 if !open.is_empty() => {
                    let (c, e, num) = {
                        let o = &mut open[0];
                        o.2 = (o.2 + 1) & 15;
                        o.clone()
                    };
                    let m = msg((k % 500) as u16, 4 + k % 1149);
                    let entry = k % (e.len() + 1);
                    if entry < e.len() {
                        given.insert((names[e[entry]].to_string(), m.clone()));
                    }
                    r.send(c, entry as u8, num, &m);
                }
                9 if !open.is_empty() => {
                    let c = open[k % open.len()].0;
                    r.frame(
                        c,
                        if k.is_multiple_of(2) {
                            Frame::End
                        } else {
                            Frame::Ack { num: k as u8 & 15 }
                        },
                    );
                }
                10 if !open.is_empty() => {
                    let c = open.swap_remove(k % open.len()).0;
                    r.close(c);
                }
                11..=13 if !pending.is_empty() => {
                    let (id, q) = pending.swap_remove(k % pending.len());
                    let result = match (&q, k % 8) {
                        (_, 0) => Err(NetError::Failed),
                        (_, 1) => Err(NetError::Rejected),
                        (_, 2) => Err(NetError::TooLarge),
                        (NetRequest::Consent { name }, _) => {
                            passed.insert(name.clone());
                            let mut answer = consent(name.as_str());
                            if let Ok(NetResponse::Consent(c)) = &mut answer {
                                c.wait = !k.is_multiple_of(5);
                            }
                            answer
                        }
                        (NetRequest::Wait { body, .. }, _) => {
                            let near = body.near.iter().filter(|_| k.is_multiple_of(3));
                            let m = |j| msg((k % 300) as u16, 4 + (k + j) % 1149);
                            Ok(NetResponse::Sync(SyncResponse {
                                downlinks: near
                                    .enumerate()
                                    .map(|(j, n)| down(&[n.eid], m(j)))
                                    .collect(),
                                ..SyncResponse::default()
                            }))
                        }
                        (NetRequest::Sync { body, .. }, z) => {
                            let status =
                                [UpStatus::Done, UpStatus::Keep, UpStatus::ResponseFollows][z % 3];
                            let ds = (0..k % 6).map(|j| {
                                let e = eid((k + j) as u16 % 12);
                                let mut d =
                                    down(&[e, e.truncated()], msg((k % 300) as u16, 4 + k % 1149));
                                d.ttl = (k % 100_000) as u32;
                                d.wake = k.is_multiple_of(2);
                                d.response_to = body.uplinks.first().map(|u| msg_id(&u.msg));
                                d
                            });
                            Ok(NetResponse::Sync(SyncResponse {
                                downlinks: ds.collect(),
                                results: body
                                    .uplinks
                                    .iter()
                                    .map(|u| UpResult {
                                        msg_id: msg_id(&u.msg),
                                        status,
                                    })
                                    .collect(),
                                sighting_interval: Some((k % 2000) as u32),
                                blob_hints: vec![],
                            }))
                        }
                        _ => Err(NetError::Offline),
                    };
                    r.reply(id, result);
                }
                _ => {}
            }
            let mut todo = std::collections::VecDeque::from(r.take());
            while let Some(a) = todo.pop_front() {
                match a {
                    Action::Connect { addr: a } => {
                        if k.is_multiple_of(5) {
                            r.ev(Event::ConnectFailed { addr: a });
                            todo.extend(r.take());
                            continue;
                        }
                        let i = u16::from(a.0[5]);
                        next_conn += 1;
                        let conn = ConnId(next_conn);
                        r.ev(Event::Connected {
                            addr: a,
                            conn,
                            att_mtu: 247,
                        });
                        let (n, m) = (i as usize % 5, (i as usize + 1) % 5);
                        r.send(
                            conn,
                            ENTRY_INFO,
                            0,
                            &info(&[(names[n], eid(i)), (names[m], eid(i + 100))]),
                        );
                        open.push((conn, vec![n, m], 0));
                    }
                    Action::Cancel { id } => pending.retain(|(i, _)| *i != id),
                    Action::Disconnect { conn } => open.retain(|(c, ..)| *c != conn),
                    Action::Write { conn, frame } => {
                        assert!(open.iter().any(|(c, ..)| *c == conn));
                        assert!(Frame::parse(&frame).is_ok());
                    }
                    Action::Net { id, request } => {
                        if let NetRequest::Sync { name, body } = &request {
                            syncs += 1;
                            assert!(passed.contains(name), "sync without a passed check");
                            assert!(SyncRequest::decode(&body.encode().unwrap()).is_ok());
                            for u in &body.uplinks {
                                assert!(given.contains(&(name.as_str().to_string(), u.msg.clone())));
                            }
                        }
                        if let NetRequest::Wait { name, body } = &request {
                            waits += 1;
                            assert!(passed.contains(name), "wait without a passed check");
                            assert!(WaitRequest::decode(&body.encode().unwrap()).is_ok());
                            let same = |q: &NetRequest| matches!(q, NetRequest::Wait { name: n, .. } if n == name);
                            assert!(!pending.iter().any(|(_, q)| same(q)), "two open requests");
                        }
                        pending.push((id, request));
                    }
                }
                todo.extend(r.take());
            }
        }
        assert!(syncs > 20, "the run covers little: {syncs}");
        assert_eq!(waits > 20, seed % 2 == 1, "{waits} waits");
    }
}

#[cfg(feature = "blob")]
#[path = "tests_blob.rs"]
mod blob_transfer;

/// Review finding, not changed: Section 4.6 says that the gateway cannot take an uplink "if
/// every name that it cached for the hint has a failed consent check". A node that presents a
/// name with the hint of a genuine server and fails the consent check therefore stops
/// connections to genuine devices of this hint, as long as the gateway caches the failure and
/// does not know the genuine name. This test fixes the behaviour of the text. See
/// ARCHITECTURE.md, Section 9, gap 47.
#[test]
fn failed_name_with_the_same_hint_stops_connections_as_section_4_6_says() {
    let (genuine, evil) = colliding_names();
    let mut r = Rig::online();
    r.hear(100, &evil, eid(100), READY);
    let c = r.open_info(100, &[(&evil, eid(100))]);
    let id = r.consent_request(&evil);
    r.reply(id, Err(NetError::Connect));
    r.close(c);
    r.out.clear();
    // Inside the 5 minutes of the first failure.
    r.ms(240_000);
    r.hear(300, &genuine, eid(300), READY);
    assert!(r.connects().is_empty());
    r.out.clear();
    // The failure is no longer cached.
    r.ms(120_000);
    r.hear(301, &genuine, eid(301), READY);
    assert_eq!(r.connects().len(), 1);
}

/// Writes one line per call.
#[derive(Clone, Default)]
struct Lines(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
impl Tap for Lines {
    fn event(&mut self, now: Instant, e: &Event<'_>) {
        let line = format!("{} event {e:?}", now.as_millis());
        self.0.lock().unwrap().push(line);
    }
    fn action(&mut self, now: Instant, a: &Action) {
        let line = format!("{} action {a:?}", now.as_millis());
        self.0.lock().unwrap().push(line);
    }
}

#[test]
fn the_observer_sees_each_event_before_its_actions() {
    let seen = Lines::default();
    let mut r = Rig::new(Config::default());
    assert!(r.g.set_tap(Some(Box::new(seen.clone()))).is_none());
    r.ev(Event::Online(true));
    r.hear(1, A, eid(1), READY);
    // `out` still has the action of the event above. The observer does not see it again.
    r.ev(Event::Tick);
    r.open_info(1, &[(A, eid(1))]);
    assert!(r.g.set_tap(None).is_some());
    r.ev(Event::Tick);

    let lines = std::mem::take(&mut *seen.0.lock().unwrap());
    let find = |text: &str| {
        let n = lines.iter().filter(|l| l.contains(text)).count();
        assert_eq!(n, 1, "{text}: {lines:#?}");
        lines.iter().position(|l| l.contains(text)).unwrap()
    };
    assert_eq!(lines[0], "1000000 event Online(true)");
    let heard = find("event Advertisement");
    assert_eq!(find("action Connect"), heard + 1);
    assert!(find("event Connected") > heard + 1);
    assert!(find("action Net") > find("event Frame"));
    assert_eq!(find("event Tick"), heard + 2);
}

fn wake_data() -> Vec<u8> {
    let mut out = [0u8; 31];
    let n = courier_core::adv::encode_wake(&mut out);
    out[..n].to_vec()
}

fn wake(r: &mut Rig, a: BleAddr) -> bool {
    r.out.clear();
    r.ev(Event::Advertisement {
        addr: a,
        data: &wake_data(),
        rssi: Some(-60),
        connectable: true,
    });
    r.out.contains(&Action::Connect { addr: a })
}

#[test]
fn a_wake_advertisement_needs_the_setting() {
    assert!(!wake(&mut Rig::with(&[A]), addr(1)));
}

/// The device gives the server and the EID in `info`, and the uplink goes to that server.
#[test]
fn a_wake_advertisement_carries_an_uplink() {
    let c = Config {
        wake: true,
        ..Config::default()
    };
    let mut r = Rig::with_config(c, &[A]);
    assert!(wake(&mut r, addr(1)));
    // The attempt runs already.
    r.out.clear();
    assert!(!wake(&mut r, addr(1)));
    r.out.push(Action::Connect { addr: addr(1) });
    let conn = r.open_info(1, &[(A, eid(7))]);
    r.send(conn, 0, 1, &msg(1, 60));
    assert_eq!(r.frames(conn), [Rx::Ack(1)]);
    r.close(conn);
    r.ms(3000);
    let (_, body) = r.sync(A);
    assert_eq!(body.uplinks.len(), 1);
    // The hold-down applies to the address.
    assert!(!wake(&mut r, addr(1)));
    r.run(HOLD_DOWN);
    assert!(wake(&mut r, addr(1)));
}

/// Devices that wake the phone for nothing cannot keep it busy.
#[test]
fn useless_wake_sessions_are_limited() {
    let c = Config {
        wake: true,
        ..Config::default()
    };
    let mut r = Rig::with_config(c, &[A]);
    for i in 0..WAKE_USELESS_PER_HOUR as u16 {
        assert!(wake(&mut r, addr(i)));
        let conn = ConnId(u64::from(i));
        r.ev(Event::Connected {
            addr: addr(i),
            conn,
            att_mtu: 247,
        });
        r.ev(Event::Disconnected { conn });
    }
    assert!(!wake(&mut r, addr(100)));
    r.run(Duration::from_hours(1));
    assert!(wake(&mut r, addr(101)));
}

// --- Wait (Section 6.8) ---------------------------------------------------------------------

mod wait {
    use super::*;

    fn rig(names: &[&str]) -> Rig {
        let config = Config {
            wait: true,
            ..Config::default()
        };
        Rig::with_config(config, names)
    }
    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    impl Rig {
        fn cancels(&mut self) -> Vec<RequestId> {
            let mut v = vec![];
            self.out.retain(|a| match a {
                Action::Cancel { id } => {
                    v.push(*id);
                    false
                }
                _ => true,
            });
            v
        }
        /// The wait requests since the last call. Syncs get an empty answer.
        fn waits(&mut self) -> Vec<(RequestId, String, WaitRequest)> {
            let mut v = vec![];
            for (id, n) in self.net() {
                match n {
                    NetRequest::Wait { name, body } => {
                        let b = body.encode().unwrap();
                        assert!(b.len() <= SYNC_BODY_MIN_ACCEPTED);
                        assert_eq!(WaitRequest::decode(&b).unwrap(), body);
                        v.push((id, name.as_str().to_owned(), body));
                    }
                    NetRequest::Sync { .. } => self.ok(id, SyncResponse::default()),
                    other => panic!("{other:?}"),
                }
            }
            v
        }
        fn one_wait(&mut self) -> (RequestId, WaitRequest) {
            let mut v = self.waits();
            assert_eq!(v.len(), 1, "{v:?}");
            let (id, _, body) = v.remove(0);
            (id, body)
        }
        fn answer(&mut self, id: RequestId, downlinks: Vec<Downlink>) {
            self.ok(
                id,
                SyncResponse {
                    downlinks,
                    ..Default::default()
                },
            );
        }
    }
    fn eids(r: &WaitRequest) -> Vec<Eid> {
        r.near.iter().map(|n| n.eid).collect()
    }

    #[test]
    fn off_by_default_and_only_for_a_server_that_offers_it() {
        let mut r = Rig::with(&[A]);
        r.hear(1, A, eid(1), IDLE);
        r.run(s(5));
        assert!(r.waits().is_empty());

        // The consent of an old server has no key 4.
        for offers in [false, true] {
            let mut r = Rig::new(Config {
                wait: true,
                ..Config::default()
            });
            r.ev(Event::Online(true));
            let c = r.open(1, A, eid(1));
            let id = r.consent_request(A);
            let mut answer = consent(A);
            if let Ok(NetResponse::Consent(c)) = &mut answer {
                c.wait = offers;
            }
            r.reply(id, answer);
            r.run(s(3));
            assert_eq!(r.waits().len(), usize::from(offers));
            r.close(c);
            assert_eq!(r.g.snapshot(r.now).names[0].waits, offers);
        }
    }

    #[test]
    fn a_request_names_the_eids_of_the_last_60_s_of_this_server() {
        let mut r = rig(&[A, B]);
        r.hear(1, A, eid(1), IDLE);
        let (_, w) = r.one_wait();
        assert_eq!(eids(&w), [eid(1).truncated()]);
        assert_eq!(w.downlink_budget, None);
        r.run(s(30));
        r.hear(2, A, eid(2), IDLE);
        r.hear(3, B, eid(3), IDLE);
        r.hear(4, "unknown.example", eid(4), IDLE);
        let v = r.waits();
        let of =
            |n: &str| -> Vec<_> { v.iter().filter(|x| x.1 == n).map(|x| eids(&x.2)).collect() };
        assert_eq!(of(A), [[eid(2).truncated(), eid(1).truncated()]]);
        assert_eq!(of(B), [[eid(3).truncated()]]);
        assert_eq!(r.cancels().len(), 1, "the first request to A");
        // EID 1 is older than 60 s now.
        r.run(s(31));
        let id = v.iter().find(|x| x.1 == A).unwrap().0;
        r.answer(id, vec![]);
        let (_, w) = r.one_wait();
        assert_eq!(eids(&w), [eid(2).truncated()]);
    }

    #[test]
    fn one_open_request_and_2_s_between_two_starts() {
        let mut r = rig(&[A]);
        r.hear(1, A, eid(1), IDLE);
        let (mut open, _) = r.one_wait();
        for i in 2..20u16 {
            r.hear(i, A, eid(i), IDLE);
            r.hear(1, A, eid(1), IDLE);
            r.ms(500);
        }
        let started = r.waits();
        let cancelled = r.cancels();
        assert_eq!(started.len(), 4, "9 s");
        for (id, _, _) in started {
            assert!(cancelled.contains(&open), "one at a time");
            open = id;
        }
        assert!(!cancelled.contains(&open));
        // The answer to a cancelled request has no effect.
        r.answer(cancelled[0], vec![down(&[eid(1).truncated()], msg(1, 50))]);
        assert!(r.connects().is_empty());
        // An empty answer at once cannot cause more than one request per 2 s.
        r.run(s(3));
        let mut n = 0;
        let end = r.now.plus(s(20));
        while !r.now.reached(end) {
            r.hear(1, A, eid(1), IDLE);
            for (id, _, _) in r.waits() {
                n += 1;
                r.answer(id, vec![]);
            }
            r.ms(100);
        }
        assert!((8..=11).contains(&n), "{n}");
    }

    #[test]
    fn no_device_no_request() {
        let mut r = rig(&[A]);
        r.hear(1, A, eid(1), IDLE);
        let (id, _) = r.one_wait();
        r.run(s(61));
        r.answer(id, vec![]);
        assert!(r.waits().is_empty());
        r.run(s(600));
        assert!(r.waits().is_empty());
        r.hear(1, A, eid(1), IDLE);
        r.one_wait();
    }

    #[test]
    fn a_call_connects_at_once_to_a_device_that_was_heard() {
        let mut r = rig(&[A]);
        let e = eid(1).truncated();
        r.hear(1, A, eid(1), IDLE);
        r.run(s(59));
        let (id, _) = r.one_wait();
        // No further advertisement.
        r.answer(id, vec![down(&[e], msg(1, 50))]);
        let c = r.connected(1);
        r.send(c, ENTRY_INFO, 0, &info(&[(A, eid(1))]));
        assert_eq!(r.frames(c), [Rx::Ack(0), Rx::Msg(0, 0, msg(1, 50))]);
        // The next request tells the server that the gateway holds it.
        r.hear(1, A, eid(1), IDLE);
        r.run(s(2));
        let (_, w) = r.one_wait();
        assert_eq!(w.near[0].held, [msg_id(&msg(1, 50))]);
    }

    #[test]
    fn a_sync_also_connects_at_once() {
        for wait in [false, true] {
            let mut r = Rig::with_config(
                Config {
                    wait,
                    ..Config::default()
                },
                &[A],
            );
            r.hear(1, A, eid(1), IDLE);
            r.run(s(2));
            let sync = r.net().into_iter().find_map(|(id, n)| match n {
                NetRequest::Sync { .. } => Some(id),
                _ => None,
            });
            r.answer(sync.unwrap(), vec![down(&[eid(1).truncated()], msg(1, 50))]);
            assert_eq!(r.connects().len(), usize::from(wait));
        }
    }

    #[test]
    fn no_connection_to_an_old_or_changed_address() {
        // Heard more than 60 s ago.
        let mut r = rig(&[A]);
        let call = |e: Eid| vec![down(&[e.truncated()], msg(1, 50))];
        r.hear(1, A, eid(1), IDLE);
        let (id, _) = r.one_wait();
        r.run(s(61));
        r.answer(id, call(eid(1)));
        assert!(r.connects().is_empty());
        // It connects when it hears the device again.
        r.hear(1, A, eid(1), IDLE);
        assert_eq!(r.connects(), [addr(1)]);

        // The last advertisement was not connectable.
        let mut r = rig(&[A]);
        r.hear(1, A, eid(1), IDLE);
        r.hear_as(Profile::L, 1, A, eid(1), IDLE, false);
        let (id, _) = r.one_wait();
        r.answer(id, call(eid(1)));
        assert!(r.connects().is_empty());

        // The device changed its address and its EID. The server learns the new EID and gives
        // the request with its tag.
        let mut r = rig(&[A]);
        r.hear(1, A, eid(1), IDLE);
        let (id, _) = r.one_wait();
        r.answer(id, call(eid(1)));
        assert_eq!(r.connects(), [addr(1)]);
        r.ev(Event::ConnectFailed { addr: addr(1) });
        r.hear(2, A, eid(2), IDLE);
        r.run(s(2));
        let (id, w) = r.one_wait();
        assert_eq!(eids(&w), [eid(2).truncated(), eid(1).truncated()]);
        assert_eq!(w.near[0].held.len(), 0);
        assert_eq!(w.near[1].held.len(), 1);
        r.answer(id, call(eid(2)));
        assert_eq!(r.connects(), [addr(2)]);
    }

    #[test]
    fn a_call_goes_to_the_last_address_of_the_device() {
        let mut r = rig(&[A]);
        for i in 1..=3 {
            r.hear(i, A, eid(i), IDLE);
            r.run(s(2));
        }
        let id = r.waits().pop().unwrap().0;
        let tags = [1, 2, 3].map(|i| eid(i).truncated());
        r.answer(id, vec![down(&tags, msg(1, 50))]);
        assert_eq!(r.connects(), [addr(3)]);
    }

    #[test]
    fn a_server_cannot_wake_devices_of_others_or_again_and_again() {
        let mut r = rig(&[A, B]);
        r.hear(1, A, eid(1), IDLE);
        r.hear(2, B, eid(2), IDLE);
        let v = r.waits();
        let b = v.iter().find(|x| x.1 == B).unwrap().0;
        r.answer(b, vec![down(&[eid(1).truncated()], msg(1, 50))]);
        assert!(r.connects().is_empty());
        // The same message again is no reason after 3 connections.
        let mut n = 0;
        for _ in 0..20 {
            r.run(s(70));
            r.hear(1, A, eid(1), IDLE);
            for (id, server, _) in r.waits() {
                if server == A {
                    r.answer(id, vec![down(&[eid(1).truncated()], msg(2, 50))]);
                }
            }
            for a in r.connects() {
                n += 1;
                r.ev(Event::Connected {
                    addr: a,
                    conn: ConnId(n),
                    att_mtu: 247,
                });
                r.close(ConnId(n));
            }
        }
        assert_eq!(n, 3);
    }

    #[test]
    fn failures_of_a_wait_do_not_stop_the_syncs() {
        let mut r = rig(&[A]);
        r.hear(1, A, eid(1), IDLE);
        let (mut id, _) = r.one_wait();
        let mut last = Duration::ZERO;
        for i in 0..12u32 {
            r.reply(id, Err(NetError::Failed));
            let at = r.now;
            loop {
                r.hear(1, A, eid(1), IDLE);
                if let Some(w) = r.waits().pop() {
                    id = w.0;
                    break;
                }
                r.run(s(1));
            }
            last = r.now.since(at);
            let base = (10u64 << i.min(9)).min(3600);
            let range = base / 2..=base * 3 / 2 + 1;
            assert!(range.contains(&last.as_secs()), "{i}: {last:?}");
        }
        assert!(last > s(1799));
        // The uplink of a session goes at once.
        r.reply(id, Err(NetError::Failed));
        let c = r.open(1, A, eid(1));
        r.send(c, 0, 1, &msg(9, 40));
        r.ms(100);
        assert_eq!(r.sync(A).1.uplinks.len(), 1);
    }

    #[test]
    fn retry_after_is_the_least_time_also_after_offline() {
        let mut r = rig(&[A]);
        r.hear(1, A, eid(1), IDLE);
        let (id, _) = r.one_wait();
        r.reply(
            id,
            Err(NetError::Overloaded {
                retry_after_s: Some(100),
            }),
        );
        r.ev(Event::Online(false));
        r.ev(Event::Online(true));
        for _ in 0..99 {
            r.run(s(1));
            r.hear(1, A, eid(1), IDLE);
            assert!(r.waits().is_empty());
        }
        for _ in 0..52 {
            r.run(s(1));
            r.hear(1, A, eid(1), IDLE);
        }
        r.one_wait();
    }

    #[test]
    fn an_answer_that_the_gateway_cannot_keep_is_a_failure() {
        let mut r = Rig::with_config(
            Config {
                wait: true,
                cache_bytes: 1000,
                ..Config::default()
            },
            &[A],
        );
        r.hear(1, A, eid(1), IDLE);
        let (id, w) = r.one_wait();
        assert_eq!(w.downlink_budget, Some(250));
        r.answer(id, vec![down(&[eid(1).truncated()], msg(1, 200))]);
        r.run(s(4));
        r.hear(1, A, eid(1), IDLE);
        assert!(r.waits().is_empty());
    }

    #[test]
    fn offline_and_lost_requests() {
        let mut r = rig(&[A]);
        r.hear(1, A, eid(1), IDLE);
        let (id, _) = r.one_wait();
        r.ev(Event::Online(false));
        assert_eq!(r.cancels(), [id]);
        r.hear(2, A, eid(2), IDLE);
        r.run(s(10));
        assert!(r.waits().is_empty());
        r.ev(Event::Online(true));
        let (id, w) = r.one_wait();
        assert_eq!(w.near.len(), 2);
        // The transport gives no result: the machine ends the request after 70 s.
        r.run(s(69));
        assert!(r.cancels().is_empty());
        r.run(s(1));
        assert_eq!(r.cancels(), [id]);
    }

    #[test]
    fn a_consent_that_ended_is_renewed_for_a_wait() {
        let mut r = rig(&[A]);
        r.hear(1, A, eid(1), IDLE);
        r.one_wait();
        r.run(Duration::from_hours(24));
        r.take();
        // The sighting interval did not end for a server that answered just now, so only the
        // wait request needs the check.
        r.hear(1, A, eid(1), IDLE);
        let id = r.consent_request(A);
        r.reply(id, consent(A));
        r.run(s(2));
        assert!(
            r.waits().is_empty(),
            "the server does not offer it any more"
        );
    }

    #[test]
    fn largest_request() {
        let mut r = rig(&[A]);
        for i in 0..1200u16 {
            r.hear(i, A, eid(i), IDLE);
        }
        r.take();
        r.run(s(2));
        let (_, w) = r.one_wait();
        assert_eq!(w.near.len(), WAIT_NEAR_MAX);
        assert!(!eids(&w).contains(&eid(0).truncated()));
    }

    #[test]
    fn many_servers_share_a_limit() {
        let names: Vec<String> = (0..80).map(|i| format!("s{i}.example")).collect();
        let list: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut r = rig(&list);
        for (i, n) in names.iter().enumerate() {
            r.hear(i as u16, n, eid(i as u16), IDLE);
        }
        let v = r.waits();
        assert_eq!(v.len(), crate::machine::WAITS_MAX);
        // A place that gets free goes to another server.
        r.answer(v[0].0, vec![]);
        assert_eq!(r.waits().len(), 1);
    }
}
