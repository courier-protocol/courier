//! Attacks of Section 8.8. Each test checks what the endpoints did, and that the honest path
//! works after the attack or beside it.

use courier_core::coap::{Message, CODE_CONTENT};
use courier_core::consts::*;
use courier_core::frame::Frame;
use courier_core::ids;
use courier_core::sync::{Downlink, SyncRequest, UpResult, UpStatus, Uplink};
use courier_core::time::{Duration, Instant};
use courier_core::Eid;
use courier_device::DeviceState;
use courier_gateway::NetRequest;
use courier_server::SyncReply;
use courier_sim::apps::{PATH_ACTION, PATH_READ};
use courier_sim::{Got, Host, Outcome, World};
use std::net::IpAddr;

const A: &str = "iot.example.com";
const EVIL: &str = "evil.example.net";
const MIN: Duration = Duration::from_mins(1);
const HOUR: Duration = Duration::from_hours(1);
const NOTHING: [Vec<u8>; 0] = [];

fn re(p: &[u8]) -> Outcome {
    Outcome::Response(CODE_CONTENT, [b"re:", p].concat())
}
fn did(p: &[u8]) -> Outcome {
    Outcome::Response(CODE_CONTENT, [b"did:", p].concat())
}

/// Server 0, online gateway 0 and device 0 with an active context, out of range.
fn active(seed: u64) -> World {
    let mut w = World::new(seed);
    w.add_server(A);
    w.add_gateway(true);
    w.add_device(0);
    w.enter(0, 0);
    assert!(w.run_until(HOUR, |w| {
        w.binding_active(0, 0) && w.devices[0].dev.state() == DeviceState::Idle
    }));
    w.leave(0, 0);
    w.run(MIN);
    w
}

fn meet(w: &mut World, dev: usize, gw: usize, length: Duration) {
    w.enter(dev, gw);
    w.run(length);
    w.leave(dev, gw);
}

fn source(i: usize) -> IpAddr {
    IpAddr::from([203, (i >> 8) as u8, i as u8, 9])
}

/// EID of the first entry of the device at this moment.
fn eid_now(w: &mut World, dev: usize) -> Eid {
    let link = w.attack_connect(dev, true).expect("connectable");
    w.run(Duration::from_secs(1));
    let info = w
        .attack_received(link)
        .into_iter()
        .find_map(|g| match g {
            Got::Message {
                entry: ENTRY_INFO,
                bytes,
                ..
            } => courier_core::cbor::Info::decode(&bytes).ok(),
            _ => None,
        })
        .expect("an info message");
    w.attack_disconnect(link);
    info.entries[0].eid
}

fn request(eid: Eid, msg: Vec<u8>) -> SyncRequest {
    SyncRequest {
        sightings: Vec::new(),
        uplinks: vec![Uplink {
            eid,
            age: Some(0),
            msg,
        }],
        downlink_budget: None,
        carry_time: None,
    }
}

/// The last protected request that the device sent.
fn last_uplink(w: &World) -> Vec<u8> {
    let of = |m: &[u8]| {
        Message::parse(m)
            .unwrap()
            .oscore_option()
            .is_some_and(|o| !o.is_empty())
    };
    let mut all = w.wire.from_devices.iter().rev();
    all.find(|(_, m)| of(m)).expect("an uplink").1.clone()
}

/// A central acknowledges everything and forwards nothing.
#[test]
fn forged_acknowledgement() {
    let mut w = active(1);
    w.uplink(0, b"important");
    let link = w.attack_connect(0, true).unwrap();
    w.run(Duration::from_secs(3));
    let got = w.attack_received(link);
    assert!(got
        .iter()
        .any(|g| matches!(g, Got::Message { entry: 0, .. })));
    w.attack_disconnect(link);
    // ACK means "handed off", not "processed".
    assert_eq!(w.devices[0].dev.state(), DeviceState::Waiting);
    assert_eq!(w.results(0, b"important"), []);
    assert_eq!(w.received(0, 0), NOTHING);
    // The device offers the uplink again to the next gateway without an attacker.
    w.run(MIN);
    meet(&mut w, 0, 0, HOUR);
    assert_eq!(w.received(0, 0), [b"important"]);
    assert_eq!(w.results(0, b"important"), [re(b"important")]);
    w.check();
}

/// ACK for messages that the device did not send, and forged errors and responses.
#[test]
fn forged_control_frames_and_responses() {
    let mut w = active(2);
    w.uplink(0, b"important");
    let link = w.attack_connect(0, false).unwrap();
    for num in 0..16 {
        w.attack_frame(link, &Frame::Ack { num });
    }
    w.run(Duration::from_millis(500));
    let token = Message::parse(&last_uplink(&w)).unwrap().token.to_vec();
    // An unprotected 4.01, an unprotected 2.05 and a response with a wrong ciphertext.
    let tkl = token.len() as u8;
    for (code, rest) in [
        (0x81u8, &b""[..]),
        (0x45, b"\xffre:important"),
        (0x44, b"\x90\xffgarbage garbage"),
    ] {
        // Token length in the low nibble, no length field (Section 5.1).
        let mut m = vec![tkl, code];
        m.extend_from_slice(&token);
        m.extend_from_slice(rest);
        if Message::parse(&m).is_ok() {
            w.attack_message(link, 0, &m);
        } else {
            panic!("the test message must be well-formed: {m:02x?}");
        }
    }
    w.run(Duration::from_secs(1));
    w.attack_disconnect(link);
    assert_eq!(w.results(0, b"important"), []);
    assert!(w.binding_active(0, 0), "no recovery from a forged error");
    w.run(MIN);
    meet(&mut w, 0, 0, HOUR);
    assert_eq!(w.results(0, b"important"), [re(b"important")]);
    assert_eq!(w.received(0, 0), [b"important"]);
    w.check();
}

#[test]
fn replayed_uplink() {
    let mut w = active(3);
    let eid = eid_now(&mut w, 0);
    w.run(MIN);
    w.uplink(0, b"pay 10");
    meet(&mut w, 0, 0, MIN);
    let copy = last_uplink(&w);
    assert_eq!(w.received(0, 0), [b"pay 10"]);
    let mut answers = Vec::new();
    for round in 0..40 {
        if round == 10 {
            w.restart_server(0, false);
        }
        let r = w.post(0, source(round), &request(eid, copy.clone()));
        let SyncReply::Ok(r) = r else { panic!("{r:?}") };
        answers.extend(r.downlinks.into_iter().map(|d| d.msg));
        w.run(Duration::from_hours(6));
    }
    // Processed once, over a restart of the server and 10 days.
    assert_eq!(w.received(0, 0), [b"pay 10"]);
    // One protected answer exists. After the server deleted it (96 h), a copy only gets the
    // unprotected 4.01 for an unknown `kid`, which the device ignores while its binding works.
    let is_protected = |m: &Vec<u8>| Message::parse(m).unwrap().oscore_option().is_some();
    let (mut protected, plain): (Vec<_>, Vec<_>) = answers.into_iter().partition(is_protected);
    assert!(!protected.is_empty());
    protected.dedup();
    assert_eq!(protected.len(), 1);
    assert!(plain
        .iter()
        .all(|m| Message::parse(m).unwrap().code == 0x81));
    w.check();
}

#[test]
fn replayed_downlink() {
    let mut w = active(4);
    let h = w.downlink(0, 0, PATH_ACTION, b"unlock").unwrap();
    w.enter(0, 0);
    assert!(w.run_until(HOUR, |w| !w.downlink_results(0, h).is_empty()));
    w.leave(0, 0);
    assert_eq!(w.executed(0), [b"unlock"]);
    let copies: Vec<Vec<u8>> = w.wire.from_servers.iter().map(|(_, m)| m.clone()).collect();
    assert!(copies.len() >= 2, "request and repetition with Echo");
    for round in 0..6 {
        if round == 3 {
            w.reboot(0);
        }
        w.run(Duration::from_mins(20));
        let link = w.attack_connect(0, true).expect("connectable");
        for c in &copies {
            w.attack_message(link, 0, c);
        }
        w.run(Duration::from_secs(2));
        w.attack_disconnect(link);
    }
    assert_eq!(w.executed(0), [b"unlock"], "executed once");
    // The device still accepts new requests.
    let h = w.downlink(0, 0, PATH_ACTION, b"lock").unwrap();
    meet(&mut w, 0, 0, Duration::from_hours(2));
    assert_eq!(w.downlink_results(0, h), [did(b"lock")]);
    assert_eq!(w.executed(0), [&b"unlock"[..], b"lock"]);
    w.check();
}

/// A request with a physical effect that an attacker holds back runs late only if it is fresh.
#[test]
fn delayed_downlink_is_not_executed() {
    let mut w = active(5);
    // The gateway keeps the answer with the Echo value from the server for a time.
    let h = w.downlink(0, 0, PATH_ACTION, b"unlock").unwrap();
    w.enter(0, 0);
    // The first message of the server is the request, the second one repeats it with Echo.
    assert!(w.run_until(HOUR, |w| w
        .wire
        .from_servers
        .iter()
        .filter(|(_, m)| {
            Message::parse(m)
                .unwrap()
                .oscore_option()
                .is_some_and(|o| !o.is_empty())
        })
        .count()
        >= 2));
    w.leave(0, 0);
    let fresh = w.wire.from_servers.last().unwrap().1.clone();
    assert_eq!(w.executed(0), NOTHING);
    w.run(MIN);
    let link = w.attack_connect(0, true).expect("connectable");
    w.attack_message(link, 0, &fresh);
    w.run(Duration::from_secs(2));
    w.attack_disconnect(link);
    assert_eq!(w.executed(0), NOTHING, "the Echo value is older than 30 s");
    assert_eq!(w.downlink_results(0, h), []);
    w.check();
}

#[test]
fn modified_uplink() {
    let mut w = active(6);
    let eid = eid_now(&mut w, 0);
    w.run(MIN);
    w.set_online(0, false);
    w.uplink(0, b"21.5");
    meet(&mut w, 0, 0, MIN);
    let original = last_uplink(&w);
    // Every byte, one bit each. The rate limit per source is the reason for the addresses.
    for i in 0..original.len() {
        for bit in [0, 7] {
            let mut m = original.clone();
            m[i] ^= 1 << bit;
            let _ = w.post(0, source(i), &request(eid, m));
        }
        w.run(Duration::from_millis(100));
        let got = w.received(0, 0);
        // The token is not protected (RFC 8613). A changed token does not change the request.
        assert!(got.is_empty() || got == [b"21.5"], "byte {i}: {got:?}");
    }
    let mut cut = original.clone();
    cut.pop();
    let _ = w.post(0, source(900), &request(eid, cut));
    // The attack did not use up the index: the original counts once.
    w.set_online(0, true);
    w.run(MIN);
    assert_eq!(w.received(0, 0), [b"21.5"]);
    meet(&mut w, 0, 0, HOUR);
    assert_eq!(w.results(0, b"21.5"), [re(b"21.5")]);
    w.check();
}

#[test]
fn modified_downlink_and_response() {
    let mut w = active(7);
    let bad = w.add_gateway(true);
    // This gateway changes the last byte of each message to the device.
    w.gateways[bad].on_response = Some(Box::new(|_, r| {
        for d in &mut r.downlinks {
            *d.msg.last_mut().unwrap() ^= 1;
        }
    }));
    let h = w.downlink(0, 0, PATH_READ, b"set 1").unwrap();
    w.uplink(0, b"reading");
    let before = w.to_devices.len();
    meet(&mut w, 0, bad, HOUR);
    assert!(w.to_devices.len() > before, "the device got the messages");
    assert_eq!(w.executed(0), NOTHING);
    assert_eq!(w.results(0, b"reading"), []);
    assert_eq!(w.downlink_results(0, h), []);
    meet(&mut w, 0, 0, Duration::from_hours(3));
    assert_eq!(w.executed(0), [b"set 1"]);
    assert_eq!(w.downlink_results(0, h), [did(b"set 1")]);
    assert_eq!(w.results(0, b"reading"), [re(b"reading")]);
    assert_eq!(w.received(0, 0), [b"reading"]);
    w.check();
}

/// A gateway takes a downlink, does not deliver it, and sends an invented response.
#[test]
fn false_delivery_report_of_a_gateway() {
    let mut w = active(8);
    let bad = w.add_gateway(true);
    w.gateways[bad].on_response = Some(Box::new(|_, r| r.downlinks.clear()));
    let h = w.downlink(0, 0, PATH_READ, b"open valve").unwrap();
    w.enter(0, bad);
    let before = w.wire.from_servers.len();
    assert!(w.run_until(HOUR, |w| w.wire.from_servers.len() > before));
    w.leave(0, bad);
    let sent = w.wire.from_servers.last().unwrap().1.clone();
    let token = Message::parse(&sent).unwrap().token.to_vec();
    let eid = eid_now(&mut w, 0);
    // Forged responses with the right token: unprotected, with garbage, and the request itself.
    let mut forged = vec![vec![], vec![], sent.clone()];
    for (m, rest) in forged
        .iter_mut()
        .zip([&b"\xffdid:open valve"[..], b"\x90\xffgarbage garbage"])
    {
        m.extend_from_slice(&[token.len() as u8, 0x45]);
        m.extend_from_slice(&token);
        m.extend_from_slice(rest);
    }
    for (i, m) in forged.into_iter().enumerate() {
        assert!(Message::parse(&m).is_ok());
        let _ = w.post(0, source(i), &request(eid, m));
    }
    assert_eq!(w.downlink_results(0, h), [], "no forged result");
    assert_eq!(w.executed(0), NOTHING);
    // The server keeps distributing. An honest gateway delivers.
    w.run(MIN);
    meet(&mut w, 0, 0, Duration::from_hours(2));
    assert_eq!(w.executed(0), [b"open valve"]);
    assert_eq!(w.downlink_results(0, h), [did(b"open valve")]);
    w.check();
}

/// A server reports "done" for an uplink that belongs to another server.
#[test]
fn false_delivery_report_of_another_server() {
    let mut w = active(9);
    let evil = w.add_server(EVIL);
    let mallory = w.add_device(evil);
    w.set_online(0, false);
    w.uplink(0, b"keep me");
    meet(&mut w, 0, 0, MIN);
    let id = ids::msg_id(&last_uplink(&w));
    // Server A is not reachable at first. The other server answers for its uplink.
    w.servers[0].up = false;
    w.gateways[0].on_response = Some(Box::new(move |name, r| {
        if name == EVIL {
            r.results.push(UpResult {
                msg_id: id,
                status: UpStatus::Done,
            });
        }
    }));
    w.set_online(0, true);
    w.uplink(mallory, b"bait");
    meet(&mut w, mallory, 0, MIN);
    assert_eq!(w.results(mallory, b"bait"), [re(b"bait")]);
    assert_eq!(w.received(0, 0), NOTHING);
    // The gateway did not delete the uplink of A.
    w.servers[0].up = true;
    w.run(Duration::from_hours(3));
    assert_eq!(w.received(0, 0), [b"keep me"]);
    w.check();
}

/// Devices present names of hosts that do not run Courier.
#[test]
fn gateway_as_reflector() {
    let mut w = World::new(10);
    w.add_server(A);
    let g = w.add_gateway_with(true, |c| {
        c.registrable_domain = Some(|name| {
            let dot = name.rmatch_indices('.').nth(1);
            Some(dot.map_or(name, |(i, _)| &name[i + 1..]))
        });
    });
    let honest = w.add_device(0);
    w.uplink(honest, b"before");
    meet(&mut w, honest, g, HOUR);
    assert_eq!(w.results(honest, b"before"), [re(b"before")]);
    w.run(HOUR);
    // 40 names, half of them below one domain.
    for i in 0..40 {
        let name = match i % 2 {
            0 => format!("h{i}.victim.org"),
            _ => format!("www.victim{i}.org"),
        };
        let s = w.add_server(&name);
        w.dns.insert(name, Host::Foreign);
        let d = w.add_device(s);
        w.uplink(d, b"traffic for the victim");
        w.enter(d, g);
    }
    let start = w.now;
    w.run(Duration::from_hours(2));
    assert!(!w.foreign.is_empty(), "the attack reached the victims");
    // Only the consent check, never data of a device.
    for (_, r) in &w.foreign {
        assert!(matches!(r, NetRequest::Consent { .. }), "{r:?}");
    }
    let in_hour = |from: Instant, f: &dyn Fn(&str) -> bool| {
        w.foreign
            .iter()
            .filter(|(t, r)| *t >= from && *t < from + HOUR && f(courier_sim::world::host(r)))
            .count()
    };
    // One name gets at most one request per failure time: 5, 10, 20, 40 minutes ...
    for s in &w.servers[1..] {
        let n = in_hour(start, &|name| name == s.name.as_str());
        assert!(n <= 4, "{n} requests to one name in the first hour");
    }
    // New names: at most 10 failed checks per hour, and 2 for one domain.
    let mut seen: Vec<(Instant, String)> = Vec::new();
    for (t, r) in &w.foreign {
        let name = courier_sim::world::host(r).to_string();
        if !seen.iter().any(|(_, n)| *n == name) {
            seen.push((*t, name));
        }
    }
    for (t, _) in &seen {
        let window = seen.iter().filter(|(x, _)| *x >= *t && *x < *t + HOUR);
        let names: Vec<_> = window.map(|(_, n)| n).collect();
        assert!(names.len() <= 10, "{names:?}");
        let one_domain = names.iter().filter(|n| n.ends_with(".victim.org"));
        assert!(one_domain.count() <= 2, "{names:?}");
    }
    // A server that the gateway knew before stays in use during the attack.
    w.uplink(honest, b"during");
    meet(&mut w, honest, g, Duration::from_mins(10));
    assert_eq!(w.results(honest, b"during"), [re(b"during")]);
    // A new server waits, because the names of the attacker use the limits (Section 8.8). The
    // gateway selects at random, so it gets its turn.
    let new = w.add_server("late.example.com");
    let d = w.add_device(new);
    w.uplink(d, b"late");
    let t = w.now;
    w.enter(d, g);
    assert!(w.run_until(Duration::from_hours(24), |w| !w
        .results(d, b"late")
        .is_empty()));
    println!("a new server waited {} s", w.now.since(t).as_secs());
    w.check();
}

/// A server returns a downlink with the tag of a device of another server.
#[test]
fn server_that_queues_messages_for_devices_of_another_server() {
    let mut w = active(11);
    let evil = w.add_server(EVIL);
    let mallory = w.add_device(evil);
    let own = w.add_device(evil);
    w.enter(own, 0);
    assert!(w.run_until(HOUR, |w| w.binding_active(own, 0)));
    w.leave(own, 0);
    w.run(MIN);
    // The attacker overheard both EIDs, with 8 bytes and as advertised.
    let marker = b"EVIL-DOWNLINK";
    let mut msg = vec![0u8, 0x45];
    msg.push(0xff);
    msg.extend_from_slice(marker);
    assert!(Message::parse(&msg).is_ok());
    let mut tags = Vec::new();
    for d in [0, own] {
        let e = eid_now(&mut w, d);
        tags.extend([e.tag(), e.truncated().tag()]);
    }
    w.gateways[0].on_response = Some(Box::new(move |name, r| {
        if name == EVIL {
            r.downlinks.push(Downlink {
                tags: tags.clone(),
                msg: msg.clone(),
                ttl: 86_400,
                wake: true,
                response_to: None,
            });
        }
    }));
    w.run(MIN);
    w.uplink(mallory, b"poll");
    meet(&mut w, mallory, 0, MIN);
    let got = |w: &World, d: usize| {
        let mut frames = w.to_devices.iter().filter(|(x, _)| *x == d);
        frames.any(|(_, f)| f.windows(marker.len()).any(|x| x == marker))
    };
    // The same EIDs are still on the air.
    w.uplink(0, b"honest");
    w.enter(0, 0);
    w.enter(own, 0);
    w.run(Duration::from_mins(3));
    assert!(
        got(&w, own),
        "the gateway delivers to a device of the sender"
    );
    assert!(!got(&w, 0), "and to no device of another server");
    assert_eq!(w.results(0, b"honest"), [re(b"honest")]);
    w.check();
}

/// An attacker connects whenever the device accepts a connection and never lets go.
#[test]
fn occupied_connection() {
    let mut w = active(12);
    w.uplink(0, b"wait for me");
    let start = w.devices[0].sessions;
    let mut held = Vec::new();
    let end = w.now + Duration::from_hours(3);
    while w.now < end {
        if let Some(link) = w.attack_connect(0, false) {
            let t = w.now;
            assert!(w.run_until(MIN, |w| !w.is_link_up(link)), "never released");
            held.push(w.now.since(t));
        } else {
            w.run(Duration::from_secs(1));
        }
    }
    let longest = held.iter().max().unwrap();
    assert!(*longest <= Duration(SESSION_MAX.0 + 1000), "{longest:?}");
    // 12 tokens, and one more every 5 minutes.
    let sessions = w.devices[0].sessions - start;
    assert!(sessions >= 12, "the attack used the budget: {sessions}");
    assert!(sessions <= 12 + 3 * 12 + 1, "{sessions}");
    assert_eq!(w.results(0, b"wait for me"), []);
    // The device works as soon as the attacker is away.
    w.enter(0, 0);
    assert!(w.run_until(HOUR, |w| !w.results(0, b"wait for me").is_empty()));
    assert_eq!(w.received(0, 0), [b"wait for me"]);
    w.check();
}

/// The attacker keeps the connection busy, so the inactivity limit does not end it.
#[test]
fn occupied_connection_with_traffic() {
    let mut w = active(13);
    let link = w.attack_connect(0, true).unwrap();
    let t = w.now;
    while w.is_link_up(link) {
        w.attack_message(link, 0, b"\x00\x45\xffnoise");
        w.run(Duration::from_secs(1));
        assert!(w.now.since(t) <= Duration(SESSION_MAX.0 + 3000));
    }
    assert!(
        w.now.since(t) > Duration::from_secs(20),
        "the traffic kept it open"
    );
    w.uplink(0, b"after");
    meet(&mut w, 0, 0, HOUR);
    assert_eq!(w.results(0, b"after"), [re(b"after")]);
    w.check();
}
