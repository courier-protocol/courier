//! End-to-end scenarios. Every test runs the real device, gateway and server code and checks the
//! result at the endpoints.

use courier_core::coap::{Message, CODE_CONTENT};
use courier_core::sync::UpStatus;
use courier_core::time::Duration;
use courier_device::{BindingEvent, BindingId, DeviceState};
use courier_gateway::NetRequest;
use courier_server::fw::{FwAction, FwControl, FwOffer, FwState, Install};
use courier_server::SendOptions;
use courier_sim::apps::{self, PATH_ACTION, PATH_CONFIG, PATH_READ};
use courier_sim::{firmware, rng, BleLink, NetLink, Outcome, World};

const A: &str = "iot.example.com";
const B: &str = "new.example.net";
const MIN: Duration = Duration::from_mins(1);
const HOUR: Duration = Duration::from_hours(1);
const NOTHING: [Vec<u8>; 0] = [];

fn hours(h: u64) -> Duration {
    Duration::from_hours(h)
}
fn re(p: &[u8]) -> Outcome {
    Outcome::Response(CODE_CONTENT, [b"re:", p].concat())
}
fn did(p: &[u8]) -> Outcome {
    Outcome::Response(CODE_CONTENT, [b"did:", p].concat())
}

/// Server 0, online gateway 0 and device 0 with an active context. The device is out of range
/// and has no uplink.
fn active(seed: u64) -> World {
    let mut w = World::new(seed);
    w.add_server(A);
    w.add_gateway(true);
    w.add_device(0);
    settle(&mut w, 0, 0);
    w
}

/// The device stays at the gateway until its binding is active and no uplink is left.
fn settle(w: &mut World, dev: usize, gw: usize) {
    w.enter(dev, gw);
    let ok = w.run_until(HOUR, |w| {
        w.binding_active(dev, 0) && w.devices[dev].dev.state() == DeviceState::Idle
    });
    assert!(ok, "the first handshake did not end");
    w.leave(dev, gw);
    w.run(MIN);
}

/// One contact of a device with a gateway.
fn meet(w: &mut World, dev: usize, gw: usize, length: Duration) {
    w.enter(dev, gw);
    w.run(length);
    w.leave(dev, gw);
}

#[test]
fn first_contact_and_key_exchange() {
    let mut w = World::new(1);
    let s = w.add_server(A);
    let g = w.add_gateway(true);
    let d = w.add_device(s);
    w.uplink(d, b"first reading");
    let id = w.devices[d].id.clone();
    let status = |w: &mut World| w.with_server(s, |s, _| s.device_status(&id)).unwrap();
    assert!(!w.binding_active(d, 0) && !status(&mut w).has_context);

    w.enter(d, g);
    assert!(w.run_until(HOUR, |w| w.binding_active(d, 0)));
    assert!(w.run_until(HOUR, |w| w.devices[d].dev.state() == DeviceState::Idle));
    // The server knows the device, and the uplink that waited arrived once.
    assert!(status(&mut w).has_context);
    assert_eq!(status(&mut w).home_version, Some(1));
    assert_eq!(w.received(s, d), [b"first reading"]);
    assert_eq!(w.results(d, b"first reading"), [re(b"first reading")]);
    // An online gateway carries the complete exchange in one session (Section 4.4).
    assert_eq!(w.devices[d].sessions, 1);
    // The consent check came before all device data.
    let first = &w.gateways[g].requests[0].1;
    assert!(matches!(first, NetRequest::Consent { name } if name.as_str() == A));
    w.check();
}

#[test]
fn uplink_through_an_online_gateway() {
    let mut w = active(2);
    let sessions = w.devices[0].sessions;
    w.uplink(0, b"21.5");
    w.enter(0, 0);
    assert!(w.run_until(MIN, |w| !w.results(0, b"21.5").is_empty()));
    w.run(MIN);
    assert_eq!(w.results(0, b"21.5"), [re(b"21.5")]);
    assert_eq!(w.received(0, 0), [b"21.5"]);
    // Request and response travelled in one session, and the device needs no other.
    assert_eq!(w.devices[0].sessions, sessions + 1);
    assert_eq!(w.devices[0].dev.state(), DeviceState::Idle);
    w.check();
}

#[test]
fn uplink_through_an_offline_gateway_with_later_sync() {
    let mut w = active(3);
    let g = w.add_gateway(true);
    // The gateway knows the server from an earlier contact.
    w.uplink(0, b"warm-up");
    meet(&mut w, 0, g, MIN);
    assert_eq!(w.received(0, 0), [b"warm-up"]);

    w.set_online(g, false);
    w.run(MIN);
    w.uplink(0, b"stored");
    meet(&mut w, 0, g, MIN);
    assert_eq!(w.devices[0].dev.state(), DeviceState::Waiting, "handed off");
    w.run(hours(5));
    assert_eq!(w.received(0, 0).len(), 1);
    assert_eq!(w.results(0, b"stored"), []);
    // A restart of the gateway does not lose the uplink.
    w.restart_gateway(g);
    w.set_online(g, true);
    w.run(MIN);
    assert_eq!(w.received(0, 0), [&b"warm-up"[..], b"stored"]);
    assert_eq!(w.results(0, b"stored"), [], "the device is not there");

    // The device offers the uplink again and gets the stored response. The EID changed since.
    meet(&mut w, 0, g, MIN);
    assert_eq!(w.results(0, b"stored"), [re(b"stored")]);
    assert_eq!(w.received(0, 0).len(), 2);
    w.check();
}

#[test]
fn first_handshake_only_through_offline_gateways() {
    let mut w = World::new(4);
    let s = w.add_server(A);
    let g = w.add_gateway(false);
    let d = w.add_device(s);
    w.uplink(d, b"after days");
    let mut rounds = 0;
    while w.results(d, b"after days").is_empty() {
        rounds += 1;
        assert!(rounds < 12, "no progress");
        meet(&mut w, d, g, MIN);
        w.run(hours(4));
        w.set_online(g, true);
        w.run(MIN);
        w.set_online(g, false);
        w.run(hours(1));
    }
    // Three transfers in sequence (Section 8.3). The third returns the response to the first
    // indexed uplink in the next contact.
    assert!(rounds >= 4, "{rounds}");
    assert!(w.binding_active(d, 0));
    assert_eq!(w.results(d, b"after days"), [re(b"after days")]);
    assert_eq!(w.received(s, d), [b"after days"]);
    w.check();
}

#[test]
fn lost_response() {
    let mut w = active(5);
    w.gateways[0].net = NetLink {
        response_loss: 1.0,
        ..NetLink::default()
    };
    w.uplink(0, b"once");
    meet(&mut w, 0, 0, MIN);
    // The server processed the uplink. The device does not know that.
    assert_eq!(w.received(0, 0), [b"once"]);
    assert_eq!(w.results(0, b"once"), []);
    assert_ne!(w.devices[0].dev.state(), DeviceState::Idle);

    let g = w.add_gateway(true);
    w.run(MIN);
    meet(&mut w, 0, g, Duration::from_mins(5));
    assert_eq!(w.results(0, b"once"), [re(b"once")]);
    assert_eq!(w.received(0, 0), [b"once"], "processed once");
    w.check();
}

#[test]
fn device_leaves_before_the_response() {
    let mut w = active(6);
    w.gateways[0].net.latency = (3000, 3000);
    w.uplink(0, b"short contact");
    w.enter(0, 0);
    assert!(w.run_until(MIN, |w| w.is_connected(0)));
    w.run(Duration::from_secs(2));
    w.leave(0, 0);
    w.run(MIN);
    assert_eq!(w.received(0, 0), [b"short contact"]);
    assert_eq!(w.results(0, b"short contact"), []);
    // The gateway holds the response and delivers it in the next contact, also offline.
    w.set_online(0, false);
    w.run(MIN);
    meet(&mut w, 0, 0, Duration::from_mins(5));
    assert_eq!(w.results(0, b"short contact"), [re(b"short contact")]);
    w.check();
}

#[test]
fn same_message_through_several_gateways() {
    let mut w = active(7);
    let gws: Vec<usize> = (0..4).map(|_| w.add_gateway(false)).collect();
    w.uplink(0, b"many copies");
    for g in &gws {
        meet(&mut w, 0, *g, Duration::from_mins(10));
        w.run(MIN);
    }
    assert_eq!(w.received(0, 0), NOTHING);
    for g in gws.iter().rev() {
        w.set_online(*g, true);
        w.run(MIN);
    }
    // Each gateway delivered a copy.
    for g in &gws {
        let copies = w.gateways[*g].requests.iter().filter(
            |(_, r)| matches!(r, NetRequest::Sync { body, .. } if !body.uplinks.is_empty()),
        );
        assert_eq!(copies.count(), 1, "gateway {g}");
    }
    assert_eq!(w.received(0, 0), [b"many copies"], "processed once");
    // Any of the gateways can return the response.
    meet(&mut w, 0, gws[2], hours(2));
    assert_eq!(w.results(0, b"many copies"), [re(b"many copies")]);
    w.check();
}

#[test]
fn downlink_to_a_device_that_moves() {
    let mut w = active(8);
    let far = w.add_gateway(true);
    let h = w.downlink(0, 0, PATH_READ, b"status").unwrap();
    // Contact without a session: the first gateway only hears the device and gets the downlink.
    let brief = BleLink {
        connect_failure: 1.0,
        ..BleLink::default()
    };
    w.enter_with(0, 0, brief);
    w.run(MIN);
    w.leave(0, 0);
    assert_eq!(w.executed(0), NOTHING);
    w.run(Duration::from_mins(30));
    // The device moves to a gateway that never saw it.
    w.enter(0, far);
    assert!(w.run_until(hours(2), |w| !w.downlink_results(0, h).is_empty()));
    assert_eq!(w.downlink_results(0, h), [did(b"status")]);
    assert_eq!(w.executed(0), [b"status"]);
    // The first gateway still holds its copy. The device does not execute it again.
    w.leave(0, far);
    w.run(MIN);
    meet(&mut w, 0, 0, HOUR);
    assert_eq!(w.executed(0), [b"status"]);
    assert_eq!(w.downlink_results(0, h).len(), 1);
    w.check();
}

/// The gateway heard the device, asks for downlinks to carry and meets the device again after
/// hours without Internet access.
fn carry(seed: u64, tags: bool) -> (World, courier_server::RequestHandle, usize) {
    let mut w = active(seed);
    let g = w.add_gateway(true);
    let id = w.devices[0].id.clone();
    if !tags {
        w.with_server(0, |s, _| s.set_offline_cover(&id, Some(0)))
            .unwrap();
    }
    w.uplink(0, b"hello");
    meet(&mut w, 0, g, MIN);
    let h = w.downlink(0, 0, PATH_READ, b"carried").unwrap();
    w.prepare_offline(g, 6 * 3600);
    w.run(MIN);
    w.set_online(g, false);
    w.run(hours(5));
    // A new uplink is the reason for the connection in both cases.
    w.uplink(0, b"evening");
    meet(&mut w, 0, g, MIN);
    (w, h, g)
}

#[test]
fn downlink_carried_by_an_offline_gateway() {
    let (mut w, h, g) = carry(9, true);
    assert_eq!(w.executed(0), [b"carried"]);
    assert_eq!(w.downlink_results(0, h), []);
    w.set_online(g, true);
    w.run(MIN);
    assert_eq!(w.downlink_results(0, h), [did(b"carried")]);
    w.check();

    // The setting per device switches the tags of later EIDs off (Section 6.6).
    let (w, h, _) = carry(9, false);
    assert_eq!(w.executed(0), NOTHING);
    assert_eq!(w.downlink_results(0, h), []);
    w.check();
}

#[test]
fn echo_for_requests_with_effect() {
    let mut w = active(11);
    let action = w.downlink(0, 0, PATH_ACTION, b"unlock").unwrap();
    let config = w.downlink(0, 0, PATH_CONFIG, b"interval=60").unwrap();
    w.enter(0, 0);
    let ok = w.run_until(hours(2), |w| {
        !w.downlink_results(0, action).is_empty() && !w.downlink_results(0, config).is_empty()
    });
    assert!(ok, "{:?}", w.servers[0].app.done);
    // The server repeated the requests with the Echo value. Each ran once.
    let mut executed = w.executed(0);
    executed.sort();
    assert_eq!(executed, [&b"interval=60"[..], b"unlock"]);
    assert_eq!(w.downlink_results(0, action), [did(b"unlock")]);
    assert_eq!(w.downlink_results(0, config), [did(b"interval=60")]);
    w.check();
}

#[test]
fn response_that_the_server_gives_later() {
    let mut w = active(12);
    w.servers[0].app.later = true;
    w.uplink(0, b"slow");
    w.enter(0, 0);
    assert!(w.run_until(MIN, |w| !w.servers[0].app.waiting.is_empty()));
    w.run(Duration::from_secs(1));
    let (handle, p) = w.servers[0].app.waiting.remove(0);
    w.with_server(0, |s, now| s.respond(now, handle, apps::answer(&p)))
        .unwrap();
    // The gateway holds the session open and asks again after status 2.
    let sessions = w.devices[0].sessions;
    assert!(w.run_until(MIN, |w| !w.results(0, b"slow").is_empty()));
    assert_eq!(w.devices[0].sessions, sessions, "in the same session");
    assert_eq!(w.results(0, b"slow"), [re(b"slow")]);
    w.check();
}

#[test]
fn two_servers_behind_one_gateway() {
    let mut w = World::new(13);
    let (a, b) = (w.add_server(A), w.add_server(B));
    let g = w.add_gateway(true);
    let (da, db) = (w.add_device(a), w.add_device(b));
    w.uplink(da, b"for a");
    w.uplink(db, b"for b");
    w.enter(da, g);
    w.enter(db, g);
    assert!(w.run_until(HOUR, |w| {
        !w.results(da, b"for a").is_empty() && !w.results(db, b"for b").is_empty()
    }));
    let ha = w.downlink(a, da, PATH_READ, b"a asks").unwrap();
    let hb = w.downlink(b, db, PATH_READ, b"b asks").unwrap();
    w.run(hours(2));
    assert_eq!(w.received(a, da), [b"for a"]);
    assert_eq!(w.received(b, db), [b"for b"]);
    assert_eq!((w.received(a, db), w.received(b, da)), (vec![], vec![]));
    assert_eq!(w.executed(da), [b"a asks"]);
    assert_eq!(w.executed(db), [b"b asks"]);
    assert_eq!(w.downlink_results(a, ha), [did(b"a asks")]);
    assert_eq!(w.downlink_results(b, hb), [did(b"b asks")]);
    // Every uplink in a sync to a name is a message of the device of that name.
    let mut count = [0; 2];
    for (_, r) in &w.gateways[g].requests {
        let NetRequest::Sync { name, body } = r else {
            continue;
        };
        let (i, own) = if name.as_str() == A { (0, da) } else { (1, db) };
        for u in &body.uplinks {
            assert!(w.wire.from_devices.contains(&(own, u.msg.clone())));
            count[i] += 1;
        }
    }
    // 2 handshake messages, control request, application uplink, response to the downlink.
    assert!(count[0] >= 5 && count[1] >= 5, "{count:?}");
    w.check();
}

#[test]
fn reboot_of_the_device() {
    let mut w = active(14);
    w.set_online(0, false);
    w.uplink(0, b"before power loss");
    // The uplink left the device, but no response arrived.
    meet(&mut w, 0, 0, MIN);
    assert_eq!(w.devices[0].dev.state(), DeviceState::Waiting);
    let n = w.devices[0].dev.eid_counter().unwrap();
    w.reboot(0);
    assert!(w.devices[0].dev.eid_counter().unwrap() > n, "no EID twice");
    assert!(w.binding_active(0, 0));
    w.set_online(0, true);
    w.run(MIN);
    assert_eq!(w.received(0, 0), [b"before power loss"]);
    w.uplink(0, b"after power loss");
    meet(&mut w, 0, 0, HOUR);
    assert_eq!(
        w.received(0, 0),
        [&b"before power loss"[..], b"after power loss"]
    );
    // The stored uplink is complete, too: the queue is empty.
    assert_eq!(w.devices[0].dev.state(), DeviceState::Idle);
    assert_eq!(w.results(0, b"after power loss"), [re(b"after power loss")]);
    // The server still finds the device by its EID.
    let h = w.downlink(0, 0, PATH_READ, b"are you there").unwrap();
    meet(&mut w, 0, 0, HOUR);
    assert_eq!(w.downlink_results(0, h), [did(b"are you there")]);
    w.check();
}

#[test]
fn reboot_in_the_middle_of_the_handshake() {
    for step in 1..=3 {
        let mut w = World::new(140 + step);
        w.add_server(A);
        w.add_gateway(true);
        w.add_device(0);
        w.uplink(0, b"x");
        w.enter(0, 0);
        // After `message_1`, after the combined request, after the first indexed uplink.
        assert!(w.run_until(HOUR, |w| w.wire.from_devices.len() >= step as usize));
        w.reboot(0);
        // The handles of uplinks stay over a reboot while the uplink is stored.
        assert!(
            w.run_until(hours(3), |w| !w.results(0, b"x").is_empty()),
            "step {step}"
        );
        assert_eq!(w.received(0, 0), [b"x"]);
        w.check();
    }
}

fn updates(w: &World) -> usize {
    let e = &w.devices[0].app.events;
    e.iter()
        .filter(|(_, e)| *e == BindingEvent::ContextActive)
        .count()
}

#[test]
fn key_update_after_30_days_and_by_the_server() {
    let mut w = active(15);
    w.run(hours(30 * 24 - 4));
    w.enter(0, 0);
    w.run(MIN);
    assert_eq!(updates(&w), 1);
    // Traffic in both directions while the device changes its keys.
    for i in 0..8u8 {
        w.uplink(0, &[b'u', i]);
        w.downlink(0, 0, PATH_READ, &[b'd', i]).unwrap();
        w.run(HOUR);
    }
    assert_eq!(updates(&w), 2, "one update after 30 days");
    assert_eq!(w.received(0, 0).len(), 8);
    assert_eq!(w.executed(0).len(), 8);
    // The server asks for a new key. PREV has to end first (96 h).
    w.leave(0, 0);
    w.run(hours(100));
    w.enter(0, 0);
    let id = w.devices[0].id.clone();
    w.with_server(0, |s, now| {
        s.send_control(now, &id, true, SendOptions::default())
    })
    .unwrap();
    assert!(w.run_until(hours(3), |w| updates(w) == 3));
    w.uplink(0, b"new keys");
    w.run(HOUR);
    assert_eq!(w.results(0, b"new keys"), [re(b"new keys")]);
    // A key update is protected: the only message without OSCORE is the first `message_1`.
    let mut plain: Vec<_> = w
        .wire
        .from_devices
        .iter()
        .filter(|(_, m)| Message::parse(m).unwrap().oscore_option().is_none())
        .collect();
    plain.dedup();
    assert_eq!(plain.len(), 1);
    w.check();
}

#[test]
fn server_that_lost_its_contexts() {
    let mut w = active(16);
    w.restart_server(0, true);
    let id = w.devices[0].id.clone();
    let has_context = |w: &mut World| {
        let s = w.with_server(0, |s, _| s.device_status(&id));
        s.unwrap().has_context
    };
    assert!(!has_context(&mut w));
    // More than 24 h without a response: the 4.01 of the server starts the recovery.
    w.run(hours(25));
    w.uplink(0, b"old context");
    w.enter(0, 0);
    w.run(hours(2));
    assert_eq!(updates(&w), 2);
    assert!(has_context(&mut w));
    w.uplink(0, b"after recovery");
    let h = w.downlink(0, 0, PATH_READ, b"back").unwrap();
    w.run(HOUR);
    assert_eq!(w.results(0, b"after recovery"), [re(b"after recovery")]);
    assert_eq!(w.downlink_results(0, h), [did(b"back")]);
    // The uplink under the lost context never arrives, and the device reports that.
    w.run(hours(80));
    assert_eq!(w.results(0, b"old context"), [Outcome::Ended]);
    assert_eq!(w.received(0, 0), [b"after recovery"]);
    w.check();
}

#[test]
fn server_restart_with_its_store() {
    let mut w = active(17);
    w.set_online(0, false);
    w.uplink(0, b"one");
    meet(&mut w, 0, 0, MIN);
    let h = w.downlink(0, 0, PATH_READ, b"kept").unwrap();
    w.restart_server(0, false);
    w.set_online(0, true);
    w.run(MIN);
    w.restart_server(0, false);
    meet(&mut w, 0, 0, HOUR);
    assert_eq!(w.received(0, 0), [b"one"]);
    assert_eq!(w.results(0, b"one"), [re(b"one")]);
    assert_eq!(w.downlink_results(0, h), [did(b"kept")]);
    w.check();
}

/// The new operator gets `CRED_I`, and the old server sends the home record.
fn move_to(w: &mut World, new: usize) {
    let id = w.devices[0].id.clone();
    w.register(0, new);
    let home = w.home(new, 2);
    w.with_server(0, |s, now| {
        s.set_home_record(&id, Some(home)).unwrap();
        s.send_control(now, &id, false, SendOptions::default())
            .unwrap();
    });
    w.enter(0, 0);
}

#[test]
fn change_of_server() {
    let mut w = active(18);
    let new = w.add_server(B);
    move_to(&mut w, new);
    assert!(w.run_until(hours(3), |w| w.binding_active(0, 1)));
    // Step 5: the device releases the old binding.
    let deleted = (BindingId(0), BindingEvent::Deleted);
    assert!(w.run_until(hours(3), |w| w.devices[0].app.events.contains(&deleted)));
    assert!(w.devices[0].dev.home(BindingId(0)).is_none());
    let home = w.devices[0].dev.home(BindingId(1)).unwrap();
    assert_eq!((home.name.as_str(), home.version), (B, 2));
    let id = w.devices[0].id.clone();
    let old = w.with_server(0, |s, _| s.device_status(&id)).unwrap();
    assert!(!old.has_context);

    w.uplink_on(0, 1, b"to the new server");
    // The server gets its first indexed uplink before it can send a downlink.
    w.run(HOUR);
    let h = w.downlink(new, 0, PATH_READ, b"welcome").unwrap();
    w.run(HOUR);
    assert_eq!(w.received(new, 0), [b"to the new server"]);
    assert_eq!(w.received(0, 0), NOTHING);
    assert_eq!(w.downlink_results(new, h), [did(b"welcome")]);
    assert!(w.downlink(0, 0, PATH_READ, b"still mine").is_err());
    w.check();
}

#[test]
fn change_of_server_to_a_host_that_never_answers() {
    let mut w = active(19);
    let new = w.add_server(B);
    w.servers[new].up = false;
    move_to(&mut w, new);
    w.run(hours(24));
    assert!(w.devices[0].dev.home(BindingId(1)).is_some());
    w.uplink(0, b"old server works");
    w.run(HOUR);
    // One contact of an hour per day.
    for _ in 0..15 {
        w.leave(0, 0);
        w.run(hours(23));
        meet(&mut w, 0, 0, HOUR);
    }
    // After 14 days the device returns to the old server alone.
    assert!(w.devices[0].dev.home(BindingId(1)).is_none());
    assert!(w.binding_active(0, 0));
    assert_eq!(w.results(0, b"old server works"), [re(b"old server works")]);
    w.check();
}

/// A release of `size` bytes, offered to the device.
fn offer(w: &mut World, seq: u64, size: usize, install: Install) -> firmware::Release {
    let author = p256::ecdsa::SigningKey::from_slice(&[0x17; 32]).unwrap();
    let r = firmware::release(&mut rng(seq), &author, seq, size);
    w.devices[0].app.author = Some(*author.verifying_key());
    let id = w.devices[0].id.clone();
    let blob = w.servers[0]
        .server()
        .add_blob(r.ciphertext.clone())
        .unwrap();
    assert_eq!(blob.size as usize, size);
    let offer = FwOffer {
        envelope: &r.envelope,
        cek: Some(r.cek),
        install: Some(install),
        server_check_h: None,
    };
    w.with_server(0, |s, now| {
        s.offer_firmware(now, &id, &offer, SendOptions::default())
    })
    .unwrap();
    r
}

fn states(w: &World) -> Vec<FwState> {
    let f = &w.servers[0].app.firmware;
    f.iter().map(|(_, s)| s.state).collect()
}

#[test]
fn firmware_update_over_several_contacts() {
    let mut w = active(20);
    let other = w.add_gateway(true);
    w.devices[0].dev.fw_set_running(1, [1; 32]).unwrap();
    let size = 300_001;
    let r = offer(&mut w, 2, size, Install::Wait);
    // Contacts of 3 s alternate between two gateways. One block needs about 0.2 s.
    let (mut contacts, mut rebooted) = (0, false);
    while w.devices[0].dev.fw_state() != FwState::WaitingForActivation {
        contacts += 1;
        assert!(contacts < 60, "{:?}", w.devices[0].dev.fw_state());
        let g = if contacts % 2 == 0 { 0 } else { other };
        meet(&mut w, 0, g, Duration::from_secs(3));
        if !rebooted && w.devices[0].app.blocks_written > 20 {
            assert_eq!(w.devices[0].dev.fw_state(), FwState::Loading);
            w.reboot(0);
            rebooted = true;
        }
        w.run(Duration::from_mins(16));
    }
    assert!(contacts > 3 && rebooted, "{contacts}");
    let image: Vec<u8> = w.devices[0].app.image.values().flatten().copied().collect();
    assert!(image == r.image, "the device decrypted another image");
    // Verified blocks stay over contacts, gateways and the reboot.
    assert_eq!(w.devices[0].app.blocks_written, size.div_ceil(4096));
    assert_eq!(w.devices[0].app.installs, [0u64; 0]);

    let id = w.devices[0].id.clone();
    let c = FwControl {
        action: FwAction::Activate,
        sequence: 2,
    };
    w.with_server(0, |s, now| {
        s.control_firmware(now, &id, c, SendOptions::default())
    })
    .unwrap();
    w.enter(0, 0);
    assert!(w.run_until(HOUR, |w| w.devices[0].app.installs == [2]));
    // The product boots the new image and tests it.
    w.reboot(0);
    w.devices[0]
        .dev
        .fw_trial_result(courier_device::TrialResult::Passed)
        .unwrap();
    w.run(HOUR);
    let states = states(&w);
    for s in [
        FwState::Accepted,
        FwState::ImageVerified,
        FwState::WaitingForActivation,
        FwState::TrialBoot,
        FwState::Confirmed,
    ] {
        assert!(states.contains(&s), "{s:?} is missing in {states:?}");
    }
    let last = w.servers[0].app.firmware.last().unwrap().1;
    assert_eq!((last.state, last.sequence), (FwState::Confirmed, 2));
    assert_eq!(last.running.unwrap(), w.devices[0].app.running[..8]);
    w.check();
}

#[test]
fn firmware_with_a_wrong_signature_is_rejected() {
    let mut w = active(21);
    w.devices[0].dev.fw_set_running(1, [1; 32]).unwrap();
    offer(&mut w, 2, 9000, Install::WhenComplete);
    // The device trusts another author.
    let real = p256::ecdsa::SigningKey::from_slice(&[0x18; 32]).unwrap();
    w.devices[0].app.author = Some(*real.verifying_key());
    meet(&mut w, 0, 0, HOUR);
    assert_eq!(w.devices[0].app.blocks_written, 0);
    assert_eq!(w.devices[0].app.installs, [0u64; 0]);
    assert_eq!(states(&w), [FwState::Rejected]);
    w.check();
}

#[test]
fn small_mtu_and_short_contacts() {
    let mut w = World::new(22);
    w.add_server(A);
    w.add_gateway(true);
    w.add_device(0);
    let link = BleLink {
        att_mtu: 23,
        ..BleLink::default()
    };
    let payload = [0x55; 400];
    w.uplink(0, &payload);
    let mut contacts = 0;
    while w.results(0, &payload).is_empty() {
        contacts += 1;
        assert!(contacts < 60);
        w.enter_with(0, 0, link);
        w.run(Duration::from_millis(450));
        w.leave(0, 0);
        w.run(Duration::from_mins(5));
    }
    assert!(contacts > 1);
    assert_eq!(w.received(0, 0), [payload]);
    assert_eq!(w.results(0, &payload), [re(&payload)]);
    w.check();
}

/// The server answers a copy with status 0 and the stored response.
#[test]
fn status_of_a_duplicate() {
    let mut w = active(23);
    w.uplink(0, b"dup");
    meet(&mut w, 0, 0, MIN);
    let copy = w.gateways[0].requests.iter().rev().find_map(|(_, r)| {
        let NetRequest::Sync { body, .. } = r else {
            return None;
        };
        (!body.uplinks.is_empty()).then(|| body.clone())
    });
    let reply = w.post(0, "203.0.113.5".parse().unwrap(), &copy.unwrap());
    let courier_server::SyncReply::Ok(r) = reply else {
        panic!("{reply:?}")
    };
    assert_eq!(r.results[0].status, UpStatus::Done);
    assert_eq!(r.downlinks.len(), 1);
    assert_eq!(w.received(0, 0), [b"dup"]);
    w.check();
}

// --- Wait (Section 6.8) ---------------------------------------------------------------------

/// Server 0, gateway 0 and device 0 with an active context and in range. `server` and `gateway`
/// tell who supports the wait resource.
fn near(seed: u64, server: bool, gateway: bool) -> World {
    let mut w = World::new(seed);
    w.add_server_with(A, |c| c.wait = server);
    w.add_gateway_with(true, |c| c.wait = gateway);
    w.add_device(0);
    settle(&mut w, 0, 0);
    w.enter(0, 0);
    w
}

/// Time in milliseconds from the release of a request to the verified response.
fn call(w: &mut World, payload: &[u8]) -> u64 {
    let (start, h) = (w.now, w.downlink(0, 0, PATH_READ, payload).unwrap());
    let ok = w.run_until(hours(1), |w| !w.downlink_results(0, h).is_empty());
    assert!(ok, "no answer");
    assert_eq!(w.downlink_results(0, h), [did(payload)]);
    w.now.since(start).as_millis()
}

fn waits(w: &World, gw: usize) -> usize {
    let all = w.gateways[gw].requests.iter();
    all.filter(|(_, r)| matches!(r, NetRequest::Wait { .. }))
        .count()
}

/// Times of 40 calls, sorted.
fn calls(seed: u64, wait: bool) -> Vec<u64> {
    let mut times: Vec<u64> = (0..4)
        .flat_map(|n| {
            let mut w = near(seed + n, wait, wait);
            let t: Vec<u64> = (0..10u8)
                .map(|i| {
                    // Any point of the intervals of waits, sightings and EIDs.
                    let pause = w.random((90, 1000));
                    w.run(Duration::from_secs(pause));
                    call(&mut w, format!("call {n} {i}").as_bytes())
                })
                .collect();
            w.check();
            t
        })
        .collect();
    times.sort_unstable();
    times
}

#[test]
fn a_call_reaches_a_device_near_an_online_gateway_in_seconds() {
    let (with, without) = (calls(900, true), calls(900, false));
    let stat = |t: &[u64]| (t[0], t[t.len() / 2], t[t.len() - 1]);
    println!(
        "ms from the call to the answer: least, median, most of {}",
        with.len()
    );
    println!("  with wait    {:?}", stat(&with));
    println!("  without wait {:?}", stat(&without));
    assert!(stat(&with).1 < 1_500 && stat(&with).2 < 5_000, "{with:?}");
    assert!(stat(&without).1 > 100_000, "{without:?}");
}

#[test]
fn old_servers_and_old_gateways_work_as_before() {
    for (server, gateway) in [(false, false), (true, false), (false, true)] {
        let mut w = near(910, server, gateway);
        w.run(Duration::from_mins(5));
        w.uplink(0, b"reading");
        assert!(w.run_until(MIN, |w| !w.results(0, b"reading").is_empty()));
        // The next sighting brings the request.
        assert!(call(&mut w, b"call") > 5_000);
        assert_eq!(waits(&w, 0), 0, "{server} {gateway}");
        w.check();
    }
}

#[test]
fn an_idle_gateway_waits_with_few_requests() {
    let mut w = near(911, true, true);
    w.run(MIN);
    let before = waits(&w, 0);
    w.run(HOUR);
    let n = waits(&w, 0) - before;
    // One per 50 s, and one for each of the 4 changes of the EID.
    assert!((70..=80).contains(&n), "{n}");
    // Without a device the gateway has nothing to wait for.
    w.leave(0, 0);
    w.run(Duration::from_mins(2));
    let before = waits(&w, 0);
    w.run(HOUR);
    assert_eq!(waits(&w, 0), before);
    w.check();
}

/// The address and the EID change while the request is on its way, or the connection fails.
#[test]
fn a_call_while_the_address_changes_or_the_connection_fails() {
    let mut w = near(912, true, true);
    let mut most = 0;
    for i in 0..60u8 {
        // 16 s per round: all positions in the 900 s of an EID.
        w.run(Duration::from_secs(76));
        most = most.max(call(&mut w, &[b'c', i]));
    }
    assert!(most < 10_000, "{most} ms");
    w.enter_with(
        0,
        0,
        BleLink {
            connect_failure: 0.7,
            ..BleLink::default()
        },
    );
    let mut times: Vec<u64> = (0..20u8)
        .map(|i| {
            w.run(Duration::from_mins(2));
            call(&mut w, &[b'f', i])
        })
        .collect();
    times.sort_unstable();
    assert!(times[10] < 30_000, "{times:?}");
    w.check();
}

#[test]
fn hostile_gateways_keep_no_call_from_the_others() {
    let mut w = near(913, true, true);
    for g in 1..=3 {
        assert_eq!(w.add_gateway_with(true, |c| c.wait = true), g);
        // A gateway needs the server name from one session. Another device gives it.
        let other = w.add_device(0);
        meet(&mut w, other, g, Duration::from_mins(3));
        // From now on it reports the device, takes each request and delivers nothing.
        w.gateways[g].on_response = Some(Box::new(|_, r| r.downlinks.clear()));
        w.enter_with(
            0,
            g,
            BleLink {
                connect_failure: 1.0,
                ..BleLink::default()
            },
        );
    }
    w.run(Duration::from_mins(20));
    for g in 1..=3 {
        let n = waits(&w, g);
        assert!(
            n > 10,
            "gateway {g} waits, too: {n} of {:?}",
            w.gateways[g].requests
        );
    }
    let (mut first, mut later) = (0, 0);
    for i in 0..30u8 {
        w.run(Duration::from_secs(90));
        match call(&mut w, &[b'h', i]) {
            0..=4_999 => first += 1,
            // 5 s, and the time of a delivery.
            5_000..=9_000 => later += 1,
            t => panic!("{t} ms"),
        }
    }
    assert!(first >= 2 && later >= 10, "{first} {later}");
    w.check();
}

#[test]
fn a_restart_of_the_server_ends_the_waits_and_calls_work_again() {
    let mut w = near(914, true, true);
    for i in 0..5u8 {
        w.run(Duration::from_secs(70));
        w.restart_server(0, false);
        // The gateway comes back after 5 s to 15 s.
        w.run(Duration::from_secs(20));
        assert!(call(&mut w, &[b'r', i]) < 5_000);
    }
    w.set_online(0, false);
    w.run(MIN);
    w.set_online(0, true);
    w.run(Duration::from_secs(5));
    assert!(call(&mut w, b"online again") < 5_000);
    w.check();
}
