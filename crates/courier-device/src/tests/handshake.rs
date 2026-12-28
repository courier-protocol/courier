//! Handshake, key update and recovery (Sections 8.2, 8.3, 8.5).

use super::world::*;
use crate::queue::Kind;
use crate::*;
use courier_core::cbor::CtlDown;
use courier_core::coap::Message;
use courier_core::ids;
use courier_security::server::Role;
use courier_security::transport;
use std::vec;
use std::vec::Vec;

fn m1_of(m: &[u8]) -> Vec<u8> {
    let msg = Message::parse(m).unwrap();
    assert!(msg.oscore_option().is_none());
    transport::parse_message_1_body(msg.code, &msg.body)
        .unwrap()
        .to_vec()
}

fn rekey(srv: &mut Srv) {
    let m = srv.control(&CtlDown {
        rekey: true,
        ..CtlDown::default()
    });
    srv.outbox.push(m);
}

fn acked(w: &World) -> u32 {
    w.dev.core.bindings[0].as_ref().unwrap().meta.acked
}

/// Queues `n` uplinks and hands them to a gateway.
fn hand_over(w: &mut World, n: usize) {
    for i in 0..n {
        w.try_send(B0, &[i as u8], Some(HOUR)).unwrap();
    }
    w.tick();
    w.offline();
    w.advance(HOUR);
}

#[test]
fn online_handshake() {
    let mut s = server("iot.example.com");
    let mut w = World::fresh(&s);
    assert_eq!(w.dev.state(), DeviceState::Ready);
    assert_eq!(w.flags(), [true]);
    let seen = w.online(&mut [&mut s]);
    // message_1, the combined request, and the control request under the new context.
    assert_eq!(seen.len(), 3);
    assert_eq!(w.app.events, [(B0, BindingEvent::ContextActive)]);
    assert_eq!(s.ctl_ups.len(), 2);
    assert_eq!(s.ctl_ups[0].home_version, 1);
    // The server saw the first indexed uplink, so the set is CUR.
    assert!(s.ctx.set(Role::Cur).is_some());
    assert_eq!(w.dev.state(), DeviceState::Idle);
}

#[test]
fn store_and_forward_with_identical_bytes() {
    let mut s = server("iot.example.com");
    let mut w = World::fresh(&s);
    let first = w.offline();
    assert_eq!(first.len(), 1);
    let m1 = m1_of(&first[0]);
    // The entry is EID_hs, and it does not rotate.
    let eid = w.info.as_ref().unwrap().entries[0].eid;
    assert_eq!(eid, ids::eid_hs(&m1).truncated());
    assert_eq!(w.dev.state(), DeviceState::Waiting);
    w.advance(ms(1_000_000));
    assert_eq!(w.dev.state(), DeviceState::Ready);
    assert_eq!(w.offline(), first, "identical bytes");
    assert_eq!(w.info.as_ref().unwrap().entries[0].eid, eid);

    let m2 = s.uplink(w.srv_now(), &first[0]).unwrap();
    let second = w.deliver(0, &[m2]);
    assert_eq!(
        second.len(),
        1,
        "the combined request follows in the same session"
    );
    assert!(transport::is_combined(&Message::parse(&second[0]).unwrap()));
    w.advance(ms(1_000_000));
    assert_eq!(w.offline(), second);
    // Both copies arrive. The server answers the second one from its cache.
    let r = s.uplink(w.srv_now(), &second[0]).unwrap();
    assert_eq!(s.uplink(w.srv_now(), &second[0]).unwrap(), r);
    w.advance(ms(61_000));
    let third = w.deliver(0, &[r]);
    assert!(w.dev.is_active(B0));
    assert!(third
        .iter()
        .any(|m| Message::parse(m).unwrap().oscore_option().is_some()));
}

#[test]
fn handshake_survives_a_reboot_at_each_step() {
    let mut s = server("iot.example.com");
    let mut w = World::fresh(&s);
    let first = w.offline();
    w.reboot();
    w.advance(ms(100_000));
    assert_eq!(w.offline(), first);
    w.reboot();
    let m2 = s.uplink(w.srv_now(), &first[0]).unwrap();
    let second = w.deliver(0, &[m2]).split_off(1);
    w.reboot();
    w.advance(ms(100_000));
    assert_eq!(w.offline(), second);
    w.reboot();
    let r = s.uplink(w.srv_now(), &second[0]).unwrap();
    w.deliver(0, &[r]);
    assert!(w.dev.is_active(B0));
    w.reboot();
    assert!(w.dev.is_active(B0));
}

#[test]
fn bad_message_2_keeps_the_session_and_ends_the_connection_at_the_second() {
    let mut s = server("iot.example.com");
    // The same name and `kid`, another key.
    let mut evil = Srv::new("iot.example.com", 99, &s.cred_i);
    let mut w = World::fresh(&s);
    let first = w.offline();
    let bad = evil.uplink(w.srv_now(), &first[0]).unwrap();
    let good = s.uplink(w.srv_now(), &first[0]).unwrap();

    // One failure: the session goes on.
    w.advance(ms(61_000));
    w.connect();
    w.downlink(0, &bad);
    assert!(!w.ble.disconnect);
    w.downlink(0, &bad);
    assert!(w.ble.disconnect);
    w.drop_link();
    // The count starts again in the next session, and the genuine message works.
    w.connect();
    w.downlink(0, &bad);
    assert!(!w.ble.disconnect);
    w.downlink(0, &good);
    let out = w.serve(&mut []);
    assert!(out
        .iter()
        .any(|m| transport::is_combined(&Message::parse(m).unwrap())));
    assert!(!w.dev.is_active(B0));
}

#[test]
fn other_unprotected_messages_do_not_change_the_handshake() {
    let mut s = server("iot.example.com");
    let mut w = World::fresh(&s);
    let first = w.offline();
    let t = token(&first[0]);
    let m2 = s.uplink(w.srv_now(), &first[0]).unwrap();
    let mut wrong_token = m2.clone();
    wrong_token[2] ^= 1;
    w.advance(ms(61_000));
    w.connect();
    w.take();
    // EDHOC error message (4.00 with Content-Format 64), 4.01, 5.03, an empty 2.04, a request.
    let error = body(&[], Some(64), None, &[0x01, 0x61, 0x78]);
    for m in [
        plain(0x80, &t, &error),
        plain(0x81, &t, &[]),
        plain(0xa3, &t, &[]),
        plain(0x44, &t, &[]),
        plain(0x02, &t, &body(&["x"], None, None, b"1")),
        wrong_token,
    ] {
        w.downlink(0, &m);
        assert!(!w.ble.disconnect);
    }
    assert!(w.app.requests.is_empty());
    let msgs = w.take_msgs();
    assert!(msgs.is_empty(), "{msgs:?}");
    w.downlink(0, &m2);
    assert_eq!(w.take_msgs().len(), 1);
}

#[test]
fn late_message_2_is_ignored() {
    let mut s = server("iot.example.com");
    let mut w = World::fresh(&s);
    let first = w.offline();
    let m2 = s.uplink(w.srv_now(), &first[0]).unwrap();
    w.advance(ms(61_000));
    let second = w.deliver(0, core::slice::from_ref(&m2));
    let combined = second.last().unwrap().clone();
    // A gateway changes the token to the one of the combined request.
    let mut moved = m2.clone();
    moved[2..4].copy_from_slice(&token(&combined));
    w.advance(ms(61_000));
    let out = w.deliver(0, &[m2, moved.clone()]);
    assert_eq!(out, [combined], "no second message_3");
    // It is ignored, so it does not count as a failed verification.
    w.connect();
    for _ in 0..3 {
        w.downlink(0, &moved);
    }
    assert!(!w.ble.disconnect);
}

#[test]
fn handshake_session_ends_after_72_h() {
    let s = server("iot.example.com");
    let mut w = World::fresh(&s);
    let first = w.offline();
    w.advance(less(hours(72), 1));
    w.offline();
    let eid = w.info.as_ref().unwrap().entries[0].eid;
    assert_eq!(eid, ids::eid_hs(&m1_of(&first[0])).truncated());
    w.advance(ms(1));
    let next = w.offline();
    assert_eq!(next.len(), 1);
    assert_ne!(m1_of(&next[0]), m1_of(&first[0]));
}

#[test]
fn the_combined_request_is_replaced_after_3_offers_and_24_h() {
    let mut s = server("iot.example.com");
    let mut w = World::fresh(&s);
    let first = w.offline();
    let m2 = s.uplink(w.srv_now(), &first[0]).unwrap();
    let combined = w.deliver(0, &[m2]);
    let start = w.now;
    // 2 entries into HANDED-OFF are not enough.
    w.advance(ms(80_000));
    assert_eq!(w.offline(), combined);
    w.advance(hours(25));
    // The third one comes after 25 h: the device replaces the session at once.
    let next = w.offline();
    assert_eq!((next.len(), &next[0]), (2, &combined[0]));
    assert!(!transport::is_combined(&Message::parse(&next[1]).unwrap()));

    // 3 entries in the first hour: the replacement comes 24 h after the first one.
    let mut s = server("iot.example.com");
    let mut w = World::fresh(&s);
    let first = w.offline();
    let m2 = s.uplink(w.srv_now(), &first[0]).unwrap();
    let start2 = w.now;
    let combined = w.deliver(0, &[m2]);
    w.advance(ms(80_000));
    w.offline();
    w.advance(ms(320_000));
    w.offline();
    w.advance(less((start2 + hours(24)).since(w.now), 1));
    assert_eq!(w.offline(), combined);
    w.advance(ms(1));
    // The device offers the `message_1` of a new session. An empty offer is no replacement.
    let next = w.offline();
    assert_eq!(next.len(), 1);
    assert!(!transport::is_combined(&Message::parse(&next[0]).unwrap()));
    assert_ne!(m1_of(&next[0]), m1_of(&first[0]));
    assert!(start < w.now);
}

#[test]
fn two_accepted_credentials() {
    let mut s = server("iot.example.com");
    let old = Srv::new("iot.example.com", 77, &s.cred_i);
    let mut w = World::bare(false);
    w.ev(Event::Boot);
    let mut home = old.home(1);
    home.cred_r
        .push(heapless::Vec::from_slice(&s.cred_r).unwrap())
        .unwrap();
    w.dev.provision_binding(w.now, &home).unwrap();
    w.tick();
    w.online(&mut [&mut s]);
    assert!(w.dev.is_active(B0));
}

#[test]
fn two_bindings_use_different_c_i_and_stay_separate() {
    let mut a = server("a.example.com");
    let mut b = server("bb.example.com");
    let mut w = World::fresh(&a);
    assert_eq!(w.dev.provision_binding(w.now, &b.home(1)), Ok(B1));
    assert_eq!(
        w.dev.provision_binding(w.now, &b.home(1)),
        Err(Error::Invalid)
    );
    let c = server("ccc.example.com");
    assert_eq!(
        w.dev.provision_binding(w.now, &c.home(1)),
        Err(Error::NoFreeBinding)
    );
    w.tick();
    let c_i = |i: usize| {
        w.dev.core.bindings[i]
            .as_ref()
            .unwrap()
            .hs
            .as_ref()
            .unwrap()
            .c_i
    };
    assert_eq!((c_i(0), c_i(1)), (0, 1));
    assert_eq!(w.ble.sets.len(), 2);
    w.online(&mut [&mut a, &mut b]);
    assert!(w.dev.is_active(B0) && w.dev.is_active(B1));
    w.send(B1, b"for b");
    assert_eq!(w.flags(), [false, true]);
    // A downlink of A through the entry of B has no effect.
    let m = a.request(b"cross", None);
    w.connect();
    w.downlink(1, &m);
    assert!(w.app.requests.is_empty());
    w.downlink(0, &m);
    w.serve(&mut [&mut a, &mut b]);
    assert_eq!(w.app.requests, [(B0, b"cross".to_vec())]);
    assert_eq!((a.got.len(), b.got.len()), (0, 1));
}

#[test]
fn key_update_after_30_days() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    let old = s.cur();
    w.live(hours(24 * 30 - 1), &mut [&mut s]);
    assert_eq!(s.cur(), old);
    w.advance(ms(3_700_000));
    let seen = w.online(&mut [&mut s]);
    // Every message is protected or is the combined request. No entry shows EID_hs.
    assert!(seen
        .iter()
        .all(|m| Message::parse(m).unwrap().oscore_option().is_some()));
    assert_eq!(w.info.as_ref().unwrap().entries.len(), 1);
    assert_ne!(s.cur(), old);
    assert!(s.ctx.set(Role::Prev).is_some());
}

#[test]
fn rekey_of_the_server_and_prev() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    w.advance(ms(1000));
    // A downlink under the old set that a gateway holds back.
    let held = s.request(b"held", None);
    let id = w.send(B0, b"early");
    let early = w.offline();
    rekey(&mut s);
    // The rekey has a higher index than the held request, which therefore gets 4.09.
    w.online(&mut [&mut s]);
    assert!(s.ctx.set(Role::Prev).is_some());
    w.deliver(0, &[held]);
    assert!(w.app.requests.is_empty());

    // The uplink that was protected before keeps its bytes and its context.
    w.advance(ms(100_000));
    let again = w.offline();
    if w.app.done.is_empty() {
        assert!(again.contains(&early[0]));
        w.advance(ms(3_600_000));
        w.online(&mut [&mut s]);
    }
    assert_eq!(w.app.done[0].0, id);

    // No key update while the device holds PREV. It follows after 96 h.
    let cur = s.cur();
    rekey(&mut s);
    w.online(&mut [&mut s]);
    w.live(hours(90), &mut [&mut s]);
    assert_eq!(s.cur(), cur);
    w.live(hours(12), &mut [&mut s]);
    assert_ne!(s.cur(), cur);
}

#[test]
fn refused_key_update_comes_again_after_24_h() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    let old = s.cur();
    s.refuse_key_update = true;
    rekey(&mut s);
    w.online(&mut [&mut s]);
    assert!(w.dev.core.bindings[0].as_ref().unwrap().hs.is_none());
    s.refuse_key_update = false;
    w.advance(hours(23));
    w.online(&mut [&mut s]);
    assert_eq!(s.cur(), old);
    w.advance(hours(1));
    w.online(&mut [&mut s]);
    assert_ne!(s.cur(), old);
}

#[test]
fn recovery_after_7_days_and_20_acknowledged_uplinks() {
    for (count, recovers) in [(20usize, true), (19, false)] {
        let mut s = server("iot.example.com");
        let mut w = World::active(&mut s);
        let start = w.now;
        s.lose_contexts();
        for n in [8, 8, count - 16] {
            hand_over(&mut w, n);
        }
        assert_eq!(acked(&w), count as u32);
        w.advance(less((start + hours(168)).since(w.now), 3000));
        assert_eq!(w.ble.sets.len(), 1);
        w.advance(ms(3000));
        assert_eq!(w.ble.sets.len(), 1 + recovers as usize, "{count} uplinks");
        if recovers {
            w.online(&mut [&mut s]);
            assert_eq!(w.ble.sets.len(), 1);
            w.send(B0, b"back");
            w.online(&mut [&mut s]);
            assert_eq!(s.got, [b"back"]);
        }
    }
}

#[test]
fn unprotected_4_01_is_a_hint_only_after_24_h() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    s.lose_contexts();
    w.advance(hours(23));
    w.send(B0, b"x");
    let up = w.offline();
    let hint = plain(0x81, &token(&up[0]), &[]);
    w.deliver(0, core::slice::from_ref(&hint));
    assert_eq!(w.ble.sets.len(), 1, "a verified response in the last 24 h");
    assert!(
        w.app.done.is_empty(),
        "the hint does not complete the uplink"
    );
    w.advance(hours(2));
    // Another code and another token have no effect.
    w.deliver(
        0,
        &[plain(0x84, &token(&up[0]), &[]), plain(0x81, &[1, 2], &[])],
    );
    assert_eq!(w.ble.sets.len(), 1);
    w.deliver(0, core::slice::from_ref(&hint));
    assert_eq!(w.ble.sets.len(), 2);
    // `message_1` left in the same session.
    assert_eq!(w.flags(), [false, false]);

    // At most one recovery per 24 h: the session ends after 72 h without a result, so the test
    // looks at a recovery that completes and at the next hint.
    w.advance(ms(100_000));
    w.online(&mut [&mut s]);
    assert_eq!(w.ble.sets.len(), 1);
    let recovered = w.now;
    s.lose_contexts();
    w.send(B0, b"y");
    let up = w.offline();
    let hint = plain(0x81, &token(up.last().unwrap()), &[]);
    w.advance(hours(23));
    w.deliver(0, core::slice::from_ref(&hint));
    assert_eq!(w.ble.sets.len(), 1);
    w.advance((recovered + hours(24) + ms(1000)).since(w.now));
    w.deliver(0, &[hint]);
    assert_eq!(w.ble.sets.len(), 2);
}

/// An active device with the setting `t_401`. The server loses its contexts. Returns the 4.01 for a
/// waiting uplink. The device verified a response just now.
fn waits_with(t_401: Duration) -> (World, Vec<u8>) {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    w.config.recovery_after_401 = t_401;
    w.reboot();
    w.advance(hours(1));
    w.online(&mut [&mut s]);
    w.advance(ms(100_000));
    w.send(B0, b"x");
    let up = w.offline();
    (w, unauthorized(up.last().unwrap()))
}

fn starts_recovery(w: &mut World, hint: &[u8]) -> bool {
    w.deliver(0, &[hint.to_vec()]);
    w.dev.core.bindings[0].as_ref().unwrap().hs.is_some()
}

/// The device limits `T_401` to 1 h to 24 h.
#[test]
fn limits_of_t_401() {
    for (t_401, hour) in [(0, 1), (1, 1), (4, 4), (24, 24), (1000, 24)] {
        let (mut w, hint) = waits_with(hours(t_401));
        w.advance(ms(hour * 3_600_000 - 900_000));
        assert!(!starts_recovery(&mut w, &hint), "{t_401} h: too early");
        w.advance(ms(1_800_000));
        assert!(starts_recovery(&mut w, &hint), "{t_401} h: too late");
    }
}

/// After a start the time of operation is up to 4 h ahead. This time does not count for `T_401`.
#[test]
fn t_401_and_a_restart() {
    let (mut w, hint) = waits_with(hours(1));
    w.advance(ms(600_000));
    w.reboot();
    w.advance(ms(100_000));
    assert!(!starts_recovery(&mut w, &hint));
    w.advance(ms(3_600_000));
    assert!(starts_recovery(&mut w, &hint));
}

/// A device that starts more often than `T_401` recovers when its estimate reaches 24 h.
#[test]
fn a_device_that_starts_often_recovers() {
    let (mut w, hint) = waits_with(hours(4));
    let mut runs = 0;
    while !starts_recovery(&mut w, &hint) {
        w.reboot();
        w.advance(hours(2));
        runs += 1;
        assert!(runs < 13, "no recovery in 24 h");
    }
    // At most 6 h of estimate per run of 2 h.
    assert!(runs >= 4, "{runs} runs");
}

#[test]
fn a_false_recovery_keeps_the_current_context() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    w.advance(hours(25));
    w.send(B0, b"x");
    let up = w.offline();
    let hint = plain(0x81, &token(up.last().unwrap()), &[]);
    w.deliver(0, &[hint]);
    assert_eq!(w.ble.sets.len(), 2);
    // The server still holds the context. Downlinks and responses under CUR work.
    s.outbox = vec![s.request(b"still", None)];
    w.connect();
    let info = w.info.clone().unwrap();
    assert_eq!(info.entries.len(), 2);
    assert_eq!(info.entries[0].name, info.entries[1].name);
    w.serve(&mut [&mut s]);
    assert_eq!(w.app.requests.len(), 1);
    assert!(w.dev.is_active(B0));
}

#[test]
fn a_new_recovery_waits_24_h_after_the_last_one_without_result() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    s.lose_contexts();
    w.advance(hours(25));
    w.send(B0, b"x");
    let up = w.offline();
    let msgs = w.deliver(0, &[plain(0x81, &token(up.last().unwrap()), &[])]);
    let started = w.now;
    assert_eq!(w.ble.sets.len(), 2);
    // The combined request gets no response. The device replaces the session, and this is a new
    // recovery.
    let first = w.dev.core.bindings[0]
        .as_ref()
        .unwrap()
        .meta
        .last_recovery
        .unwrap();
    let m1 = msgs
        .iter()
        .find(|m| Message::parse(m).unwrap().oscore_option().is_none())
        .unwrap();
    let m2 = s.uplink(w.srv_now(), m1).unwrap();
    w.deliver(1, &[m2]);
    for _ in 0..3 {
        w.advance(ms(1_300_000));
        w.offline();
    }
    w.advance((started + hours(26)).since(w.now));
    let second = w.dev.core.bindings[0]
        .as_ref()
        .unwrap()
        .meta
        .last_recovery
        .unwrap();
    assert!(second.since(first) >= hours(24), "{first:?} {second:?}");
    assert_ne!(first, second);
}

#[test]
fn at_most_one_recovery_start_per_24_h() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    // A recovery started now and ended without a handshake session, for example because a write
    // failed. The reason for it still exists.
    w.tick();
    let op = w.dev.core.op();
    let x = w.dev.core.bindings[0].as_mut().unwrap();
    x.meta.last_recovery = Some(op);
    x.recover = true;
    w.advance(less(hours(24), 1));
    assert_eq!(w.ble.sets.len(), 1);
    w.advance(ms(120_000));
    assert_eq!(w.ble.sets.len(), 2);
}

#[test]
fn a_verified_response_ends_the_wish_for_a_recovery() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    w.tick();
    let op = w.dev.core.op();
    let x = w.dev.core.bindings[0].as_mut().unwrap();
    x.meta.last_recovery = Some(op);
    x.recover = true;
    w.send(B0, b"x");
    w.online(&mut [&mut s]);
    w.advance(hours(30));
    assert_eq!(w.ble.sets.len(), 1);
}

#[test]
fn the_time_of_the_last_response_is_never_too_early_after_a_reboot() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    w.advance(ms(50 * 60_000));
    w.send(B0, b"x");
    w.online(&mut [&mut s]);
    let verified = |w: &World| w.dev.core.bindings[0].as_ref().unwrap().meta.last_verified;
    let real = verified(&w);
    w.reboot();
    assert!(verified(&w).reached(real));
}

/// Section 8.5: the reason for a key update stays when its handshake session ends without a
/// result after 72 h. The device starts a new key update without a second `rekey`.
#[test]
fn rekey_is_repeated_after_its_session_expired() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    let old = s.cur();
    w.advance(ms(1000));
    let m = s.control(&CtlDown {
        rekey: true,
        ..CtlDown::default()
    });
    // Only offline gateways for 72 h: `message_1` of the key update gets no response.
    w.deliver(0, &[m]);
    let created = |w: &World| {
        let hs = w.dev.core.bindings[0].as_ref().unwrap().hs.as_ref();
        hs.map(|h| (h.unprotected, h.created))
    };
    let (unprotected, first) = created(&w).expect("a key update session");
    assert!(!unprotected);
    w.advance(hours(71));
    w.offline();
    assert_eq!(created(&w), Some((false, first)));
    w.advance(hours(2));
    w.offline();
    let (unprotected, second) = created(&w).expect("a new key update session");
    assert!(!unprotected && second != first);
    assert_eq!(s.cur(), old);
    w.advance(ms(400_000));
    w.online(&mut [&mut s]);
    w.advance(ms(400_000));
    w.online(&mut [&mut s]);
    assert_ne!(s.cur(), old);
}

/// Section 8.5 counts uplinks that got an ACK. An uplink that several gateways acknowledge
/// counts once.
#[test]
fn a_repeated_ack_counts_once_for_the_recovery() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    w.try_send(B0, b"x", Some(hours(24))).unwrap();
    w.tick();
    let mut offers = 0;
    for wait in [80_000, 320_000, 1_300_000] {
        offers += w.offline().len();
        assert_eq!(acked(&w), 1);
        w.advance(ms(wait));
    }
    assert_eq!(offers, 3, "three gateways got the uplink and sent an ACK");
    w.try_send(B0, b"y", Some(hours(24))).unwrap();
    w.tick();
    w.offline();
    assert_eq!(acked(&w), 2);
}

fn unauthorized(uplink: &[u8]) -> Vec<u8> {
    plain(0x81, &token(uplink), &[])
}

/// A device that holds `n` offered uplinks under its first context and then completes a recovery.
/// If `lost`, the server does not have that context. Returns the uplinks.
fn recovered(s: &mut Srv, n: usize, lost: bool) -> (World, Vec<Vec<u8>>) {
    let mut w = World::active(s);
    if lost {
        s.lose_contexts();
    }
    w.advance(hours(25));
    for i in 0..n {
        w.try_send(B0, &[i as u8], None).unwrap();
    }
    let mut old = Vec::new();
    while old.len() < n {
        for m in w.offline() {
            let queue = &w.dev.core.queue;
            let slot = queue.find_token(0, &token(&m)).unwrap();
            if queue.get(slot).unwrap().kind == Kind::App && !old.contains(&m) {
                old.push(m);
            }
        }
        w.advance(ms(100_000));
    }
    let m1 = w.deliver(0, &[unauthorized(&old[0])]);
    assert!(w.app.done.is_empty(), "no uplink ends before the recovery");
    let is_m1 = |m: &&Vec<u8>| Message::parse(m).unwrap().oscore_option().is_none();
    let m1 = m1.iter().find(is_m1).unwrap();
    // The handshake alone: no gateway delivers a response to the old uplinks.
    let m2 = s.uplink(w.srv_now(), m1).unwrap();
    let hs = w.dev.core.bindings[0].as_ref().unwrap().hs.as_ref();
    assert!(hs.unwrap().unprotected);
    w.advance(ms(100_000));
    let seen = w.deliver(1, &[m2]);
    let is_combined = |m: &&Vec<u8>| transport::is_combined(&Message::parse(m).unwrap());
    let combined = seen.iter().find(is_combined).unwrap();
    let done = s.uplink(w.srv_now(), combined).unwrap();
    w.advance(ms(100_000));
    w.deliver(1, &[done]);
    assert!(w.dev.core.bindings[0].as_ref().unwrap().hs.is_none());
    assert!(w.app.done.is_empty());
    (w, old)
}

#[test]
fn a_4_01_after_a_recovery_ends_exactly_its_uplink() {
    for reboot in [false, true] {
        let mut s = server("iot.example.com");
        let n = limits::UPLINKS;
        let (mut w, old) = recovered(&mut s, n, true);
        if reboot {
            w.reboot();
        }
        assert!(w.try_send(B0, b"new", None).is_err(), "the queue is full");
        // Another code or another token ends nothing.
        w.deliver(
            0,
            &[plain(0x84, &token(&old[0]), &[]), plain(0x81, &[1, 2], &[])],
        );
        assert!(w.app.done.is_empty());
        w.advance(ms(1_000_000));
        w.deliver(0, &[unauthorized(&old[0])]);
        assert_eq!(w.app.done.len(), 1, "reboot {reboot}");
        assert_eq!(w.app.done[0].1, None);
        // The place is free. The new uplink has the new context.
        w.try_send(B0, b"new", None).unwrap();
        w.advance(ms(1_000_000));
        w.online(&mut [&mut s]);
        assert_eq!(w.app.done.len(), 2);
        assert!(w.app.done[1].1.is_some());
        for (i, m) in old.iter().enumerate().skip(1) {
            w.advance(ms(1_000_000));
            w.deliver(0, &[unauthorized(m)]);
            assert_eq!(w.app.done.len(), 2 + i);
        }
    }
}

/// The server answered an old uplink before it lost its contexts, and a gateway delivers the
/// answer after the recovery. The answer completes its uplink. It does not show that the server
/// still has the context, so a 4.01 ends the others.
#[test]
fn a_delayed_response_under_prev_does_not_stop_the_rule() {
    let mut s = server("iot.example.com");
    let (mut w, old) = recovered(&mut s, 3, false);
    let held = s.uplink(w.srv_now(), &old[0]).unwrap();
    s.lose_contexts();
    w.deliver(0, &[held]);
    assert_eq!(w.app.done.len(), 1);
    assert!(w.app.done[0].1.is_some());
    w.advance(ms(100_000));
    w.deliver(0, &[unauthorized(&old[1]), unauthorized(&old[2])]);
    assert_eq!(w.app.done.len(), 3);
    assert!(w.app.done[1..].iter().all(|(_, d)| d.is_none()));
}

/// The recovery came from a forged 4.01, and the server holds the old context. An uplink without
/// a 4.01 gets its response. A forged 4.01 ends an uplink that the server can read: this is the
/// cost of the rule (Section 8.8).
#[test]
fn after_a_false_recovery() {
    let mut s = server("iot.example.com");
    let (mut w, old) = recovered(&mut s, 3, false);
    w.deliver(0, &[unauthorized(&old[1])]);
    let answers = [&old[0], &old[1], &old[2]].map(|m| s.uplink(w.srv_now(), m).unwrap());
    w.advance(ms(100_000));
    w.deliver(0, &answers);
    let done: Vec<_> = w.app.done.iter().map(|(_, d)| d.is_some()).collect();
    assert_eq!(done, [false, true, true]);
}

/// A firmware without the rule does not know the record of the recovery. It creates new
/// contexts, whose numbers start again. A later firmware with the rule finds the old record.
#[test]
fn an_old_record_of_a_recovery_has_no_effect() {
    for own in [true, false] {
        let mut s = server("iot.example.com");
        let (mut w, old) = recovered(&mut s, 2, false);
        let key = courier_core::io::StorageKey {
            area: courier_core::io::Area::Binding,
            id: 0x200,
        };
        let mut record = w.flash().records.get(&key).expect("a record").clone();
        if !own {
            record[0] ^= 1;
        }
        w.flash().records.insert(key, record);
        w.reboot();
        w.advance(ms(100_000));
        w.deliver(0, &[unauthorized(&old[1])]);
        assert_eq!(w.app.done.len(), usize::from(own), "own record {own}");
    }
}

#[test]
fn a_4_01_after_a_key_update_ends_nothing() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    w.advance(ms(100_000));
    w.send(B0, b"early");
    let early = w.offline()[0].clone();
    // The key update runs, and the gateway holds the uplink back.
    let x = w.dev.core.bindings[0].as_mut().unwrap();
    x.meta.rekey = true;
    w.tick();
    let mut to_device: Vec<Vec<u8>> = Vec::new();
    for _ in 0..8 {
        w.advance(ms(100_000));
        let seen = w.deliver(0, &to_device);
        to_device = seen
            .iter()
            .filter(|m| **m != early)
            .filter_map(|m| s.uplink(w.srv_now(), m))
            .collect();
    }
    let x = w.dev.core.bindings[0].as_ref().unwrap();
    assert!(x.ctx.previous().is_some(), "no key update");
    assert!(w.app.done.is_empty());
    for _ in 0..3 {
        w.advance(hours(1));
        w.deliver(0, &[unauthorized(&early)]);
    }
    assert!(w.app.done.is_empty());
}
