//! Advertising, sessions, timeouts and the connection budget (Sections 3.3, 4.1 to 4.6).

use super::world::*;
use crate::*;
use courier_core::adv;
use std::vec::Vec;

fn active() -> (World, Srv) {
    let mut s = server("iot.example.com");
    (World::active(&mut s), s)
}

/// Connects and settles `info`. The device has nothing else to send and sent END.
fn idle_session(w: &mut World) {
    w.connect();
    w.ack(0);
    assert_eq!(w.take(), [Out::End]);
}

#[test]
fn before_boot_and_without_binding_the_device_is_silent() {
    let mut w = World::bare(true);
    assert_eq!(w.dev.state(), DeviceState::Idle);
    assert!(w.ble.sets.is_empty());
    w.ev(Event::Boot);
    w.advance(hours(1));
    assert!(w.ble.sets.is_empty());
    // A connection without an advertisement is refused.
    w.ev(Event::Connected);
    assert!(w.ble.disconnect);
    assert_eq!(w.dev.connection_budget(), 12);
}

#[test]
fn state_table_of_the_device() {
    let (mut w, mut s) = active();
    assert_eq!(
        (w.dev.state(), w.flags()),
        (DeviceState::Idle, std::vec![false])
    );
    // IDLE to READY.
    w.send(B0, b"1");
    assert_eq!(
        (w.dev.state(), w.flags()),
        (DeviceState::Ready, std::vec![true])
    );
    // READY to CONNECTED: advertising stops. CONNECTED to WAITING.
    w.connect();
    assert_eq!(w.dev.state(), DeviceState::Connected);
    assert!(w.ble.sets.is_empty());
    w.serve(&mut []);
    assert_eq!(
        (w.dev.state(), w.flags()),
        (DeviceState::Waiting, std::vec![false])
    );
    // WAITING to CONNECTED to IDLE.
    w.advance(ms(1000));
    w.connect();
    w.drop_link();
    assert_eq!(w.dev.state(), DeviceState::Waiting);
    // WAITING to READY: the re-offer timer.
    w.advance(ms(80_000));
    assert_eq!(w.dev.state(), DeviceState::Ready);
    // READY to IDLE after the response.
    w.online(&mut [&mut s]);
    assert_eq!(w.dev.state(), DeviceState::Idle);
    // READY to IDLE after the lifetime.
    w.try_send(B0, b"2", Some(ms(5000))).unwrap();
    w.advance(ms(4999));
    assert_eq!(w.dev.state(), DeviceState::Ready);
    w.advance(ms(1));
    assert_eq!(w.dev.state(), DeviceState::Idle);
}

#[test]
fn interval_table() {
    let (mut w, _s) = active();
    assert_eq!(w.interval(), 1_285_000);
    w.send(B0, b"1");
    let start = w.now;
    for (at, us) in [
        (0, 152_500),
        (59_999, 152_500),
        (60_000, 417_500),
        (599_999, 417_500),
        (600_000, 1_022_500),
    ] {
        w.advance((start + ms(at)).since(w.now));
        assert_eq!(w.interval(), us, "after {at} ms");
    }
    // The time counts from the moment at which the device entered READY.
    w.connect_only();
    w.drop_link();
    assert_eq!(w.interval(), 152_500);
    // A second uplink does not start the time again.
    w.advance(ms(61_000));
    w.send(B0, b"2");
    assert_eq!(w.interval(), 417_500);
}

/// A shorter interval without an uplink also counts while an uplink waits: a gateway does not hear a
/// device with a message more rarely than one without.
#[test]
fn idle_interval_of_the_configuration() {
    for (configured, idle, slow) in [
        (417_500, 417_500, 417_500),
        (5_000_000, 5_000_000, 1_022_500),
        (1, 100_000, 100_000),
        (u32::MAX, 10_240_000, 1_022_500),
    ] {
        let mut s = server("iot.example.com");
        let mut w = World::active(&mut s);
        w.config.adv_interval_idle_us = configured;
        w.reboot();
        w.advance(ms(1));
        w.online(&mut [&mut s]);
        assert_eq!(w.interval(), idle, "{configured} without an uplink");
        w.send(B0, b"1");
        assert_eq!(w.interval(), 152_500.min(idle), "{configured}");
        w.advance(ms(600_000));
        assert_eq!(w.interval(), slow, "{configured} after 10 minutes");
    }
}

#[test]
fn eid_and_address_change_together() {
    let (mut w, s) = active();
    let n = w.dev.eid_counter().unwrap();
    let keys = s
        .ctx
        .set(courier_security::server::Role::Next)
        .or(s.ctx.set(courier_security::server::Role::Cur))
        .unwrap()
        .1
        .clone();
    let eid = |w: &World| adv::parse(&w.ble.sets[0].data).unwrap().1.eid;
    assert_eq!(eid(&w), keys.eid(n).truncated());
    let address = w.ble.address;
    w.advance(ms(897_000));
    assert_eq!((w.ble.address, w.dev.eid_counter()), (address, Some(n)));
    w.advance(ms(2_000));
    assert_eq!(
        (w.ble.address, w.dev.eid_counter()),
        (address + 1, Some(n + 1))
    );
    assert_eq!(eid(&w), keys.eid(n + 1).truncated());

    // During a session the old EID stays valid for `info`. The change follows the session.
    w.advance(ms(899_000));
    w.connect_only();
    w.advance(ms(1_500));
    assert_eq!(w.dev.eid_counter(), Some(n + 2));
    w.ev(Event::NotificationsEnabled { att_mtu: 247 });
    let (_, _, bytes) = w.take_msgs().remove(0);
    let info = courier_core::cbor::Info::decode(&bytes).unwrap();
    assert_eq!(info.entries[0].eid, keys.eid(n + 1).truncated());
    w.drop_link();
    assert_eq!(eid(&w), keys.eid(n + 2).truncated());
    assert_eq!(w.ble.address, address + 2);
    // A driver that sleeps through three periods.
    w.now = w.now + ms(3 * 900_000);
    w.tick();
    assert_eq!(w.dev.eid_counter(), Some(n + 5));
    // One address never carried two EIDs. The first address also had EID_hs.
    for (a, v) in w.eids.iter().filter(|(a, _)| **a > address) {
        assert_eq!(v.len(), 1, "address {a}");
    }
}

#[test]
fn failed_counter_write_and_failed_address_change() {
    let (mut w, _s) = active();
    // Go to the last reserved value.
    while w.dev.eid_counter().unwrap() % 16 != 15 {
        w.advance(ms(900_000));
    }
    let n = w.dev.eid_counter().unwrap();
    w.flash().full = true;
    w.advance(ms(1_800_000));
    assert_eq!(
        w.dev.eid_counter(),
        Some(n),
        "no value without a reservation"
    );
    w.flash().full = false;
    w.advance(ms(61_000));
    assert_eq!(w.dev.eid_counter(), Some(n + 2), "the periods are not lost");

    // Without a new address the device does not advertise the new EID.
    w.ble.fail_rotate = true;
    w.advance(ms(900_000));
    assert!(w.ble.sets.is_empty());
    w.ev(Event::Connected);
    assert!(w.ble.disconnect);
    w.ev(Event::Disconnected);
    w.ble.fail_rotate = false;
    w.advance(ms(10_000));
    assert_eq!(w.ble.sets.len(), 1);
    // A failed advertise call comes again.
    w.ble.fail_adv = true;
    w.send(B0, b"x");
    assert_eq!(w.flags(), [false]);
    w.ble.fail_adv = false;
    w.advance(ms(10_000));
    assert_eq!(w.flags(), [true]);
}

#[test]
fn budget_and_connectable_states() {
    let (mut w, _s) = active();
    let start = w.dev.connection_budget();
    assert_eq!(start, 12, "a verified message returns the token");
    for left in (6..12).rev() {
        assert!(w.connectable());
        w.connect();
        w.drop_link();
        assert_eq!(w.dev.connection_budget(), left);
    }
    // IDLE keeps 6 tokens in reserve. The payload stays, only the type changes.
    assert!(!w.connectable() && w.ble.sets.len() == 1);
    // A connection that crossed the change is refused and takes no token.
    w.connect_only();
    assert!(w.link());
    assert_eq!(w.dev.connection_budget(), 6);
    // READY uses the reserve.
    w.send(B0, b"x");
    for left in (0..6).rev() {
        assert!(w.connectable());
        w.connect_only();
        w.drop_link();
        assert_eq!(w.dev.connection_budget(), left);
    }
    assert_eq!(w.dev.state(), DeviceState::Ready);
    assert!(!w.connectable());
    // One token per 5 minutes, without another event.
    w.advance(ms(300_000));
    assert_eq!(w.dev.connection_budget(), 1);
    assert!(w.connectable());
    w.advance(ms(11 * 300_000));
    assert_eq!(w.dev.connection_budget(), 12);
}

#[test]
fn notifications_not_enabled() {
    let (mut w, _s) = active();
    w.connect_only();
    w.advance(ms(2_999));
    assert!(w.is_connected());
    w.advance(ms(1));
    assert!(!w.is_connected());
}

#[test]
fn inactivity_limit_and_what_restarts_it() {
    let (mut w, mut s) = active();
    idle_session(&mut w);
    w.advance(ms(4_999));
    assert!(w.is_connected());
    // Unknown frames, single segments, an ACK for an unknown number and END do not restart it.
    w.ev(Event::Frame(&[0xc0, 1]));
    w.ev(Event::Frame(&[0x7f]));
    w.ev(Event::Frame(&[0x20, 0, 0, 200, 1, 2, 3]));
    w.frame(&Frame::Ack { num: 9 });
    w.frame(&Frame::End);
    w.advance(ms(1));
    assert!(!w.is_connected());

    // An ACK, a NACK and a complete message do.
    w.send(B0, b"1");
    w.connect();
    w.advance(ms(4_000));
    w.ack(0);
    w.advance(ms(4_000));
    w.nack(1, 1);
    w.advance(ms(4_000));
    let m = s.request(b"q", None);
    w.downlink(0, &m);
    w.advance(ms(4_999));
    assert!(w.is_connected());
    w.advance(ms(1));
    assert!(!w.is_connected());
}

#[test]
fn wait_extends_the_limit_once() {
    let (mut w, _s) = active();
    let run = |w: &mut World, waits: &[u8]| {
        idle_session(w);
        for s in waits {
            w.ev(Event::Frame(&[0x43, *s]));
        }
        let start = w.now;
        while w.is_connected() {
            w.advance(ms(100));
        }
        w.advance(ms(60_000));
        w.now.since(start).as_millis() - 60_000
    };
    assert_eq!(run(&mut w, &[]), 5_000);
    assert_eq!(run(&mut w, &[7]), 12_000);
    assert_eq!(run(&mut w, &[0]), 5_000);
    assert_eq!(run(&mut w, &[200]), 15_000);
    assert_eq!(run(&mut w, &[3, 3]), 11_000);
    assert_eq!(run(&mut w, &[3, 3, 3]), 11_000, "at most 2 WAIT");
    // 0 does not count as WAIT.
    assert_eq!(run(&mut w, &[0, 0, 3, 3]), 11_000);
    // The next ACK ends the extension.
    w.send(B0, b"1");
    w.connect();
    w.ev(Event::Frame(&[0x43, 10]));
    w.ack(0);
    w.advance(ms(5_000));
    assert!(!w.is_connected());
}

#[test]
fn session_lasts_at_most_30_s() {
    let (mut w, mut s) = active();
    idle_session(&mut w);
    let start = w.now;
    for i in 0..7 {
        w.advance(ms(4_000));
        assert!(w.is_connected(), "{i}");
        // A copy is answered every time and keeps the session active.
        let m = if i == 0 {
            s.request(b"q", None)
        } else {
            s.outbox[0].clone()
        };
        s.outbox = std::vec![m.clone()];
        w.downlink(0, &m);
        let nums: Vec<u8> = w.take_msgs().iter().map(|m| m.1).collect();
        nums.into_iter().for_each(|n| w.ack(n));
    }
    w.advance(ms(1_999));
    assert!(w.is_connected());
    w.advance(ms(1));
    assert!(!w.is_connected());
    assert_eq!(w.now.since(start), ms(30_000));
}

#[test]
fn disconnects_when_both_ends_are_valid() {
    let (mut w, mut s) = active();
    // Both END, but `info` has no ACK: the END crossed it.
    w.connect();
    assert_eq!(w.take(), [Out::End]);
    w.frame(&Frame::End);
    assert!(!w.ble.disconnect);
    w.ack(0);
    assert!(!w.ble.disconnect, "the first END is void");
    w.frame(&Frame::End);
    assert!(w.link());

    // A downlink makes both ENDs void.
    idle_session(&mut w);
    let m = s.request(b"q", None);
    w.downlink(0, &m);
    let out = w.take();
    assert!(
        matches!(
            out[..],
            [
                Out::Ack(0),
                Out::Msg {
                    entry: 0,
                    num: 1,
                    ..
                },
                Out::End
            ]
        ),
        "{out:?}"
    );
    w.ack(1);
    assert!(!w.ble.disconnect);
    w.frame(&Frame::End);
    assert!(w.link());

    // END of the gateway, then a downlink of the gateway.
    w.send(B0, b"z");
    w.connect();
    w.ack(0);
    let m = s.request(b"q2", None);
    w.frame(&Frame::End);
    w.downlink(0, &m);
    let nums: Vec<u8> = w.take_msgs().iter().map(|m| m.1).collect();
    assert_eq!(nums, [1, 2]);
    w.nack(1, 1);
    w.ack(2);
    assert!(!w.ble.disconnect, "the END before the downlink is void");
    w.frame(&Frame::End);
    assert!(w.link());
}

#[test]
fn no_end_between_the_segments_of_a_downlink() {
    let (mut w, mut s) = active();
    w.mtu = 23;
    idle_session(&mut w);
    let m = s.request(&[5; 60], None);
    let mut seg = courier_core::frame::Segmenter::new(&m, 0, 0, 23).unwrap();
    let mut b = [0u8; 20];
    let mut frames = Vec::new();
    while let Some(n) = seg.next_frame(&mut b) {
        frames.push(b[..n].to_vec());
    }
    let last = frames.pop().unwrap();
    for f in &frames {
        w.ev(Event::Frame(f));
        assert!(w.out.is_empty());
    }
    w.ev(Event::Frame(&last));
    assert!(matches!(
        w.take()[..],
        [Out::Ack(0), Out::Msg { .. }, Out::End]
    ));
    assert_eq!(w.app.requests.len(), 1);
}

#[test]
fn messages_above_the_limit_get_no_ack() {
    let (mut w, _s) = active();
    idle_session(&mut w);
    w.downlink(0, &[1; 513]);
    assert_eq!(w.take(), [Out::End]);
    // An unknown entry, `info` and the claim value outside the claim window.
    for entry in [1, 7, 254, 255] {
        w.downlink(entry, &[0, 0x44]);
        assert_eq!(w.take(), [Out::End], "entry {entry}");
    }
    // 512 bytes are accepted, whatever they contain.
    w.downlink(0, &[1; 512]);
    assert_eq!(w.take(), [Out::Ack(5), Out::End]);
    w.downlink(0, &[]);
    assert_eq!(w.take(), [Out::Ack(6), Out::End]);
}

#[test]
fn frames_before_notifications_and_after_the_disconnect_are_ignored() {
    let (mut w, mut s) = active();
    let m = s.request(b"q", None);
    w.connect_only();
    w.downlink(0, &m);
    assert!(w.take().is_empty() && w.app.requests.is_empty());
    w.advance(ms(3_000));
    assert!(!w.is_connected());
    // Without a session.
    w.downlink(0, &m);
    // The device asked for the disconnection, the link still delivers.
    idle_session(&mut w);
    w.frame(&Frame::End);
    assert!(w.ble.disconnect);
    w.downlink(0, &m);
    assert!(w.take().is_empty() && w.app.requests.is_empty());
    // If the link does not end, the device asks again.
    w.ble.disconnect = false;
    w.now = w.now + ms(5_000);
    w.tick();
    assert!(w.ble.disconnect);
}

#[test]
fn notify_failure_ends_the_session() {
    let (mut w, mut s) = active();
    w.send(B0, b"1");
    w.connect_only();
    w.ble.fail_notify = true;
    w.ev(Event::NotificationsEnabled { att_mtu: 247 });
    assert!(w.link());
    w.ble.fail_notify = false;
    assert_eq!(
        w.dev.state(),
        DeviceState::Ready,
        "the uplink was not offered"
    );
    w.online(&mut [&mut s]);
    assert_eq!(s.got, [b"1"]);
}

#[test]
fn missed_disconnect_event() {
    let (mut w, _s) = active();
    w.send(B0, b"1");
    w.connect();
    w.ev(Event::Connected);
    // The first session ended: the uplink had no ACK and is HANDED-OFF.
    w.ev(Event::Disconnected);
    assert_eq!(w.dev.state(), DeviceState::Waiting);
    assert_eq!(w.dev.connection_budget(), 10);
}

/// Every ATT_MTU from 23 upwards works.
#[test]
fn small_and_large_mtu() {
    for mtu in [23, 24, 185, 247, 517, 65535] {
        let mut s = server("iot.example.com");
        let mut w = World::fresh(&s);
        w.mtu = mtu;
        w.online(&mut [&mut s]);
        w.send(B0, &[3; 900]);
        s.outbox = std::vec![s.request(&[4; 300], None)];
        w.online(&mut [&mut s]);
        assert_eq!(s.got, [[3; 900]]);
        assert_eq!(s.answers.len(), 1);
    }
}

#[test]
fn entries_of_a_deleted_binding_are_closed_in_the_session() {
    let (mut w, mut s) = active();
    let m = s.request(b"q", None);
    idle_session(&mut w);
    w.dev.core.delete_and_report(0, &mut w.app).unwrap();
    // Another binding in the same place is not part of this session.
    let other = server("bb.example.com");
    assert_eq!(w.dev.provision_binding(w.now, &other.home(1)), Ok(B0));
    w.downlink(0, &m);
    assert!(!w
        .take()
        .iter()
        .any(|o| matches!(o, Out::Ack(_) | Out::Msg { .. })));
}

/// Section 3.3: the control request without other traffic comes after 24 h. A product can
/// choose a longer interval of at most 7 days.
#[test]
fn control_interval_is_between_24_h_and_7_days() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    for (set, used) in [
        (1, 24),
        (24, 24),
        (100, 100),
        (168, 168),
        (169, 168),
        (10_000, 168),
    ] {
        w.dev.core.config.control_interval = hours(set);
        assert_eq!(w.dev.core.control_interval(), hours(used), "{set} h");
    }
}

/// Phones in the background find the device by the wake advertisement. It is on air only while a
/// connection is useful.
#[test]
fn wake_advertisement_only_with_a_queued_uplink() {
    let (mut w, _s) = active();
    idle_session(&mut w);
    w.drop_link();
    assert!(!w.ble.wake && w.ble.sets.len() == 1);
    w.send(B0, b"1");
    assert!(w.ble.wake && w.ble.sets.len() == 1);
}
