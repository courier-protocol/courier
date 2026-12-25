//! Uplink queue, retransmission, lifetimes and control requests (Sections 3.3, 4.4, 4.5, 8.4).

use super::world::*;
use crate::*;
use courier_core::coap::{Body, Message};
use std::vec::Vec;

fn active() -> (World, Srv) {
    let mut s = server("iot.example.com");
    (World::active(&mut s), s)
}

fn k(w: &World) -> u32 {
    w.dev.core.queue.iter().next().unwrap().1.k
}

#[test]
fn response_in_the_same_session() {
    let (mut w, mut s) = active();
    let id = w.send(B0, b"21.5");
    let seen = w.online(&mut [&mut s]);
    assert_eq!(seen.len(), 1);
    assert_eq!(s.got, [b"21.5"]);
    assert_eq!(w.app.done, [(id, Some((0x45, b"ok:21.5".to_vec())))]);
    assert_eq!(w.dev.state(), DeviceState::Idle);
}

#[test]
fn response_through_another_gateway_in_a_later_session() {
    let (mut w, mut s) = active();
    let id = w.send(B0, b"a");
    let up = w.offline();
    let r = s.uplink(w.srv_now(), &up[0]).unwrap();
    // A changed byte, a changed token and an unprotected response complete nothing.
    let mut bad = r.clone();
    *bad.last_mut().unwrap() ^= 1;
    let mut foreign = r.clone();
    foreign[2] ^= 1;
    w.deliver(0, &[bad, foreign, plain(0x45, &token(&up[0]), &[0xff, 1])]);
    assert!(w.app.done.is_empty());
    assert_eq!(w.dev.state(), DeviceState::Waiting);
    w.deliver(0, &[r.clone(), r]);
    assert_eq!(
        w.app.done,
        [(id, Some((0x45, b"ok:a".to_vec())))],
        "completed once"
    );
}

#[test]
fn reoffer_timer_and_identical_bytes() {
    let (mut w, _s) = active();
    w.send(B0, b"a");
    let first = w.offline();
    // k-th entry: 60 s x 4^(k-1), at most 1 h, times 0.75 to 1.25.
    for (n, base) in [(1, 60u64), (2, 240), (3, 960), (4, 3600), (5, 3600)] {
        assert_eq!(k(&w), n);
        w.advance(ms(base * 750 - 1));
        assert_eq!(w.dev.state(), DeviceState::Waiting, "k = {n}");
        w.advance(ms(base * 500 + 1));
        assert_eq!(w.dev.state(), DeviceState::Ready, "k = {n}");
        assert_eq!(w.offline(), first);
    }
}

#[test]
fn nack_and_missing_ack_hand_the_uplink_off() {
    let (mut w, _s) = active();
    w.send(B0, b"a");
    w.connect();
    w.ack(0);
    w.nack(1, 1);
    w.drop_link();
    assert_eq!((w.dev.state(), k(&w)), (DeviceState::Waiting, 1));
    w.advance(ms(75_000));
    // No answer at all: the session ends by the time limit.
    w.connect();
    w.ack(0);
    w.advance(ms(5_000));
    assert!(!w.is_connected());
    assert_eq!((w.dev.state(), k(&w)), (DeviceState::Waiting, 2));
}

#[test]
fn an_offer_of_a_handed_off_uplink_does_not_change_k_or_the_timer() {
    let (mut w, _s) = active();
    w.send(B0, b"a");
    w.offline();
    for _ in 0..2 {
        w.advance(ms(80_000));
        w.offline();
    }
    // The first session came after the timer (45 to 75 s), the second one before it (180 s).
    assert_eq!((k(&w), w.dev.state()), (2, DeviceState::Waiting));
    let state = |w: &World| w.dev.core.queue.iter().next().unwrap().1.state;
    let before = (k(&w), state(&w));
    // Not older than 60 s: no offer.
    w.advance(ms(60_000));
    assert!(w.offline().is_empty());
    w.advance(ms(1));
    assert_eq!(w.offline().len(), 1);
    assert_eq!((k(&w), state(&w)), before);
}

#[test]
fn at_most_8_handed_off_uplinks_the_oldest_first() {
    let (mut w, _s) = active();
    let mut order = Vec::new();
    for i in 0..8 {
        w.send(B0, &[i]);
    }
    // An unanswered control request comes in addition: 9 uplinks.
    w.dev.core.queue_control(0);
    w.tick();
    order.extend(w.offline());
    assert_eq!(order.len(), 9);
    assert_eq!(w.dev.state(), DeviceState::Waiting);
    // Raise k, so that no timer ends during the test.
    let until = w.dev.core.op() + hours(50);
    for (_, u) in w.dev.core.queue.iter_mut() {
        u.state = crate::queue::State::HandedOff { until };
    }
    w.advance(ms(61_000));
    let again = w.offline();
    assert_eq!(again.len(), 8);
    // Oldest first: the 8 application uplinks were created before the control request.
    let mut app: Vec<_> = order.clone();
    app.retain(|m| again.contains(m));
    assert_eq!(app.len(), 8);
    let missing: Vec<_> = order.iter().filter(|m| !again.contains(m)).collect();
    assert_eq!(
        missing,
        [&order[0]],
        "the control request was offered first and is the youngest"
    );
}

#[test]
fn at_most_4_open_messages_before_responses() {
    let (mut w, mut s) = active();
    w.send(B0, b"old");
    w.offline();
    w.advance(ms(61_000));
    // The uplink "old" can be QUEUED again after 75 s at the latest.
    for i in 0..6 {
        w.try_send(B0, &[i], None).unwrap();
    }
    w.tick();
    w.connect();
    // `info` and 3 uplinks are open. The device keeps places for responses.
    let msgs = w.take();
    assert_eq!(
        msgs.iter().filter(|m| matches!(m, Out::Msg { .. })).count(),
        3
    );
    w.out = msgs;
    w.serve(&mut [&mut s]);
    assert_eq!(s.got.len() + w.dev.core.queue.iter().count(), 7);
    w.advance(ms(61_000));
    w.online(&mut [&mut s]);
    assert_eq!(s.got.len(), 7);
}

#[test]
fn lifetime_and_expiry() {
    let (mut w, mut s) = active();
    let short = w.try_send(B0, b"short", Some(ms(10_000))).unwrap();
    let long = w.try_send(B0, b"long", None).unwrap();
    w.tick();
    let ups = w.offline();
    w.advance(ms(9_999));
    assert!(w.app.done.is_empty());
    w.advance(ms(1));
    assert_eq!(w.app.done, [(short, None)]);
    // A late response has no effect.
    let r = s.uplink(w.srv_now(), &ups[0]).unwrap();
    w.deliver(0, &[r]);
    assert_eq!(w.app.done.len(), 1);
    w.advance(less(hours(72), 10_001));
    assert_eq!(w.app.done.len(), 1);
    w.advance(ms(1));
    assert_eq!(w.app.done[1], (long, None));
    // The lifetime continues in a reboot.
    let id = w.try_send(B0, b"third", Some(hours(10))).unwrap();
    w.advance(hours(6));
    w.reboot();
    w.advance(hours(5));
    assert_eq!(w.app.done.last(), Some(&(id, None)));
}

#[test]
fn rejected_calls_of_send() {
    let (mut w, _s) = active();
    let e = Body::EMPTY;
    let now = w.now;
    let mut send = |b, code, body: &Body<'_>, life| w.dev.send(now, b, code, body, life);
    assert_eq!(send(B1, 2, &e, None), Err(Error::NoBinding));
    assert_eq!(send(BindingId(200), 2, &e, None), Err(Error::NoBinding));
    assert_eq!(send(B0, 0x45, &e, None), Err(Error::Invalid));
    assert_eq!(send(B0, 0, &e, None), Err(Error::Invalid));
    assert_eq!(
        send(B0, 2, &e, Some(ms(72 * 3_600_000 + 1))),
        Err(Error::Invalid)
    );
    assert_eq!(send(B0, 2, &e, Some(Duration::ZERO)), Err(Error::Invalid));
    // Observe is not permitted.
    let mut o = [0u8; 8];
    let n = courier_core::coap::BodyBuilder::new(&mut o)
        .option_uint(6, 0)
        .finish()
        .unwrap();
    assert_eq!(
        send(B0, 1, &Body::parse(&o[..n]).unwrap(), None),
        Err(Error::Invalid)
    );
    // The largest message has 1152 bytes.
    let fits = |n: usize| {
        2 + 2
            + courier_security::oscore::protect_space(
                &Body::parse(&body(&["r"], None, None, &std::vec![0; n])).unwrap(),
            )
            <= 1152
    };
    let max = (0..1152).rev().find(|n| fits(*n)).unwrap();
    assert_eq!(
        w.try_send(B0, &std::vec![0; max + 1], None),
        Err(Error::TooLarge)
    );
    w.try_send(B0, &std::vec![0; max], None).unwrap();
    w.tick();
    let up = w.offline();
    assert!(up[0].len() <= 1152 && up[0].len() > 1130, "{}", up[0].len());
    for i in 1..8 {
        w.send(B0, &[i]);
    }
    assert_eq!(w.try_send(B0, b"9", None), Err(Error::QueueFull));
    // A full queue does not block control requests.
    w.dev.core.queue_control(0);
    assert_eq!(w.dev.core.queue.iter().count(), 9);
    // Without storage nothing is accepted.
    let (mut w, _s) = active();
    w.flash().full = true;
    assert_eq!(w.try_send(B0, b"x", None), Err(Error::Storage));
    assert_eq!(w.dev.state(), DeviceState::Idle);
}

#[test]
fn queue_survives_a_reboot() {
    let (mut w, mut s) = active();
    let a = w.send(B0, b"a");
    let up = w.offline();
    let b = w.send(B0, b"b");
    w.reboot();
    assert_eq!(w.dev.state(), DeviceState::Ready);
    w.advance(ms(100_000));
    let n = w.dev.eid_counter().unwrap();
    let again = w.offline();
    assert!(again.contains(&up[0]));
    w.advance(ms(1_300_000));
    w.online(&mut [&mut s]);
    let mut ids: Vec<_> = w.app.done.iter().map(|d| d.0).collect();
    ids.sort_by_key(|i| i.0);
    assert_eq!(ids, [a, b]);
    // One control request per reboot carries n of the first offer.
    assert_eq!(s.ctl_ups.last().map(|c| c.n), Some(n));
}

#[test]
fn uplinks_wait_for_the_first_context() {
    let mut s = server("iot.example.com");
    let mut w = World::fresh(&s);
    w.offline();
    w.send(B0, b"early");
    // The connection cannot carry it.
    assert_eq!(w.dev.state(), DeviceState::Waiting);
    w.advance(ms(80_000));
    w.online(&mut [&mut s]);
    assert_eq!(s.got, [b"early"]);
}

#[test]
fn control_request_after_a_reboot_and_after_24_h() {
    let (mut w, mut s) = active();
    let n = s.ctl_ups.len();
    w.advance(less(hours(24), 20_000));
    assert_eq!(w.dev.state(), DeviceState::Idle);
    w.advance(ms(20_000));
    assert_eq!(w.dev.state(), DeviceState::Ready);
    w.online(&mut [&mut s]);
    assert_eq!(s.ctl_ups.len(), n + 1);
    assert_eq!(s.ctl_ups[n].n, w.dev.eid_counter().unwrap());
    // Other traffic moves the time.
    w.advance(hours(20));
    w.send(B0, b"x");
    w.online(&mut [&mut s]);
    w.advance(hours(23));
    assert_eq!(w.dev.state(), DeviceState::Idle);
    w.reboot();
    assert_eq!(w.dev.state(), DeviceState::Ready);
    w.online(&mut [&mut s]);
    assert_eq!(s.ctl_ups.len(), n + 2);
    // The counter never goes back.
    assert!(s.ctl_ups.windows(2).all(|c| c[0].n <= c[1].n));
}

/// Section 8.4: application uplinks stop at U + 56, control messages at U + 64.
#[test]
fn uplink_index_window() {
    let (mut w, mut s) = active();
    let mut last = Vec::new();
    let mut sent = 0;
    while sent < 200 {
        w.try_send(B0, &[sent], Some(MIN)).unwrap();
        w.tick();
        if w.dev.state() != DeviceState::Ready {
            break;
        }
        let up = w.offline();
        if up.is_empty() {
            break;
        }
        last = up;
        sent += 1;
        w.advance(ms(300_000));
    }
    // U = 0 is the control request after the handshake.
    assert_eq!(sent, 56);
    w.try_send(B0, b"waits", None).unwrap();
    w.tick();
    assert_ne!(w.dev.state(), DeviceState::Ready);
    // A control request still gets an index, and its response opens the window.
    w.dev.core.queue_control(0);
    w.tick();
    assert_eq!(w.dev.state(), DeviceState::Ready);
    w.online(&mut [&mut s]);
    assert_eq!(s.got.last().unwrap(), b"waits");
    assert!(!last.is_empty());
}

#[test]
fn tokens_are_unique() {
    let (mut w, _s) = active();
    for i in 0..8 {
        w.send(B0, &[i]);
    }
    let mut t: Vec<_> = w.offline().iter().map(|m| token(m)).collect();
    assert!(t.iter().all(|t| t.len() == 2));
    t.sort();
    t.dedup();
    assert_eq!(t.len(), 8);
}

#[test]
fn only_protected_uplinks_after_the_handshake() {
    let (mut w, _s) = active();
    w.send(B0, b"secret-payload");
    let up = w.offline();
    let m = Message::parse(&up[0]).unwrap();
    assert_eq!(m.oscore_option().unwrap().len(), 9);
    assert!(!up[0].windows(6).any(|w| w == b"secret"));
}

/// An uplink has two records. `send` succeeds only if both are stored.
#[test]
fn send_reports_a_failure_of_either_write() {
    for n in 0..2 {
        let (mut w, _s) = active();
        let at = w.flash().writes + n;
        w.flash().loss = Some((at, Loss::Before));
        assert_eq!(w.try_send(B0, b"x", None), Err(Error::Storage), "write {n}");
        w.reboot();
        assert!(w
            .dev
            .core
            .queue
            .iter()
            .all(|(_, u)| u.kind != crate::queue::Kind::App));
    }
}
