//! Local claim (Section 8.7).

use super::world::*;
use crate::*;
use courier_core::adv;
use courier_core::cbor::{ClaimResult, CtlDown};
use courier_core::frame::Frame;

fn tool() -> Srv {
    let mut t = server("tool");
    t.tool = true;
    t
}

fn offer(code: [u8; 16], new: &Srv) -> CtlDown {
    CtlDown {
        claim_code: Some(code),
        home: Some(new.home(1)),
        ..CtlDown::default()
    }
}

fn setup(permission: bool) -> (World, Srv, Srv, Srv) {
    let mut old = server("a.example.com");
    let mut w = World::bare(permission);
    w.ev(Event::Boot);
    w.dev.provision_binding(w.now, &old.home(1)).unwrap();
    w.tick();
    w.online(&mut [&mut old]);
    w.app.events.clear();
    (w, old, server("bb.example.com"), tool())
}

fn claim_flag(w: &World) -> bool {
    w.ble
        .sets
        .iter()
        .all(|s| adv::parse(&s.data[..s.len as usize]).unwrap().1.flags.claim)
}

#[test]
fn successful_claim() {
    let (mut w, _old, mut new, mut t) = setup(true);
    let lost = w.send(B0, b"never");
    w.ev(Event::ClaimAction);
    assert!(claim_flag(&w) && w.connectable());
    t.ctl = offer(CODE_CLAIM, &new);
    w.connect();
    assert!(w.info.as_ref().unwrap().claim);
    w.serve(&mut [&mut t]);
    assert_eq!(t.ctl_ups.len(), 2);
    assert_eq!(t.ctl_ups[0].claim_result, None);
    assert_eq!(t.ctl_ups[1].claim_result, Some(ClaimResult::Success));
    assert!(t.got.is_empty(), "no uplinks in the window");
    assert_eq!(w.app.done, [(lost, None)]);
    assert_eq!(w.dev.home(B0).unwrap().name.as_str(), "bb.example.com");
    assert!(w.dev.home(B1).is_none() && !w.dev.is_active(B0));
    // The window is closed, and a first handshake with the new server runs.
    assert!(!claim_flag(&w));
    w.online(&mut [&mut new]);
    assert!(w.dev.is_active(B0));
}

#[test]
fn wrong_code_does_not_close_the_window() {
    let (mut w, _old, new, mut t) = setup(true);
    w.ev(Event::ClaimAction);
    t.ctl = offer([0; 16], &new);
    w.online(&mut [&mut t]);
    assert_eq!(
        t.ctl_ups.last().unwrap().claim_result,
        Some(ClaimResult::WrongCode)
    );
    assert!(claim_flag(&w) && w.dev.is_active(B0));
    // No code at all.
    let mut t2 = tool();
    w.online(&mut [&mut t2]);
    assert_eq!(
        t2.ctl_ups.last().unwrap().claim_result,
        Some(ClaimResult::WrongCode)
    );
    // A correct code without a home record changes nothing.
    let mut t3 = tool();
    t3.ctl = CtlDown {
        claim_code: Some(CODE_CLAIM),
        ..CtlDown::default()
    };
    w.online(&mut [&mut t3]);
    assert_eq!(
        t3.ctl_ups.last().unwrap().claim_result,
        Some(ClaimResult::WrongCode)
    );
    assert!(w.dev.is_active(B0));
    // 3 handshakes close the window.
    assert!(!claim_flag(&w));
}

#[test]
fn no_permission() {
    let (mut w, _old, new, mut t) = setup(false);
    w.ev(Event::ClaimAction);
    t.ctl = offer(CODE_CLAIM, &new);
    w.online(&mut [&mut t]);
    assert_eq!(
        t.ctl_ups.last().unwrap().claim_result,
        Some(ClaimResult::NoPermission)
    );
    assert_eq!(w.dev.home(B0).unwrap().name.as_str(), "a.example.com");
    assert!(w.dev.is_active(B0));
}

#[test]
fn window_ends_after_120_s_also_in_a_session() {
    let (mut w, _old, _new, _t) = setup(true);
    w.ev(Event::ClaimAction);
    w.advance(ms(119_999));
    assert!(claim_flag(&w));
    w.connect();
    assert!(w.info.as_ref().unwrap().claim);
    w.advance(ms(1));
    assert!(!w.is_connected() && !claim_flag(&w));
    // A second action starts the time again. A reboot closes the window.
    w.ev(Event::ClaimAction);
    w.advance(ms(100_000));
    w.ev(Event::ClaimAction);
    w.advance(ms(100_000));
    assert!(claim_flag(&w));
    w.reboot();
    assert!(!claim_flag(&w));
}

#[test]
fn the_budget_does_not_apply_in_the_window() {
    let (mut w, _old, _new, _t) = setup(true);
    while w.connectable() {
        w.connect();
        w.drop_link();
    }
    w.ev(Event::ClaimAction);
    assert_eq!(w.dev.connection_budget(), 12);
    for _ in 0..20 {
        w.connect();
        w.drop_link();
    }
    assert_eq!(w.dev.connection_budget(), 12);
    // 20 connections without message_2 did not use up the window.
    assert!(claim_flag(&w));
}

#[test]
fn only_claim_messages_in_the_window() {
    let (mut w, mut old, _new, _t) = setup(true);
    w.send(B0, b"x");
    let m = old.request(b"q", None);
    w.ev(Event::ClaimAction);
    w.connect();
    let msgs = w.take_msgs();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, 255, "message_1 only");
    w.downlink(0, &m);
    assert!(
        w.take().iter().all(|o| *o == Out::End) && w.app.requests.is_empty(),
        "no ACK, no effect"
    );
    // A binding cannot be reached through 255 either.
    w.downlink(255, &m);
    assert!(w.take_msgs().is_empty() && w.app.requests.is_empty());
    w.frame(&Frame::End);
    w.drop_link();
    // The next connection has a new message_1.
    w.connect();
    assert_ne!(w.take_msgs()[0].2, msgs[0].2);
}

#[test]
fn an_open_session_ends_when_the_window_opens() {
    let (mut w, _old, _new, _t) = setup(true);
    w.connect();
    w.ev(Event::ClaimAction);
    assert!(w.link());
    assert!(claim_flag(&w));
}

#[test]
fn two_invalid_message_2_disconnect() {
    let (mut w, _old, _new, mut t) = setup(true);
    w.ev(Event::ClaimAction);
    w.connect();
    let (_, _, m1) = w.take_msgs().remove(0);
    let good = t.uplink(w.srv_now(), &m1).unwrap();
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    let n = bad.len();
    bad[n - 20] ^= 1;
    w.downlink(255, &bad);
    assert!(!w.ble.disconnect);
    w.downlink(255, &bad);
    assert!(w.ble.disconnect);
}
