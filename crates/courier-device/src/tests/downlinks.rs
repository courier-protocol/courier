//! Downlink requests, duplicates, order, Echo and the control resource (Sections 5.3 to 5.6).

use super::world::*;
use crate::*;
use courier_core::cbor::CtlDown;
use courier_core::coap::*;
use courier_core::consts::*;
use std::vec::Vec;

fn active() -> (World, Srv) {
    let mut s = server("iot.example.com");
    (World::active(&mut s), s)
}

/// Delivers messages in one session and passes the answers to the server.
fn deliver(w: &mut World, s: &mut Srv, msgs: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let out = w.deliver(0, msgs);
    for m in &out {
        s.uplink(w.srv_now(), m);
    }
    out
}

#[test]
fn request_and_response() {
    let (mut w, mut s) = active();
    let m = s.request(b"hi", None);
    deliver(&mut w, &mut s, &[m]);
    assert_eq!(w.app.requests, [(B0, b"hi".to_vec())]);
    assert_eq!(s.answers, [(CODE_CONTENT, b"did:hi".to_vec(), None)]);
    // The response is no entry of the uplink queue.
    assert_eq!(w.dev.state(), DeviceState::Idle);
}

#[test]
fn a_copy_gets_the_stored_response_with_its_own_token() {
    let (mut w, mut s) = active();
    let m = s.request(b"once", None);
    let first = deliver(&mut w, &mut s, core::slice::from_ref(&m));
    let mut copy = m.clone();
    copy[2..10].copy_from_slice(b"tokentok");
    w.reboot();
    let again = w.deliver(0, &[copy]);
    let r = again
        .iter()
        .find(|r| Message::parse(r).unwrap().token == b"tokentok")
        .unwrap();
    assert_eq!(r[10..], first[0][10..], "the same bytes after the token");
    assert_eq!(w.app.requests.len(), 1);
    // After 96 h the device discards the copy.
    w.advance(hours(97));
    let late = w.deliver(0, &[m]);
    assert!(late
        .iter()
        .all(|r| Message::parse(r).unwrap().token.len() == 2));
    assert_eq!(w.app.requests.len(), 1);
}

#[test]
fn changed_requests_are_discarded_and_do_not_block_the_genuine_one() {
    let (mut w, mut s) = active();
    let m = s.request(b"x", None);
    let mut bad = m.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(deliver(&mut w, &mut s, &[bad.clone()]).is_empty());
    assert_eq!(deliver(&mut w, &mut s, &[m]).len(), 1);
    // After the genuine one the changed copy has another hash.
    assert!(deliver(&mut w, &mut s, &[bad]).is_empty());
    assert_eq!(w.app.requests.len(), 1);
}

#[test]
fn order_of_the_indexes() {
    let (mut w, mut s) = active();
    let m: Vec<_> = (0..4u8).map(|i| s.request(&[i], None)).collect();
    deliver(
        &mut w,
        &mut s,
        &[m[2].clone(), m[0].clone(), m[3].clone(), m[1].clone()],
    );
    assert_eq!(w.app.requests, [(B0, [2].to_vec()), (B0, [3].to_vec())]);
    let codes: Vec<u8> = s.answers.iter().map(|a| a.0).collect();
    assert_eq!(
        codes,
        [CODE_CONTENT, CODE_CONFLICT, CODE_CONTENT, CODE_CONFLICT]
    );
    // A copy of a rejected request gets the same 4.09.
    let a = deliver(&mut w, &mut s, &[m[0].clone()]);
    assert_eq!((a.len(), w.app.requests.len()), (1, 2));
}

#[test]
fn echo_for_harmful_requests() {
    let (mut w, mut s) = active();
    w.app.freshness = Freshness::Echo(ECHO_LIFETIME_ACTION);
    let ask = |w: &mut World, s: &mut Srv, echo: Option<&[u8]>| {
        let m = s.request(b"unlock", echo);
        deliver(w, s, &[m]);
        s.answers.last().unwrap().clone()
    };
    let (code, _, echo) = ask(&mut w, &mut s, None);
    assert_eq!(code, CODE_UNAUTHORIZED);
    let echo = echo.unwrap();
    assert!(w.app.requests.is_empty());
    assert_eq!(ask(&mut w, &mut s, Some(b"wrong")).0, CODE_UNAUTHORIZED);
    w.advance(ms(30_000));
    assert_eq!(ask(&mut w, &mut s, Some(&echo)).0, CODE_CONTENT);
    w.advance(ms(1));
    let (code, _, echo) = ask(&mut w, &mut s, Some(&echo));
    assert_eq!(code, CODE_UNAUTHORIZED, "too old");
    w.reboot();
    assert_eq!(
        ask(&mut w, &mut s, echo.as_deref()).0,
        CODE_UNAUTHORIZED,
        "from before the reboot"
    );
    assert_eq!(w.app.requests.len(), 1);
}

#[test]
fn invalid_answers_of_the_application_become_5_00() {
    let (mut w, mut s) = active();
    for a in [
        AppResponse { code: 0x02, len: 0 },
        AppResponse { code: 0, len: 0 },
        AppResponse {
            code: CODE_CONTENT,
            len: usize::MAX,
        },
        AppResponse {
            code: CODE_CONTENT,
            len: 5000,
        },
    ] {
        w.app.answer = Some(a);
        let m = s.request(b"q", None);
        deliver(&mut w, &mut s, &[m]);
        assert_eq!(s.answers.last().unwrap().0, 0xa0, "{a:?}");
        w.advance(ms(400_000));
    }
}

#[test]
fn control_resource() {
    let (mut w, mut s) = active();
    let m = s.control(&CtlDown::default());
    deliver(&mut w, &mut s, &[m]);
    let a = s.answers.pop().unwrap();
    assert_eq!(a.0, CODE_CHANGED);
    let up = courier_core::cbor::CtlUp::decode(&a.1).unwrap();
    assert_eq!((up.n, up.home_version), (w.dev.eid_counter().unwrap(), 1));

    let ok = [0xa0u8];
    let path = &CTL_URI_PATH;
    let mut critical = body(path, Some(CF_CBOR), None, &[]);
    critical.push(0xb1); // delta 11: option 23 (Block2), length 1
    critical.extend_from_slice(&[0x00, 0xff, 0xa0]);
    for (code, b, want) in [
        (
            0x01,
            body(path, Some(CF_CBOR), None, &ok),
            CODE_METHOD_NOT_ALLOWED,
        ),
        (CODE_POST, body(path, None, None, &ok), 0x8f),
        (CODE_POST, body(path, Some(0), None, &ok), 0x8f),
        (
            CODE_POST,
            body(path, Some(CF_CBOR), None, &[0xff]),
            CODE_BAD_REQUEST,
        ),
        (
            CODE_POST,
            body(path, Some(CF_CBOR), None, &[]),
            CODE_BAD_REQUEST,
        ),
        (CODE_POST, critical, 0x82),
    ] {
        let m = s.request_body(code, &b);
        deliver(&mut w, &mut s, &[m]);
        assert_eq!(s.answers.pop().unwrap().0, want);
        w.advance(ms(400_000));
    }
    assert!(w.app.requests.is_empty());
}

#[test]
fn a_claim_code_outside_the_claim_has_no_effect() {
    let (mut w, mut s) = active();
    let m = s.control(&CtlDown {
        claim_code: Some(CODE_CLAIM),
        ..CtlDown::default()
    });
    deliver(&mut w, &mut s, &[m]);
    assert!(w.app.events.is_empty() && w.dev.is_active(B0));
}

#[test]
fn a_request_without_storage_is_not_executed() {
    let (mut w, mut s) = active();
    let m = s.request(b"x", None);
    w.connect();
    w.flash().full = true;
    w.downlink(0, &m);
    assert!(w.app.requests.is_empty());
    w.flash().full = false;
    w.downlink(0, &m);
    w.serve(&mut [&mut s]);
    assert_eq!(w.app.requests.len(), 1);
    assert_eq!(s.answers.len(), 1);
}

/// 8 messages without ACK: the device sends no further one. The cache answers a later copy.
#[test]
fn limit_of_8_open_messages() {
    let (mut w, mut s) = active();
    let m = s.request(b"x", None);
    w.connect();
    for _ in 0..12 {
        w.downlink(0, &m);
    }
    assert_eq!(w.take_msgs().len(), 7, "and `info`");
    w.advance(ms(5_000));
    assert!(!w.is_connected());
    deliver(&mut w, &mut s, &[m]);
    assert_eq!((w.app.requests.len(), s.answers.len()), (1, 1));
}
