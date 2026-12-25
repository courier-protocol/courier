//! Untrusted input: random frames, random messages and changed genuine messages.

use super::world::*;
use crate::*;
use courier_core::cbor::CtlDown;
use rand_core::RngCore as _;
use std::vec::Vec;

fn setup() -> (World, Srv) {
    let mut s = server("iot.example.com");
    (World::active(&mut s), s)
}

/// The state that no unverified input may change.
fn state(w: &World) -> (bool, HomeRecord, usize, usize, usize) {
    (
        w.dev.is_active(B0),
        w.dev.home(B0).unwrap().clone(),
        w.app.requests.len(),
        w.app.done.len(),
        w.app.events.len(),
    )
}

/// Reads the output without checks: random frames can contain ACK and END.
fn raw(w: &mut World, f: &[u8]) {
    w.dev.handle(w.now, Event::Frame(f), &mut w.ble, &mut w.app);
    w.ble.frames.clear();
}

#[test]
fn random_frames() {
    let (mut w, _s) = setup();
    w.send(B0, b"x");
    let before = state(&w);
    let mut rng = <rand_chacha::ChaCha20Rng as rand_core::SeedableRng>::seed_from_u64(5);
    for _ in 0..400 {
        w.connect();
        for _ in 0..50 {
            let mut f = [0u8; 80];
            rng.fill_bytes(&mut f);
            let n = 1 + rng.next_u32() as usize % 79;
            // Prefer valid headers.
            if rng.next_u32() % 2 == 0 {
                f[0] = [0x00, 0x20, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x80]
                    [rng.next_u32() as usize % 9];
                f[1] = rng.next_u32() as u8 % 3;
            }
            raw(&mut w, &f[..n]);
        }
        raw(&mut w, &[]);
        w.drop_link();
        w.advance(ms(300_000));
        assert!(w.dev.next_deadline().is_some());
    }
    assert_eq!(state(&w), before);
}

#[test]
fn random_messages() {
    let (mut w, _s) = setup();
    w.send(B0, b"x");
    let up = w.offline();
    let before = state(&w);
    let mut rng = <rand_chacha::ChaCha20Rng as rand_core::SeedableRng>::seed_from_u64(6);
    let codes = [0x44u8, 0x45, 0x81, 0x80, 0xa0, 0x02, 0x01, 0x00, 0xff];
    let t = token(&up[0]);
    for round in 0..200 {
        w.connect();
        for _ in 0..20 {
            let mut m = std::vec![0u8; rng.next_u32() as usize % 200];
            rng.fill_bytes(&mut m);
            if m.len() > 14 {
                m[0] = 2;
                m[1] = codes[rng.next_u32() as usize % codes.len()];
                m[2..4].copy_from_slice(&t);
                // An OSCORE option in most of them.
                if round % 4 > 0 {
                    m[4..7].copy_from_slice(&[0x99, 0x09, 0x00]);
                }
            }
            for f in frames(&m) {
                raw(&mut w, &f);
            }
        }
        w.drop_link();
        w.advance(ms(300_000));
    }
    assert_eq!(state(&w), before);
}

fn frames(m: &[u8]) -> Vec<Vec<u8>> {
    let mut s = courier_core::frame::Segmenter::new(m, 0, 0, 247).unwrap();
    let mut b = [0u8; 512];
    core::iter::from_fn(|| s.next_frame(&mut b).map(|n| b[..n].to_vec())).collect()
}

/// Every byte of a genuine request and of a genuine response, changed.
#[test]
fn changed_bytes() {
    let (mut w, mut s) = setup();
    let home = s.home(2);
    let control = s.control(&CtlDown {
        rekey: true,
        home: Some(home),
        ..CtlDown::default()
    });
    w.send(B0, b"x");
    let up = w.offline();
    let response = s.uplink(w.srv_now(), &up[0]).unwrap();
    let before = state(&w);
    // Bytes 0 to 1 are header and code, then the token (8 and 2 bytes).
    for (genuine, token_len) in [(&control, 8usize), (&response, 2)] {
        for i in 0..genuine.len() {
            for bit in [0x01, 0x80] {
                let mut m = genuine.clone();
                m[i] ^= bit;
                // Code and token are not protected. A change of the token of a request only
                // moves the answer to another token (Section 5.1).
                if genuine == &control && (1..2 + token_len).contains(&i) {
                    continue;
                }
                // The outer code of a response is not protected either.
                if genuine == &response && i == 1 {
                    continue;
                }
                w.connect();
                for f in frames(&m) {
                    raw(&mut w, &f);
                }
                w.drop_link();
                w.advance(ms(300_000));
                assert_eq!(state(&w), before, "byte {i}");
            }
        }
    }
    w.deliver(0, &[response]);
    assert_eq!(w.app.done.len(), 1);
    w.deliver(0, &[control]);
    assert_eq!(w.dev.home(B0).unwrap().version, 2);
}

#[test]
fn events_in_the_wrong_order() {
    let mut w = World::bare(true);
    // Before Boot.
    for e in [
        Event::Tick,
        Event::NotificationsEnabled { att_mtu: 0 },
        Event::Frame(&[1, 2]),
        Event::MtuChanged { att_mtu: 1 },
        Event::Disconnected,
        Event::ClaimAction,
    ] {
        w.dev.handle(w.now, e, &mut w.ble, &mut w.app);
    }
    let (mut w, _s) = setup();
    w.ev(Event::NotificationsEnabled { att_mtu: 247 });
    w.ev(Event::Disconnected);
    w.ev(Event::MtuChanged { att_mtu: 5 });
    assert!(w.out.is_empty());
    // An ATT_MTU below the minimum of BLE.
    w.connect_only();
    w.dev.handle(
        w.now,
        Event::NotificationsEnabled { att_mtu: 0 },
        &mut w.ble,
        &mut w.app,
    );
    w.ble.frames.clear();
    w.drop_link();
    // A clock that goes back.
    let now = w.now;
    w.dev
        .handle(Instant::ZERO, Event::Tick, &mut w.ble, &mut w.app);
    assert!(w.dev.next_deadline().unwrap() >= now);
}
