//! Blob reception (Section 7.4).

use super::world::*;
use crate::*;
use courier_core::adv;
use courier_core::blob::{blob_id, block_hash};
use courier_core::frame::Frame;
use std::vec::Vec;

pub struct Blob {
    pub id: [u8; 16],
    pub map: Vec<u8>,
    pub data: Vec<u8>,
}

pub fn blob(len: usize, seed: u8) -> Blob {
    let data: Vec<u8> = (0..len)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0] ^ seed)
        .collect();
    let map: Vec<u8> = data.chunks(4096).flat_map(block_hash).collect();
    Blob {
        id: blob_id(&map),
        map,
        data,
    }
}

impl Blob {
    pub fn unit(&self, u: u16) -> &[u8] {
        match u {
            0 => &self.map,
            u => self.data.chunks(4096).nth(u as usize - 1).unwrap(),
        }
    }
}

pub fn units(first: u16, bitmap: &[u8]) -> Vec<u16> {
    (0..bitmap.len() as u16 * 8)
        .filter(|i| bitmap[*i as usize / 8] & (0x80 >> (i % 8)) != 0)
        .map(|i| first + i)
        .collect()
}

fn setup(len: usize) -> (World, Srv, Blob) {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    let b = blob(len, 0);
    w.dev.request_blob(B0, b.id, len as u32).unwrap();
    w.tick();
    (w, s, b)
}

pub fn send_unit(w: &mut World, unit: u16, data: &[u8]) {
    for (i, c) in data.chunks(239).enumerate() {
        w.frame(&Frame::BlobData {
            unit,
            offset: i as u16 * 239,
            data: c,
        });
    }
}

/// The last BLOB-WANT in the output.
pub fn want(w: &mut World) -> Option<Vec<u16>> {
    let mut found = None;
    while !w.out.is_empty() {
        for o in w.take() {
            match o {
                Out::Want {
                    entry,
                    first,
                    bitmap,
                    ..
                } => {
                    assert_eq!(entry, 0);
                    found = Some(units(first, &bitmap));
                }
                Out::Msg { num, .. } => w.ack(num),
                _ => {}
            }
        }
    }
    found
}

/// Connects and settles the messages. Returns the requested units.
pub fn begin(w: &mut World) -> Option<Vec<u16>> {
    w.connect();
    w.ack(0);
    want(w)
}

/// Serves blob units until the device ends the session.
pub fn load(w: &mut World, b: &Blob) -> usize {
    let mut sent = 0;
    let mut next = begin(w);
    while let Some(units) = next {
        for u in units {
            send_unit(w, u, b.unit(u));
            sent += 1;
        }
        next = want(w);
    }
    sent
}

fn wanted(w: &World) -> bool {
    w.ble.sets.iter().all(|s| {
        adv::parse(&s.data[..s.len as usize])
            .unwrap()
            .1
            .flags
            .blob_wanted
    })
}

fn assembled(w: &World) -> Vec<u8> {
    let mut v = Vec::new();
    for (offset, d) in &w.app.blocks {
        assert_eq!(*offset as usize, v.len());
        v.extend_from_slice(d);
    }
    v
}

#[test]
fn whole_blob_in_one_session() {
    for len in [1, 4095, 4096, 4097, 40 * 4096 + 5] {
        let (mut w, _s, b) = setup(len);
        assert!(wanted(&w));
        let interval = w.interval();
        let sent = load(&mut w, &b);
        assert_eq!(sent, 1 + len.div_ceil(4096));
        assert!(w.link(), "the session ends when the device holds all units");
        assert_eq!(assembled(&w), b.data);
        assert_eq!(w.app.blob_done, [b.id]);
        assert!(!wanted(&w));
        assert_eq!(w.interval(), interval);
        // A verified unit returns the token.
        assert_eq!(w.dev.connection_budget(), 12);
    }
}

#[test]
fn largest_blob_across_sessions_and_reboots() {
    let (mut w, _s, b) = setup(1_048_576);
    let mut seen = std::collections::BTreeSet::new();
    let mut sessions = 0;
    while w.app.blob_done.is_empty() {
        let mut next = begin(&mut w);
        assert_eq!(
            next.as_deref() == Some(&[0]),
            sessions == 0,
            "unit 0 first, and only once"
        );
        // 2 requests per session, then the link breaks in the middle of a unit.
        for _ in 0..2 {
            let Some(u) = next else { break };
            assert!(u.len() <= 32);
            for u in &u {
                assert!(seen.insert(*u), "a verified unit is not requested again");
                send_unit(&mut w, *u, b.unit(*u));
            }
            next = want(&mut w);
        }
        if let Some(u) = next {
            let d = b.unit(u[0]);
            w.frame(&Frame::BlobData {
                unit: u[0],
                offset: 0,
                data: &d[..200],
            });
        }
        if !w.link() {
            w.drop_link();
        }
        sessions += 1;
        w.reboot();
        assert!(sessions < 40);
    }
    assert_eq!(seen.len(), 257);
    assert_eq!(assembled(&w), b.data);
}

#[test]
fn blob_want_follows_end_and_needs_the_mtu() {
    let (mut w, _s, b) = setup(5000);
    w.connect();
    let out = w.take();
    assert!(
        matches!(&out[..], [Out::End, Out::Want { entry: 0, id, first: 0, bitmap }] if *id == b.id && bitmap == &[0x80])
    );
    w.drop_link();
    w.mtu = 184;
    w.connect();
    assert_eq!(w.take(), [Out::End]);
    // 185 is the least ATT_MTU for blob transfer (Section 7.3).
    w.drop_link();
    w.mtu = 185;
    w.connect();
    assert!(matches!(&w.take()[..], [Out::End, Out::Want { .. }]));
}

#[test]
fn incomplete_units_are_no_failure() {
    let (mut w, _s, b) = setup(3 * 4096);
    assert_eq!(begin(&mut w), Some([0].to_vec()));
    send_unit(&mut w, 0, b.unit(0));
    let u = want(&mut w).unwrap();
    assert_eq!(
        u.len(),
        3 - (u[0] as usize - 1),
        "from the first missing unit to the end"
    );
    // A gap, an overlap, a start in the middle: the unit is discarded.
    let (n, d) = (u[0], b.unit(u[0]));
    let frame = |w: &mut World, unit, offset: usize, len: usize| {
        w.frame(&Frame::BlobData {
            unit,
            offset: offset as u16,
            data: &d[offset..offset + len],
        })
    };
    frame(&mut w, n, 0, 200);
    frame(&mut w, n, 400, 200);
    frame(&mut w, n, 200, 200);
    frame(&mut w, n, 0, 200);
    frame(&mut w, n, 100, 200);
    assert!(w.app.blocks.is_empty());
    // Data behind the end of the unit.
    for i in 0..20 {
        frame(&mut w, n, i * 200, 200);
    }
    w.frame(&Frame::BlobData {
        unit: n,
        offset: 4000,
        data: &[0; 200],
    });
    assert!(w.app.blocks.is_empty() && !w.ble.disconnect);
    // Complete, but in another order. This is no failed verification either.
    for _ in 0..3 {
        for i in (1..20).chain([0]) {
            frame(&mut w, n, i * 200, 200);
        }
        frame(&mut w, n, 4000, 96);
    }
    assert!(w.app.blocks.is_empty() && !w.ble.disconnect);
    // An unknown unit.
    w.frame(&Frame::BlobData {
        unit: 900,
        offset: 0,
        data: &[0; 200],
    });
    send_unit(&mut w, n, d);
    assert_eq!(w.app.blocks.len(), 1);
}

#[test]
fn two_wrong_units_end_the_session() {
    let (mut w, _s, b) = setup(2 * 4096);
    begin(&mut w);
    let mut wrong = b.map.clone();
    wrong[3] ^= 1;
    send_unit(&mut w, 0, &wrong);
    assert!(!w.ble.disconnect);
    // The device requests the unit again.
    assert_eq!(want(&mut w), Some([0].to_vec()));
    send_unit(&mut w, 0, &wrong);
    assert!(w.link());
    assert!(w.app.blocks.is_empty());

    // The same for a block. Nothing of it reaches the application.
    begin(&mut w);
    send_unit(&mut w, 0, b.unit(0));
    want(&mut w);
    let mut bad = b.unit(1).to_vec();
    bad[4000] ^= 0x10;
    send_unit(&mut w, 1, &bad);
    send_unit(&mut w, 1, &bad);
    assert!(w.link() && w.app.blocks.is_empty());
}

#[test]
fn budget_of_4_sessions_per_hour() {
    let (mut w, _s, b) = setup(1_048_576);
    let start = w.now;
    for i in 0..4u32 {
        assert!(wanted(&w), "{i}");
        // A session without a complete unit does not count.
        begin(&mut w);
        w.drop_link();
        assert!(wanted(&w));
        let u = begin(&mut w).unwrap();
        send_unit(&mut w, u[0], b.unit(u[0]));
        w.drop_link();
    }
    assert!(!wanted(&w));
    assert_eq!(begin(&mut w), None);
    w.drop_link();
    w.advance((start + HOUR).since(w.now));
    assert!(wanted(&w));
}

#[test]
fn time_limits() {
    // 5 s after the last verified unit.
    let (mut w, _s, b) = setup(1_048_576);
    let u = begin(&mut w).unwrap();
    w.advance(ms(4_000));
    send_unit(&mut w, u[0], b.unit(0));
    w.advance(ms(4_999));
    assert!(w.is_connected());
    // Data without a complete unit does not extend the limit.
    w.advance(ms(0));
    let u = want(&mut w).unwrap();
    w.frame(&Frame::BlobData {
        unit: u[0],
        offset: 0,
        data: &[1; 100],
    });
    w.advance(ms(1));
    assert!(!w.is_connected());

    // State 1 extends the limit by 10 s, once.
    begin(&mut w);
    for _ in 0..3 {
        w.frame(&Frame::BlobStatus {
            blob_id: b.id,
            state: 1,
        });
    }
    w.advance(ms(14_999));
    assert!(w.is_connected());
    w.advance(ms(1));
    assert!(!w.is_connected());

    // 120 s in total.
    let mut u = begin(&mut w).unwrap();
    let start = w.now;
    while w.is_connected() {
        if let Some(n) = u.pop() {
            send_unit(&mut w, n, b.unit(n));
        }
        if u.is_empty() {
            u = want(&mut w).unwrap_or_default();
        }
        w.advance(ms(4_000));
    }
    assert_eq!(w.now.since(start), ms(120_000));
}

#[test]
fn status_2_and_3_end_the_transfer() {
    for state in [2, 3, 7] {
        let (mut w, _s, b) = setup(9000);
        begin(&mut w);
        // Another blob: no effect.
        w.frame(&Frame::BlobStatus {
            blob_id: [0; 16],
            state,
        });
        w.frame(&Frame::End);
        assert!(!w.ble.disconnect);
        w.frame(&Frame::BlobStatus {
            blob_id: b.id,
            state,
        });
        assert_eq!(w.take(), [Out::End]);
        w.frame(&Frame::End);
        assert!(w.link(), "state {state}");
        assert!(wanted(&w), "another gateway can have the blob");
    }
}

#[test]
fn messages_during_the_transfer() {
    let (mut w, mut s, b) = setup(9000);
    w.connect();
    w.ack(0);
    let m = s.request(b"now", None);
    w.frame(&Frame::BlobData {
        unit: 0,
        offset: 0,
        data: &b.map[..20],
    });
    w.downlink(0, &m);
    assert_eq!(w.app.requests.len(), 1);
    // The unit continues.
    w.frame(&Frame::BlobData {
        unit: 0,
        offset: 20,
        data: &b.map[20..],
    });
    assert!(want(&mut w).is_some_and(|u| u[0] > 0));
}

#[test]
fn calls_of_the_application() {
    let (mut w, _s, b) = setup(9000);
    assert_eq!(w.dev.request_blob(B0, b.id, 9000), Ok(()));
    assert_eq!(w.dev.request_blob(B0, [1; 16], 9000), Err(Error::Busy));
    w.dev.cancel_blob().unwrap();
    w.tick();
    assert!(!wanted(&w));
    assert_eq!(w.dev.request_blob(B1, b.id, 9000), Err(Error::NoBinding));
    for size in [0, 1_048_577, u32::MAX] {
        assert_eq!(w.dev.request_blob(B0, b.id, size), Err(Error::Invalid));
    }
    // Data without a request has no effect.
    w.connect();
    send_unit(&mut w, 0, b.unit(0));
    w.drop_link();

    // The application cannot store: the transfer ends for this session.
    w.dev.request_blob(B0, b.id, 9000).unwrap();
    w.tick();
    w.app.refuse_blocks = true;
    begin(&mut w);
    send_unit(&mut w, 0, b.unit(0));
    let u = want(&mut w).unwrap();
    send_unit(&mut w, u[0], b.unit(u[0]));
    assert_eq!(want(&mut w), None);
    w.drop_link();
    w.app.refuse_blocks = false;
    load(&mut w, &b);
    assert_eq!(assembled(&w), b.data);
}

#[test]
fn power_loss_at_each_write() {
    let b = blob(9000, 1);
    for n in 0..12 {
        for loss in [Loss::Before, Loss::After] {
            let mut s = server("iot.example.com");
            let mut w = World::active(&mut s);
            w.dev.request_blob(B0, b.id, 9000).unwrap();
            w.tick();
            let at = w.flash().writes + n;
            w.flash().loss = Some((at, loss));
            load(&mut w, &b);
            w.reboot();
            // A block can come twice after a power loss.
            w.app.blocks.clear();
            w.advance(ms(1000));
            if wanted(&w) {
                load(&mut w, &b);
            }
            assert!(!w.app.blob_done.is_empty(), "write {n}");
        }
    }
}

#[test]
fn deleted_binding_ends_the_transfer() {
    let (mut w, _s, _b) = setup(9000);
    w.dev.core.delete_and_report(0, &mut w.app).unwrap();
    assert!(w.dev.core.blob.job.is_none());
    w.reboot();
    assert!(w.dev.core.blob.job.is_none());
}
