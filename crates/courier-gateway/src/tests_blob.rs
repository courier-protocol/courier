//! Tests of the blob rules of Section 7.5.

use super::*;
use crate::blob::{CACHE_BYTES, SHARE_BYTES};
use courier_core::blob::{blob_id, block_hash};

struct Data {
    id: [u8; 16],
    map: Vec<u8>,
    data: Vec<u8>,
}

fn data(seed: u8, len: usize) -> Data {
    let data: Vec<u8> = (0..len).map(|i| (i / 7) as u8 ^ seed).collect();
    let map: Vec<u8> = data.chunks(4096).flat_map(block_hash).collect();
    Data {
        id: blob_id(&map),
        map,
        data,
    }
}

fn rig(names: &[&str]) -> Rig {
    let c = Config {
        blob: true,
        ..Config::default()
    };
    Rig::with_config(c, names)
}

const WANTED: Flags = Flags {
    ready: false,
    blob: true,
    claim: false,
};

fn session(r: &mut Rig, i: u16, server: &str) -> ConnId {
    r.g.known_for_test(server);
    r.hear(i, server, eid(i), WANTED);
    r.open_info(i, &[(server, eid(i))])
}

fn want(r: &mut Rig, c: ConnId, id: [u8; 16], first: u16, bitmap: &[u8]) {
    r.frame(
        c,
        Frame::BlobWant {
            entry: 0,
            blob_id: id,
            first,
            bitmap,
        },
    );
}

/// Blob requests, without syncs.
fn requests(r: &mut Rig) -> Vec<(RequestId, NetRequest)> {
    let mut v = r.net();
    v.retain(|(_, q)| !matches!(q, NetRequest::Sync { .. }));
    v
}

fn one(r: &mut Rig) -> (RequestId, NetRequest) {
    let mut v = requests(r);
    assert_eq!(v.len(), 1, "{v:?}");
    v.remove(0)
}

fn answer(r: &mut Rig, id: RequestId, bytes: &[u8]) {
    r.reply(id, Ok(NetResponse::Blob(bytes.to_vec())));
}

/// States and units that the device received.
fn received(r: &mut Rig, c: ConnId) -> (Vec<u8>, Vec<(u16, Vec<u8>)>) {
    let (mut states, mut units) = (vec![], Vec::<(u16, Vec<u8>)>::new());
    r.out.retain(|a| match a {
        Action::Write { conn, frame } if *conn == c => {
            match Frame::parse(frame).unwrap() {
                Frame::BlobStatus { state, .. } => states.push(state),
                Frame::BlobData { unit, offset, data } => {
                    if offset == 0 {
                        units.push((unit, vec![]));
                    }
                    let last = units.last_mut().unwrap();
                    assert_eq!((last.0, last.1.len()), (unit, offset as usize));
                    last.1.extend_from_slice(data);
                }
                f => panic!("{f:?}"),
            }
            false
        }
        _ => true,
    });
    (states, units)
}

#[test]
fn units_come_from_the_server_and_then_from_the_cache() {
    let b = data(1, 9 * 4096 + 5);
    let mut r = rig(&[A]);
    let c = session(&mut r, 1, A);
    want(&mut r, c, b.id, 0, &[0x80]);
    assert_eq!(received(&mut r, c), (vec![1], vec![]));
    let (id, q) = one(&mut r);
    assert_eq!(
        q,
        NetRequest::BlobMap {
            name: name(A),
            blob_id: b.id
        }
    );
    answer(&mut r, id, &b.map);
    assert_eq!(received(&mut r, c), (vec![0], vec![(0, b.map.clone())]));

    // The gateway loads the rest without a request of the device.
    let (id, q) = one(&mut r);
    let range = |offset, len| NetRequest::BlobData {
        name: name(A),
        blob_id: b.id,
        offset,
        len,
    };
    assert_eq!(q, range(0, 8 * 4096));
    answer(&mut r, id, &b.data[..8 * 4096]);
    let (id, q) = one(&mut r);
    assert_eq!(q, range(8 * 4096, 2 * 4096));
    answer(&mut r, id, &b.data[8 * 4096..]);
    assert_eq!(requests(&mut r), []);

    // Units 2 and 10. The second waits until the frames of the first left the driver.
    want(&mut r, c, b.id, 2, &[0x80, 0x80]);
    assert_eq!(
        received(&mut r, c),
        (vec![], vec![]),
        "unit 0 is on the way"
    );
    r.ev(Event::WritesDone { conn: c });
    assert_eq!(
        received(&mut r, c),
        (vec![0], vec![(2, b.data[4096..8192].to_vec())])
    );
    r.ev(Event::WritesDone { conn: c });
    assert_eq!(
        received(&mut r, c),
        (vec![], vec![(10, b.data[9 * 4096..].to_vec())])
    );
    // Another device gets the blob without a request to the server, also offline.
    r.ev(Event::Online(false));
    let c = session(&mut r, 2, A);
    want(&mut r, c, b.id, 0, &[0x80]);
    assert_eq!(received(&mut r, c).1, [(0, b.map.clone())]);
    // A unit that the blob does not have.
    r.ev(Event::WritesDone { conn: c });
    want(&mut r, c, b.id, 11, &[0xff]);
    assert_eq!(received(&mut r, c), (vec![2], vec![]));
}

#[test]
fn wrong_data_never_reaches_a_device() {
    let b = data(2, 3 * 4096);
    let mut r = rig(&[A]);
    let c = session(&mut r, 1, A);
    // A wrong map.
    want(&mut r, c, b.id, 0, &[0x80]);
    let (id, _) = one(&mut r);
    let mut bad = b.map.clone();
    bad[17] ^= 1;
    answer(&mut r, id, &bad);
    assert_eq!(received(&mut r, c), (vec![1, 2], vec![]));
    // The right map, then a wrong second block: only the first block counts.
    want(&mut r, c, b.id, 0, &[0xf0]);
    let (id, _) = one(&mut r);
    answer(&mut r, id, &b.map);
    let (id, _) = one(&mut r);
    let mut bad = b.data.clone();
    bad[4096] ^= 1;
    answer(&mut r, id, &bad);
    let mut units = received(&mut r, c).1;
    r.ev(Event::WritesDone { conn: c });
    let (states, more) = received(&mut r, c);
    units.extend(more);
    assert_eq!(states, []);
    assert_eq!(units, [(0, b.map.clone()), (1, b.data[..4096].to_vec())]);
    r.ev(Event::WritesDone { conn: c });
    // Too short, too long and failed answers. The fourth failure in an hour ends the requests.
    for body in [&b.data[4096..8000], &b.data[4096..]] {
        want(&mut r, c, b.id, 2, &[0x80]);
        let (id, _) = one(&mut r);
        if body.len() == 8192 {
            r.reply(id, Err(NetError::Failed));
        } else {
            answer(&mut r, id, body);
        }
        let (states, units) = received(&mut r, c);
        assert_eq!((states.last(), units), (Some(&2), vec![]));
    }
    want(&mut r, c, b.id, 2, &[0x80]);
    assert_eq!(requests(&mut r), []);
    assert_eq!(received(&mut r, c), (vec![3], vec![]));
}

#[test]
fn conditions_for_blob_transfer() {
    let b = data(3, 100);
    // The server does not offer blobs.
    let mut r = rig(&[]);
    let id = {
        r.hear(1, A, eid(1), READY);
        let _ = r.open_info(1, &[(A, eid(1))]);
        r.consent_request(A)
    };
    r.reply(id, consent(A));
    want(&mut r, ConnId(1), b.id, 0, &[0x80]);
    assert_eq!(requests(&mut r), []);
    assert_eq!(received(&mut r, ConnId(1)), (vec![2], vec![]));
    r.hear(2, A, eid(2), WANTED);
    assert_eq!(r.connects(), []);

    // A small ATT_MTU.
    let mut r = rig(&[A]);
    let c = session(&mut r, 1, A);
    r.ev(Event::MtuChanged {
        conn: c,
        att_mtu: 184,
    });
    want(&mut r, c, b.id, 0, &[0x80]);
    assert_eq!(received(&mut r, c), (vec![3], vec![]));
    // An entry that `info` does not have.
    r.ev(Event::MtuChanged {
        conn: c,
        att_mtu: 247,
    });
    r.frame(
        c,
        Frame::BlobWant {
            entry: 1,
            blob_id: b.id,
            first: 0,
            bitmap: &[0x80],
        },
    );
    assert_eq!(received(&mut r, c), (vec![3], vec![]));
    assert_eq!(requests(&mut r), []);

    // The operator does not agree.
    let mut r = Rig::with(&[A]);
    r.g.known_for_test(A);
    r.hear(1, A, eid(1), WANTED);
    assert_eq!(r.connects(), []);
}

#[test]
fn cache_shares_and_hourly_bytes() {
    let mut r = rig(&[A, B]);
    let c = session(&mut r, 1, B);
    let other = data(99, 5000);
    want(&mut r, c, other.id, 0, &[0x80]);
    let mut fetched = 0;
    let mut serve = |r: &mut Rig, blobs: &[&Data]| {
        while let Some((id, q)) = requests(r).pop() {
            let bytes = match q {
                NetRequest::BlobMap { blob_id, .. } => {
                    blobs.iter().find(|b| b.id == blob_id).unwrap().map.clone()
                }
                NetRequest::BlobData {
                    blob_id,
                    offset,
                    len,
                    ..
                } => {
                    let b = blobs.iter().find(|b| b.id == blob_id).unwrap();
                    let end = b.data.len().min((offset + len) as usize);
                    fetched += len;
                    b.data[offset as usize..end].to_vec()
                }
                q => panic!("{q:?}"),
            };
            answer(r, id, &bytes);
            assert!(r.g.blobs.bytes() <= CACHE_BYTES);
        }
        fetched
    };
    serve(&mut r, &[&other]);
    let c = session(&mut r, 2, A);
    let mut total = 0;
    for i in 0..5 {
        let b = data(i, 1 << 20);
        want(&mut r, c, b.id, 0, &[0x80]);
        total = serve(&mut r, &[&b]);
        r.ev(Event::WritesDone { conn: c });
        assert!(r.g.blobs.bytes() <= SHARE_BYTES + 5032);
    }
    // 8192 bytes for the other name, and less than 4 MiB for this one.
    assert!(total <= 8192 + (4 << 20));
    assert!(total > 3 << 20);
    // The share of one name does not remove the blob of another.
    let key = (name(B), other.id);
    assert!(r.g.blobs.has(&key, 0) && r.g.blobs.has(&key, 2));
    // After 7 days without use the cache is empty.
    r.run(Duration::from_hours(7 * 24 + 1));
    r.ev(Event::Tick);
    assert_eq!(r.g.blobs.bytes(), 0);
}

/// 185 is the least ATT_MTU for blob transfer (Section 7.3): the gateway starts to load the blob.
#[test]
fn att_mtu_185_is_enough_for_blob_transfer() {
    let b = data(3, 100);
    for (att_mtu, accepted) in [(184, false), (185, true)] {
        let mut r = rig(&[A]);
        let c = session(&mut r, 1, A);
        r.ev(Event::MtuChanged { conn: c, att_mtu });
        want(&mut r, c, b.id, 0, &[0x80]);
        assert_eq!(!requests(&mut r).is_empty(), accepted, "ATT_MTU {att_mtu}");
    }
}
