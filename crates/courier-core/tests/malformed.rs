//! Random and mutated input for the parsers that read BLE and network data directly.

use courier_core::adv::{self, AdvFlags, AdvPayload, Profile};
use courier_core::coap::{assemble, split, Body, BodyBuilder, Message};
use courier_core::frame::{Frame, Reassembler, Reassembly, Segmenter};
use courier_core::ids::Eid;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 24) as u8
    }
    fn below(&mut self, n: usize) -> usize {
        ((self.next() as usize) << 8 | self.next() as usize) % n
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next()).collect()
    }
}

/// Every accepted CoAP body decodes to options in ascending order. Built again, it gives the
/// same options and payload.
#[test]
fn coap_random_and_mutated() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    let mut b = [0u8; 256];
    let n = BodyBuilder::new(&mut b)
        .option(9, &[9, 0, 1, 2, 3, 4, 5, 6, 7])
        .path(&["sensors", "a-segment-name-of-more-than-13-bytes"])
        .option(252, &[7; 8])
        .payload(&[1, 2, 3])
        .unwrap();
    let mut valid = vec![0x02, 0x02, 0xaa, 0xbb];
    valid.extend_from_slice(&b[..n]);
    let (mut accepted, mut rejected) = (0, 0);
    for round in 0..60_000 {
        let msg = if round % 2 == 0 {
            let n = r.below(40);
            r.bytes(n)
        } else {
            let mut m = valid.clone();
            for _ in 0..1 + r.below(3) {
                let at = r.below(m.len());
                m[at] = r.next();
            }
            m.truncate(1 + r.below(valid.len() + 8));
            m
        };
        let Ok(m) = Message::parse(&msg) else {
            rejected += 1;
            continue;
        };
        accepted += 1;
        assert!(m.token.len() <= 8);
        let options: Vec<(u16, Vec<u8>)> = m.body.options().map(|(n, v)| (n, v.to_vec())).collect();
        assert!(options.windows(2).all(|w| w[0].0 <= w[1].0));
        let _ = (
            m.req_hash(),
            m.oscore_option(),
            m.body.path_is(&["x"]),
            m.body.option_uint(12),
        );
        let mut again = [0u8; 512];
        let mut builder = BodyBuilder::new(&mut again);
        for (n, v) in &options {
            builder = builder.option(*n, v);
        }
        let n = if m.body.payload().is_empty() {
            builder.finish()
        } else {
            builder.payload(m.body.payload())
        }
        .unwrap();
        let body = Body::parse(&again[..n]).unwrap();
        assert_eq!(
            body.options()
                .map(|(n, v)| (n, v.to_vec()))
                .collect::<Vec<_>>(),
            options
        );
        assert_eq!(body.payload(), m.body.payload());
        // Exchange of the token keeps the rest.
        let (code, _, rest) = split(&msg).unwrap();
        let mut out = [0u8; 512];
        let k = assemble(&mut out, code, &[1; 8], rest).unwrap();
        assert_eq!(Message::parse(&out[..k]).unwrap().req_hash(), m.req_hash());
    }
    assert!(accepted > 1000 && rejected > 1000, "{accepted} {rejected}");
}

/// The reassembler against a simple model, with lost, repeated, reordered and random frames.
#[test]
fn frames_random() {
    let mut r = Rng(0xabcdef);
    let mut rx: Reassembler<1152> = Reassembler::new();
    let mut model: Option<(u8, u8, usize, Vec<u8>)> = None;
    let mut complete = 0;
    for _ in 0..4000 {
        let len = [4, 20, 300, 1152, 1153, 4000][r.below(6)];
        let msg = r.bytes(len);
        let mtu = 23 + r.below(495) as u16;
        let mut frames = Vec::new();
        if let Some(mut s) = Segmenter::new(&msg, r.next(), r.next() & 0x0f, mtu) {
            let mut out = [0u8; 600];
            while let Some(n) = s.next_frame(&mut out) {
                frames.push(out[..n].to_vec());
            }
        }
        for _ in 0..r.below(3) {
            if frames.is_empty() {
                break;
            }
            let at = r.below(frames.len());
            match r.below(4) {
                0 => drop(frames.remove(at)),
                1 => frames.insert(at, frames[at].clone()),
                2 => frames.swap(0, at),
                _ => {
                    let n = r.below(30);
                    frames.insert(at, r.bytes(n));
                }
            }
        }
        for bytes in &frames {
            let Ok(f) = Frame::parse(bytes) else { continue };
            let got = rx.push(&f, 1152);
            let mut done = None;
            match f {
                Frame::MsgFirst {
                    num,
                    entry,
                    length,
                    data,
                } => {
                    let l = length as usize;
                    model =
                        (l <= 1152).then(|| (num, entry, l, data[..data.len().min(l)].to_vec()));
                }
                Frame::MsgNext { num, data } => match &mut model {
                    Some(m) if m.0 == num => {
                        let room = m.2 - m.3.len();
                        m.3.extend_from_slice(&data[..data.len().min(room)]);
                    }
                    _ => model = None,
                },
                _ => {
                    assert_eq!(got, Reassembly::Pending);
                    continue;
                }
            }
            if model.as_ref().is_some_and(|m| m.3.len() == m.2) {
                done = model.take();
            }
            match done {
                Some((num, entry, _, content)) => {
                    assert_eq!(got, Reassembly::Complete { entry, num });
                    assert_eq!(rx.message(), Some(&content[..]));
                    complete += 1;
                }
                None => {
                    assert!(!matches!(got, Reassembly::Complete { .. }));
                    assert_eq!(rx.message(), None);
                }
            }
        }
    }
    assert!(complete > 1000, "{complete}");
}

/// Advertising data of other devices, and changed Courier data.
#[test]
fn advertisements_random() {
    let mut r = Rng(0x55aa);
    let payload = |p: Profile| AdvPayload::new(p, AdvFlags::v1(), [1, 2, 3, 4], Eid::full([5; 8]));
    for profile in [Profile::S, Profile::L] {
        let mut b = [0u8; 31];
        let n = adv::encode(profile, &payload(profile), &mut b);
        assert_eq!(adv::parse(&b[..n]), Some((profile, payload(profile))));
        for cut in 0..n {
            assert_eq!(adv::parse(&b[..cut]), None, "cut at {cut}");
        }
        for _ in 0..20_000 {
            let mut m = b[..n].to_vec();
            for _ in 0..1 + r.below(3) {
                let at = r.below(n);
                m[at] = r.next();
            }
            if let Some((p, a)) = adv::parse(&m) {
                let mut again = [0u8; 31];
                let k = adv::encode(p, &a, &mut again);
                assert_eq!(adv::parse(&again[..k]), Some((p, a)));
            }
        }
    }
    for _ in 0..20_000 {
        let n = r.below(256);
        let _ = adv::parse(&r.bytes(n));
    }
}

/// Review finding: one `int` outside the range of the decoder rejected the complete sync
/// request. The CDDL of Section 6.3 has no range for RSSI, latitude, longitude and accuracy.
/// The decoder drops the optional value and keeps the sighting.
#[test]
fn sighting_values_outside_the_range_do_not_reject_the_request() {
    use courier_core::sync::SyncRequest;
    let head = [0xa2, 0, 1, 1, 0x82];
    let eid = [1, 0x48, 1, 2, 3, 4, 5, 6, 7, 8, 2, 0];
    let good = [&[0xa3][..], &eid, &[3, 0x38, 0x45]].concat(); // RSSI -70
    let cases: [(&[u8], bool, bool); 8] = [
        // RSSI -40000, -2^64, 2^64 - 1
        (&[3, 0x39, 0x9c, 0x3f], false, false),
        (
            &[3, 0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            false,
            false,
        ),
        (
            &[3, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            false,
            false,
        ),
        // The limits of the range.
        (&[3, 0x39, 0x7f, 0xff], true, false),
        // Latitude 2^32, longitude -2^63 - 1, accuracy 2^32.
        (&[4, 0x82, 0x1b, 0, 0, 0, 1, 0, 0, 0, 0, 1], false, false),
        (&[4, 0x82, 1, 0x3b, 0x80, 0, 0, 0, 0, 0, 0, 0], false, false),
        (&[4, 0x83, 1, 2, 0x1b, 0, 0, 0, 1, 0, 0, 0, 0], false, false),
        (&[4, 0x83, 1, 2, 0x1a, 0xff, 0xff, 0xff, 0xff], false, true),
    ];
    for (field, rssi, location) in cases {
        let b = [&head[..], &[0xa3], &eid, field, &good].concat();
        let r = SyncRequest::decode(&b).unwrap_or_else(|e| panic!("{field:02x?}: {e:?}"));
        assert_eq!(r.sightings.len(), 2, "{field:02x?}");
        let s = &r.sightings[0];
        assert_eq!(
            (s.rssi.is_some(), s.location.is_some()),
            (rssi, location),
            "{field:02x?}"
        );
        assert_eq!(r.sightings[1].rssi, Some(-70));
    }
    // Another type than the CDDL allows is still an error.
    for field in [
        &[3, 0x41, 0][..],
        &[4, 0x82, 1, 0x41, 0],
        &[4, 0x83, 1, 2, 0x20],
        &[4, 0x81, 1],
    ] {
        let b = [&head[..], &[0xa3], &eid, field, &good].concat();
        assert!(SyncRequest::decode(&b).is_err(), "{field:02x?}");
    }
}

/// Section 6.3: a sync request without key 3 has a downlink budget of 16384 bytes.
#[test]
fn default_downlink_budget_is_16384_bytes() {
    use courier_core::sync::SyncRequest;
    let r = SyncRequest::decode(&[0xa1, 0, 1]).unwrap();
    assert_eq!(r.downlink_budget, None);
    assert_eq!(r.downlink_budget(), 16_384);
    let r = SyncRequest::decode(&[0xa2, 0, 1, 3, 0x19, 0x40, 0x01]).unwrap();
    assert_eq!(r.downlink_budget(), 16_385);
}
