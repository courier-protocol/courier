//! Checks the CBOR encoders and decoders against the CDDL in `spec.md`.
//!
//! The test reads the CDDL from the specification at run time. A change of the CDDL that the
//! code does not follow makes it fail.

use cddl_cat::cbor::validate_cbor_bytes;
use courier_core::cbor::*;
use courier_core::fw::*;
use courier_core::sync::*;
use courier_core::Eid;
use minicbor::data::Type;
use minicbor::Decoder;
use std::collections::BTreeSet;

fn spec_cddl() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec.md");
    let spec = std::fs::read_to_string(path).expect("spec.md");
    let mut out = String::new();
    let mut inside = false;
    for line in spec.lines() {
        match line.trim() {
            "```cddl" => inside = true,
            "```" => inside = false,
            _ if inside => {
                out.push_str(line);
                out.push('\n');
            }
            _ => {}
        }
    }
    out
}

/// Every rule of the specification that defines a map, and the type that implements it.
const MAP_RULES: &[&str] = &[
    "info",
    "ctl-up",
    "ctl-down",
    "home-record",
    "consent",
    "sync-request",
    "sighting",
    "uplink",
    "sync-response",
    "downlink",
    "wait-request",
    "near",
    "courier-fetch-args",
    "fw-offer",
    "fw-control",
    "fw-status",
];

/// Maps of optional profiles that no crate implements yet (Appendix C).
const NOT_IMPLEMENTED: &[&str] = &["ranging-request"];

fn name(s: &str) -> ServerName {
    ServerName::new(s).unwrap()
}

fn long_name() -> String {
    format!("{}.{}", "a".repeat(50), "b".repeat(49))
}

fn enc<E: std::fmt::Debug>(f: impl FnOnce(&mut [u8]) -> Result<usize, E>) -> Vec<u8> {
    let mut b = vec![0u8; 1152];
    let n = f(&mut b).unwrap();
    b.truncate(n);
    b
}

/// Decodes and encodes again.
type Recode = fn(&[u8]) -> Result<Vec<u8>, CborError>;

macro_rules! recode {
    ($t:ty) => {
        |b| <$t>::decode(b).map(|v| enc(|o| v.encode(o)))
    };
    (alloc $t:ty) => {
        |b| <$t>::decode(b).map(|v| v.encode().unwrap())
    };
}

/// Encodings of all message types with all optional keys present and absent.
fn samples() -> Vec<(&'static str, Vec<u8>, Recode)> {
    let mut out: Vec<(&'static str, Vec<u8>, Recode)> = Vec::new();
    let entry = |n: &str, e: Eid| InfoEntry {
        name: name(n),
        eid: e,
    };
    let mut entries = heapless::Vec::new();
    entries
        .push(entry("iot.example.com", Eid::full([1; 8])))
        .unwrap();
    let small = Info {
        entries: entries.clone(),
        max_msg: 512,
        blob: false,
        claim: false,
    };
    while entries
        .push(entry(&long_name(), Eid::short([2; 6])))
        .is_ok()
    {}
    let large = Info {
        entries,
        max_msg: 1152,
        blob: true,
        claim: true,
    };
    for i in [small, large] {
        out.push(("info", enc(|o| i.encode(o)), recode!(Info)));
    }

    let results = [
        None,
        Some(ClaimResult::Success),
        Some(ClaimResult::WrongCode),
        Some(ClaimResult::NoPermission),
    ];
    for (k, claim_result) in results.into_iter().enumerate() {
        let c = CtlUp {
            n: [0, 23, 24, u32::MAX][k],
            home_version: [0, 255, 65536, u64::MAX][k],
            release: k > 0,
            max_msg: (k > 1).then_some(1152),
            claim_result,
        };
        out.push(("ctl-up", enc(|o| c.encode(o)), recode!(CtlUp)));
    }

    let mut cred_r = heapless::Vec::new();
    cred_r
        .push(heapless::Vec::from_slice(&[0xa5; 99]).unwrap())
        .unwrap();
    let one = HomeRecord {
        version: 1,
        name: name("iot.example.com"),
        cred_r: cred_r.clone(),
    };
    cred_r
        .push(heapless::Vec::from_slice(&[0x5a; CRED_MAX]).unwrap())
        .unwrap();
    let two = HomeRecord {
        version: u64::MAX,
        name: name(&long_name()),
        cred_r,
    };
    for h in [&one, &two] {
        out.push(("home-record", enc(|o| h.encode(o)), recode!(HomeRecord)));
    }
    for c in [
        CtlDown::default(),
        CtlDown {
            rekey: true,
            ..Default::default()
        },
        CtlDown {
            home: Some(one),
            claim_code: Some([3; 16]),
            ..Default::default()
        },
        CtlDown {
            home: Some(two),
            claim_code: Some([3; 16]),
            rekey: true,
        },
    ] {
        out.push(("ctl-down", enc(|o| c.encode(o)), recode!(CtlDown)));
    }

    for c in [
        Consent {
            versions: vec![1],
            name: name("iot.example.com"),
            validity: None,
            blobs: false,
            wait: false,
        },
        Consent {
            versions: vec![1, 2, 300],
            name: name(&long_name()),
            validity: Some(300),
            blobs: true,
            wait: true,
        },
    ] {
        out.push(("consent", c.encode().unwrap(), recode!(alloc Consent)));
    }

    let locations = [
        None,
        Some(Location {
            lat: -900_000,
            lon: 1_800_000,
            accuracy: None,
        }),
        Some(Location {
            lat: 525_200,
            lon: -134_050,
            accuracy: Some(15),
        }),
    ];
    let request = SyncRequest {
        sightings: locations
            .into_iter()
            .map(|location| Sighting {
                eid: Eid::full([7; 8]),
                age: location.map(|_| 86_400),
                rssi: location.map(|_| -70),
                location,
            })
            .collect(),
        uplinks: [4usize, 47, 1152]
            .into_iter()
            .map(|n| Uplink {
                eid: Eid::short([8; 6]),
                age: (n > 4).then_some(5),
                msg: vec![0x55; n],
            })
            .collect(),
        downlink_budget: Some(0),
        carry_time: Some(86_400),
    };
    for r in [SyncRequest::default(), request] {
        out.push((
            "sync-request",
            r.encode().unwrap(),
            recode!(alloc SyncRequest),
        ));
    }

    for (near, held, downlink_budget) in [(1, 0, None), (1000, 1, Some(0)), (2, 16, Some(65_536))] {
        let r = WaitRequest {
            near: (0..near)
                .map(|n| Near {
                    eid: if n % 2 == 0 {
                        Eid::full([7; 8])
                    } else {
                        Eid::short([8; 6])
                    },
                    held: vec![[9; 8]; held],
                })
                .collect(),
            downlink_budget,
        };
        out.push((
            "wait-request",
            r.encode().unwrap(),
            recode!(alloc WaitRequest),
        ));
    }

    let response = SyncResponse {
        results: [UpStatus::Done, UpStatus::Keep, UpStatus::ResponseFollows]
            .into_iter()
            .map(|status| UpResult {
                msg_id: [1; 8],
                status,
            })
            .collect(),
        downlinks: vec![
            Downlink {
                tags: vec![[2; 8]],
                msg: vec![0; 15],
                ttl: 0,
                wake: false,
                response_to: None,
            },
            Downlink {
                tags: vec![[3; 8]; 98],
                msg: vec![0; 1152],
                ttl: 86_400,
                wake: true,
                response_to: Some([1; 8]),
            },
        ],
        sighting_interval: Some(900),
        blob_hints: vec![BlobHint {
            blob_id: [4; 16],
            size: 1_048_576,
        }],
    };
    for r in [SyncResponse::default(), response] {
        out.push((
            "sync-response",
            r.encode().unwrap(),
            recode!(alloc SyncResponse),
        ));
    }

    for o in [
        FwOffer {
            envelope: &[],
            cek: None,
            install: None,
            server_check_h: None,
        },
        FwOffer {
            envelope: &[9; 300],
            cek: Some([1; 16]),
            install: Some(Install::Wait),
            server_check_h: Some(96),
        },
        FwOffer {
            envelope: &[9; 24],
            cek: None,
            install: Some(Install::WhenComplete),
            server_check_h: Some(70_000),
        },
    ] {
        out.push(("fw-offer", enc(|b| o.encode(b)), recode!(FwOffer)));
    }
    for action in [FwAction::Cancel, FwAction::Activate] {
        out.push((
            "fw-control",
            enc(|b| {
                FwControl {
                    action,
                    sequence: u64::MAX,
                }
                .encode(b)
            }),
            recode!(FwControl),
        ));
    }
    for v in 0..=8 {
        let s = FwStatus {
            sequence: v,
            state: FwState::from_u64(v).unwrap(),
            running: (v & 1 != 0).then_some([5; 8]),
            blocks: (v & 2 != 0).then_some(256),
            error: (v & 4 != 0).then_some(-1000),
        };
        out.push(("fw-status", enc(|b| s.encode(b)), recode!(FwStatus)));
    }
    for counter in [None, Some([6; 16])] {
        let a = FetchArgs {
            blob_id: [1; 16],
            size: 1_048_576,
            counter,
        };
        out.push((
            "courier-fetch-args",
            enc(|b| a.encode(b)),
            recode!(FetchArgs),
        ));
    }
    out
}

/// Checks deterministic encoding ([RFC8949] Section 4.2.1): shortest heads, definite lengths,
/// map keys in bytewise order. Returns the end position.
fn deterministic(b: &[u8], at: usize) -> Result<usize, String> {
    let ib = *b.get(at).ok_or("end")?;
    let (major, info) = (ib >> 5, ib & 0x1f);
    let extra = match info {
        0..=23 => 0,
        24..=27 => 1usize << (info - 24),
        _ => return Err(format!("indefinite or reserved head {ib:#x} at {at}")),
    };
    let raw = b.get(at + 1..at + 1 + extra).ok_or("end")?;
    let arg = if extra == 0 {
        info as u64
    } else {
        raw.iter().fold(0, |a, x| (a << 8) | *x as u64)
    };
    let least = [0, 24, 1 << 8, 0, 1 << 16, 0, 0, 0, 1 << 32][extra];
    if major != 7 && arg < least {
        return Err(format!("long head at {at}"));
    }
    let mut p = at + 1 + extra;
    match major {
        2 | 3 => p += arg as usize,
        4 => {
            for _ in 0..arg {
                p = deterministic(b, p)?;
            }
        }
        5 => {
            let mut last: Option<&[u8]> = None;
            for _ in 0..arg {
                let end = deterministic(b, p)?;
                let key = &b[p..end];
                if last.is_some_and(|l| l >= key) {
                    return Err(format!("key order at {p}"));
                }
                last = Some(key);
                p = deterministic(b, end)?;
            }
        }
        _ => {}
    }
    Ok(p)
}

/// True if some map has a key that version 1 does not define for any map and that is no
/// `ext-key`: the CDDL forbids it for a sender, a receiver ignores it (Section 2.4).
fn has_undefined_key(b: &[u8]) -> bool {
    fn walk(d: &mut Decoder<'_>) -> Result<bool, minicbor::decode::Error> {
        Ok(match d.datatype()? {
            Type::Map => {
                let mut found = false;
                for _ in 0..d.map()?.unwrap_or(0) {
                    match d.datatype()? {
                        Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
                            let k = d.u64()?;
                            found |= k < 16;
                        }
                        _ => {
                            d.skip()?;
                            found = true;
                        }
                    }
                    walk(d)?;
                }
                found
            }
            Type::Array => {
                let mut found = false;
                for _ in 0..d.array()?.unwrap_or(0) {
                    found |= walk(d)?;
                }
                found
            }
            _ => {
                d.skip()?;
                false
            }
        })
    }
    walk(&mut Decoder::new(b)).unwrap_or(false)
}

#[test]
fn the_tests_cover_every_map_of_the_specification() {
    let cddl = spec_cddl();
    let in_spec: BTreeSet<&str> = cddl
        .lines()
        .filter(|l| !l.starts_with(' ') && l.contains("= {"))
        .map(|l| l.split('=').next().unwrap().trim())
        .filter(|r| !NOT_IMPLEMENTED.contains(r))
        .collect();
    assert_eq!(in_spec, MAP_RULES.iter().copied().collect());
    // The other rules occur inside the sync and the wait messages.
    let direct: BTreeSet<&str> = samples().iter().map(|s| s.0).collect();
    let nested = BTreeSet::from(["sighting", "uplink", "downlink", "near"]);
    assert_eq!(&direct | &nested, in_spec);
}

#[test]
fn encoders_follow_the_cddl_and_are_deterministic() {
    let cddl = spec_cddl();
    for (rule, bytes, recode) in samples() {
        validate_cbor_bytes(rule, &cddl, &bytes)
            .unwrap_or_else(|e| panic!("{rule}: {e} {}", hex::encode(&bytes)));
        assert_eq!(deterministic(&bytes, 0), Ok(bytes.len()), "{rule}");
        assert_eq!(recode(&bytes).as_ref(), Ok(&bytes), "{rule}");
        // The validator and the decoders reject a message without its last byte and with an
        // additional one.
        assert!(recode(&bytes[..bytes.len() - 1]).is_err());
        let long = [&bytes[..], &[0]].concat();
        assert!(recode(&long).is_err());
    }
}

/// Changes every byte of the shorter samples. A decoder never accepts what the CDDL forbids,
/// except unknown map keys, and what it accepts can be encoded again under the CDDL.
#[test]
fn decoders_accept_nothing_that_the_cddl_forbids() {
    let cddl = spec_cddl();
    let (mut accepted, mut rejected, mut ignored_keys) = (0, 0, 0);
    for (rule, bytes, recode) in samples().into_iter().filter(|s| s.1.len() <= 160) {
        for i in 0..bytes.len() {
            // Bits and boundary values that reach every type and size class.
            let old = bytes[i];
            let changes = [
                old ^ 1,
                old ^ 0x20,
                old ^ 0x40,
                old ^ 0x80,
                old.wrapping_add(1),
                old.wrapping_sub(1),
                0xf4,
                0xf6,
                0x00,
            ];
            for new in changes {
                let mut b = bytes.clone();
                b[i] = new;
                match recode(&b) {
                    Ok(again) => {
                        accepted += 1;
                        assert_eq!(deterministic(&again, 0), Ok(again.len()));
                        if !has_known_shape(rule, &cddl, &b) {
                            ignored_keys += 1;
                            assert!(
                                has_undefined_key(&b),
                                "{rule} byte {i}: {}",
                                hex::encode(&b)
                            );
                        }
                    }
                    Err(_) => rejected += 1,
                }
            }
        }
    }
    assert!(
        accepted > 500 && rejected > 2000 && ignored_keys > 0,
        "{accepted} {rejected} {ignored_keys}"
    );
}

fn has_known_shape(rule: &str, cddl: &str, b: &[u8]) -> bool {
    validate_cbor_bytes(rule, cddl, b).is_ok()
}

/// Extension keys (Section 2.4) and keys below 16 that version 1 does not define are ignored in
/// every message.
#[test]
fn decoders_ignore_unknown_keys() {
    let cddl = spec_cddl();
    for (rule, bytes, recode) in samples() {
        assert_eq!(bytes[0] >> 5, 5);
        assert!(bytes[0] & 0x1f < 23);
        // Key 16 => {1: [null, "x"]}, and key 15 => 0.
        for (tail, in_cddl) in [
            (&[0x10, 0xa1, 0x01, 0x82, 0xf6, 0x61, b'x'][..], true),
            (&[0x0f, 0x00], false),
        ] {
            let mut b = bytes.clone();
            b[0] += 1;
            b.extend_from_slice(tail);
            assert_eq!(recode(&b).as_ref(), Ok(&bytes), "{rule}");
            // The firmware messages have no `ext-key` in the CDDL.
            let extensible = !rule.starts_with("fw-") && rule != "courier-fetch-args";
            assert_eq!(
                validate_cbor_bytes(rule, &cddl, &b).is_ok(),
                in_cddl && extensible,
                "{rule}"
            );
        }
        // A key that occurs twice is malformed.
        if bytes.len() > 1 {
            let mut d = Decoder::new(&bytes);
            d.map().unwrap();
            let from = d.position();
            d.skip().unwrap();
            d.skip().unwrap();
            let mut b = bytes.clone();
            b[0] += 1;
            b.extend_from_slice(&bytes[from..d.position()]);
            assert!(recode(&b).is_err(), "{rule}");
        }
    }
}

/// Random bytes, and random bytes behind a valid beginning, do not panic.
#[test]
fn random_input_does_not_panic() {
    let mut seed = 0xfeed_beef_dead_cafeu64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 24) as u8
    };
    for (_, bytes, recode) in samples() {
        for round in 0..2000usize {
            let keep = round % bytes.len().min(64);
            let mut b = bytes[..keep].to_vec();
            for _ in 0..(rnd() as usize % 48) {
                b.push(rnd());
            }
            if let Ok(again) = recode(&b) {
                assert!(recode(&again).is_ok());
            }
        }
    }
}

#[test]
fn firmware_messages_reject_other_values() {
    assert_eq!(
        FwOffer {
            envelope: &[],
            cek: None,
            install: None,
            server_check_h: Some(95)
        }
        .encode(&mut [0; 32]),
        Err(CborError::Range)
    );
    assert_eq!(
        FwOffer::decode(&[0xa2, 0x01, 0x40, 0x04, 0x18, 95]),
        Err(CborError::Range)
    );
    assert_eq!(
        FwOffer::decode(&[0xa2, 0x01, 0x40, 0x03, 0x02]),
        Err(CborError::Range)
    );
    assert_eq!(
        FwOffer::decode(&[0xa1, 0x03, 0x00]),
        Err(CborError::Missing)
    );
    assert_eq!(
        FwControl::decode(&[0xa2, 0x01, 0x02, 0x02, 0x00]),
        Err(CborError::Range)
    );
    assert_eq!(
        FwStatus::decode(&[0xa2, 0x01, 0x00, 0x02, 0x09]),
        Err(CborError::Range)
    );
    let mut a = enc(|b| {
        FetchArgs {
            blob_id: [1; 16],
            size: 1,
            counter: Some([0; 16]),
        }
        .encode(b)
    });
    let alg = a
        .windows(4)
        .position(|w| w == [0x03, 0x39, 0xff, 0xfd])
        .unwrap();
    a[alg + 3] = 0xfc; // A192CTR
    assert_eq!(FetchArgs::decode(&a), Err(CborError::Range));
    // Algorithm without counter block.
    let mut short = enc(|b| {
        FetchArgs {
            blob_id: [1; 16],
            size: 1,
            counter: None,
        }
        .encode(b)
    });
    short[0] = 0xa3;
    short.extend_from_slice(&[0x03, 0x39, 0xff, 0xfd]);
    assert_eq!(FetchArgs::decode(&short), Err(CborError::Missing));
}

/// Appendix A: "An offer with a content key is about 332 bytes and fits one message."
#[test]
fn firmware_offer_debug_hides_the_key() {
    let o = FwOffer {
        envelope: &[1, 2],
        cek: Some([0xab; 16]),
        install: None,
        server_check_h: None,
    };
    let s = format!("{o:?}");
    assert!(
        !s.contains("171") && !s.to_lowercase().contains("ab,"),
        "{s}"
    );
}
