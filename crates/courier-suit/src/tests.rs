//! Tests of the profile. The model [`V`] is a second CBOR encoder that is independent of
//! `author.rs`: the tests compare both and use the model to build manifests outside the profile.

use super::*;
use crate::author::{author_key, sign, AuthorError, ContentKey, Payload, Release, Unsigned};
use crate::manifest::{manifest_digest, sig_structure, signer, PROTECTED};
use courier_core::fw::{FwOffer, Install};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use std::vec;
use std::vec::Vec;

const VENDOR: [u8; 16] = [0xa1; 16];
const CLASS: [u8; 16] = [0xc2; 16];

/// Test keys. They come from a fixed seed and are public.
fn key(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

fn public(n: u8) -> AuthorKey {
    author_key(key(n).verifying_key())
}

fn trust(keys: &[AuthorKey]) -> Trust<'_> {
    Trust {
        author_keys: keys,
        vendor_id: VENDOR,
        class_id: CLASS,
    }
}

fn payload(encrypted: bool) -> Payload {
    let k = ContentKey {
        cek: [0x11; 16],
        counter: [0x22; 16],
    };
    Payload::new(&[0x5a; 9000], encrypted.then_some(&k)).unwrap()
}

fn release(encrypted: bool, invoke: bool) -> Release {
    let mut r = payload(encrypted).release(7, VENDOR, CLASS);
    r.invoke = invoke;
    r
}

/// Signs any bytes as a manifest.
fn seal(manifest: &[u8]) -> Vec<u8> {
    seal_with(manifest, &PROTECTED, None)
}

fn seal_with(manifest: &[u8], protected: &[u8], kid: Option<&[u8]>) -> Vec<u8> {
    let u = Unsigned::of(manifest.to_vec());
    let s: Signature = key(1).sign(&u.to_be_signed());
    u.envelope(protected, kid, &s.to_bytes()).unwrap()
}

fn check(envelope: &[u8]) -> Result<Manifest, Error> {
    verify(envelope, &trust(&[public(1)]))
}

// --- Model ----------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum V {
    U(u64),
    /// -1 - n
    N(u64),
    B(Vec<u8>),
    /// Byte string with one encoded item.
    W(Vec<V>),
    A(Vec<V>),
    /// Keys and values in turn.
    M(Vec<V>),
    Raw(Vec<u8>),
}
use V::*;

fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => [&[m | 25][..], &(n as u16).to_be_bytes()].concat(),
        0x1_0000..=0xffff_ffff => [&[m | 26][..], &(n as u32).to_be_bytes()].concat(),
        _ => [&[m | 27][..], &n.to_be_bytes()].concat(),
    }
}

impl V {
    fn bytes(&self) -> Vec<u8> {
        let all = |v: &[V]| v.iter().flat_map(V::bytes).collect::<Vec<u8>>();
        let (mut h, body) = match self {
            U(n) => (head(0, *n), vec![]),
            N(n) => (head(1, *n), vec![]),
            B(b) => (head(2, b.len() as u64), b.clone()),
            W(v) => {
                let b = all(v);
                (head(2, b.len() as u64), b)
            }
            A(v) => (head(4, v.len() as u64), all(v)),
            M(v) => (head(5, v.len() as u64 / 2), all(v)),
            Raw(b) => (vec![], b.clone()),
        };
        h.extend(body);
        h
    }

    fn children(&mut self) -> Option<&mut Vec<V>> {
        match self {
            W(v) | A(v) | M(v) => Some(v),
            _ => None,
        }
    }

    /// The item at a path of child positions.
    fn at(&mut self, path: &[usize]) -> &mut V {
        path.iter()
            .fold(self, |v, i| &mut v.children().unwrap()[*i])
    }
}

fn model(r: &Release) -> V {
    let digest = |d: &[u8; 32]| W(vec![A(vec![N(15), B(d.to_vec())])]);
    let mut args = vec![
        U(1),
        B(r.fetch.blob_id.to_vec()),
        U(2),
        U(r.fetch.size.into()),
    ];
    if let Some(c) = r.fetch.counter {
        args.extend([U(3), N(65533), U(4), B(c.to_vec())]);
    }
    let shared = A(vec![
        U(20),
        M(vec![
            U(1),
            B(r.vendor_id.to_vec()),
            U(2),
            B(r.class_id.to_vec()),
            U(3),
            digest(&r.image_digest),
            U(14),
            U(r.image_size.into()),
        ]),
        U(1),
        U(15),
        U(2),
        U(15),
    ]);
    let common = M(vec![
        U(2),
        A(vec![A(vec![B(vec![0])])]),
        U(4),
        W(vec![shared]),
    ]);
    let mut m = vec![
        U(1),
        U(1),
        U(2),
        U(r.sequence),
        U(3),
        W(vec![common]),
        U(7),
        W(vec![A(vec![U(3), U(15)])]),
    ];
    if r.invoke {
        m.extend([U(9), W(vec![A(vec![U(23), U(2)])])]);
    }
    let install = A(vec![
        U(20),
        M(vec![U(25), W(vec![M(args)])]),
        U(21),
        U(2),
        U(3),
        U(15),
    ]);
    m.extend([U(20), W(vec![install])]);
    M(m)
}

// Paths in the model without `invoke`.
const COMMON: [usize; 2] = [5, 0];
const SHARED: [usize; 4] = [5, 0, 3, 0];
const PARAMS: [usize; 5] = [5, 0, 3, 0, 1];
const VALIDATE: [usize; 2] = [7, 0];
const INSTALL: [usize; 2] = [9, 0];
const ARGS: [usize; 5] = [9, 0, 1, 1, 0];

// --- Valid input ----------------------------------------------------------------------------

#[test]
fn valid_envelopes() {
    for encrypted in [false, true] {
        for invoke in [false, true] {
            for kid in [None, Some(&[9u8; 1][..]), Some(&[9; KID_MAX])] {
                let r = release(encrypted, invoke);
                let e = sign(&r, &key(1), kid).unwrap();
                let u = Unsigned::new(&r).unwrap();
                let m = check(&e).unwrap();
                assert_eq!(
                    m,
                    Manifest {
                        sequence: 7,
                        digest: u.digest(),
                        image_digest: r.image_digest,
                        image_size: 9000,
                        fetch: r.fetch,
                        author_key: 0,
                    }
                );
                assert_eq!(m.fetch.counter.is_some(), encrypted);
                assert_eq!(unverified_sequence(&e), Some(7));
                // The envelope without the tag is the same manifest.
                assert_eq!(e[..2], [0xd8, 107]);
                assert_eq!(check(&e[2..]), Ok(m));
            }
        }
    }
}

#[test]
fn both_encoders_agree() {
    for encrypted in [false, true] {
        for invoke in [false, true] {
            for sequence in [
                1,
                23,
                24,
                255,
                256,
                65535,
                65536,
                u64::from(u32::MAX),
                u64::MAX,
            ] {
                let mut r = release(encrypted, invoke);
                r.sequence = sequence;
                assert_eq!(model(&r).bytes(), r.encode().unwrap());
                assert_eq!(
                    check(&seal(&r.encode().unwrap())).unwrap().sequence,
                    sequence
                );
            }
        }
    }
}

/// The largest envelope has [`ENVELOPE_MAX`] bytes, and the offer leaves space for OSCORE. A test
/// in `courier-device` measures the complete message.
#[test]
fn largest_envelope() {
    let mut r = release(true, true);
    r.sequence = u64::MAX;
    r.image_size = courier_core::consts::BLOB_MAX;
    r.fetch.size = r.image_size;
    let e = sign(&r, &key(1), Some(&[7; KID_MAX])).unwrap();
    assert_eq!(e.len(), ENVELOPE_MAX);
    assert!(check(&e).is_ok());
    let mut b = [0u8; 512];
    let offer = FwOffer {
        envelope: &e,
        cek: Some([1; 16]),
        install: Some(Install::Wait),
        server_check_h: Some(96),
    };
    assert_eq!(offer.encode(&mut b).unwrap(), ENVELOPE_MAX + 28);

    // A typical release: encrypted, no `kid`, sequence number below 65536.
    let mut r = release(true, false);
    r.sequence = 1000;
    r.image_size = 400_000;
    r.fetch.size = r.image_size;
    assert_eq!(sign(&r, &key(1), None).unwrap().len(), 297);
}

/// The input of the digest and the `Sig_structure` against the examples of the draft. The
/// examples are outside the profile: they use ES256 (-7) and no fetch arguments.
#[test]
fn draft_examples() {
    let text = include_str!("../tests/vectors/draft-38.txt");
    let value = |name: &str| {
        let line = text.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        hex::decode(line.trim()).unwrap()
    };
    let author = AuthorKey(value("public-key").try_into().unwrap());
    const ES256: [u8; 3] = [0xa1, 0x01, 0x26];
    for (name, manifest_len) in [("example-0", 113), ("example-1", 148)] {
        let e = value(name);
        // d8 6b a2 02 58 73 82 58 24 <36> 58 4a <74> 03 58 xx <manifest>
        let digest_bytes: &[u8; 36] = e[9..45].try_into().unwrap();
        let sign1 = &e[47..121];
        let manifest = &e[124..];
        assert_eq!((e[121], e[123] as usize), (3, manifest_len));
        assert_eq!(manifest.len(), manifest_len);
        assert_eq!(manifest_digest(manifest), digest_bytes[4..]);
        assert_ne!(courier_core::ids::sha256(manifest), digest_bytes[4..]);

        let signature = &sign1[10..];
        let message = sig_structure(&ES256, digest_bytes);
        assert_eq!(signer(&message, signature, &[author]), Some(0));
        let other = sig_structure(&PROTECTED, digest_bytes);
        assert_eq!(signer(&other, signature, &[author]), None);

        let t = Trust {
            author_keys: &[author],
            ..trust(&[])
        };
        assert_eq!(verify(&e, &t), Err(Error::Unsupported));
    }

    // The members that the profile shares with example 0 have the same bytes.
    let e = value("example-0");
    let mut r = release(false, true);
    r.sequence = 0;
    // 01 50 <vendor> 02 50 <class> 03 58 24 82 2f 58 20 <digest>
    let at = e.windows(3).position(|w| w == [0xa4, 0x01, 0x50]).unwrap() + 3;
    r.vendor_id = e[at..at + 16].try_into().unwrap();
    r.class_id = e[at + 18..at + 34].try_into().unwrap();
    r.image_digest = e[at + 41..at + 73].try_into().unwrap();
    r.image_size = 34768;
    r.fetch.size = 34768;
    let ours = r.encode().unwrap();
    // Same bytes after the head of the map (one member more) up to `suit-install`.
    let shared = e.len() - 125;
    assert_eq!(ours[1..=shared], e[125..]);
}

// --- Authentication -------------------------------------------------------------------------

#[test]
fn author_keys() {
    let e = sign(&release(true, false), &key(1), None).unwrap();
    let with = |keys: &[AuthorKey]| verify(&e, &trust(keys)).map(|m| m.author_key);
    assert_eq!(with(&[public(1)]), Ok(0));
    assert_eq!(with(&[public(2), public(1)]), Ok(1));
    assert_eq!(with(&[]), Err(Error::Signature));
    assert_eq!(with(&[public(2), public(3)]), Err(Error::Signature));
    // An empty slot, a point outside the curve and another encoding verify nothing and do not
    // block the next slot.
    let mut off = public(1);
    off.0[64] ^= 1;
    let mut form = public(1);
    form.0[0] = 0x06;
    for bad in [AuthorKey([0; 65]), AuthorKey([0xff; 65]), off, form] {
        assert_eq!(with(&[bad]), Err(Error::Signature));
        assert_eq!(with(&[bad, public(1)]), Ok(1));
    }
}

#[test]
fn signatures_outside_the_range() {
    let u = Unsigned::new(&release(false, false)).unwrap();
    let order =
        hex::decode("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551").unwrap();
    for s in [
        vec![0; 64],
        vec![0xff; 64],
        [&[0; 32][..], &[1; 32]].concat(),
        [&[1; 32][..], &[0; 32]].concat(),
        [&order[..], &[1; 32]].concat(),
        [&[1; 32][..], &order].concat(),
    ] {
        let e = u.envelope(&PROTECTED, None, &s).unwrap();
        assert_eq!(check(&e), Err(Error::Signature));
    }
    for n in [0, 63, 65] {
        let e = u.envelope(&PROTECTED, None, &vec![1; n]).unwrap();
        assert_eq!(check(&e), Err(Error::Format));
    }
}

/// Nothing of the content decides before the signature is verified.
#[test]
fn authentication_comes_first() {
    let mut r = release(false, false);
    r.vendor_id = [0; 16];
    let keys = [public(2)];
    let e = seal(&r.encode().unwrap());
    assert_eq!(check(&e), Err(Error::WrongProduct));
    assert_eq!(verify(&e, &trust(&keys)), Err(Error::Signature));
    let e = seal(b"no manifest");
    assert_eq!(check(&e), Err(Error::Format));
    assert_eq!(verify(&e, &trust(&keys)), Err(Error::Signature));
    // A changed manifest under an old signature.
    let good = sign(&release(false, false), &key(1), None).unwrap();
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(check(&bad), Err(Error::Digest));
}

#[test]
fn other_product() {
    for (vendor, class) in [(true, false), (false, true), (true, true)] {
        let mut r = release(true, true);
        r.vendor_id[15] ^= u8::from(vendor);
        r.class_id[0] ^= u8::from(class);
        let e = sign(&r, &key(1), None).unwrap();
        assert_eq!(check(&e), Err(Error::WrongProduct));
    }
}

// --- Envelope outside the profile -----------------------------------------------------------

#[test]
fn envelope_outside_the_profile() {
    use Error::{Digest, Format, TooLarge, Unsupported};
    let manifest = B(release(false, false).encode().unwrap());
    let u = Unsigned::new(&release(false, false)).unwrap();
    let s: Signature = key(1).sign(&u.to_be_signed());
    let s = s.to_bytes().to_vec();
    let digest = W(vec![A(vec![N(15), B(u.digest().to_vec())])]);
    let null = || Raw(vec![0xf6]);
    let sign1 = |v: Vec<V>| W(vec![Raw(vec![0xd2]), A(v)]);
    let protected = B(PROTECTED.to_vec());
    let one = sign1(vec![protected.clone(), M(vec![]), null(), B(s.clone())]);
    let auth = |v: Vec<V>| W(vec![A(v)]);
    let envelope = |a: V| M(vec![U(2), a, U(3), manifest.clone()]);
    let good = envelope(auth(vec![digest.clone(), one.clone()]));
    assert!(check(&good.bytes()).is_ok());

    let header = |p: V, h: V| {
        envelope(auth(vec![
            digest.clone(),
            sign1(vec![p, h, null(), B(s.clone())]),
        ]))
    };
    let kid = |k: V| header(protected.clone(), M(vec![U(4), k]));
    let good_auth = auth(vec![digest.clone(), one.clone()]);
    let cases: Vec<(&str, V, Error)> = vec![
        (
            "no signature",
            envelope(auth(vec![digest.clone()])),
            Unsupported,
        ),
        (
            "two signatures",
            envelope(auth(vec![digest.clone(), one.clone(), one.clone()])),
            Unsupported,
        ),
        ("no manifest", M(vec![U(2), good_auth.clone()]), Unsupported),
        (
            "other order",
            M(vec![U(3), manifest.clone(), U(2), good_auth.clone()]),
            Unsupported,
        ),
        (
            "duplicate key",
            M(vec![U(2), good_auth.clone(), U(2), good_auth.clone()]),
            Unsupported,
        ),
        (
            "severed install",
            M(vec![
                U(2),
                good_auth.clone(),
                U(3),
                manifest.clone(),
                U(20),
                B(vec![0x80]),
            ]),
            Unsupported,
        ),
        (
            "array",
            A(vec![good_auth.clone(), manifest.clone()]),
            Format,
        ),
        (
            "manifest not wrapped",
            M(vec![
                U(2),
                good_auth.clone(),
                U(3),
                Raw(release(false, false).encode().unwrap()),
            ]),
            Format,
        ),
        (
            "alg ES256",
            header(B(vec![0xa1, 1, 0x26]), M(vec![])),
            Unsupported,
        ),
        (
            "alg EdDSA",
            header(B(vec![0xa1, 1, 0x27]), M(vec![])),
            Unsupported,
        ),
        ("no alg", header(B(vec![]), M(vec![])), Unsupported),
        (
            "alg with a long head",
            header(B(vec![0xa1, 1, 0x38, 8]), M(vec![])),
            Unsupported,
        ),
        (
            "alg in the unprotected header",
            header(protected.clone(), M(vec![U(1), N(8)])),
            Unsupported,
        ),
        (
            "two unprotected parameters",
            header(
                protected.clone(),
                M(vec![U(4), B(vec![1]), U(5), B(vec![1])]),
            ),
            Unsupported,
        ),
        ("empty kid", kid(B(vec![])), Format),
        ("long kid", kid(B(vec![1; KID_MAX + 1])), Format),
        ("kid is no byte string", kid(U(1)), Format),
        (
            "attached payload",
            envelope(auth(vec![
                digest.clone(),
                sign1(vec![
                    protected.clone(),
                    M(vec![]),
                    digest.clone(),
                    B(s.clone()),
                ]),
            ])),
            Format,
        ),
        (
            "COSE_Sign1 without tag",
            envelope(auth(vec![
                digest.clone(),
                W(vec![A(vec![
                    protected.clone(),
                    M(vec![]),
                    null(),
                    B(s.clone()),
                ])]),
            ])),
            Format,
        ),
        (
            "COSE_Mac0",
            envelope(auth(vec![
                digest.clone(),
                W(vec![
                    Raw(vec![0xd1]),
                    A(vec![protected.clone(), M(vec![]), null(), B(s.clone())]),
                ]),
            ])),
            Unsupported,
        ),
        (
            "SHA-384",
            envelope(auth(vec![
                W(vec![A(vec![N(42), B(u.digest().to_vec())])]),
                one.clone(),
            ])),
            Unsupported,
        ),
        (
            "short digest",
            envelope(auth(vec![
                W(vec![A(vec![N(15), B(u.digest()[..31].to_vec())])]),
                one.clone(),
            ])),
            Format,
        ),
        (
            "other digest",
            envelope(auth(vec![
                W(vec![A(vec![N(15), B(vec![0; 32])])]),
                one.clone(),
            ])),
            Digest,
        ),
    ];
    for (name, v, want) in cases {
        assert_eq!(check(&v.bytes()), Err(want), "{name}");
    }

    let good = good.bytes();
    for (name, bytes, want) in [
        ("empty", vec![], Format),
        ("trailing byte", [&good[..], &[0]].concat(), Format),
        ("other tag", [&[0xd8, 108][..], &good].concat(), Unsupported),
        (
            "tag twice",
            [&[0xd8, 107, 0xd8, 107][..], &good].concat(),
            Format,
        ),
        (
            "tag with a long head",
            [&[0xd9, 0, 107][..], &good].concat(),
            Format,
        ),
        (
            "indefinite map",
            [&[0xbf][..], &good[1..], &[0xff]].concat(),
            Format,
        ),
        (
            "long map head",
            [&[0xb8, 2][..], &good[1..]].concat(),
            Format,
        ),
        ("too large", vec![0; ENVELOPE_MAX + 1], TooLarge),
    ] {
        assert_eq!(check(&bytes), Err(want), "{name}");
    }
}

// --- Manifest outside the profile -----------------------------------------------------------

/// Every manifest here has a valid signature of the author.
#[test]
fn manifest_outside_the_profile() {
    use Error::{Fetch, Format, Unsupported};
    let base = model(&release(true, false));
    assert!(check(&seal(&base.bytes())).is_ok());
    let edit = |path: &[usize], f: &dyn Fn(&mut V)| {
        let mut v = base.clone();
        f(v.at(path));
        v.bytes()
    };
    let set = |path: &[usize], new: V| edit(path, &|v| *v = new.clone());
    let push =
        |path: &[usize], new: &[V]| edit(path, &|v| v.children().unwrap().extend_from_slice(new));
    let swap = |path: &[usize], a: usize, b: usize| {
        edit(path, &|v| {
            let c = v.children().unwrap();
            c.swap(a, b);
            c.swap(a + 1, b + 1);
        })
    };
    let cut = |path: &[usize], n: usize| {
        edit(path, &|v| {
            let c = v.children().unwrap();
            c.truncate(c.len() - n);
        })
    };
    let sub = |base: &[usize], i: usize| [base, &[i]].concat();
    let id = |b: u8| B(vec![b]);
    let seq = |v: Vec<V>| W(vec![A(v)]);

    let cases: Vec<(&str, Vec<u8>, Error)> = vec![
        // Members of the manifest.
        ("version 2", set(&[1], U(2)), Unsupported),
        ("negative sequence", set(&[3], N(0)), Format),
        (
            "reference URI",
            {
                edit(&[], &|v| {
                    let c = v.children().unwrap();
                    c.splice(6..6, [U(4), Raw(b"\x61u".to_vec())]);
                })
            },
            Unsupported,
        ),
        ("text", push(&[], &[U(23), B(vec![0xa0])]), Unsupported),
        (
            "payload fetch",
            {
                edit(&[], &|v| {
                    let c = v.children().unwrap();
                    c.splice(8..8, [U(16), B(vec![0x80])]);
                })
            },
            Unsupported,
        ),
        (
            "load",
            {
                edit(&[], &|v| {
                    let c = v.children().unwrap();
                    c.splice(8..8, [U(8), B(vec![0x80])]);
                })
            },
            Unsupported,
        ),
        ("no install", cut(&[], 2), Unsupported),
        (
            "no validate",
            edit(&[], &|v| {
                v.children().unwrap().drain(6..8);
            }),
            Unsupported,
        ),
        (
            "severed install",
            set(&[9], A(vec![N(15), B(vec![0; 32])])),
            Format,
        ),
        ("member order", swap(&[], 6, 8), Unsupported),
        (
            "sequence twice",
            edit(&[], &|v| {
                let c = v.children().unwrap();
                c.splice(4..4, [U(2), U(99)]);
            }),
            Unsupported,
        ),
        ("custom member", set(&[8], N(0)), Format),
        // Common.
        (
            "two components",
            push(&[5, 0, 1], &[A(vec![id(1)])]),
            Unsupported,
        ),
        ("no component", set(&[5, 0, 1], A(vec![])), Unsupported),
        ("other component", set(&[5, 0, 1, 0, 0], id(1)), Unsupported),
        (
            "long component identifier",
            push(&[5, 0, 1, 0], &[id(0)]),
            Unsupported,
        ),
        (
            "dependencies",
            push(&COMMON, &[U(5), B(vec![0xa0])]),
            Unsupported,
        ),
        ("no shared sequence", cut(&COMMON, 2), Unsupported),
        // Shared sequence.
        (
            "no vendor condition",
            edit(&SHARED, &|v| {
                v.children().unwrap().drain(2..4);
            }),
            Unsupported,
        ),
        ("no class condition", cut(&SHARED, 2), Unsupported),
        (
            "class condition twice",
            set(&sub(&SHARED, 2), U(2)),
            Unsupported,
        ),
        (
            "device identifier condition",
            set(&sub(&SHARED, 4), U(24)),
            Unsupported,
        ),
        ("abort", push(&SHARED, &[U(14), U(15)]), Unsupported),
        ("try each", set(&sub(&SHARED, 0), U(15)), Unsupported),
        (
            "run sequence",
            push(&SHARED, &[U(32), B(vec![0x80])]),
            Unsupported,
        ),
        ("custom command", set(&sub(&SHARED, 4), N(0)), Format),
        ("other policy", set(&sub(&SHARED, 3), U(14)), Unsupported),
        // Parameters.
        (
            "no vendor",
            edit(&PARAMS, &|v| {
                v.children().unwrap().drain(0..2);
            }),
            Unsupported,
        ),
        ("no image size", cut(&PARAMS, 2), Unsupported),
        (
            "soft failure",
            push(&PARAMS, &[U(13), Raw(vec![0xf5])]),
            Unsupported,
        ),
        ("parameter order", swap(&PARAMS, 0, 2), Unsupported),
        ("vendor twice", set(&sub(&PARAMS, 2), U(1)), Unsupported),
        (
            "short vendor",
            set(&sub(&PARAMS, 1), B(VENDOR[..15].to_vec())),
            Format,
        ),
        (
            "long class",
            set(&sub(&PARAMS, 3), B(vec![0xc2; 17])),
            Format,
        ),
        (
            "vendor as PEN",
            set(&sub(&PARAMS, 1), Raw(vec![0xd8, 112, 0x41, 1])),
            Format,
        ),
        (
            "SHA-512 image digest",
            set(&sub(&PARAMS, 5), seq(vec![N(43), B(vec![1; 64])])),
            Unsupported,
        ),
        (
            "short image digest",
            set(&sub(&PARAMS, 5), seq(vec![N(15), B(vec![1; 31])])),
            Format,
        ),
        (
            "digest with extension",
            set(&sub(&PARAMS, 5), seq(vec![N(15), B(vec![1; 32]), U(0)])),
            Unsupported,
        ),
        // Validate and install.
        (
            "no image match in validate",
            set(&VALIDATE, A(vec![U(1), U(15)])),
            Unsupported,
        ),
        ("empty validate", set(&VALIDATE, A(vec![])), Unsupported),
        ("copy", set(&sub(&INSTALL, 2), U(22)), Unsupported),
        ("write", set(&sub(&INSTALL, 2), U(18)), Unsupported),
        ("no image match in install", cut(&INSTALL, 2), Unsupported),
        (
            "image match before fetch",
            swap(&INSTALL, 2, 4),
            Unsupported,
        ),
        ("fetch twice", push(&INSTALL, &[U(21), U(2)]), Unsupported),
        (
            "uri",
            set(&sub(&INSTALL, 1), M(vec![U(21), Raw(b"\x61u".to_vec())])),
            Unsupported,
        ),
        (
            "second image digest",
            push(&sub(&INSTALL, 1), &[U(3), B(vec![0; 4])]),
            Unsupported,
        ),
        // Fetch arguments.
        ("no blob size", cut(&ARGS, 6), Fetch),
        ("algorithm without counter", cut(&ARGS, 2), Fetch),
        (
            "counter without algorithm",
            edit(&ARGS, &|v| {
                v.children().unwrap().drain(4..6);
            }),
            Fetch,
        ),
        ("A128GCM", set(&sub(&ARGS, 5), U(1)), Fetch),
        ("short counter", set(&sub(&ARGS, 7), B(vec![0; 15])), Fetch),
        ("short blob-id", set(&sub(&ARGS, 1), B(vec![0; 15])), Fetch),
        ("unknown argument", push(&ARGS, &[U(5), U(0)]), Fetch),
        ("blob size 0", set(&sub(&ARGS, 3), U(0)), Fetch),
        (
            "blob size above u32",
            set(&sub(&ARGS, 3), U(1 << 32)),
            Fetch,
        ),
        (
            "blob size is not the image size",
            set(&sub(&ARGS, 3), U(9001)),
            Fetch,
        ),
        (
            "image size is not the blob size",
            set(&sub(&PARAMS, 7), U(8999)),
            Fetch,
        ),
        (
            "image size above u32",
            set(&sub(&PARAMS, 7), U((1 << 32) + 9000)),
            Fetch,
        ),
        ("arguments are no map", set(&ARGS, U(0)), Fetch),
        (
            "arguments with a long head",
            set(&sub(&ARGS, 3), Raw(vec![0x1a, 0, 0, 0x23, 0x28])),
            Fetch,
        ),
        (
            "trailing byte in the arguments",
            push(&[9, 0, 1, 1], &[U(0)]),
            Fetch,
        ),
        // Encoding.
        ("trailing byte", [base.bytes(), vec![0]].concat(), Format),
        ("trailing byte in common", push(&[5], &[U(0)]), Format),
        ("trailing byte in install", push(&[9], &[U(0)]), Format),
        (
            "sequence with a long head",
            set(&[3], Raw(vec![0x18, 7])),
            Format,
        ),
        (
            "sequence with a 9 byte head",
            set(&[3], Raw(vec![0x1b, 0, 0, 0, 0, 0, 0, 0, 7])),
            Format,
        ),
        (
            "sequence as float",
            set(&[3], Raw(vec![0xf9, 0x47, 0])),
            Format,
        ),
        (
            "sequence as bignum",
            set(&[3], Raw(vec![0xc2, 0x41, 7])),
            Format,
        ),
        (
            "component as indefinite array",
            set(&[5, 0, 1], Raw(vec![0x9f, 0x81, 0x41, 0, 0xff])),
            Format,
        ),
        (
            "component as indefinite bytes",
            set(&[5, 0, 1, 0, 0], Raw(vec![0x5f, 0x41, 0, 0xff])),
            Format,
        ),
        (
            "component with a long head",
            set(&[5, 0, 1, 0, 0], Raw(vec![0x58, 1, 0])),
            Format,
        ),
        (
            "huge array",
            set(
                &[5, 0, 1],
                Raw(vec![0x9b, 255, 255, 255, 255, 255, 255, 255, 255]),
            ),
            Unsupported,
        ),
        (
            "huge byte string",
            set(
                &[5],
                Raw(vec![0x5b, 255, 255, 255, 255, 255, 255, 255, 255]),
            ),
            Format,
        ),
        ("empty manifest", vec![], Format),
    ];
    for (name, bytes, want) in &cases {
        // The oversize check would hide the error.
        let e = seal(bytes);
        assert!(e.len() <= ENVELOPE_MAX, "{name}: {}", e.len());
        assert_eq!(check(&e), Err(*want), "{name}");
    }

    // Both sizes above the limit of a blob.
    let mut r = release(false, false);
    r.image_size = courier_core::consts::BLOB_MAX + 1;
    r.fetch.size = r.image_size;
    assert_eq!(check(&seal(&r.encode().unwrap())), Err(Fetch));
    (r.image_size, r.fetch.size) = (0, 0);
    assert_eq!(check(&seal(&r.encode().unwrap())), Err(Fetch));
}

#[test]
fn sequence_of_a_rejected_offer() {
    let r = release(true, false);
    let foreign = sign(&r, &key(2), None).unwrap();
    assert_eq!(check(&foreign), Err(Error::Signature));
    assert_eq!(unverified_sequence(&foreign), Some(7));
    for b in [&[][..], &[0xa0], &[0; ENVELOPE_MAX + 1], &seal(b"x")] {
        assert_eq!(unverified_sequence(b), None);
    }
}

// --- Changed, truncated and random input ----------------------------------------------------

/// Every accepted manifest is the one encoding of its content.
fn canonical(manifest: &[u8]) -> bool {
    let Ok(c) = Content::read(manifest) else {
        return false;
    };
    let mut r = Release {
        sequence: c.sequence,
        vendor_id: c.vendor_id,
        class_id: c.class_id,
        image_digest: c.image_digest,
        image_size: c.image_size,
        fetch: c.fetch,
        invoke: false,
    };
    let plain = r.encode().unwrap();
    r.invoke = true;
    assert!(
        manifest == plain || manifest == r.encode().unwrap(),
        "second encoding: {}",
        hex::encode(manifest)
    );
    true
}

/// Changes at each position of the envelope: all 255 other values outside the signature, and
/// each single bit inside the signature, where every change costs an ECDSA verification.
#[test]
fn every_byte_change_of_an_envelope() {
    let u = Unsigned::new(&release(true, true)).unwrap();
    let s = <SigningKey as Signer<Signature>>::sign(&key(1), &u.to_be_signed()).to_bytes();
    let good = u.finish(&s.into(), None).unwrap();
    let at = good.windows(64).position(|w| w == &s[..]).unwrap();
    let keys = [public(1)];
    let t = trust(&keys);
    assert!(verify(&good, &t).is_ok());
    let mut e = good.clone();
    for i in 0..e.len() {
        let in_signature = (at..at + 64).contains(&i);
        for x in (1..=255u8).filter(|x| !in_signature || x.is_power_of_two()) {
            e[i] = good[i] ^ x;
            assert!(verify(&e, &t).is_err(), "byte {i} xor {x}");
            let _ = unverified_sequence(&e);
        }
        e[i] = good[i];
    }
}

/// Only the `kid` can change, and it has no effect.
#[test]
fn kid_is_only_a_hint() {
    let kid = [0x77; 8];
    let good = sign(&release(true, true), &key(1), Some(&kid)).unwrap();
    let m = check(&good).unwrap();
    let at = good.windows(8).position(|w| w == kid).unwrap();
    for i in 0..good.len() {
        let mut e = good.clone();
        e[i] ^= 0x01;
        if (at..at + 8).contains(&i) {
            assert_eq!(check(&e), Ok(m));
        } else {
            assert!(check(&e).is_err(), "byte {i}");
        }
    }
}

/// All 255 other values at each position of the manifest, as if the author had signed it.
#[test]
fn every_byte_change_of_a_signed_manifest() {
    for (encrypted, invoke) in [(false, false), (true, true)] {
        let good = release(encrypted, invoke).encode().unwrap();
        assert!(canonical(&good));
        let mut m = good.clone();
        let mut accepted = 0;
        for i in 0..m.len() {
            for x in 1..=255 {
                m[i] = good[i] ^ x;
                accepted += usize::from(canonical(&m));
            }
            m[i] = good[i];
        }
        // The free values: the sequence number (1 byte, values below 24), the vendor, the class,
        // the image digest, the blob-id, and the counter block.
        let free = 16 + 16 + 32 + 16 + if encrypted { 16 } else { 0 };
        assert_eq!(accepted, free * 255 + 23);
    }
}

#[test]
fn every_length() {
    let good = sign(&release(true, true), &key(1), None).unwrap();
    for n in 0..good.len() {
        assert!(check(&good[..n]).is_err());
        let _ = unverified_sequence(&good[..n]);
    }
    for extra in 1..=ENVELOPE_MAX + 200 - good.len() {
        let long = [&good[..], &vec![0; extra]].concat();
        let want = if long.len() > ENVELOPE_MAX {
            Error::TooLarge
        } else {
            Error::Format
        };
        assert_eq!(check(&long), Err(want));
    }
    let manifest = release(true, true).encode().unwrap();
    for n in 0..manifest.len() {
        assert_eq!(check(&seal(&manifest[..n])), Err(Error::Format), "{n}");
    }
}

/// Random bytes and random edits. The number of runs is fixed, so the run time is bounded.
/// `COURIER_FUZZ_RUNS` multiplies it, and `COURIER_FUZZ_SEED` selects other input.
#[test]
fn random_input() {
    let env = |name: &str, default: u64| {
        std::env::var(name).map_or(default, |v| v.parse().expect("a number"))
    };
    let runs = env("COURIER_FUZZ_RUNS", 1);
    let mut rng = ChaCha20Rng::seed_from_u64(env("COURIER_FUZZ_SEED", 1));
    let keys = [public(1)];
    let t = trust(&keys);
    let below = |rng: &mut ChaCha20Rng, n: usize| rng.next_u32() as usize % n;

    // Random bytes.
    for _ in 0..runs * 200_000 {
        let mut b = [0u8; ENVELOPE_MAX + 8];
        let n = below(&mut rng, b.len() + 1);
        rng.fill_bytes(&mut b[..n]);
        assert!(verify(&b[..n], &t).is_err());
        assert!(!canonical(&b[..n]));
    }

    // Several byte edits on a valid manifest: change, insert, delete, repeat a part.
    let base = release(true, true).encode().unwrap();
    let envelope = seal(&base);
    let edit = |rng: &mut ChaCha20Rng, b: &mut Vec<u8>| {
        for _ in 0..=below(rng, 4) {
            if b.is_empty() {
                return;
            }
            let i = below(rng, b.len());
            match below(rng, 4) {
                0 => b[i] = rng.next_u32() as u8,
                1 => b.insert(i, rng.next_u32() as u8),
                2 => drop(b.remove(i)),
                _ => {
                    let end = (i + below(rng, 40)).min(b.len());
                    let part = b[i..end].to_vec();
                    let to = below(rng, b.len());
                    b.splice(to..to, part);
                }
            }
        }
    };
    let expected = check(&envelope).unwrap();
    for _ in 0..runs * 200_000 {
        let mut m = base.clone();
        edit(&mut rng, &mut m);
        canonical(&m);
    }
    for _ in 0..runs * 10_000 {
        let mut e = envelope.clone();
        edit(&mut rng, &mut e);
        // An accepted envelope is the same manifest. Only the parts outside the signature differ.
        if let Ok(m) = verify(&e, &t) {
            assert_eq!(m, expected);
        }
        let _ = unverified_sequence(&e);
    }

    // Edits of the structure. The lengths around the edited item stay correct, so the edits
    // reach the inner levels.
    let tree = model(&release(true, true));
    for _ in 0..runs * 200_000 {
        let mut v = tree.clone();
        for _ in 0..=below(&mut rng, 2) {
            let mut at = &mut v;
            while below(&mut rng, 6) != 0 && at.children().is_some_and(|c| !c.is_empty()) {
                let c = at.children().unwrap();
                let i = below(&mut rng, c.len());
                at = &mut c[i];
            }
            let edges = [0, 1, 2, 23, 24, 255, 256, 65535, 65536, 1 << 32, u64::MAX];
            let n = edges[below(&mut rng, edges.len())];
            match (below(&mut rng, 7), at.children()) {
                (0, Some(c)) if !c.is_empty() => {
                    let i = below(&mut rng, c.len());
                    c.remove(i);
                }
                (1, Some(c)) if !c.is_empty() => {
                    let i = below(&mut rng, c.len());
                    let again = c[i].clone();
                    c.insert(i, again);
                }
                (2, _) => *at = N(n),
                (3, _) => *at = Raw(head(rng.next_u32() as u8 & 7, n)),
                (4, _) => *at = W(vec![at.clone()]),
                (5, _) => *at = B(vec![0; below(&mut rng, 40)]),
                _ => *at = U(n),
            }
        }
        canonical(&v.bytes());
    }
}

// --- Author side ----------------------------------------------------------------------------

#[test]
fn author_rejects_unusable_releases() {
    let r = release(false, false);
    let run = |r: Release, kid: Option<&[u8]>| sign(&r, &key(1), kid).unwrap_err();
    assert_eq!(
        run(Release { sequence: 0, ..r }, None),
        AuthorError::Sequence
    );
    assert_eq!(run(Release { image_size: 1, ..r }, None), AuthorError::Size);
    assert_eq!(run(r, Some(&[])), AuthorError::Kid);
    assert_eq!(run(r, Some(&[0; 33])), AuthorError::Kid);
    assert_eq!(Payload::new(&[], None).unwrap_err(), AuthorError::Size);
    let large = vec![0; courier_core::consts::BLOB_MAX as usize + 1];
    assert_eq!(Payload::new(&large, None).unwrap_err(), AuthorError::Size);
}

#[test]
fn error_codes_do_not_overlap_with_the_device() {
    let codes = [
        Error::Unsupported,
        Error::TooLarge,
        Error::Format,
        Error::Digest,
        Error::Signature,
        Error::WrongProduct,
        Error::Fetch,
    ]
    .map(Error::code);
    assert_eq!(codes, [-20, -21, -22, -23, -24, -25, -26]);
}
