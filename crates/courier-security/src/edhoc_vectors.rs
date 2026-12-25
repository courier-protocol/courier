//! Vectors of [RFC9529] Section 3 (method 3, static DH, `kid`) and Section 4 (invalid traces).

use super::*;
use crate::cred::StaticKey;
use crate::keys::edhoc_exporter;
use ccm::aead::{Aead, KeyInit, Payload};
use rand_core::OsRng;

const X: &str = "368ec1f69aeb659ba37d5a8d45b21bdc0299dceaa8ef235f3ca42ce3530f9525";
const Y: &str = "e2f4126777205e853b437d6eaca1e1f753cdcc3e2c69fa884b0a1a640977e418";
const H_MESSAGE_1: &str = "ca02cabda5a8902749b42f711050bb4dbd52153e87527594b39f50cdf019888c";
const MESSAGE_1: &str =
    "0382060258208af6f430ebe18d34184017a9a11bf511c8dff8f834730b96c1b7c8dbca2fc3b637";
const MESSAGE_2: &str =
    "582b419701d7f00a26c2dc587a36dd752549f33763c893422c8ea0f955a13a4ff5d59862a1eef9e0e7e1886fcd";
const MESSAGE_3: &str = "52e562097bc417dd5919485ac7891ffd90a9fc";
const SK_R: &str = "72cc4761dbd4c78f758931aa589d348d1ef874a7e303ede2f140dcf3e6aa4aac";
const SK_I: &str = "fb13adeb6518cee5f88417660841142e830a81fe334380a953406a1305e8706b";
const CRED_R: &str =
    "a2026b6578616d706c652e65647508a101a501020241322001215820bbc34960526ea4d32e940cad2a234148ddc21791a12afbcbac93622046dd44f02258204519e257236b2a0ce2023f0931f1f386ca7afda64fcde0108c224c51eabf6072";
const CRED_I: &str =
    "a2027734322d35302d33312d46462d45462d33372d33322d333908a101a5010202412b2001215820ac75e9ece3e50bfc8ed60399889522405c47bf16df96660a41298cb4307f7eb62258206e5de611388a4b8a8211334ac7d37ecb52a387d257e6db3c2a93df21ff3affc8";
const PRK_3E2M: &str = "0ca3d3398296b3c03900987620c11f6fce70781c1d1219720f9ec08c122d8434";
const TH_3: &str = "adaf67a78a4bcc91e018f8882762a722000b2507039df0bc1bbf0c161bb3155c";
const K_3: &str = "8e7a30042000f7900e8174131f75f3ed";
const IV_3: &str = "6d8300c1e23b56153ae70ee457";
const PLAINTEXT_3: &str = "2b48623c91df41e34c2f";
const PRK_EXPORTER: &str = "e14d06699cee248c5a04bf9227bbcd4ce394de7dcb56db43555474171e6446db";
const MASTER_SECRET: &str = "f9868f6a3aca78a05d1485b35030b162";
const MASTER_SALT: &str = "ada24c7dbfc85eeb";

/// Invalid messages of Section 4: section, message, bytes.
const INVALID: &[(&str, &str, &str)] = &[
    // Surplus Array Encoding of a Message
    ("4.1.1", "message_1", "8403025820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"),
    // Surplus bstr Encoding of the Connection Identifier
    ("4.1.2", "message_1", "03025820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa9410e"),
    // Surplus Array Encoding of the Ciphersuite
    ("4.1.3", "message_1", "0381025820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"),
    // Text String Encoding of the Ephemeral Key
    ("4.1.4", "message_1", "0302782020616972207370656564206f66206120756e6c6164656e207377616c6c6f77200e"),
    // Wrong Number of CBOR Sequence Elements
    ("4.1.5", "message_2", "5820419701d7f00a26c2dc587a36dd752549f33763c893422c8ea0f955a13a4ff5d54b9862a11de42a95d785386a"),
    // Surplus Map Encoding of the ID_CRED Field
    ("4.1.6", "PLAINTEXT_2", "27a10442321048fa5efa2ebf920bf3"),
    // Surplus bstr Encoding of the ID_CRED Field
    ("4.1.7", "PLAINTEXT_2", "27413248fa5efa2ebf920bf3"),
    // Error in the Length of the Ephemeral Key
    ("4.2.1", "message_1", "03820218185820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"),
    // Error in Elliptic Curve Representation
    ("4.2.2", "message_1", "03025820ffffffff00000001000000000000000000000000ffffffffffffffffffffffff0e"),
    // Error in the Elliptic Curve Point
    ("4.2.3", "message_1", "03025820a04e73601df544a70ba7ea1e57030f7d4b4eb7f673924e58d54ca77a5e7d4d4a0e"),
    // Curve Point of the Low Order
    ("4.2.4", "message_1", "03005820edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f0e"),
    // Error in the Length of the MAC
    ("4.2.5", "PLAINTEXT_2", "273244fa5efa2e"),
    // Error in the Elliptic Curve Encoding
    ("4.2.6", "message_1", "0302581fd9697725d23a688b12d1c7e0108a08c9f71a85a09c20814976ab21122248fc0e"),
    // Unnecessary Long Encoding
    ("4.3.1", "message_1", "190003025820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"),
    // Indefinite-Length Array Encoding
    ("4.3.2", "message_1", "039f0602ff5820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa90e"),
];

fn hx(s: &str) -> heapless::Vec<u8, 256> {
    let mut v = heapless::Vec::new();
    v.resize(s.len() / 2, 0).unwrap();
    hex::decode_to_slice(s, &mut v).unwrap();
    v
}

fn h32(s: &str) -> [u8; 32] {
    hx(s).as_slice().try_into().unwrap()
}

/// The Initiator after `message_1`. The trace uses SUITES_I = [6, 2], which Courier does not
/// send, so the session starts from X and H(message_1).
fn initiator() -> InitiatorSession {
    let mut b = [0u8; InitiatorSession::LEN];
    b[..32].copy_from_slice(&hx(X));
    b[32..64].copy_from_slice(&hx(H_MESSAGE_1));
    b[64] = 0x37;
    InitiatorSession::from_bytes(&b).unwrap()
}

/// The Responder after `message_2`. C_R of the trace has 1 byte; Courier uses 4 bytes. C_R is
/// not an input of the processing of `message_3`, because TH_3 covers it.
fn responder() -> ResponderSession {
    let mut b = [0u8; ResponderSession::LEN];
    b[..32].copy_from_slice(&hx(Y));
    b[32..64].copy_from_slice(&hx(PRK_3E2M));
    b[64..96].copy_from_slice(&hx(TH_3));
    b[96] = 1;
    b[97] = 0x37;
    ResponderSession::from_bytes(&b).unwrap()
}

fn cred(s: &str) -> Option<heapless::Vec<u8, CRED_MAX>> {
    heapless::Vec::from_slice(&hx(s)).ok()
}

/// Review finding: the device accepted a `C_R` of 1 to 7 bytes. The genuine `message_2` of
/// the trace has a `C_R` of one byte. The function of the device rejects it; the test variant
/// for the traces accepts the same bytes (next test).
#[test]
fn device_rejects_a_c_r_that_has_not_4_bytes() {
    let mut m3 = [0u8; MESSAGE_MAX];
    let cred_r = hx(CRED_R);
    let r = initiator().process_message_2(
        &mut OsRng,
        &hx(MESSAGE_2),
        &h32(SK_I),
        &hx(CRED_I),
        false,
        Accept::Pinned(&[&cred_r]),
        &mut m3,
    );
    assert_eq!(r.map(|_| ()).unwrap_err(), EdhocError::Message);
    assert_eq!(m3, [0u8; MESSAGE_MAX]);
}

#[test]
fn rfc9529_section_3_initiator() {
    let mut m3 = [0u8; MESSAGE_MAX];
    let cred_r = hx(CRED_R);
    let (hs, n) = initiator()
        .process_message_2_any_c_r(
            &mut OsRng,
            &hx(MESSAGE_2),
            &h32(SK_I),
            &hx(CRED_I),
            false,
            Accept::Pinned(&[&cred_r]),
            &mut m3,
        )
        .unwrap();
    assert_eq!(&m3[..n], &hx(MESSAGE_3)[..]);
    assert_eq!(
        (hs.c_i.as_slice(), hs.c_r.as_slice()),
        (&[0x37][..], &[0x27][..])
    );
    assert_eq!(hs.keys.to_bytes()[..16], hx(MASTER_SECRET)[..]);
    assert_eq!(hs.keys.to_bytes()[16..24], hx(MASTER_SALT)[..]);
}

#[test]
fn rfc9529_section_3_responder() {
    let hs = responder()
        .process_message_3(&mut OsRng, &hx(MESSAGE_3), |id| {
            assert_eq!(id, IdCred::Kid(&[0x2b]));
            cred(CRED_I)
        })
        .unwrap();
    assert_eq!(hs.keys.to_bytes()[..16], hx(MASTER_SECRET)[..]);
    assert_eq!(hs.keys.to_bytes()[16..24], hx(MASTER_SALT)[..]);
    assert!(hs.keys == ContextSet::from_prk_exporter(&h32(PRK_EXPORTER)).unwrap());
}

/// The credentials of the trace have the form that `StaticKey::ccs` builds.
#[test]
fn rfc9529_credentials() {
    for (sk, ccs, subject, kid) in [
        (SK_R, CRED_R, "example.edu", [0x32]),
        (SK_I, CRED_I, "42-50-31-FF-EF-37-32-39", [0x2b]),
    ] {
        let mut out = [0u8; CRED_MAX];
        let n = StaticKey::from_private(&h32(sk))
            .unwrap()
            .ccs(subject, &kid, &mut out)
            .unwrap();
        assert_eq!(&out[..n], &hx(ccs)[..]);
    }
}

#[test]
fn rfc9529_h_message_1() {
    assert_eq!(courier_core::ids::sha256(&hx(MESSAGE_1)), h32(H_MESSAGE_1));
}

/// Section 4: messages that a receiver rejects.
#[test]
fn rfc9529_section_4_invalid_messages() {
    let key = StaticKey::from_private(&h32(SK_R)).unwrap();
    let (cred_r, cred_i) = (hx(CRED_R), hx(CRED_I));
    let mut out = [0u8; MESSAGE_MAX];
    let mut seen = 0;
    for (section, kind, bytes) in INVALID {
        let bytes = hx(bytes);
        match *kind {
            "message_1" => {
                let r = ResponderSession::start(
                    &mut OsRng,
                    &bytes,
                    key.private_bytes(),
                    &cred_r,
                    false,
                    [1; 4],
                    &mut out,
                );
                assert_eq!(r.map(|_| ()).unwrap_err(), EdhocError::Message, "{section}");
            }
            "message_2" => {
                let r = initiator().process_message_2_any_c_r(
                    &mut OsRng,
                    &bytes,
                    &h32(SK_I),
                    &cred_i,
                    false,
                    Accept::Pinned(&[&cred_r]),
                    &mut out,
                );
                assert_eq!(r.map(|_| ()).unwrap_err(), EdhocError::Message, "{section}");
            }
            // PLAINTEXT_2 behind the genuine G_Y: XOR with the keystream of the trace.
            "PLAINTEXT_2" => {
                let m2 = message_2_with_plaintext(&bytes);
                let r = initiator().process_message_2_any_c_r(
                    &mut OsRng,
                    &m2,
                    &h32(SK_I),
                    &cred_i,
                    false,
                    Accept::Pinned(&[&cred_r]),
                    &mut out,
                );
                assert!(r.is_err(), "{section}");
            }
            _ => unreachable!(),
        }
        seen += 1;
    }
    assert_eq!(seen, 15);
}

/// HKDF-Expand with the `info` structure of EDHOC_KDF for a 32-byte context.
fn kdf(prk: &[u8; 32], label: u8, th: &[u8; 32], out: &mut [u8]) {
    let mut info = heapless::Vec::<u8, 64>::new();
    info.extend_from_slice(&[label, 0x58, 0x20]).unwrap();
    info.extend_from_slice(th).unwrap();
    if out.len() < 24 {
        info.push(out.len() as u8).unwrap();
    } else {
        info.extend_from_slice(&[0x18, out.len() as u8]).unwrap();
    }
    hkdf::Hkdf::<sha2::Sha256>::from_prk(prk)
        .unwrap()
        .expand(&info, out)
        .unwrap();
}

/// PRK_2e and TH_2 of the trace.
const PRK_2E: &str = "5aa0d69f3e3d1e0c479f0b8a486690c9802630c3466b1dc92371c982563170b5";
const TH_2: &str = "356efd53771425e008f3fe3a86c83ff4c6b16e57028ff39d5236c182b202084b";

fn message_2_with_plaintext(plaintext: &[u8]) -> heapless::Vec<u8, 256> {
    let mut stream = [0u8; 255];
    let stream = &mut stream[..plaintext.len()];
    kdf(&h32(PRK_2E), 0, &h32(TH_2), stream);
    let len = 32 + plaintext.len();
    let mut m = heapless::Vec::from_slice(&[0x58, len as u8]).unwrap();
    m.extend_from_slice(&hx(MESSAGE_2)[2..34]).unwrap();
    for (p, s) in plaintext.iter().zip(stream) {
        m.push(p ^ *s).unwrap();
    }
    m
}

fn message_3_with_plaintext(plaintext: &[u8]) -> heapless::Vec<u8, 256> {
    let (mut k, mut iv) = ([0u8; 16], [0u8; 13]);
    kdf(&h32(PRK_3E2M), 3, &h32(TH_3), &mut k);
    kdf(&h32(PRK_3E2M), 4, &h32(TH_3), &mut iv);
    let mut aad = heapless::Vec::<u8, 64>::from_slice(b"\x83\x68Encrypt0\x40\x58\x20").unwrap();
    aad.extend_from_slice(&h32(TH_3)).unwrap();
    type Ccm = ccm::Ccm<aes::Aes128, ccm::consts::U8, ccm::consts::U13>;
    let ct = Ccm::new_from_slice(&k)
        .unwrap()
        .encrypt(
            (&iv).into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .unwrap();
    let mut m = heapless::Vec::new();
    if ct.len() < 24 {
        m.push(0x40 | ct.len() as u8).unwrap();
    } else {
        m.extend_from_slice(&[0x58, ct.len() as u8]).unwrap();
    }
    m.extend_from_slice(&ct).unwrap();
    m
}

/// The two builders give the messages of the trace, so the tests below reach the parsers of
/// the plaintexts.
#[test]
fn plaintext_builders_match_the_trace() {
    let mut k = [0u8; 16];
    kdf(&h32(PRK_3E2M), 3, &h32(TH_3), &mut k);
    assert_eq!(k, hx(K_3)[..]);
    let mut iv = [0u8; 13];
    kdf(&h32(PRK_3E2M), 4, &h32(TH_3), &mut iv);
    assert_eq!(iv, hx(IV_3)[..]);
    assert_eq!(message_3_with_plaintext(&hx(PLAINTEXT_3)), hx(MESSAGE_3));
    assert_eq!(
        message_2_with_plaintext(&hx("2732480943305c899f5c54")),
        hx(MESSAGE_2)
    );
    let mut secret = [0u8; 16];
    assert!(edhoc_exporter(&h32(PRK_EXPORTER), 0, &[], &mut secret));
    assert_eq!(secret, hx(MASTER_SECRET)[..]);
}

/// An unauthenticated peer chooses `plaintext_2` and `plaintext_3` freely, because the
/// encryption needs only the ephemeral keys. The parsers of `lakers` must not panic on them.
#[test]
fn chosen_plaintexts_do_not_panic() {
    let (cred_r, cred_i) = (hx(CRED_R), hx(CRED_I));
    let mut out = [0u8; MESSAGE_MAX];
    let mut seed = 0x0123_4567_89ab_cdefu64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as u8
    };
    let mut parsed = 0;
    let mut check = |pt: &[u8], cheap: bool| {
        if pt.len() + 8 <= 253 {
            let r =
                responder().process_message_3(&mut OsRng, &message_3_with_plaintext(pt), |id| {
                    parsed += 1;
                    match id {
                        IdCred::Value(v) => heapless::Vec::from_slice(v).ok(),
                        IdCred::Kid(_) => cred(CRED_I),
                    }
                });
            assert!(r.is_err(), "{pt:02x?}");
        }
        if !cheap && pt.len() + 32 <= 253 {
            let mut p2 = heapless::Vec::<u8, 256>::from_slice(&[0x27]).unwrap();
            p2.extend_from_slice(pt).unwrap();
            for accept in [Accept::Pinned(&[cred_r.as_slice()]), Accept::AnyByValue] {
                let m2 = message_2_with_plaintext(&p2);
                assert!(initiator()
                    .process_message_2_any_c_r(
                        &mut OsRng,
                        &m2,
                        &h32(SK_I),
                        &cred_i,
                        false,
                        accept,
                        &mut out
                    )
                    .is_err());
            }
        }
    };
    // Every first byte, with random bytes behind it, at lengths around the internal limits.
    for first in 0..=255u8 {
        for len in [1usize, 2, 10, 24, 60, 192, 200, 220, 244, 245] {
            let mut pt = heapless::Vec::<u8, 256>::new();
            pt.push(first).unwrap();
            while pt.len() < len {
                pt.push(rnd()).unwrap();
            }
            check(&pt, len != 60);
        }
    }
    // The genuine plaintext with changes, truncations and items behind the MAC (EAD_3).
    let good = hx(PLAINTEXT_3);
    for i in 0..good.len() {
        check(&good[..i], false);
        for v in 0..=255u8 {
            if v != good[i] {
                let mut pt = good.clone();
                pt[i] = v;
                check(&pt, true);
            }
        }
    }
    for tail in 1..=230usize {
        for critical in [0x05u8, 0x24, 0x18, 0x19, 0x1b, 0x39] {
            let mut pt = good.clone();
            // A wrong MAC with a well-formed EAD item of `tail` bytes.
            pt[5] ^= 1;
            pt.push(critical).unwrap();
            pt.extend_from_slice(&[0x58, tail as u8]).unwrap();
            for _ in 0..tail {
                pt.push(rnd()).unwrap();
            }
            check(&pt, tail % 40 != 0);
        }
    }
    // Credentials by value: kccs with lengths that do and do not match.
    for claimed in 0..=255u8 {
        for real in [0usize, 1, 30, 95, 189, 190, 191, 192, 200, 220] {
            let mut pt =
                heapless::Vec::<u8, 256>::from_slice(&[0xa1, 0x0e, 0xa2, 0x02, 0x78, claimed])
                    .unwrap();
            for _ in 0..real {
                pt.push(rnd()).unwrap();
            }
            check(&pt, true);
        }
    }
    let mut by_value = heapless::Vec::<u8, 256>::from_slice(&[0xa1, 0x0e]).unwrap();
    by_value.extend_from_slice(&hx(CRED_I)).unwrap();
    by_value
        .extend_from_slice(&[0x48, 0, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    check(&by_value, false);
    assert!(parsed > 1000, "only {parsed} plaintexts passed the parser");
}
