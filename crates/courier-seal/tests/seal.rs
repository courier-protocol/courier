use courier_seal::*;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

const PLACE: Place<'static> = Place {
    direction: Direction::FromDevice,
    device: *b"\x01\x02\x03\x04\x05\x06\x07\x08",
    path: "app/orders",
};

fn keys() -> (KeyPair, KeyPair, ChaCha20Rng) {
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    (
        KeyPair::generate(&mut rng),
        KeyPair::generate(&mut rng),
        rng,
    )
}

fn sealed(payload: &[u8]) -> (KeyPair, KeyPair, Vec<u8>) {
    let (device, cloud, mut rng) = keys();
    let mut out = vec![0; payload.len() + OVERHEAD];
    let n = seal(
        &device,
        cloud.public(),
        &PLACE,
        42,
        payload,
        &mut rng,
        &mut out,
    )
    .unwrap();
    assert_eq!(n, out.len());
    (device, cloud, out)
}

#[test]
fn opens_at_its_place_only() {
    for payload in [&b""[..], b"x", &[7; 806]] {
        let (device, cloud, s) = sealed(payload);
        let mut out = vec![0xff; payload.len()];
        assert_eq!(
            open(&cloud, device.public(), &PLACE, &s, &mut out),
            Ok((payload.len(), 42))
        );
        assert_eq!(out, payload);
        let mut other = PLACE;
        other.device[7] ^= 1;
        for p in [
            other,
            Place {
                path: "app/order",
                ..PLACE
            },
            Place {
                direction: Direction::ToDevice,
                ..PLACE
            },
        ] {
            assert_eq!(
                open(&cloud, device.public(), &p, &s, &mut out),
                Err(SealError::Refused)
            );
        }
        assert!(out.iter().all(|b| *b == 0));
    }
}

#[test]
fn every_changed_byte_is_refused() {
    let (device, cloud, s) = sealed(b"21.5 degrees");
    let mut out = [0; 64];
    for i in 0..s.len() {
        for bit in [1, 0x80] {
            let mut t = s.clone();
            t[i] ^= bit;
            assert!(
                open(&cloud, device.public(), &PLACE, &t, &mut out).is_err(),
                "byte {i}"
            );
        }
    }
    for n in 0..s.len() {
        assert!(
            open(&cloud, device.public(), &PLACE, &s[..n], &mut out).is_err(),
            "length {n}"
        );
    }
}

#[test]
fn the_sender_and_the_receiver_count() {
    let (device, cloud, s) = sealed(b"data");
    let (stranger, mut out) = (KeyPair::from_private(&[9; 32]).unwrap(), [0; 8]);
    assert_eq!(
        open(&cloud, stranger.public(), &PLACE, &s, &mut out),
        Err(SealError::Refused)
    );
    assert_eq!(
        open(&stranger, device.public(), &PLACE, &s, &mut out),
        Err(SealError::OtherKey)
    );
    // Without the check of the identifier the cryptography refuses it too.
    let mut t = s.clone();
    t[1..5].copy_from_slice(&stranger.public().id());
    assert_eq!(
        open(&stranger, device.public(), &PLACE, &t, &mut out),
        Err(SealError::Refused)
    );
}

#[test]
fn refuses_bad_keys_and_sizes() {
    let mut p = keys().0.public().to_bytes();
    p[64] ^= 1;
    assert_eq!(PublicKey::from_bytes(&p), Err(SealError::Key));
    assert_eq!(PublicKey::from_bytes(&[0; 65]), Err(SealError::Key));
    assert_eq!(PublicKey::from_bytes(&p[..33]), Err(SealError::Key));
    assert!(KeyPair::from_private(&[0; 32]).is_err());
    assert!(KeyPair::from_private(&[0xff; 32]).is_err());
    let (a, b, mut rng) = keys();
    let mut small = [0; OVERHEAD];
    assert_eq!(
        seal(&a, b.public(), &PLACE, 1, b"x", &mut rng, &mut small),
        Err(SealError::Size)
    );
    let long = "a".repeat(PATH_MAX + 1);
    let p = Place {
        path: &long,
        ..PLACE
    };
    assert_eq!(
        seal(&a, b.public(), &p, 1, b"", &mut rng, &mut small),
        Err(SealError::Size)
    );
    assert!(!format!("{a:?}").contains(&hex::encode(&a.private_bytes()[..4])));
}

/// RFC 9180, appendix A.3.3 (mode Auth), first message: the library follows the RFC.
#[test]
fn vector_of_the_rfc() {
    use hpke::{
        aead::AesGcm128, kdf::HkdfSha256, kem::DhP256HkdfSha256 as K, Deserializable, Kem, OpModeR,
    };
    let h = |s: &str| hex::decode(s).unwrap();
    let sk = <K as Kem>::PrivateKey::from_bytes(&h(
        "d929ab4be2e59f6954d6bedd93e638f02d4046cef21115b00cdda2acb2a4440e",
    ))
    .unwrap();
    let pk_s = <K as Kem>::PublicKey::from_bytes(&h("04a817a0902bf28e036d66add5d544cc3a0457eab150f104285df1e293b5c10eef8651213e43d9cd9086c80b309df22cf37609f58c1127f7607e85f210b2804f73")).unwrap();
    let enc = <K as Kem>::EncappedKey::from_bytes(&h("042224f3ea800f7ec55c03f29fc9865f6ee27004f818fcbdc6dc68932c1e52e15b79e264a98f2c535ef06745f3d308624414153b22c7332bc1e691cb4af4d53454")).unwrap();
    let ct = h("82ffc8c44760db691a07c5627e5fc2c08e7a86979ee79b494a17cc3405446ac2bdb8f265db4a099ed3289ffe19");
    let (body, tag) = ct.split_at(ct.len() - 16);
    let mut body = body.to_vec();
    hpke::single_shot_open_inout_detached::<AesGcm128, HkdfSha256, K>(
        &OpModeR::Auth(pk_s),
        &sk,
        &enc,
        &h("4f6465206f6e2061204772656369616e2055726e"),
        hpke::inout::InOutBuf::from(&mut body[..]),
        b"Count-0",
        &hpke::aead::AeadTag::from_bytes(tag).unwrap(),
    )
    .unwrap();
    assert_eq!(body, b"Beauty is truth, truth beauty");
}

/// Prints a message for `examples/receiver.mjs`: an independent implementation opens it.
#[test]
fn another_implementation_opens_it() {
    let (device, cloud, s) = sealed("{\"temperature\":21.5}".as_bytes());
    let run = std::process::Command::new("node")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/receiver.mjs"
        ))
        .args([
            hex::encode(&cloud.private_bytes()[..]),
            hex::encode(device.public().to_bytes()),
            hex::encode(PLACE.device),
            PLACE.path.into(),
            hex::encode(&s),
        ])
        .output();
    let Ok(run) = run else {
        eprintln!("SKIPPED: node is not installed");
        return;
    };
    assert_eq!(
        String::from_utf8_lossy(&run.stdout).trim(),
        "42 {\"temperature\":21.5}",
        "{run:?}"
    );
}
