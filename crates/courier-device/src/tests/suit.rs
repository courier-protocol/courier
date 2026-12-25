//! Firmware update with signed SUIT manifests, from the offer to the confirmed image. The product
//! has two image slots and a bootloader that restores an image that did not confirm.

use super::blob::{begin, load, send_unit, want, Blob};
use super::world::*;
use crate::*;
use aes::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use courier_core::coap::*;
use courier_core::consts::*;
use courier_core::fw::*;
use courier_suit::author::{author_key, sign, ContentKey, Payload};
use courier_suit::{AuthorKey, ImageCheck, Trust, ENVELOPE_MAX, KID_MAX};
use p256::ecdsa::SigningKey;
use std::vec::Vec;

pub const SLOT: usize = 5 * 4096;
const VENDOR: [u8; 16] = [0xa1; 16];
const CLASS: [u8; 16] = [0xc2; 16];
const CEK: [u8; 16] = [5; 16];
const IMAGE_LEN: usize = 3 * 4096 + 100;

/// Two image slots and a bootloader. An image starts with its two author key slots, so an
/// update changes the trust of the device.
#[derive(Clone)]
pub struct Product {
    primary: Vec<u8>,
    secondary: Vec<u8>,
    /// The bootloader swaps the slots at the next boot.
    pending: bool,
    /// The primary slot is on trial. The next boot restores the previous image.
    trial: bool,
    installs: usize,
}

impl Product {
    fn new(image: &[u8]) -> Self {
        let mut primary = image.to_vec();
        primary.resize(SLOT, 0xff);
        Product {
            primary,
            secondary: std::vec![0xff; SLOT],
            pending: false,
            trial: false,
            installs: 0,
        }
    }

    fn boot(&mut self) {
        if self.pending || self.trial {
            core::mem::swap(&mut self.primary, &mut self.secondary);
            self.trial = self.pending;
            self.pending = false;
        }
    }

    pub fn verify(&mut self, envelope: &[u8]) -> Result<FwManifest, (u64, i32)> {
        let slot = |n: usize| AuthorKey(self.primary[n * 65..][..65].try_into().unwrap());
        let trust = Trust {
            author_keys: &[slot(0), slot(1)],
            vendor_id: VENDOR,
            class_id: CLASS,
        };
        fw_verify_suit(envelope, &trust)
    }

    pub fn write(&mut self, offset: u32, data: &[u8], key: Option<&FwKey>) -> bool {
        let mut plain = data.to_vec();
        if let Some(k) = key {
            let mut c = ctr::Ctr128BE::<aes::Aes128>::new(&k.cek.into(), &k.counter.into());
            c.seek(offset);
            c.apply_keystream(&mut plain);
        }
        self.secondary[offset as usize..][..plain.len()].copy_from_slice(&plain);
        true
    }

    fn holds(slot: &[u8], m: &FwManifest) -> bool {
        let mut c = ImageCheck::new(m.image_size, &m.image_digest);
        slot[..m.image_size as usize]
            .chunks(1000)
            .for_each(|p| c.update(p));
        c.finish()
    }

    pub fn image_ok(&mut self, m: &FwManifest) -> bool {
        Self::holds(&self.secondary, m)
    }

    pub fn runs(&mut self, m: &FwManifest) -> bool {
        Self::holds(&self.primary, m)
    }

    pub fn install(&mut self, m: &FwManifest) {
        assert!(self.image_ok(m), "only a verified image is installed");
        self.pending = true;
        self.installs += 1;
    }
}

/// Test keys from fixed seeds. They are public.
fn key(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

fn image(authors: [u8; 2], version: u8) -> Vec<u8> {
    let mut v: Vec<u8> = authors
        .iter()
        .flat_map(|n| author_key(key(*n).verifying_key()).0)
        .collect();
    v.resize(IMAGE_LEN, version);
    v
}

#[derive(Clone)]
struct Update {
    envelope: Vec<u8>,
    cek: Option<[u8; 16]>,
    blob: (Vec<u8>, Vec<u8>, [u8; 16]),
    image: Vec<u8>,
}

fn update(author: u8, sequence: u64, image: Vec<u8>, encrypted: bool) -> Update {
    // One counter block per release. A real author also takes a new content key.
    let k = ContentKey {
        cek: CEK,
        counter: [sequence as u8; 16],
    };
    let p = Payload::new(&image, encrypted.then_some(&k)).unwrap();
    Update {
        envelope: sign(&p.release(sequence, VENDOR, CLASS), &key(author), None).unwrap(),
        cek: encrypted.then_some(CEK),
        blob: (p.map, p.blob, p.fetch.blob_id),
        image,
    }
}

impl Update {
    fn blob(&self) -> Blob {
        Blob {
            map: self.blob.0.clone(),
            data: self.blob.1.clone(),
            id: self.blob.2,
        }
    }
}

/// A device with image 10, whose authors are the keys 1 and 2.
fn setup() -> (World, Srv) {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    w.app.product = Some(Product::new(&image([1, 2], 10)));
    w.dev.fw_set_running(10, [1; 32]).unwrap();
    (w, s)
}

fn offer_request(s: &mut Srv, envelope: &[u8], cek: Option<[u8; 16]>) -> Vec<u8> {
    let mut b = [0u8; 512];
    let o = FwOffer {
        envelope,
        cek,
        install: Some(Install::WhenComplete),
        server_check_h: None,
    };
    let n = o.encode(&mut b).unwrap();
    s.request_body(CODE_POST, &body(&FW_URI_PATH, Some(CF_CBOR), None, &b[..n]))
}

fn offer(w: &mut World, s: &mut Srv, u: &Update) {
    w.advance(ms(400_000));
    let m = offer_request(s, &u.envelope, u.cek);
    s.outbox.push(m);
    w.online(&mut [s]);
}

fn reports(w: &mut World, s: &mut Srv) -> Vec<(u64, FwState, Option<i32>)> {
    while w.dev.state() != DeviceState::Idle {
        w.advance(ms(400_000));
        w.online(&mut [s]);
    }
    core::mem::take(&mut s.statuses)
        .iter()
        .map(|p| FwStatus::decode(p).unwrap())
        .map(|f| (f.sequence, f.state, f.error))
        .collect()
}

fn product(w: &mut World) -> &mut Product {
    w.app.product.as_mut().unwrap()
}

/// Power off and on: the bootloader runs, then the device starts.
fn boot(w: &mut World) {
    product(w).boot();
    // A planned power loss stays, so that it can come after this boot.
    let mut flash = core::mem::take(w.flash());
    flash.dead = false;
    w.boot_with(flash);
}

/// The new image passed its local test. The bootloader learns it first.
fn confirm(w: &mut World) {
    product(w).trial = false;
    w.dev.fw_trial_result(TrialResult::Passed).unwrap();
    w.tick();
}

fn install(w: &mut World, s: &mut Srv, u: &Update) {
    offer(w, s, u);
    assert_eq!(w.dev.fw_state(), FwState::Loading);
    load(w, &u.blob());
    w.link();
    w.tick();
    assert_eq!(w.dev.fw_state(), FwState::TrialBoot);
    boot(w);
    assert_eq!(product(w).primary[..IMAGE_LEN], u.image);
}

#[test]
fn signed_update() {
    for encrypted in [false, true] {
        let (mut w, mut s) = setup();
        let u = update(1, 11, image([1, 2], 11), encrypted);
        install(&mut w, &mut s, &u);
        confirm(&mut w);
        let states: Vec<_> = reports(&mut w, &mut s).iter().map(|r| r.1).collect();
        use FwState::*;
        assert_eq!(
            states,
            [Accepted, Loading, ImageVerified, TrialBoot, Confirmed]
        );
        boot(&mut w);
        assert_eq!(product(&mut w).primary[..IMAGE_LEN], u.image);
        assert_eq!(product(&mut w).installs, 1);
    }
}

/// No block is requested for a manifest that the device rejects.
#[test]
fn rejected_offers() {
    let (mut w, mut s) = setup();
    reports(&mut w, &mut s);
    let good = || image([1, 2], 11);
    let mut changed = update(1, 11, good(), true);
    *changed.envelope.last_mut().unwrap() ^= 1;
    let mut other_product = update(1, 11, good(), true);
    let p = Payload::new(&good(), None).unwrap();
    other_product.envelope = sign(&p.release(11, VENDOR, [0; 16]), &key(1), None).unwrap();
    let mut no_key = update(1, 11, good(), true);
    no_key.cek = None;
    let cases = [
        (update(3, 11, good(), true), 11, -24),
        (changed, 11, -23),
        (other_product, 11, -25),
        (update(1, 9, good(), true), 9, fw_error::SEQUENCE),
        (update(1, 10, good(), true), 10, fw_error::SEQUENCE),
        (no_key, 11, fw_error::BLOB),
        (
            update(1, 11, std::vec![1; SLOT + 1], true),
            11,
            fw_error::TOO_LARGE,
        ),
    ];
    for (u, sequence, code) in cases {
        offer(&mut w, &mut s, &u);
        assert_eq!(s.answers.last().unwrap().0, CODE_CHANGED);
        assert_eq!(w.dev.fw_state(), FwState::Idle);
        assert!(w.dev.core.blob.job.is_none());
        assert_eq!(
            reports(&mut w, &mut s),
            [(sequence, FwState::Rejected, Some(code))]
        );
    }
    // Nothing of this blocks a valid update.
    install(&mut w, &mut s, &update(2, 11, good(), true));
}

/// The largest envelope of the profile fits one message of the device.
#[test]
fn largest_offer_fits_one_message() {
    let (mut w, mut s) = setup();
    reports(&mut w, &mut s);
    let k = ContentKey {
        cek: CEK,
        counter: [1; 16],
    };
    let p = Payload::new(&std::vec![0; BLOB_MAX as usize], Some(&k)).unwrap();
    let mut r = p.release(u64::MAX, VENDOR, CLASS);
    r.invoke = true;
    let envelope = sign(&r, &key(1), Some(&[1; KID_MAX])).unwrap();
    assert_eq!(envelope.len(), ENVELOPE_MAX);
    w.advance(ms(400_000));
    let m = offer_request(&mut s, &envelope, Some(CEK));
    assert!(m.len() <= limits::MAX_MSG, "{}", m.len());
    std::println!("offer with the largest envelope: {} bytes", m.len());
    s.outbox.push(m);
    w.online(&mut [&mut s]);
    // The device read and verified the manifest. The image does not fit the slot of this test.
    assert_eq!(
        reports(&mut w, &mut s),
        [(u64::MAX, FwState::Rejected, Some(fw_error::TOO_LARGE))]
    );
}

/// The blob is genuine, but it is not the image of the manifest. The signed digest decides.
#[test]
fn image_with_a_wrong_digest_is_not_installed() {
    let (mut w, mut s) = setup();
    let mut u = update(1, 11, image([1, 2], 11), true);
    // The server delivers another content key.
    u.cek = Some([6; 16]);
    offer(&mut w, &mut s, &u);
    load(&mut w, &u.blob());
    w.link();
    w.tick();
    assert_eq!(w.dev.fw_state(), FwState::Rejected);
    assert_eq!(product(&mut w).installs, 0);
    assert_eq!(
        reports(&mut w, &mut s).last(),
        Some(&(11, FwState::Rejected, Some(fw_error::IMAGE)))
    );
    // The correct key repairs the update.
    u.cek = Some(CEK);
    install(&mut w, &mut s, &u);
}

/// Appendix A, rule 8. The author keys are part of the image. A manifest of an existing key
/// brings the new key, and it becomes valid with the new image and not before.
#[test]
fn rotation_of_the_author_key() {
    let (mut w, mut s) = setup();
    let by_new_key = |n| update(3, n, image([2, 3], n as u8), true);
    let rejected = |w: &mut World, s: &mut Srv, u: &Update| {
        reports(w, s);
        offer(w, s, u);
        let r = reports(w, s);
        assert_eq!((r[0].1, r[0].2), (FwState::Rejected, Some(-24)));
    };
    rejected(&mut w, &mut s, &by_new_key(12));

    // Image 11 replaces key 1 by key 3. It fails its test, so the old keys stay.
    install(&mut w, &mut s, &update(1, 11, image([2, 3], 11), true));
    w.dev.fw_trial_result(TrialResult::Failed).unwrap();
    boot(&mut w);
    rejected(&mut w, &mut s, &by_new_key(12));

    // Image 12 has the same keys and confirms.
    install(&mut w, &mut s, &update(1, 12, image([2, 3], 12), true));
    confirm(&mut w);
    rejected(&mut w, &mut s, &update(1, 13, image([1, 1], 13), true));
    install(&mut w, &mut s, &by_new_key(13));
    confirm(&mut w);
    assert_eq!(w.dev.core.fw.sequences(), (13, 13));
}

/// The new image does not confirm. The bootloader restores the previous one, and the device
/// finds out by itself.
#[test]
fn rollback_by_the_bootloader() {
    let (mut w, mut s) = setup();
    install(&mut w, &mut s, &update(1, 11, image([1, 2], 11), true));
    boot(&mut w);
    assert_eq!(product(&mut w).primary[..IMAGE_LEN], image([1, 2], 10));
    assert_eq!(w.dev.fw_state(), FwState::RolledBack);
    assert_eq!(
        w.dev.fw_trial_result(TrialResult::Passed),
        Err(Error::Invalid),
        "the previous image cannot confirm the new one"
    );
    assert_eq!(
        reports(&mut w, &mut s).last(),
        Some(&(11, FwState::RolledBack, Some(fw_error::LOCAL_TEST)))
    );
    assert_eq!(product(&mut w).installs, 1, "rule 5");
    assert_eq!(w.dev.core.fw.sequences(), (10, 10));
}

/// The power fails between the record "trial boot" and the hand-over to the bootloader. The
/// device installs the image after the boot, without a new offer, and does so only once.
#[test]
fn power_loss_before_the_hand_over() {
    let u = update(1, 11, image([1, 2], 11), true);
    let mut found = 0;
    for n in 0..40 {
        let (mut w, mut s) = setup();
        offer(&mut w, &mut s, &u);
        let at = w.flash().writes + n;
        w.flash().loss = Some((at, Loss::After));
        transfer(&mut w, &u);
        w.link();
        w.tick();
        if !w.flash().dead || product(&mut w).installs > 0 {
            continue;
        }
        // The stored state is "trial boot".
        let record = courier_core::io::StorageKey {
            area: courier_core::io::Area::Blob,
            id: 0x100,
        };
        if w.flash().records[&record][1] != FwState::TrialBoot as u8 {
            continue;
        }
        found += 1;
        boot(&mut w);
        assert_eq!(w.dev.fw_state(), FwState::TrialBoot);
        assert_eq!(product(&mut w).installs, 1);
        boot(&mut w);
        assert_eq!(product(&mut w).primary[..IMAGE_LEN], u.image);
        // The image does not confirm. The device does not try a second time.
        boot(&mut w);
        assert_eq!(w.dev.fw_state(), FwState::RolledBack);
        assert_eq!(product(&mut w).installs, 1);
    }
    assert_eq!(found, 1);
}

/// The device reports success only from the new image.
#[test]
fn no_confirmation_before_the_reboot() {
    let (mut w, mut s) = setup();
    let u = update(1, 11, image([1, 2], 11), true);
    offer(&mut w, &mut s, &u);
    load(&mut w, &u.blob());
    w.link();
    w.tick();
    assert_eq!(w.dev.fw_state(), FwState::TrialBoot);
    assert_eq!(
        w.dev.fw_trial_result(TrialResult::Passed),
        Err(Error::Invalid)
    );
    assert_eq!(w.dev.fw_state(), FwState::TrialBoot);
}

/// A power loss at each write of a cancel does not leave an update that never continues.
#[test]
fn power_loss_during_a_cancel() {
    let mut n = 0;
    loop {
        for loss in [Loss::Before, Loss::After] {
            let (mut w, mut s) = setup();
            let u = update(1, 11, image([1, 2], 11), true);
            offer(&mut w, &mut s, &u);
            reports(&mut w, &mut s);
            let mut b = [0u8; 32];
            let c = FwControl {
                action: FwAction::Cancel,
                sequence: 11,
            };
            let len = c.encode(&mut b).unwrap();
            let send = |w: &mut World, s: &mut Srv, echo: Option<&[u8]>| {
                let b = body(&FW_URI_PATH, Some(CF_CBOR), echo, &b[..len]);
                let m = s.request_body(CODE_POST, &b);
                s.outbox.push(m);
                w.online(&mut [s]);
            };
            w.advance(ms(400_000));
            send(&mut w, &mut s, None);
            let echo = s.answers.last().unwrap().2.clone().unwrap();
            w.advance(ms(1000));
            let at = w.flash().writes + n;
            w.flash().loss = Some((at, loss));
            send(&mut w, &mut s, Some(&echo));
            if !w.flash().dead {
                assert!(n > 2, "{n}");
                return;
            }
            boot(&mut w);
            w.advance(ms(400_000));
            match w.dev.fw_state() {
                FwState::Idle => assert!(w.dev.core.blob.job.is_none()),
                _ => {
                    load(&mut w, &u.blob());
                    w.link();
                    w.tick();
                    assert_eq!(w.dev.fw_state(), FwState::TrialBoot, "write {n} {loss:?}");
                }
            }
        }
        n += 1;
    }
}

/// Serves units until the transfer ends or the power fails.
fn transfer(w: &mut World, u: &Update) {
    let blob = u.blob();
    let mut next = begin(w);
    while let Some(units) = next {
        for unit in units {
            send_unit(w, unit, blob.unit(unit));
            if w.flash().dead {
                // The power can fail while the block is written. Without its record the block
                // does not count, and the device loads it again.
                let job = courier_core::io::StorageKey {
                    area: courier_core::io::Area::Blob,
                    id: 0,
                };
                let known = w
                    .flash()
                    .records
                    .get(&job)
                    .is_none_or(|r| r[22 + unit as usize / 8] & (0x80 >> (unit % 8)) != 0);
                if unit > 0 && !known {
                    let at = (unit as usize - 1) * 4096;
                    product(w).secondary[at + 50..at + 100].fill(0xee);
                }
                return;
            }
        }
        next = want(w);
    }
}

/// A power loss at each write between the offer and the confirmed image. The server repeats an
/// offer that the device did not accept. In every case the device ends with the confirmed new
/// image, and at every boot it runs a complete image.
#[test]
fn power_loss_at_each_step() {
    let old = image([1, 2], 10);
    let u = update(1, 11, image([1, 2], 11), true);
    let run = |loss: Option<(usize, Loss)>| {
        let (mut w, mut s) = setup();
        let start = w.flash().writes;
        w.flash().loss = loss.map(|(n, l)| (start + n, l));
        let mut lost = false;
        for step in 0.. {
            assert!(step < 40, "{loss:?}: {:?}", w.dev.fw_state());
            if w.flash().dead {
                lost = true;
                boot(&mut w);
            }
            let p = product(&mut w);
            let new = p.primary[..IMAGE_LEN] == u.image;
            assert!(
                new || p.primary[..IMAGE_LEN] == old,
                "{loss:?}: damaged image"
            );
            assert!(p.installs <= 2);
            match w.dev.fw_state() {
                FwState::Idle | FwState::RolledBack => offer(&mut w, &mut s, &u),
                FwState::Accepted | FwState::Loading => {
                    w.advance(ms(1_000_000));
                    transfer(&mut w, &u);
                    w.link();
                    w.tick();
                }
                FwState::ImageVerified => w.tick(),
                FwState::TrialBoot if new => {
                    product(&mut w).trial = false;
                    // The write can fail. Then the next boot tries again.
                    let _ = w.dev.fw_trial_result(TrialResult::Passed);
                }
                FwState::TrialBoot => {
                    assert!(product(&mut w).pending || w.flash().dead, "{loss:?}");
                    boot(&mut w);
                }
                FwState::Confirmed => {
                    assert!(new, "{loss:?}: confirmed, but the old image runs");
                    break;
                }
                state => panic!("{loss:?}: {state:?}"),
            }
        }
        let writes = w.flash().writes - start;
        boot(&mut w);
        assert_eq!(product(&mut w).primary[..IMAGE_LEN], u.image);
        assert_eq!(w.dev.core.fw.sequences(), (11, 11));
        assert!(w.dev.core.blob.job.is_none());
        (lost, writes)
    };
    let (_, writes) = run(None);
    assert!(writes > 20, "{writes}");
    for n in 0..writes {
        for l in [Loss::Before, Loss::After] {
            let (lost, _) = run(Some((n, l)));
            assert!(lost, "write {n} of {writes}");
        }
    }
    std::println!("{writes} writes, 2 kinds of power loss each");
}
