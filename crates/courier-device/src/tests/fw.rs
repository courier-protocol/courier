//! Firmware update reception (Appendix A). The manifest check is a function of the test
//! application: it knows a list of envelopes. No SUIT processing exists.

use super::blob::{blob, load, Blob};
use super::world::*;
use crate::*;
use courier_core::coap::*;
use courier_core::consts::*;
use courier_core::fw::*;
use std::vec::Vec;

struct Update {
    envelope: Vec<u8>,
    blob: Blob,
    seq: u64,
}

fn update(w: &mut World, seq: u64, tag: u8) -> Update {
    let b = blob(9000, tag);
    let envelope = [b"suit", &seq.to_be_bytes()[..], &[tag]].concat();
    let m = FwManifest {
        sequence: seq,
        digest: [tag; 32],
        image_digest: [tag ^ 0xff; 32],
        image_size: 9000,
        fetch: FetchArgs {
            blob_id: b.id,
            size: 9000,
            counter: Some([7; 16]),
        },
    };
    w.app.manifests.insert(envelope.clone(), m);
    Update {
        envelope,
        blob: b,
        seq,
    }
}

fn setup() -> (World, Srv) {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    w.dev.fw_set_running(10, [1; 32]).unwrap();
    (w, s)
}

/// Sends a request to the firmware resource. Returns the code of the response.
fn post(w: &mut World, s: &mut Srv, payload: &[u8], echo: Option<&[u8]>) -> u8 {
    w.advance(ms(400_000));
    let m = s.request_body(CODE_POST, &body(&FW_URI_PATH, Some(CF_CBOR), echo, payload));
    s.outbox.push(m);
    w.online(&mut [s]);
    s.answers.last().unwrap().0
}

fn offer(
    w: &mut World,
    s: &mut Srv,
    u: &Update,
    install: Option<Install>,
    check: Option<u32>,
) -> u8 {
    let mut b = [0u8; 400];
    let o = FwOffer {
        envelope: &u.envelope,
        cek: Some([5; 16]),
        install,
        server_check_h: check,
    };
    let n = o.encode(&mut b).unwrap();
    post(w, s, &b[..n], None)
}

fn control(w: &mut World, s: &mut Srv, action: FwAction, sequence: u64) -> u8 {
    let mut b = [0u8; 32];
    let n = FwControl { action, sequence }.encode(&mut b).unwrap();
    assert_eq!(
        post(w, s, &b[..n], None),
        CODE_UNAUTHORIZED,
        "fw-control needs Echo"
    );
    let echo = s.answers.last().unwrap().2.clone().unwrap();
    // The value is valid for 30 s.
    w.advance(ms(1000));
    let m = s.request_body(
        CODE_POST,
        &body(&FW_URI_PATH, Some(CF_CBOR), Some(&echo), &b[..n]),
    );
    s.outbox.push(m);
    w.online(&mut [s]);
    s.answers.last().unwrap().0
}

/// Delivers all waiting reports. Returns sequence, state and error since the last call.
fn reports(w: &mut World, s: &mut Srv) -> Vec<(u64, u64, Option<i32>)> {
    while w.dev.state() != DeviceState::Idle {
        w.advance(ms(400_000));
        w.online(&mut [s]);
    }
    core::mem::take(&mut s.statuses)
        .iter()
        .map(|p| {
            let f = FwStatus::decode(p).unwrap();
            assert_eq!(f.running, Some([9; 8]));
            (f.sequence, f.state as u64, f.error)
        })
        .collect()
}

#[test]
fn update_with_immediate_installation() {
    let (mut w, mut s) = setup();
    let u = update(&mut w, 11, 2);
    assert_eq!(offer(&mut w, &mut s, &u, None, None), CODE_CHANGED);
    assert_eq!(w.dev.fw_state(), FwState::Loading);
    load(&mut w, &u.blob);
    w.link();
    w.tick();
    assert_eq!(w.app.fw_log, ["install"]);
    assert_eq!(w.dev.fw_state(), FwState::TrialBoot);
    assert!(w.app.keys.iter().all(|k| *k == Some([5; 16])));
    assert_eq!(
        w.app
            .blocks
            .values()
            .flatten()
            .copied()
            .collect::<Vec<u8>>(),
        u.blob.data
    );
    w.reboot();
    w.dev.fw_trial_result(TrialResult::Passed).unwrap();
    w.tick();
    assert_eq!(w.dev.fw_state(), FwState::Confirmed);
    assert_eq!(
        w.dev.fw_trial_result(TrialResult::Passed),
        Err(Error::Invalid)
    );
    // Each change of state is reported once: accepted, loading, verified, trial, confirmed.
    let r: Vec<_> = reports(&mut w, &mut s).iter().map(|r| (r.0, r.1)).collect();
    assert_eq!(r, [(11, 1), (11, 2), (11, 3), (11, 5), (11, 6)]);
}

#[test]
fn installation_waits_for_activate() {
    let (mut w, mut s) = setup();
    let u = update(&mut w, 11, 2);
    offer(&mut w, &mut s, &u, Some(Install::Wait), None);
    assert_eq!(
        control(&mut w, &mut s, FwAction::Activate, 11),
        CODE_CONFLICT,
        "not loaded yet"
    );
    load(&mut w, &u.blob);
    w.link();
    w.advance(hours(1));
    assert_eq!(w.dev.fw_state(), FwState::WaitingForActivation);
    assert!(w.app.fw_log.is_empty());
    assert_eq!(
        control(&mut w, &mut s, FwAction::Activate, 12),
        CODE_CONFLICT
    );
    assert_eq!(
        control(&mut w, &mut s, FwAction::Activate, 11),
        CODE_CHANGED
    );
    assert_eq!(w.app.fw_log, ["install"]);
    assert_eq!(
        control(&mut w, &mut s, FwAction::Cancel, 11),
        CODE_CONFLICT,
        "too late"
    );
}

#[test]
fn sequence_numbers() {
    let (mut w, mut s) = setup();
    reports(&mut w, &mut s);
    let old = update(&mut w, 9, 3);
    let other = update(&mut w, 10, 4);
    for u in [&old, &other] {
        assert_eq!(offer(&mut w, &mut s, u, None, None), CODE_CHANGED);
        assert_eq!(w.dev.fw_state(), FwState::Idle);
        assert_eq!(
            reports(&mut w, &mut s),
            [(u.seq, 8, Some(fw_error::SEQUENCE))]
        );
    }
    // An accepted number blocks the lower ones. The same manifest continues.
    let u12 = update(&mut w, 12, 5);
    let u11 = update(&mut w, 11, 6);
    let twin = update(&mut w, 12, 7);
    offer(&mut w, &mut s, &u12, None, None);
    reports(&mut w, &mut s);
    offer(&mut w, &mut s, &u12, None, None);
    assert_eq!(reports(&mut w, &mut s), []);
    for u in [&u11, &twin] {
        offer(&mut w, &mut s, u, None, None);
        assert_eq!(
            reports(&mut w, &mut s),
            [(u.seq, 8, Some(fw_error::SEQUENCE))]
        );
    }
    assert_eq!(w.dev.fw_state(), FwState::Loading);
    // Cancel sets the accepted number back.
    assert_eq!(control(&mut w, &mut s, FwAction::Cancel, 12), CODE_CHANGED);
    assert_eq!(w.dev.fw_state(), FwState::Idle);
    assert!(w.dev.core.blob.job.is_none());
    offer(&mut w, &mut s, &u11, None, None);
    assert_eq!(w.dev.fw_state(), FwState::Loading);
    // A higher number replaces the transfer.
    offer(&mut w, &mut s, &u12, None, None);
    assert_eq!(w.dev.core.blob.job.unwrap().id, u12.blob.id);
}

#[test]
fn rejected_offers() {
    let (mut w, mut s) = setup();
    let u = update(&mut w, 11, 2);
    // Unknown envelope: the application did not verify it.
    let foreign = Update {
        envelope: b"other".to_vec(),
        blob: blob(10, 0),
        seq: 0,
    };
    offer(&mut w, &mut s, &foreign, None, None);
    assert_eq!(reports(&mut w, &mut s), [(0, 8, Some(77))]);
    // An encrypted image without a key.
    let mut b = [0u8; 100];
    let n = FwOffer {
        envelope: &u.envelope,
        cek: None,
        install: None,
        server_check_h: None,
    }
    .encode(&mut b)
    .unwrap();
    post(&mut w, &mut s, &b[..n], None);
    assert_eq!(reports(&mut w, &mut s), [(11, 8, Some(fw_error::BLOB))]);
    // The application loads another blob.
    w.dev.request_blob(B0, [1; 16], 5000).unwrap();
    offer(&mut w, &mut s, &u, None, None);
    assert_eq!(reports(&mut w, &mut s), [(11, 8, Some(fw_error::BUSY))]);
    w.dev.cancel_blob().unwrap();
    // Not CBOR, no Content-Format, a wrong method.
    assert_eq!(post(&mut w, &mut s, b"\xff", None), CODE_BAD_REQUEST);
    for (code, cf, want) in [
        (1, Some(CF_CBOR), CODE_METHOD_NOT_ALLOWED),
        (CODE_POST, None, 0x8f),
    ] {
        w.advance(ms(400_000));
        let m = s.request_body(code, &body(&FW_URI_PATH, cf, None, &b[..n]));
        s.outbox.push(m);
        w.online(&mut [&mut s]);
        assert_eq!(s.answers.last().unwrap().0, want);
    }
    assert_eq!(w.dev.fw_state(), FwState::Idle);
}

#[test]
fn wrong_image_and_failed_local_test() {
    let (mut w, mut s) = setup();
    let u = update(&mut w, 11, 2);
    offer(&mut w, &mut s, &u, None, None);
    w.app.image_ok = false;
    load(&mut w, &u.blob);
    w.link();
    assert_eq!(w.dev.fw_state(), FwState::Rejected);
    assert!(w.app.fw_log.is_empty());
    assert_eq!(
        reports(&mut w, &mut s).last(),
        Some(&(11, 8, Some(fw_error::IMAGE)))
    );

    w.app.image_ok = true;
    w.app.blocks.clear();
    offer(&mut w, &mut s, &u, None, None);
    load(&mut w, &u.blob);
    w.link();
    w.tick();
    w.reboot();
    w.dev.fw_trial_result(TrialResult::Failed).unwrap();
    w.tick();
    assert_eq!(w.dev.fw_state(), FwState::RolledBack);
    assert_eq!(
        reports(&mut w, &mut s).last(),
        Some(&(11, 7, Some(fw_error::LOCAL_TEST)))
    );
    // The accepted number is the confirmed one again. A new offer starts a new transfer.
    let lower = update(&mut w, 11, 8);
    offer(&mut w, &mut s, &lower, None, None);
    assert_eq!(w.dev.fw_state(), FwState::Loading);
}

#[test]
fn server_check() {
    for contact in [true, false] {
        let (mut w, mut s) = setup();
        let u = update(&mut w, 11, 2);
        offer(&mut w, &mut s, &u, None, Some(96));
        load(&mut w, &u.blob);
        w.link();
        w.tick();
        w.reboot();
        w.dev.fw_trial_result(TrialResult::Passed).unwrap();
        w.tick();
        if contact {
            w.online(&mut [&mut s]);
        }
        w.advance(hours(90));
        assert_eq!(w.app.fw_log, ["install"]);
        w.advance(hours(10));
        if contact {
            assert_eq!(
                (w.app.fw_log.len(), w.dev.fw_state()),
                (1, FwState::Confirmed)
            );
            continue;
        }
        assert_eq!(w.app.fw_log, ["install", "restore"]);
        assert_eq!(w.dev.fw_state(), FwState::RolledBack);
        w.reboot();
        assert_eq!(
            reports(&mut w, &mut s).last(),
            Some(&(11, 7, Some(fw_error::NO_SERVER)))
        );
        // This rollback does not block the digest.
        w.app.blocks.clear();
        offer(&mut w, &mut s, &u, None, None);
        assert_eq!(w.dev.fw_state(), FwState::Loading);
    }
}

/// A device that cannot restore a confirmed image refuses the server check before the transfer.
#[test]
fn server_check_needs_a_device_that_can_restore() {
    let (mut w, mut s) = setup();
    w.app.no_restore = true;
    let u = update(&mut w, 11, 2);
    offer(&mut w, &mut s, &u, None, Some(96));
    assert_eq!(
        reports(&mut w, &mut s),
        [(11, 8, Some(fw_error::NO_RESTORE))]
    );
    assert_eq!(w.dev.fw_confirmed_sequence(), 10);
    offer(&mut w, &mut s, &u, None, None);
    assert_eq!(w.dev.fw_state(), FwState::Loading);
}

/// Without key 4 a missing contact is no reason for a rollback (rule 4).
#[test]
fn no_rollback_without_server_check() {
    let (mut w, mut s) = setup();
    let u = update(&mut w, 11, 2);
    offer(&mut w, &mut s, &u, None, None);
    load(&mut w, &u.blob);
    w.link();
    w.tick();
    w.reboot();
    w.dev.fw_trial_result(TrialResult::Passed).unwrap();
    w.advance(hours(24 * 40));
    assert_eq!(w.dev.fw_state(), FwState::Confirmed);
    assert_eq!(w.app.fw_log, ["install"]);
}

#[test]
fn one_progress_message_per_day() {
    let (mut w, mut s) = setup();
    let u = update(&mut w, 11, 2);
    offer(&mut w, &mut s, &u, None, None);
    reports(&mut w, &mut s);
    w.live(hours(23), &mut [&mut s]);
    assert!(s.statuses.is_empty());
    w.live(hours(48), &mut [&mut s]);
    assert_eq!(s.statuses.len(), 2);
}

#[test]
fn malformed_record_does_not_reset_the_sequence_numbers() {
    let (mut w, _s) = setup();
    for r in w
        .flash()
        .records
        .values_mut()
        .filter(|r| r.len() > 100 && r[0] == 1 && r[2] == 0xff)
    {
        r[0] = 9;
    }
    w.reboot();
    assert!(w.ble.sets.is_empty(), "the device does not start");
}

#[test]
fn power_loss_at_each_write() {
    for n in 0..40 {
        for loss in [Loss::Before, Loss::After] {
            let (mut w, mut s) = setup();
            let u = update(&mut w, 11, 2);
            offer(&mut w, &mut s, &u, None, None);
            let at = w.flash().writes + n;
            w.flash().loss = Some((at, loss));
            load(&mut w, &u.blob);
            w.tick();
            w.reboot();
            w.advance(ms(1000));
            for _ in 0..3 {
                if w.dev.fw_state() == FwState::Loading {
                    load(&mut w, &u.blob);
                    w.link();
                    w.tick();
                }
            }
            assert_eq!(w.dev.fw_state(), FwState::TrialBoot, "write {n} {loss:?}");
        }
    }
}

/// Review finding: the accepted number went back to the confirmed number when the binding of
/// the offer ended. Rule 2 permits that only after a failed local test or a cancel.
#[test]
fn accepted_number_stays_when_the_binding_ends() {
    let (mut w, mut s) = setup();
    reports(&mut w, &mut s);
    let u12 = update(&mut w, 12, 5);
    let u11 = update(&mut w, 11, 6);
    offer(&mut w, &mut s, &u12, None, None);
    assert_eq!(w.dev.core.fw.sequences(), (12, 10));
    w.dev.core.forget_fw_of(0);
    assert_eq!(w.dev.fw_state(), FwState::Idle);
    assert_eq!(w.dev.core.fw.sequences(), (12, 10));
    // A signed manifest with a lower number is rejected after that.
    reports(&mut w, &mut s);
    offer(&mut w, &mut s, &u11, None, None);
    assert_eq!(w.dev.fw_state(), FwState::Idle);
    assert_eq!(reports(&mut w, &mut s), [(11, 8, Some(fw_error::SEQUENCE))]);
    // The same manifest continues.
    assert_eq!(offer(&mut w, &mut s, &u12, None, None), CODE_CHANGED);
    assert_ne!(w.dev.fw_state(), FwState::Idle);
    assert_eq!(w.dev.core.fw.sequences(), (12, 10));
}

/// Review finding: the bootloader restored the previous image, and the write of the record
/// "rolled back" failed. The state stayed "trial boot", and the passed local test of the
/// previous image recorded the new sequence number as confirmed.
#[test]
fn previous_image_cannot_confirm_after_a_failed_write() {
    let mut stayed_in_trial = 0;
    for n in 0..8 {
        let (mut w, mut s) = setup();
        let u = update(&mut w, 11, 2);
        offer(&mut w, &mut s, &u, None, None);
        load(&mut w, &u.blob);
        w.link();
        w.tick();
        assert_eq!(w.dev.fw_state(), FwState::TrialBoot);

        // The reboot ends in the previous image. One write of this boot fails.
        let mut flash = core::mem::take(w.flash());
        flash.fail_once = Some(flash.writes + n);
        w.app.new_image_runs = Some(false);
        w.boot_with(flash);
        // The local test reports before the next event.
        if w.dev.fw_confirmed_sequence() == 0 {
            // The failed write stopped the start. The device has no state before the next boot.
            assert_eq!(
                w.dev.fw_trial_result(TrialResult::Passed),
                Err(Error::Invalid)
            );
            continue;
        }
        if w.dev.fw_state() == FwState::TrialBoot {
            stayed_in_trial += 1;
        }
        assert_eq!(
            w.dev.fw_trial_result(TrialResult::Passed),
            Err(Error::Invalid),
            "write {n}"
        );
        assert_eq!(w.dev.fw_confirmed_sequence(), 10, "write {n}");
        // The device writes the record at a later step.
        w.advance(ms(1000));
        assert_eq!(w.dev.fw_state(), FwState::RolledBack, "write {n}");
        assert_eq!(w.dev.fw_confirmed_sequence(), 10, "write {n}");
        assert_eq!(
            reports(&mut w, &mut s).last(),
            Some(&(11, 7, Some(fw_error::LOCAL_TEST)))
        );
        // The release is not blocked: the same manifest is accepted again.
        assert_eq!(offer(&mut w, &mut s, &u, None, None), CODE_CHANGED);
        assert_eq!(w.dev.fw_state(), FwState::Loading);
    }
    assert!(stayed_in_trial > 0, "no write of the record failed");
}

/// The server lost its contexts while a status message waited. The device sends the status in a
/// new message after the recovery.
#[test]
fn a_status_message_survives_the_loss_of_the_contexts() {
    for reboot in [false, true] {
        let (mut w, mut s) = setup();
        let u = update(&mut w, 11, 2);
        assert_eq!(offer(&mut w, &mut s, &u, None, None), CODE_CHANGED);
        reports(&mut w, &mut s);
        load(&mut w, &u.blob);
        assert_eq!(w.dev.fw_state(), FwState::TrialBoot);
        // The status leaves the device under the context that the server is about to lose.
        w.advance(ms(400_000));
        w.offline();
        s.lose_contexts();
        s.statuses.clear();
        if reboot {
            w.reboot();
            w.dev.fw_trial_result(TrialResult::Passed).unwrap();
        }
        s.lost = true;
        for _ in 0..40 {
            w.advance(hours(1));
            w.online(&mut [&mut s]);
        }
        let states: Vec<_> = s
            .statuses
            .iter()
            .map(|p| FwStatus::decode(p).unwrap().state)
            .collect();
        // The lost message had the status "image verified". After a restart the device does not know
        // it any more and reports the present state in its place.
        use FwState::{Confirmed, ImageVerified, TrialBoot};
        if reboot {
            assert_eq!(states, [Confirmed, TrialBoot, Confirmed]);
        } else {
            assert_eq!(states, [ImageVerified, TrialBoot]);
        }
    }
}
