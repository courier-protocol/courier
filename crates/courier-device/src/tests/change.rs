//! Change of server (Section 8.6).

use super::world::*;
use crate::*;
use courier_core::cbor::CtlDown;
use std::vec::Vec;

fn setup() -> (World, Srv, Srv) {
    let mut a = server("a.example.com");
    let w = World::active(&mut a);
    (w, a, server("bb.example.com"))
}

fn offer(s: &mut Srv, home: HomeRecord) {
    let m = s.control(&CtlDown {
        home: Some(home),
        ..CtlDown::default()
    });
    s.outbox.push(m);
}

/// `home_version` in the last answer to a control request.
fn answered(s: &Srv) -> u64 {
    courier_core::cbor::CtlUp::decode(&s.answers.last().unwrap().1)
        .unwrap()
        .home_version
}

fn has(w: &World, name: &str) -> bool {
    (0..2).any(|b| {
        w.dev
            .home(BindingId(b))
            .is_some_and(|h| h.name.as_str() == name)
    })
}

#[test]
fn new_key_of_the_same_server() {
    let (mut w, mut a, _) = setup();
    let old = a.cur();
    // The version must be higher.
    let next = Srv::new("a.example.com", 4242, &a.cred_i);
    let home = a.home(1);
    offer(
        &mut a,
        HomeRecord {
            cred_r: next.home(1).cred_r,
            ..home
        },
    );
    w.online(&mut [&mut a]);
    assert_eq!(answered(&a), 1);
    assert_eq!(w.dev.home(B0).unwrap().cred_r, a.home(1).cred_r);

    offer(&mut a, next.home(2));
    // The server uses the new key from now on.
    let home = next.home(2);
    (a.key, a.cred_r) = (next.key, next.cred_r);
    w.online(&mut [&mut a]);
    assert_eq!(answered(&a), 2);
    w.advance(ms(400_000));
    w.online(&mut [&mut a]);
    assert_eq!(w.dev.home(B0).unwrap().cred_r, home.cred_r);
    assert_ne!(a.cur(), old);
    assert!(!w.app.events.iter().any(|e| e.1 == BindingEvent::Created));
}

#[test]
fn move_to_another_server() {
    let (mut w, mut a, mut b) = setup();
    offer(&mut a, b.home(2));
    w.online(&mut [&mut a]);
    assert_eq!(answered(&a), 2);
    assert_eq!(w.app.events, [(B1, BindingEvent::Created)]);
    assert_eq!(w.ble.sets.len(), 2);
    // The old binding works until the release is confirmed.
    w.send(B0, b"to a");
    w.online(&mut [&mut a, &mut b]);
    assert_eq!(a.got, [b"to a"]);
    assert!(a.ctl_ups.last().unwrap().release);
    assert!(!b.ctl_ups.iter().any(|c| c.release));
    assert!(!has(&w, "a.example.com") && w.dev.is_active(B1));
    assert_eq!(w.app.events.last(), Some(&(B0, BindingEvent::Deleted)));
    w.reboot();
    assert!(!has(&w, "a.example.com") && w.dev.is_active(B1));
    w.send(B1, b"to b");
    w.online(&mut [&mut b]);
    assert_eq!(b.got, [b"to b"]);
}

#[test]
fn old_server_never_confirms_the_release() {
    let (mut w, mut a, mut b) = setup();
    offer(&mut a, b.home(2));
    w.online(&mut [&mut a]);
    let start = w.now;
    w.online(&mut [&mut b]);
    let id = w.send(B0, b"lost");
    w.live(hours(14 * 24 - 1), &mut [&mut b]);
    assert!(has(&w, "a.example.com"));
    w.reboot();
    let _ = start;
    w.advance(hours(2));
    assert!(!has(&w, "a.example.com") && w.dev.is_active(B1));
    assert!(w.app.done.contains(&(id, None)));
}

#[test]
fn new_server_never_answers() {
    let (mut w, mut a, b) = setup();
    offer(&mut a, b.home(2));
    w.online(&mut [&mut a]);
    w.live(hours(14 * 24 - 1), &mut [&mut a]);
    assert!(has(&w, "bb.example.com"));
    w.advance(hours(2));
    assert!(!has(&w, "bb.example.com") && w.dev.is_active(B0));
    assert_eq!(w.app.events.last(), Some(&(B1, BindingEvent::Deleted)));
    // The old binding stays usable, and the next record starts a new change.
    offer(&mut a, b.home(3));
    w.online(&mut [&mut a]);
    assert!(has(&w, "bb.example.com"));
}

#[test]
fn a_newer_record_replaces_the_change_in_progress() {
    let (mut w, mut a, b) = setup();
    let mut c = server("ccc.example.com");
    offer(&mut a, b.home(2));
    w.online(&mut [&mut a]);
    w.live(hours(13 * 24), &mut [&mut a]);
    offer(&mut a, c.home(3));
    w.online(&mut [&mut a]);
    assert!(!has(&w, "bb.example.com") && has(&w, "ccc.example.com"));
    // The 14 days start again.
    w.live(hours(13 * 24), &mut [&mut a]);
    assert!(has(&w, "ccc.example.com"));
    // Back to the own name: the created binding goes away.
    let own = a.home(4);
    offer(&mut a, own);
    w.online(&mut [&mut a]);
    assert!(!has(&w, "ccc.example.com") && has(&w, "a.example.com"));
    offer(&mut a, c.home(5));
    w.online(&mut [&mut a, &mut c]);
    w.advance(ms(400_000));
    w.online(&mut [&mut a, &mut c]);
    assert!(has(&w, "ccc.example.com") && !has(&w, "a.example.com"));
}

fn two() -> (World, Srv, Srv) {
    let mut a = server("a.example.com");
    let mut b = server("bb.example.com");
    let mut w = World::fresh(&a);
    w.dev.provision_binding(w.now, &b.home(1)).unwrap();
    w.tick();
    w.online(&mut [&mut a, &mut b]);
    assert!(w.dev.is_active(B0) && w.dev.is_active(B1));
    (w, a, b)
}

#[test]
fn no_free_binding() {
    let (mut w, mut a, mut b) = two();
    offer(&mut a, server("ccc.example.com").home(9));
    w.online(&mut [&mut a, &mut b]);
    assert_eq!(
        answered(&a),
        1,
        "the server sees that the device did not adopt the record"
    );
    assert!(has(&w, "a.example.com") && has(&w, "bb.example.com"));
}

#[test]
fn record_with_the_name_of_another_binding() {
    let (mut w, mut a, mut b) = two();
    // Server A names B with its own key. The credentials of B must not change.
    let forged = Srv::new("bb.example.com", 666, &a.cred_i);
    offer(&mut a, forged.home(9));
    w.online(&mut [&mut a, &mut b]);
    assert!(!has(&w, "a.example.com"), "step 5: the device released A");
    let left = (0..2).find_map(|i| w.dev.home(BindingId(i))).unwrap();
    assert_eq!(left.cred_r, b.home(1).cred_r);
    assert_eq!(left.version, 1);
}

#[test]
fn unusable_records_are_ignored() {
    let (mut w, mut a, b) = setup();
    let mut home = b.home(2);
    home.cred_r[0].truncate(20);
    offer(&mut a, home);
    w.online(&mut [&mut a]);
    assert_eq!(answered(&a), 1);
    assert!(w.app.events.is_empty());
    let v: Vec<_> = (0..2)
        .filter(|i| w.dev.home(BindingId(*i)).is_some())
        .collect();
    assert_eq!(v, [0]);
}

/// State after `delete_binding` in which the ignored removals of the uplink records failed.
fn delete_with_failed_removals(w: &mut World) {
    use courier_core::io::Area;
    let kept: Vec<_> = w
        .flash()
        .records
        .iter()
        .filter(|(k, _)| k.area == Area::Uplink)
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    assert!(!kept.is_empty());
    let _ = w.dev.core.delete_binding(0, &mut |_| {});
    for (k, v) in kept {
        w.flash().records.insert(k, v);
    }
}

fn never_reaches(w: &mut World, b: &mut Srv, text: &[u8]) {
    w.advance(ms(1000));
    for _ in 0..4 {
        w.online(&mut [&mut *b]);
        w.advance(ms(400_000));
    }
    assert!(w.dev.is_active(B0));
    assert!(!b.got.contains(&text.to_vec()), "server b got {:?}", b.got);
}

/// Review finding: an uplink record of a deleted binding survived a failed removal, and the
/// next binding in this place sent it to its server.
#[test]
fn uplink_of_a_deleted_binding_does_not_go_to_the_next_server() {
    // The new binding is created before the reboot.
    let (mut w, _a, mut b) = setup();
    w.send(B0, b"secret of a");
    delete_with_failed_removals(&mut w);
    let now = w.now;
    assert_eq!(w.dev.provision_binding(now, &b.home(1)), Ok(B0));
    w.reboot();
    never_reaches(&mut w, &mut b, b"secret of a");

    // The reboot restores the uplink into the queue before the new binding exists.
    let (mut w, _a, mut b) = setup();
    w.send(B0, b"secret of a");
    delete_with_failed_removals(&mut w);
    w.reboot();
    w.advance(ms(1000));
    let now = w.now;
    assert_eq!(w.dev.provision_binding(now, &b.home(1)), Ok(B0));
    never_reaches(&mut w, &mut b, b"secret of a");
    w.reboot();
    never_reaches(&mut w, &mut b, b"secret of a");
}

/// If the old records cannot be erased, no binding is created. All other writes work.
#[test]
fn no_new_binding_while_old_uplink_records_cannot_be_erased() {
    let (mut w, _a, mut b) = setup();
    w.send(B0, b"secret of a");
    delete_with_failed_removals(&mut w);
    w.flash().stuck = Some(courier_core::io::Area::Uplink);
    let now = w.now;
    assert_eq!(
        w.dev.provision_binding(now, &b.home(1)),
        Err(Error::Storage)
    );
    assert!(w.dev.home(B0).is_none());
    w.reboot();
    assert!(w.dev.home(B0).is_none());
    // The storage works again.
    w.flash().stuck = None;
    let now = w.now;
    assert_eq!(w.dev.provision_binding(now, &b.home(1)), Ok(B0));
    never_reaches(&mut w, &mut b, b"secret of a");
}
