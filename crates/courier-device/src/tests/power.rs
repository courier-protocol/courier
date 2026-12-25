//! Power loss at every write (Sections 4.5, 5.4, 8.3, 8.4, 8.6, 8.7).
//!
//! Each scenario runs once per write and kind of loss. After the reboot the device must reach the
//! same result, and no key is used for two different messages.

use super::world::*;
use crate::*;
use courier_core::cbor::CtlDown;
use courier_core::coap::Message;
use std::collections::BTreeMap;
use std::vec::Vec;

/// Every request of the device by its `kid`. One `kid` belongs to one byte string (Section 8.4).
#[derive(Default)]
struct Kids(BTreeMap<Vec<u8>, Vec<u8>>);

impl Kids {
    fn check(&mut self, msgs: &[Vec<u8>]) {
        for m in msgs {
            let msg = Message::parse(m).unwrap();
            let Some(o) = msg
                .oscore_option()
                .filter(|_| courier_core::coap::is_request(msg.code))
            else {
                continue;
            };
            let old = self.0.insert(o.to_vec(), m.clone());
            assert!(
                old.is_none_or(|x| x == *m),
                "two messages under one context"
            );
        }
    }
}

/// Runs `step` with a power loss at each write, then `after`.
fn each_write(
    prepare: impl Fn() -> (World, Vec<Srv>),
    step: impl Fn(&mut World, &mut Vec<Srv>) -> Vec<Vec<u8>>,
    after: impl Fn(&mut World, &mut Vec<Srv>, &mut dyn FnMut(&[Vec<u8>])),
) -> usize {
    let (mut w, mut s) = prepare();
    let before = w.flash().writes;
    step(&mut w, &mut s);
    let writes = w.flash().writes - before;
    assert!(writes > 0);
    for n in 0..writes {
        for loss in [Loss::Before, Loss::After] {
            let mut kids = Kids::default();
            let (mut w, mut s) = prepare();
            let at = w.flash().writes + n;
            w.flash().loss = Some((at, loss));
            kids.check(&step(&mut w, &mut s));
            assert!(w.flash().dead, "write {n}");
            w.reboot();
            w.advance(ms(100_000));
            after(&mut w, &mut s, &mut |m| kids.check(m));
        }
    }
    writes
}

/// Several online sessions, with time for the re-offer timers.
fn settle(w: &mut World, s: &mut [Srv], check: &mut dyn FnMut(&[Vec<u8>])) {
    for _ in 0..12 {
        let mut refs: Vec<&mut Srv> = s.iter_mut().collect();
        check(&w.online(&mut refs));
        w.advance(ms(1_500_000));
    }
}

fn online(w: &mut World, s: &mut [Srv]) -> Vec<Vec<u8>> {
    let mut refs: Vec<&mut Srv> = s.iter_mut().collect();
    w.online(&mut refs)
}

#[test]
fn first_handshake() {
    let writes = each_write(
        || {
            let s = server("iot.example.com");
            (World::fresh(&s), Vec::from([s]))
        },
        |w, s| online(w, s),
        |w, s, check| {
            // Without a response the device replaces the session after 24 h.
            settle(w, s, check);
            w.advance(hours(24));
            settle(w, s, check);
            assert!(w.dev.is_active(B0));
            w.send(B0, b"works");
            check(&online(w, s));
            assert_eq!(s[0].got, [b"works"]);
        },
    );
    assert!(writes >= 8, "{writes}");
}

#[test]
fn uplink_and_downlink() {
    each_write(
        || {
            let mut s = server("iot.example.com");
            let mut w = World::active(&mut s);
            w.send(B0, b"first");
            (w, Vec::from([s]))
        },
        |w, s| {
            let m = s[0].request(b"down", None);
            s[0].outbox.push(m);
            online(w, s)
        },
        |w, s, check| {
            settle(w, s, check);
            // The server processed the uplink once, and the application got at least one result.
            assert_eq!(s[0].got, [b"first"]);
            assert!(!w.app.done.is_empty() && w.app.done.iter().all(|d| d.1.is_some()));
            assert!(w.app.requests.len() <= 1, "a request runs at most once");
            w.send(B0, b"second");
            check(&online(w, s));
            assert_eq!(s[0].got.len(), 2);
        },
    );
}

#[test]
fn key_update() {
    each_write(
        || {
            let mut s = server("iot.example.com");
            let mut w = World::active(&mut s);
            w.send(B0, b"old set");
            w.offline();
            (w, Vec::from([s]))
        },
        |w, s| {
            let m = s[0].control(&CtlDown {
                rekey: true,
                ..CtlDown::default()
            });
            s[0].outbox.push(m);
            online(w, s)
        },
        |w, s, check| {
            settle(w, s, check);
            w.advance(hours(24));
            settle(w, s, check);
            assert!(w.dev.is_active(B0));
            assert_eq!(s[0].got, [b"old set"]);
            w.send(B0, b"new");
            check(&online(w, s));
            assert_eq!(s[0].got.len(), 2);
        },
    );
}

#[test]
fn change_of_server() {
    each_write(
        || {
            let mut a = server("a.example.com");
            let w = World::active(&mut a);
            (w, Vec::from([a, server("bb.example.com")]))
        },
        |w, s| {
            let home = s[1].home(2);
            let m = s[0].control(&CtlDown {
                home: Some(home),
                ..CtlDown::default()
            });
            s[0].outbox.push(m);
            let mut out = online(w, s);
            if !w.flash().dead {
                out.extend(online(w, s));
            }
            out
        },
        |w, s, check| {
            settle(w, s, check);
            // The server repeats the record if the device did not adopt it.
            let version = |w: &World| {
                (0..2)
                    .filter_map(|b| w.dev.home(BindingId(b)))
                    .map(|h| h.version)
                    .max()
                    .unwrap()
            };
            if version(w) < 2 {
                let home = s[1].home(2);
                let m = s[0].control(&CtlDown {
                    home: Some(home),
                    ..CtlDown::default()
                });
                s[0].outbox.push(m);
            }
            settle(w, s, check);
            w.advance(hours(24));
            settle(w, s, check);
            let left: Vec<_> = (0..2)
                .filter_map(|b| w.dev.home(BindingId(b)).map(|h| (b, h.name.clone())))
                .collect();
            assert_eq!(left.len(), 1, "{left:?}");
            assert_eq!(left[0].1.as_str(), "bb.example.com");
            assert!(w.dev.is_active(BindingId(left[0].0)));
        },
    );
}

#[test]
fn local_claim() {
    each_write(
        || {
            let mut a = server("a.example.com");
            let mut w = World::active(&mut a);
            w.send(B0, b"x");
            w.ev(Event::ClaimAction);
            let new = server("bb.example.com");
            let mut t = server("tool");
            t.tool = true;
            t.ctl = CtlDown {
                claim_code: Some(CODE_CLAIM),
                home: Some(new.home(1)),
                ..CtlDown::default()
            };
            (w, Vec::from([t, new]))
        },
        |w, s| {
            let (t, _) = s.split_at_mut(1);
            online(w, t)
        },
        |w, s, check| {
            let name = w.dev.home(B0).unwrap().name.clone();
            if name.as_str() == "a.example.com" {
                // The claim did not take place. The old binding is complete.
                assert!(w.dev.is_active(B0));
                return;
            }
            settle(w, &mut s[1..], check);
            assert!(w.dev.is_active(B0) && w.dev.home(B1).is_none());
        },
    );
}

/// The reboot itself writes: the reservation of the counter and the control request.
#[test]
fn loss_during_the_reboot() {
    for n in 0..12 {
        for loss in [Loss::Before, Loss::After] {
            let mut s = [server("iot.example.com")];
            let mut w = World::active(&mut s[0]);
            w.send(B0, b"kept");
            let first = w.offline();
            let writes = w.flash().writes;
            // The loss point survives in the storage of the next boot.
            let mut flash = core::mem::take(w.flash());
            flash.loss = Some((writes + n, loss));
            let n0 = w.dev.eid_counter().unwrap();
            w.boot_with(flash);
            w.advance(ms(100_000));
            w.reboot();
            assert!(w.dev.eid_counter().unwrap() > n0, "no EID appears twice");
            w.advance(ms(100_000));
            let mut kids = Kids::default();
            kids.check(&first);
            settle(&mut w, &mut s, &mut |m| kids.check(m));
            assert_eq!(s[0].got, [b"kept"]);
        }
    }
}

#[test]
fn corrupt_and_missing_context_records_start_a_new_handshake() {
    use courier_core::io::Area;
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    w.send(B0, b"plain");
    let contexts: Vec<_> = w
        .flash()
        .records
        .keys()
        .copied()
        .filter(|k| k.area == Area::Context)
        .collect();
    assert!(!contexts.is_empty());
    for k in contexts {
        w.flash().records.insert(k, [0xaa; 9].to_vec());
    }
    w.reboot();
    assert!(!w.dev.is_active(B0));
    assert!(w.dev.home(B0).is_some());
    w.advance(ms(1000));
    w.online(&mut [&mut s]);
    assert!(w.dev.is_active(B0));
    assert_eq!(s.got, [b"plain"], "the unprotected uplink survives");
}

#[test]
fn missing_counter_or_dead_storage_keeps_the_device_silent() {
    let mut s = server("iot.example.com");
    let mut w = World::active(&mut s);
    let mut flash = core::mem::take(w.flash());
    let all = flash.records.clone();
    flash
        .records
        .retain(|k, _| *k != crate::machine::COUNTER_KEY);
    w.boot_with(flash);
    assert!(w.ble.sets.is_empty());
    w.advance(hours(1));
    assert!(w.ble.sets.is_empty() && w.ticks < 1000);
    assert_eq!(w.try_send(B0, b"x", None), Err(Error::Storage));
    // The storage works again.
    w.flash().records = all;
    w.advance(ms(10_000));
    assert_eq!(w.ble.sets.len(), 1);
    assert!(w.dev.is_active(B0));
}

/// The storage fails in the claim and works again later, without a reboot.
#[test]
fn claim_with_a_storage_that_fails_for_some_time() {
    let mut a = server("a.example.com");
    let mut w = World::active(&mut a);
    w.ev(Event::ClaimAction);
    let mut new = server("bb.example.com");
    let mut t = server("tool");
    t.tool = true;
    t.ctl = CtlDown {
        claim_code: Some(CODE_CLAIM),
        home: Some(new.home(1)),
        ..CtlDown::default()
    };
    // The first write is the intent record. The next one fails.
    let at = w.flash().writes + 1;
    w.flash().loss = Some((at, Loss::Before));
    w.online(&mut [&mut t]);
    assert!(w.flash().dead);
    assert!(w.ble.sets.is_empty());
    w.flash().dead = false;
    w.advance(ms(20_000));
    assert!(
        w.connectable(),
        "the ended session does not block the advertising"
    );
    assert_eq!(w.dev.home(B0).unwrap().name.as_str(), "bb.example.com");
    w.online(&mut [&mut new]);
    assert!(w.dev.is_active(B0));
}
