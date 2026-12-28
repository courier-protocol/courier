//! Recovery of a device whose server lost its contexts (specification, Section 8.5), with the
//! time of each step.

use courier_core::coap::{is_request, Message, CODE_UNAUTHORIZED, OPT_EDHOC};
use courier_core::consts::ENTRY_INFO;
use courier_core::sync::{SyncRequest, Uplink};
use courier_core::time::{Duration, Instant};
use courier_core::Eid;
use courier_device::DeviceState;
use courier_server::SyncReply;
use courier_sim::{Got, Outcome, World};

const MIN: Duration = Duration::from_mins(1);

/// What the device and the server sent, in the words of Section 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The server does not know the context: an unprotected 4.01.
    Unauthorized,
    Message1,
    /// `message_2`, or another unprotected response.
    Message2,
    Combined,
    /// A protected request of the device.
    Uplink,
    /// A protected message of the server.
    Protected,
}

fn step(from_device: bool, msg: &[u8]) -> Step {
    let m = Message::parse(msg).unwrap();
    match (from_device, m.oscore_option().is_some()) {
        (true, _) if m.body.has_option(OPT_EDHOC) => Step::Combined,
        (true, true) => Step::Uplink,
        (true, false) if is_request(m.code) => Step::Message1,
        (true, false) | (false, true) => Step::Protected,
        (false, false) if m.code == CODE_UNAUTHORIZED => Step::Unauthorized,
        (false, false) => Step::Message2,
    }
}

/// A device at a gateway that is always online. It measures every 5 minutes. With `stop_and_wait`
/// it creates a new uplink only after the server answered the last one. The server loses its
/// contexts at time 0. `t_401` is the setting of the device. Returns the steps with their time and
/// the time of the recovery.
fn lose_contexts(
    seed: u64,
    stop_and_wait: bool,
    t_401: Duration,
) -> (Vec<(Duration, Step)>, Option<Duration>) {
    let mut w = World::new(seed);
    w.recovery_after_401 = t_401;
    w.add_server("iot.example.com");
    w.add_gateway(true);
    w.add_device(0);
    w.enter(0, 0);
    let ready = |w: &World| w.binding_active(0, 0) && w.devices[0].dev.state() == DeviceState::Idle;
    assert!(w.run_until(Duration::from_hours(1), ready));
    w.run(MIN);
    w.restart_server(0, true);
    let start: Instant = w.now;
    let (mut up, mut down) = (w.wire.from_devices.len(), w.wire.from_servers.len());
    let (mut steps, mut n, mut waiting) = (Vec::new(), 0u32, None::<Vec<u8>>);
    for minute in 0..100 * 60 {
        if waiting
            .as_ref()
            .is_some_and(|p| !w.results(0, p).is_empty())
        {
            waiting = None;
        }
        if minute % 5 == 0 && !(stop_and_wait && waiting.is_some()) {
            let p = n.to_be_bytes().to_vec();
            // A full queue refuses the uplink.
            if w.try_uplink(0, 0, &p).is_ok() {
                n += 1;
                waiting = Some(p);
            }
        }
        w.run(MIN);
        let at = w.now.since(start);
        for (_, m) in &w.wire.from_devices[up..] {
            steps.push((at, step(true, m)));
        }
        for (_, m) in &w.wire.from_servers[down..] {
            steps.push((at, step(false, m)));
        }
        (up, down) = (w.wire.from_devices.len(), w.wire.from_servers.len());
        if !w.received(0, 0).is_empty() {
            w.check();
            return (steps, Some(at));
        }
    }
    (steps, None)
}

/// The first recovery handshake restores the flow of the application. The old uplinks end, also
/// if they fill the queue. Without the rule of Section 8.5 this needs a second recovery: 48 h
/// with a `T_401` of 24 h.
fn first_recovery_restores_the_uplinks(t_401: Duration, seeds: u64) {
    for stop_and_wait in [true, false] {
        for seed in 0..seeds {
            let (steps, end) = lose_contexts(seed, stop_and_wait, t_401);
            let of = |s| steps.iter().filter(move |(_, x)| *x == s);
            let start = of(Step::Message1).next().unwrap().0;
            let end = end.expect("no uplink arrived");
            println!("stop and wait {stop_and_wait}, seed {seed}: {start:?}, {end:?}");
            assert_eq!(of(Step::Combined).count(), 1, "a second recovery");
            // The re-offer timer is 75 minutes at most.
            assert!(start.as_millis() >= t_401.as_millis());
            assert!(start.as_millis() <= t_401.as_millis() + 80 * 60_000);
            assert!(end.as_millis() <= start.as_millis() + 80 * 60_000);
        }
    }
}

#[test]
fn the_first_recovery_restores_the_uplinks() {
    first_recovery_restores_the_uplinks(Duration::from_hours(24), 4);
}

/// The setting of the Dovecave SDK.
#[test]
fn recovery_after_4_hours() {
    first_recovery_restores_the_uplinks(Duration::from_hours(4), 50);
}

/// A gateway answers with a forged 4.01 every hour, and no other gateway is near. The server
/// holds the context.
#[test]
fn forged_4_01_every_hour_for_72_hours() {
    let mut w = World::new(7);
    w.recovery_after_401 = Duration::from_hours(1);
    w.add_server("iot.example.com");
    w.add_gateway(true);
    w.add_device(0);
    w.enter(0, 0);
    let ready = |w: &World| w.binding_active(0, 0) && w.devices[0].dev.state() == DeviceState::Idle;
    assert!(w.run_until(Duration::from_hours(1), ready));
    w.leave(0, 0);
    w.run(MIN);
    let begin = w.wire.from_devices.len();
    let mut forged = 0;
    for hour in 0..72u32 {
        let _ = w.try_uplink(0, 0, &hour.to_be_bytes());
        if let Some(link) = w.attack_connect(0, true) {
            w.run(Duration::from_secs(2));
            let seen = &w.wire.from_devices[begin..];
            let uplinks = seen.iter().filter(|(_, m)| step(true, m) == Step::Uplink);
            let tokens: std::collections::BTreeSet<_> = uplinks
                .map(|(_, m)| Message::parse(m).unwrap().token.to_vec())
                .collect();
            for t in tokens {
                let m = [&[t.len() as u8, CODE_UNAUTHORIZED][..], &t].concat();
                w.attack_message(link, 0, &m);
                forged += 1;
            }
            w.run(Duration::from_secs(2));
            w.attack_disconnect(link);
        }
        w.run(Duration::from_hours(1));
    }
    let handshakes: std::collections::BTreeSet<_> = w.wire.from_devices[begin..]
        .iter()
        .filter(|(_, m)| step(true, m) == Step::Message1)
        .map(|(_, m)| m.clone())
        .collect();
    println!("{forged} forged responses, {} handshakes", handshakes.len());
    assert!(forged > 24);
    assert!((1..=3).contains(&handshakes.len()));
    // No context is lost: the uplinks arrive as soon as an honest gateway is near.
    assert!(w.binding_active(0, 0));
    w.enter(0, 0);
    let idle = |w: &World| w.devices[0].dev.state() == DeviceState::Idle;
    assert!(w.run_until(Duration::from_hours(3), idle));
    assert!(!w.received(0, 0).is_empty());
    w.check();
}

/// One visit of a hostile gateway. It relays the handshake to the server, answers each protected
/// uplink with a forged 4.01, and holds everything else back. Returns the forged responses.
fn hostile_visit(w: &mut World) -> usize {
    let Some(link) = w.attack_connect(0, true) else {
        return 0;
    };
    let mut forged = 0;
    for _ in 0..4 {
        w.run(Duration::from_secs(2));
        for got in w.attack_received(link) {
            let Got::Message { entry, bytes, .. } = got else {
                continue;
            };
            if entry == ENTRY_INFO {
                continue;
            }
            match step(true, &bytes) {
                Step::Message1 | Step::Combined => {
                    let r = SyncRequest {
                        sightings: Vec::new(),
                        uplinks: vec![Uplink {
                            eid: Eid::from_slice(&[1; 8]).unwrap(),
                            age: Some(0),
                            msg: bytes,
                        }],
                        downlink_budget: None,
                        carry_time: None,
                    };
                    let from = "203.0.113.9".parse().unwrap();
                    if let SyncReply::Ok(r) = w.post(0, from, &r) {
                        for d in r.downlinks {
                            w.attack_message(link, entry, &d.msg);
                        }
                    }
                }
                Step::Uplink => {
                    let t = Message::parse(&bytes).unwrap().token.to_vec();
                    let m = [&[t.len() as u8, CODE_UNAUTHORIZED][..], &t].concat();
                    w.attack_message(link, entry, &m);
                    forged += 1;
                }
                _ => {}
            }
        }
    }
    w.attack_disconnect(link);
    forged
}

/// Section 8.8: a gateway forges a 4.01, relays the handshake to the server, which still holds the
/// old context, and then ends uplinks with more forged 4.01 responses.
#[test]
fn a_hostile_gateway_relays_the_recovery() {
    let mut w = World::new(9);
    w.recovery_after_401 = Duration::from_hours(1);
    w.add_server("iot.example.com");
    w.add_gateway(true);
    w.add_device(0);
    w.enter(0, 0);
    let ready = |w: &World| w.binding_active(0, 0) && w.devices[0].dev.state() == DeviceState::Idle;
    assert!(w.run_until(Duration::from_hours(1), ready));
    w.leave(0, 0);
    w.run(MIN);
    let (mut sent, mut n) = (Vec::new(), 0u32);
    let mut forged = 0;
    for minute in 0..48 * 60 {
        if minute % 20 == 0 && w.try_uplink(0, 0, &n.to_be_bytes()).is_ok() {
            sent.push(n.to_be_bytes().to_vec());
            n += 1;
        }
        if minute % 5 == 0 {
            forged += hostile_visit(&mut w);
        }
        w.run(MIN);
    }
    let ended = |w: &World| {
        let expired = |p: &&Vec<u8>| w.results(0, p).contains(&Outcome::Ended);
        sent.iter().filter(expired).count()
    };
    let combined: std::collections::BTreeSet<_> = w
        .wire
        .from_devices
        .iter()
        .filter(|(_, m)| step(true, m) == Step::Combined)
        .map(|(_, m)| m.clone())
        .collect();
    let recoveries = combined.len() - 1;
    println!(
        "{forged} forged, {recoveries} recoveries, {} ended, {} sent",
        ended(&w),
        sent.len()
    );
    // After 1, 25 and 49 h with some minutes. Each ends at most one queue.
    assert!((2..=3).contains(&recoveries));
    assert!(ended(&w) > 0 && ended(&w) <= recoveries * courier_device::limits::UPLINKS);
    // With an honest gateway everything that did not end arrives, once.
    w.enter(0, 0);
    let idle = |w: &World| w.devices[0].dev.state() == DeviceState::Idle;
    assert!(w.run_until(Duration::from_hours(3), idle));
    let got = w.received(0, 0);
    assert_eq!(got.len() + ended(&w), sent.len());
    w.check();
}

/// The same gateway, and an honest one that the device meets more often than `T_401`.
#[test]
fn a_hostile_gateway_beside_an_honest_one() {
    let mut w = World::new(10);
    w.recovery_after_401 = Duration::from_hours(1);
    w.add_server("iot.example.com");
    w.add_gateway(true);
    w.add_device(0);
    w.enter(0, 0);
    let ready = |w: &World| w.binding_active(0, 0) && w.devices[0].dev.state() == DeviceState::Idle;
    assert!(w.run_until(Duration::from_hours(1), ready));
    let mut forged = 0;
    for round in 0..96u32 {
        w.leave(0, 0);
        w.run(MIN);
        w.uplink(0, &round.to_be_bytes());
        for _ in 0..3 {
            forged += hostile_visit(&mut w);
            w.run(Duration::from_mins(5));
        }
        w.enter(0, 0);
        w.run(Duration::from_mins(14));
    }
    let first = |s| {
        w.wire
            .from_devices
            .iter()
            .filter(|(_, m)| step(true, m) == s)
            .count()
    };
    assert!(forged > 90, "{forged}");
    assert_eq!(first(Step::Message1), 1, "only the first handshake");
    assert_eq!(w.received(0, 0).len(), 96);
    w.check();
}

/// The server loses the contexts of `devices` that report every 15 minutes, spread over the time
/// or all in the same minute. Returns the most handshakes in one minute, and the minutes until all
/// devices are back.
fn recovery_of(devices: usize, together: bool) -> (usize, usize) {
    let mut w = World::new(11);
    w.recovery_after_401 = Duration::from_hours(4);
    w.add_server("iot.example.com");
    for _ in 0..10 {
        w.add_gateway(true);
    }
    for d in 0..devices {
        w.add_device(0);
        w.enter(d, d % 10);
    }
    let all = |w: &World| (0..devices).all(|d| w.binding_active(d, 0));
    assert!(w.run_until(Duration::from_hours(12), all));
    let mut n = 0u32;
    let mut round = |w: &mut World, minute: usize| {
        for d in (0..devices).filter(|d| (if together { 0 } else { d % 15 }) == minute % 15) {
            let _ = w.try_uplink(d, 0, &n.to_be_bytes());
            n += 1;
        }
        w.run(MIN);
    };
    for minute in 0..60 {
        round(&mut w, minute);
    }
    w.restart_server(0, true);
    let before: Vec<_> = (0..devices).map(|d| w.received(0, d).len()).collect();
    let mut back = vec![false; devices];
    let (mut most, mut last) = (0, 0);
    let limit = 10 * 60;
    let mut seen = w.wire.from_servers.len();
    for minute in 0..limit {
        round(&mut w, minute);
        // Handshakes that the server completed or answered in this minute.
        let new = &w.wire.from_servers[seen..];
        let answers: std::collections::BTreeSet<_> = new
            .iter()
            .filter(|(_, m)| step(false, m) == Step::Message2)
            .map(|(_, m)| m.clone())
            .collect();
        most = most.max(answers.len());
        seen = w.wire.from_servers.len();
        for d in 0..devices {
            if !back[d] && w.received(0, d).len() > before[d] {
                back[d] = true;
                last = minute;
            }
        }
        if back.iter().all(|b| *b) {
            break;
        }
    }
    let missing = back.iter().filter(|b| !**b).count();
    println!(
        "{devices} devices, together {together}: at most {most} handshakes in one minute, all back after {last} min"
    );
    assert_eq!(missing, 0, "devices without a connection");
    w.check();
    (most, last)
}

#[test]
fn many_devices_after_a_restore() {
    check_recovery_of(40);
}

/// Some minutes without optimization. Measured with 200: 19 and 29 handshakes in one minute, all
/// devices back after 282 and 270 minutes.
#[test]
#[ignore = "cargo test --release -p courier-sim --test recovery -- --ignored"]
fn two_hundred_devices_after_a_restore() {
    check_recovery_of(200);
}

fn check_recovery_of(devices: usize) {
    for together in [false, true] {
        let (most, last) = recovery_of(devices, together);
        // One sync request takes 64.
        assert!(most <= 64, "{most} handshakes");
        assert!(last <= 6 * 60, "{last} minutes");
    }
}
