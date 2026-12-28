//! Recovery of a device whose server lost its contexts (specification, Section 8.5), with the
//! time of each step.

use courier_core::coap::{is_request, Message, CODE_UNAUTHORIZED, OPT_EDHOC};
use courier_core::time::{Duration, Instant};
use courier_device::DeviceState;
use courier_sim::World;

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
/// contexts at time 0. Returns the steps with their time and the time of the recovery.
fn lose_contexts(seed: u64, stop_and_wait: bool) -> (Vec<(Duration, Step)>, Option<Duration>) {
    let mut w = World::new(seed);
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
/// if they fill the queue. Without the rule of Section 8.5 this needs a second recovery: 48 h.
#[test]
fn the_first_recovery_restores_the_uplinks() {
    for stop_and_wait in [true, false] {
        for seed in 0..4 {
            let (steps, end) = lose_contexts(seed, stop_and_wait);
            let of = |s| steps.iter().filter(move |(_, x)| *x == s);
            let start = of(Step::Message1).next().unwrap().0;
            let end = end.expect("no uplink arrived");
            println!("stop and wait {stop_and_wait}, seed {seed}: {start:?}, {end:?}");
            assert_eq!(of(Step::Combined).count(), 1, "a second recovery");
            assert!(end.as_millis() - start.as_millis() <= 75 * 60_000);
        }
    }
}
