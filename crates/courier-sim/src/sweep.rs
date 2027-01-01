//! Random worlds. The seed determines servers, links, contacts, failures and traffic.

use crate::apps::{Outcome, PATH_ACTION, PATH_CONFIG, PATH_READ};
use crate::{BleLink, NetLink, World};
use courier_core::time::Duration;
use courier_device::{DeviceState, Error};
use courier_server::RequestHandle;
use std::fmt;

/// What a run did. The numbers show that a sweep covered the cases.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub worlds: usize,
    pub steps: usize,
    pub sessions: usize,
    pub uplinks: usize,
    pub downlinks: usize,
    pub reboots: usize,
    pub server_restarts: usize,
    pub gateway_restarts: usize,
    /// Uplinks that ended without a response, because their index left the window of 64
    /// (Section 8.4). Reboots skip indexes.
    pub ended: usize,
    /// First handshakes that waited for their lifetime of 72 h. See [`run`].
    pub late_handshakes: usize,
}

impl std::ops::AddAssign for Stats {
    fn add_assign(&mut self, o: Stats) {
        self.worlds += o.worlds;
        self.steps += o.steps;
        self.sessions += o.sessions;
        self.uplinks += o.uplinks;
        self.downlinks += o.downlinks;
        self.reboots += o.reboots;
        self.server_restarts += o.server_restarts;
        self.gateway_restarts += o.gateway_restarts;
        self.ended += o.ended;
        self.late_handshakes += o.late_handshakes;
    }
}

impl fmt::Display for Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} worlds, {} steps, {} sessions, {} uplinks, {} downlinks, {} device reboots, \
             {} server restarts, {} gateway restarts, {} ended uplinks, {} late handshakes",
            self.worlds,
            self.steps,
            self.sessions,
            self.uplinks,
            self.downlinks,
            self.reboots,
            self.server_restarts,
            self.gateway_restarts,
            self.ended,
            self.late_handshakes
        )
    }
}

fn probability(w: &mut World, max_percent: u64) -> f64 {
    w.random((0, max_percent)) as f64 / 100.0
}

fn ble(w: &mut World) -> BleLink {
    let latency = w.random((10, 80));
    let mtu = w.random((0, 3)) as usize;
    BleLink {
        advertisement_loss: probability(w, 70),
        connect_failure: probability(w, 40),
        frame_loss: probability(w, 5),
        frame_duplicate: probability(w, 5),
        connect: (30, 1500),
        latency: (7, latency),
        bytes_per_ms: w.random((2, 60)),
        att_mtu: [23, 65, 185, 247][mtu],
    }
}

/// Runs one world: 36 h with failures, then 6 h without. Panics if a property does not hold.
///
/// After the 6 h every key exchange is complete and every uplink and downlink has its response,
/// with two exceptions that follow from the specification:
///
/// - An uplink ends without a response if its index is 64 below the highest one (Section 8.4).
/// - A gateway delivers a downlink at most 3 times to one EID (Section 6.4). The EID of a first
///   handshake does not change (Section 3.3). If 3 deliveries of `message_2` fail, this gateway
///   never delivers it again. The device starts a new handshake after 72 h (Section 8.3).
pub fn run(seed: u64) -> Stats {
    let mut w = World::new(seed);
    let mut stats = Stats {
        worlds: 1,
        ..Stats::default()
    };
    let servers = w.random((1, 2)) as usize;
    let gateways = w.random((1, 4)) as usize;
    let devices = w.random((1, 3)) as usize;
    // Every second world uses wait requests (Section 6.8).
    let wait = seed % 2 == 1;
    for s in 0..servers {
        w.add_server_with(&format!("s{s}.example.com"), |c| c.wait = wait);
    }
    for g in 0..gateways {
        let online = w.chance(0.7);
        w.add_gateway_with(online, |c| c.wait = wait);
        let slowest = w.random((10, 2500));
        w.gateways[g].net = NetLink {
            latency: (5, slowest),
            request_loss: probability(&mut w, 30),
            response_loss: probability(&mut w, 30),
            duplicate: probability(&mut w, 30),
        };
    }
    for d in 0..devices {
        w.add_device(d % servers);
        // Section 3.3 allows an error of 2 %.
        w.devices[d].clock_ppm = w.random((0, 40_000)) as i64 - 20_000;
    }

    let mut uplinks: Vec<(usize, Vec<u8>, usize)> = Vec::new();
    // Upper limit of the uplink indexes that each device used or skipped.
    let mut indexes = vec![0; devices];
    let mut downlinks: Vec<(usize, RequestHandle)> = Vec::new();
    let end = w.now + Duration::from_hours(36);
    while w.now < end {
        let pause = w.random((1, 40 * 60_000));
        w.run(Duration::from_millis(pause));
        let d = w.random((0, devices as u64 - 1)) as usize;
        let g = w.random((0, gateways as u64 - 1)) as usize;
        let n = stats.uplinks + stats.downlinks;
        match w.random((0, 19)) {
            0..=5 => {
                let len = w.random((0, 300)) as usize;
                let mut p = format!("u{n}-").into_bytes();
                p.resize(p.len() + len, b'x');
                match w.try_uplink(d, 0, &p) {
                    Ok(_) => {
                        uplinks.push((d, p, indexes[d]));
                        indexes[d] += 1;
                    }
                    // The queue of the device is full.
                    Err(Error::QueueFull) => {}
                    Err(e) => panic!("seed {seed}: {e:?}"),
                }
                stats.uplinks += 1;
            }
            6..=8 => {
                let path = [PATH_READ, PATH_CONFIG, PATH_ACTION][w.random((0, 2)) as usize];
                // The server refuses a request before it has a context.
                if let Ok(h) = w.downlink(d % servers, d, path, format!("d{n}").as_bytes()) {
                    downlinks.push((d % servers, h));
                }
                stats.downlinks += 1;
            }
            9..=14 => {
                let q = ble(&mut w);
                // From half a second to 30 minutes, short contacts more often.
                let longest = [2_000, 10_000, 1_800_000][w.random((0, 2)) as usize];
                let length = Duration(w.random((500, longest)));
                w.contact(d, g, q, Duration(1), length);
            }
            15..=16 => {
                let online = !w.gateways[g].online;
                if !online && w.chance(0.5) {
                    w.prepare_offline(g, 12 * 3600);
                    w.run(Duration::from_secs(20));
                }
                w.set_online(g, online);
            }
            17 => {
                w.reboot(d);
                // The rest of a reservation of 16, and control requests.
                indexes[d] += 20;
                stats.reboots += 1;
            }
            18 => {
                w.restart_server(d % servers, false);
                stats.server_restarts += 1;
            }
            _ => {
                w.restart_gateway(g);
                stats.gateway_restarts += 1;
            }
        }
        w.check();
    }

    // The failures end. Everything that is open completes.
    w.run(Duration::from_mins(31));
    for g in 0..gateways {
        w.gateways[g].net = NetLink::default();
        w.set_online(g, true);
        for d in 0..devices {
            w.enter(d, g);
        }
    }
    w.run(Duration::from_hours(6));
    w.check();
    let mut late = vec![false; devices];
    for (d, late) in late.iter_mut().enumerate() {
        if !w.binding_active(d, 0) {
            assert!(
                w.deliveries_used_up(d),
                "seed {seed}: device {d} has no key"
            );
            *late = true;
            stats.late_handshakes += 1;
        }
    }
    if stats.late_handshakes > 0 {
        w.run(Duration::from_hours(74));
        w.check();
    }
    for d in 0..devices {
        assert!(w.binding_active(d, 0), "seed {seed}: device {d} has no key");
        // A session can be in progress.
        let idle = |w: &World| w.devices[d].dev.state() == DeviceState::Idle;
        let ok = w.run_until(Duration::from_mins(30), idle);
        assert!(ok, "seed {seed}: device {d} has open uplinks");
    }
    for (d, p, before) in &uplinks {
        let r = w.results(*d, p);
        let name = String::from_utf8_lossy(p);
        let window = indexes[*d] + 10 >= before + 64;
        match &r[..] {
            [Outcome::Response(..)] => {
                assert!(w.received(d % servers, *d).contains(p), "seed {seed}");
            }
            [Outcome::Ended] if window || late[*d] => stats.ended += 1,
            _ => panic!("seed {seed}: uplink {name:.8} of device {d}: {r:?}"),
        }
    }
    for (s, h) in &downlinks {
        let r = w.downlink_results(*s, *h);
        assert!(
            matches!(&r[..], [Outcome::Response(..)]),
            "seed {seed}: downlink {h:?} of server {s}: {r:?}"
        );
    }
    stats.steps = w.steps;
    stats.sessions = w.devices.iter().map(|d| d.sessions).sum();
    stats
}
