//! The simulated world: devices, gateways and servers run the code of the role crates. The world
//! moves time to the next event and carries frames and requests.

use crate::apps::{body, DeviceApp, Outcome, ServerApp};
use crate::wire::Wire;
use crate::{rng, MemStorage, SimRng};
use courier_core::cbor::{HomeRecord, ServerName};
use courier_core::consts::*;
use courier_core::frame::{Frame, Reassembler, Reassembly, Segmenter};
use courier_core::io::{Advertising, BlePeripheral};
use courier_core::sync::{Consent, SyncRequest, SyncResponse, WaitRequest};
use courier_core::time::{earliest, Duration, Instant};
use courier_device::{BindingId, Device, Identity, UplinkId};
use courier_gateway::{Action, BleAddr, ConnId, Gateway, NetError, NetRequest, NetResponse};
use courier_gateway::{NetResult, RequestId};
use courier_security::cred::{StaticKey, CRED_MAX};
use courier_server::{DeviceId, MemoryStore, RequestHandle, SendOptions, Server, SyncReply};
use courier_server::{WaitId, WaitReply};
use rand_core::RngCore;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Offset between the clock of the world and the clock of the servers.
pub const SERVER_EPOCH: Duration = Duration::from_hours(500_000);
/// Largest number of steps without progress of the time.
const STEPS_PER_INSTANT: usize = 20_000;

/// Radio conditions between one device and one gateway.
#[derive(Clone, Copy, Debug)]
pub struct BleLink {
    /// Probabilities from 0 to 1.
    pub advertisement_loss: f64,
    pub connect_failure: f64,
    pub frame_loss: f64,
    pub frame_duplicate: f64,
    /// Time for a connection, and latency of a frame.
    pub connect: (u64, u64),
    pub latency: (u64, u64),
    /// Throughput in bytes per millisecond. The mean of [HOTNETS25] is 21.5 kB/s.
    pub bytes_per_ms: u64,
    pub att_mtu: u16,
}

impl Default for BleLink {
    fn default() -> Self {
        BleLink {
            advertisement_loss: 0.0,
            connect_failure: 0.0,
            frame_loss: 0.0,
            frame_duplicate: 0.0,
            connect: (30, 150),
            latency: (8, 30),
            bytes_per_ms: 21,
            att_mtu: 247,
        }
    }
}

/// Conditions between a gateway and the servers. Times are for one direction.
#[derive(Clone, Copy, Debug)]
pub struct NetLink {
    pub latency: (u64, u64),
    /// The request does not reach the server.
    pub request_loss: f64,
    /// The server handles the request, and the response is lost.
    pub response_loss: f64,
    /// The server receives the request twice.
    pub duplicate: f64,
}

impl Default for NetLink {
    fn default() -> Self {
        NetLink {
            latency: (10, 60),
            request_loss: 0.0,
            response_loss: 0.0,
            duplicate: 0.0,
        }
    }
}

/// BLE peripheral of a simulated device.
#[derive(Default)]
pub struct Radio {
    pub sets: Vec<Advertising>,
    address: u32,
    changed: bool,
    frames: Vec<Vec<u8>>,
    disconnect: bool,
}

impl BlePeripheral for Radio {
    type Error = ();
    fn advertise(&mut self, sets: &[Advertising]) -> Result<(), ()> {
        self.sets = sets.to_vec();
        self.changed = true;
        Ok(())
    }
    fn rotate_address(&mut self) -> Result<(), ()> {
        self.address += 1;
        Ok(())
    }
    fn notify(&mut self, frame: &[u8]) -> Result<(), ()> {
        self.frames.push(frame.to_vec());
        Ok(())
    }
    fn disconnect(&mut self) -> Result<(), ()> {
        self.disconnect = true;
        Ok(())
    }
}

pub struct DeviceNode {
    pub dev: Device<MemStorage, SimRng>,
    pub app: DeviceApp,
    pub radio: Radio,
    /// Identifier of the device on its servers.
    pub id: DeviceId,
    pub cred_i: Vec<u8>,
    booted: Instant,
    /// Error of the device clock in parts per million (Section 3.3 allows 2 %).
    pub clock_ppm: i64,
    boots: u64,
    link: Option<u64>,
    advertise_at: Option<Instant>,
    turn: usize,
    deadline: Option<Instant>,
    /// Reassembles the messages of the device for the observer.
    observed: Reassembler<MSG_MAX>,
    pub sessions: usize,
}

impl DeviceNode {
    fn uptime(&self, now: Instant) -> Instant {
        let ms = now.since(self.booted).as_millis() as i128;
        Instant((ms * (1_000_000 + self.clock_ppm as i128) / 1_000_000) as u64)
    }
    /// First time of the world at which the uptime is at least `t`.
    fn world_time(&self, t: Instant) -> Instant {
        let rate = 1_000_000 + self.clock_ppm as i128;
        let ms = (t.as_millis() as i128 * 1_000_000 + rate - 1) / rate;
        self.booted + Duration(ms as u64)
    }
}

type RequestHook = Box<dyn FnMut(&mut SyncRequest)>;
/// The first argument is the name of the server.
type ResponseHook = Box<dyn FnMut(&str, &mut SyncResponse)>;

pub struct GatewayNode {
    pub gw: Gateway<SimRng>,
    pub source: IpAddr,
    pub net: NetLink,
    pub online: bool,
    /// A malicious gateway changes the requests that it sends or the responses that it gets.
    pub on_request: Option<RequestHook>,
    pub on_response: Option<ResponseHook>,
    /// Requests that this gateway sent, by the name of the destination.
    pub requests: Vec<(Instant, NetRequest)>,
    config: courier_gateway::Config,
    deadline: Option<Instant>,
    pub connections: usize,
    /// Names of the requests without a result.
    in_flight: BTreeMap<RequestId, String>,
}

pub struct ServerNode {
    server: Option<Server<SimRng>>,
    pub app: ServerApp,
    pub name: ServerName,
    pub up: bool,
    pub syncs: usize,
    /// Open wait requests: gateway and its request.
    waits: BTreeMap<WaitId, (usize, RequestId)>,
    boots: u64,
}

impl ServerNode {
    pub fn server(&mut self) -> &mut Server<SimRng> {
        self.server.as_mut().expect("the server runs")
    }
}

/// Where a name leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    Server(usize),
    /// A host that does not run Courier. The certificate is valid, the resource does not exist.
    Foreign,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Central {
    Gateway(usize),
    /// Connection that a test controls.
    Attacker,
}

struct Link {
    dev: usize,
    central: Central,
    quality: BleLink,
    /// The gateway got `Event::Connected`.
    ready: bool,
    /// End of the last transfer, per direction: from the device, to the device.
    free: [Instant; 2],
    arrival: [Instant; 2],
}

/// Traffic that a connection of [`World::attack_connect`] received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Got {
    Message { entry: u8, num: u8, bytes: Vec<u8> },
    Ack(u8),
    End,
}

#[derive(Default)]
struct Attack {
    got: Vec<Got>,
    rx: Option<Reassembler<MSG_MAX>>,
    next: u8,
    ack: bool,
}

enum Ev {
    Connect {
        gw: usize,
        addr: BleAddr,
    },
    Ready {
        link: u64,
    },
    ToDevice {
        link: u64,
        frame: Vec<u8>,
    },
    ToCentral {
        link: u64,
        frame: Vec<u8>,
    },
    WritesDone {
        link: u64,
    },
    Down {
        link: u64,
    },
    Request {
        gw: usize,
        id: RequestId,
        request: NetRequest,
        answer: bool,
    },
    /// The time of an open wait request ends.
    WaitEnd {
        server: usize,
        wait: WaitId,
    },
    Reply {
        gw: usize,
        id: RequestId,
        result: NetResult,
    },
    Enter {
        dev: usize,
        gw: usize,
        quality: BleLink,
    },
    Leave {
        dev: usize,
        gw: usize,
    },
}

pub struct World {
    pub now: Instant,
    pub devices: Vec<DeviceNode>,
    pub gateways: Vec<GatewayNode>,
    pub servers: Vec<ServerNode>,
    pub wire: Wire,
    /// Name resolution.
    pub dns: BTreeMap<String, Host>,
    /// Requests that reached a foreign host.
    pub foreign: Vec<(Instant, NetRequest)>,
    /// Frames that reached a device.
    pub to_devices: Vec<(usize, Vec<u8>)>,
    seed: u64,
    rng: SimRng,
    queue: BTreeMap<(Instant, u64), Ev>,
    seq: u64,
    links: BTreeMap<u64, Link>,
    attacks: BTreeMap<u64, Attack>,
    range: BTreeMap<(usize, usize), BleLink>,
    next_link: u64,
    pub steps: usize,
    /// `T_401` of the devices, for new devices and after a reboot.
    pub recovery_after_401: Duration,
}

fn address(dev: usize, n: u32) -> BleAddr {
    let n = n.to_be_bytes();
    let d = (dev as u16).to_be_bytes();
    BleAddr([0x40 | d[0], d[1], n[0], n[1], n[2], n[3]])
}

/// Destination of a request.
pub fn host(r: &NetRequest) -> &str {
    match r {
        NetRequest::Consent { name }
        | NetRequest::Sync { name, .. }
        | NetRequest::Wait { name, .. }
        | NetRequest::BlobMap { name, .. }
        | NetRequest::BlobData { name, .. } => name.as_str(),
    }
}

fn server_time(now: Instant) -> Instant {
    now + SERVER_EPOCH
}

/// The time of the world at which a server has answers for wait requests.
fn answers_at(s: &ServerNode) -> Option<Instant> {
    let t = s.server.as_ref()?.next_answer()?;
    Some(Instant::ZERO + t.since(server_time(Instant::ZERO)))
}

impl World {
    pub fn new(seed: u64) -> World {
        World {
            now: Instant::from_millis(1_000_000),
            devices: Vec::new(),
            gateways: Vec::new(),
            servers: Vec::new(),
            wire: Wire::default(),
            dns: BTreeMap::new(),
            foreign: Vec::new(),
            to_devices: Vec::new(),
            seed,
            rng: rng(seed),
            queue: BTreeMap::new(),
            seq: 0,
            links: BTreeMap::new(),
            attacks: BTreeMap::new(),
            range: BTreeMap::new(),
            next_link: 0,
            steps: 0,
            recovery_after_401: courier_core::consts::RECOVERY_AFTER_401,
        }
    }

    fn device_config(&self) -> courier_device::Config {
        courier_device::Config {
            blob: true,
            recovery_after_401: self.recovery_after_401,
            ..Default::default()
        }
    }

    // --- Random numbers of the world ---------------------------------------------------------

    pub fn random(&mut self, range: (u64, u64)) -> u64 {
        range.0 + self.rng.next_u64() % (range.1 - range.0 + 1)
    }

    pub fn chance(&mut self, p: f64) -> bool {
        // The value is drawn in every case, so a changed probability keeps the other choices.
        (self.rng.next_u32() as f64) < p * (u32::MAX as f64 + 1.0)
    }

    fn party_rng(&self, kind: u64, index: usize, boots: u64) -> SimRng {
        rng(self.seed ^ (kind << 56) ^ ((index as u64 + 1) << 32) ^ (boots << 48))
    }

    // --- Construction -------------------------------------------------------------------------

    pub fn add_server(&mut self, name: &str) -> usize {
        self.add_server_with(name, |_| {})
    }

    pub fn add_server_with(
        &mut self,
        name: &str,
        f: impl FnOnce(&mut courier_server::Config),
    ) -> usize {
        let i = self.servers.len();
        let name = ServerName::new(name).expect("a valid name");
        let mut config = courier_server::Config::new(name.clone());
        config.blobs = true;
        f(&mut config);
        let mut r = self.party_rng(1, i, 0);
        let static_key = StaticKey::generate(&mut r);
        let mut cred_r = vec![0; CRED_MAX];
        let n = static_key
            .ccs(name.as_str(), &[i as u8], &mut cred_r)
            .expect("the credential fits");
        cred_r.truncate(n);
        let identity = courier_server::Identity { static_key, cred_r };
        self.dns.insert(name.as_str().into(), Host::Server(i));
        self.servers.push(ServerNode {
            server: Some(Server::new(config, identity, r)),
            app: ServerApp::default(),
            name,
            up: true,
            syncs: 0,
            waits: BTreeMap::new(),
            boots: 0,
        });
        i
    }

    /// A gateway with the default settings, in a network of its own.
    pub fn add_gateway(&mut self, online: bool) -> usize {
        self.add_gateway_with(online, |_| {})
    }

    pub fn add_gateway_with(
        &mut self,
        online: bool,
        f: impl FnOnce(&mut courier_gateway::Config),
    ) -> usize {
        let i = self.gateways.len();
        let mut config = courier_gateway::Config {
            blob: true,
            ..Default::default()
        };
        f(&mut config);
        self.gateways.push(GatewayNode {
            gw: Gateway::new(config.clone(), self.party_rng(2, i, 0)),
            source: IpAddr::from([198, 51, i as u8, 7]),
            net: NetLink::default(),
            online,
            on_request: None,
            on_response: None,
            requests: Vec::new(),
            config,
            deadline: None,
            connections: 0,
            in_flight: BTreeMap::new(),
        });
        self.gateway_event(i, courier_gateway::Event::Online(online));
        i
    }

    /// A device whose credential the server knows, with a binding to the server.
    pub fn add_device(&mut self, server: usize) -> usize {
        let d = self.add_unbound_device();
        self.register(d, server);
        let home = self.home(server, 1);
        let node = &mut self.devices[d];
        let up = node.uptime(self.now);
        node.dev
            .provision_binding(up, &home)
            .expect("a free binding");
        self.device_event(d, courier_device::Event::Tick);
        d
    }

    /// A device with an identity and without a binding.
    pub fn add_unbound_device(&mut self) -> usize {
        let i = self.devices.len();
        let mut r = self.party_rng(3, i, 0);
        let static_key = StaticKey::generate(&mut r);
        let mut kid = [0u8; KID_I_LEN];
        r.fill_bytes(&mut kid);
        let mut cred_i = vec![0; CRED_MAX];
        let n = static_key
            .ccs("device", &kid, &mut cred_i)
            .expect("the credential fits");
        cred_i.truncate(n);
        let identity = Identity {
            static_key,
            cred_i: heapless::Vec::from_slice(&cred_i).expect("the credential fits"),
            claim_code_hash: [0; 32],
            claim_permission: false,
        };
        let mut dev = Device::new(self.device_config(), MemStorage::new(), r);
        dev.provision_identity(&identity).expect("empty storage");
        self.devices.push(DeviceNode {
            dev,
            app: DeviceApp::default(),
            radio: Radio::default(),
            id: DeviceId(kid.to_vec()),
            cred_i,
            // The clock of a device starts at 0 at each boot.
            booted: self.now,
            clock_ppm: 0,
            boots: 0,
            link: None,
            advertise_at: None,
            turn: 0,
            deadline: None,
            observed: Reassembler::new(),
            sessions: 0,
        });
        self.device_event(i, courier_device::Event::Boot);
        i
    }

    /// The operator of the server gets `CRED_I` (Section 8.1).
    pub fn register(&mut self, dev: usize, server: usize) {
        let cred = self.devices[dev].cred_i.clone();
        self.servers[server]
            .server()
            .add_device(&cred)
            .expect("a valid credential");
    }

    /// Home record that names a server and its present credential.
    pub fn home(&mut self, server: usize, version: u64) -> HomeRecord {
        let s = &mut self.servers[server];
        let cred = heapless::Vec::from_slice(&s.server().identity().cred_r).expect("size");
        let mut cred_r = heapless::Vec::new();
        let _ = cred_r.push(cred);
        HomeRecord {
            version,
            name: s.name.clone(),
            cred_r,
        }
    }

    // --- Use ----------------------------------------------------------------------------------

    /// The application of a device sends a request on a binding.
    pub fn uplink_on(&mut self, dev: usize, binding: u8, payload: &[u8]) -> UplinkId {
        self.try_uplink(dev, binding, payload).expect("queue space")
    }

    pub fn uplink(&mut self, dev: usize, payload: &[u8]) -> UplinkId {
        self.uplink_on(dev, 0, payload)
    }

    pub fn try_uplink(
        &mut self,
        dev: usize,
        binding: u8,
        payload: &[u8],
    ) -> Result<UplinkId, courier_device::Error> {
        let b = body("m", payload);
        let node = &mut self.devices[dev];
        let up = node.uptime(self.now);
        let id = node.dev.send(
            up,
            BindingId(binding),
            courier_core::coap::CODE_POST,
            &courier_core::coap::Body::parse(&b).expect("own encoding"),
            None,
        )?;
        node.app.sent.insert(id, payload.to_vec());
        self.device_event(dev, courier_device::Event::Tick);
        Ok(id)
    }

    /// The application of a server sends a request to a device.
    pub fn downlink(
        &mut self,
        server: usize,
        dev: usize,
        path: &str,
        payload: &[u8],
    ) -> Result<RequestHandle, courier_server::Error> {
        let id = self.devices[dev].id.clone();
        let now = server_time(self.now);
        self.servers[server].server().send_request(
            now,
            &id,
            courier_core::coap::CODE_POST,
            &body(path, payload),
            SendOptions::default(),
        )
    }

    /// Calls a function of a server with its present time.
    pub fn with_server<T>(
        &mut self,
        server: usize,
        f: impl FnOnce(&mut Server<SimRng>, Instant) -> T,
    ) -> T {
        f(self.servers[server].server(), server_time(self.now))
    }

    pub fn binding_active(&self, dev: usize, binding: u8) -> bool {
        self.devices[dev].dev.is_active(BindingId(binding))
    }

    /// Payloads that the application of a server received from a device.
    pub fn received(&self, server: usize, dev: usize) -> Vec<Vec<u8>> {
        let id = &self.devices[dev].id;
        self.servers[server]
            .app
            .uplinks
            .iter()
            .filter(|(d, _)| d == id)
            .map(|(_, p)| p.clone())
            .collect()
    }

    /// Results of the uplinks with this payload.
    pub fn results(&self, dev: usize, payload: &[u8]) -> Vec<Outcome> {
        self.devices[dev]
            .app
            .results
            .iter()
            .filter(|(p, _)| p == payload)
            .map(|(_, r)| r.clone())
            .collect()
    }

    /// Payloads of the requests that a device executed.
    pub fn executed(&self, dev: usize) -> Vec<Vec<u8>> {
        let e = &self.devices[dev].app.executed;
        e.iter().map(|(_, p)| p.clone()).collect()
    }

    /// Results of a downlink request.
    pub fn downlink_results(&self, server: usize, h: RequestHandle) -> Vec<Outcome> {
        self.servers[server]
            .app
            .done
            .iter()
            .filter(|(x, _)| *x == h)
            .map(|(_, r)| r.clone())
            .collect()
    }

    // --- Presence, reboots and failures -------------------------------------------------------

    pub fn enter(&mut self, dev: usize, gw: usize) {
        self.enter_with(dev, gw, BleLink::default());
    }

    pub fn enter_with(&mut self, dev: usize, gw: usize, quality: BleLink) {
        self.range.insert((dev, gw), quality);
        if self.devices[dev].advertise_at.is_none() {
            self.schedule_advertising(dev);
        }
    }

    pub fn leave(&mut self, dev: usize, gw: usize) {
        self.range.remove(&(dev, gw));
        let broken = |l: &Link| l.dev == dev && l.central == Central::Gateway(gw);
        let link = self
            .links
            .iter()
            .find(|(_, l)| broken(l))
            .map(|(id, _)| *id);
        if let Some(link) = link {
            self.link_down(link);
        }
    }

    /// A contact that starts after `after` and lasts for `length`.
    pub fn contact(
        &mut self,
        dev: usize,
        gw: usize,
        quality: BleLink,
        after: Duration,
        length: Duration,
    ) {
        let t = self.now + after;
        self.push(t, Ev::Enter { dev, gw, quality });
        self.push(t + length, Ev::Leave { dev, gw });
    }

    pub fn set_online(&mut self, gw: usize, online: bool) {
        self.gateways[gw].online = online;
        self.gateway_event(gw, courier_gateway::Event::Online(online));
    }

    /// The gateway asks for downlinks to carry, before it goes offline.
    pub fn prepare_offline(&mut self, gw: usize, carry_time_s: u32) {
        self.gateway_event(gw, courier_gateway::Event::PrepareOffline { carry_time_s });
    }

    /// Restart of a gateway process that keeps its caches.
    pub fn restart_gateway(&mut self, gw: usize) {
        let ids: Vec<u64> = self
            .links
            .iter()
            .filter(|(_, l)| l.central == Central::Gateway(gw))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.link_down(id);
        }
        // The answers to requests of the old process are lost.
        self.queue.retain(
            |_, e| !matches!(e, Ev::Reply { gw: g, .. } | Ev::Connect { gw: g, .. } if *g == gw),
        );
        self.queue.retain(|_, e| {
            let wait = matches!(
                e,
                Ev::Request {
                    request: NetRequest::Wait { .. },
                    ..
                }
            );
            !(wait && matches!(e, Ev::Request { gw: g, .. } if *g == gw))
        });
        let waits: Vec<RequestId> = self
            .servers
            .iter()
            .flat_map(|s| s.waits.values())
            .filter(|(g, _)| *g == gw)
            .map(|(_, id)| *id)
            .collect();
        for id in waits {
            self.cancel_request(gw, id);
        }
        let r = self.party_rng(2, gw, self.steps as u64 | 1);
        let now = self.now;
        let node = &mut self.gateways[gw];
        let saved = node.gw.snapshot(now);
        node.in_flight.clear();
        let tap = node.gw.set_tap(None);
        node.gw = Gateway::new(node.config.clone(), r);
        node.gw.set_tap(tap);
        node.gw.restore(now, saved, Duration::ZERO);
        let online = node.online;
        self.gateway_event(gw, courier_gateway::Event::Online(online));
    }

    /// The device loses power and starts again. Its storage stays.
    pub fn reboot(&mut self, dev: usize) {
        if let Some(l) = self.devices[dev].link {
            self.link_down(l);
        }
        self.devices[dev].boots += 1;
        let r = self.party_rng(3, dev, self.devices[dev].boots);
        let config = self.device_config();
        let node = &mut self.devices[dev];
        let storage = std::mem::take(node.dev.storage_mut());
        node.dev = Device::new(config, storage, r);
        node.booted = self.now;
        node.radio.sets.clear();
        // A private address is random after a reboot.
        node.radio.address += 1000;
        node.advertise_at = None;
        self.device_event(dev, courier_device::Event::Boot);
    }

    /// Restart of a server with its store. With `backup`, the store is a restored backup, and the
    /// server deletes all contexts (Section 8.4).
    pub fn restart_server(&mut self, server: usize, backup: bool) {
        self.servers[server].boots += 1;
        let r = self.party_rng(1, server, self.servers[server].boots);
        // The connections of the waiting gateways end.
        for (gw, id) in std::mem::take(&mut self.servers[server].waits).into_values() {
            self.reply(gw, id, Err(NetError::Failed));
        }
        let node = &mut self.servers[server];
        let mut old = node.server.take().expect("the server runs");
        let tap = old.set_tap(None);
        let (config, identity) = (old.config().clone(), old.identity().clone());
        let store: MemoryStore = old.into_store();
        let new = if backup {
            Server::open_backup(config, identity, r, store)
        } else {
            Server::open(config, identity, r, store)
        };
        let mut new = new.expect("a valid store");
        new.set_tap(tap);
        node.server = Some(new);
    }

    // --- Attacks ------------------------------------------------------------------------------

    /// Any party can send a sync request to a server.
    pub fn post(&mut self, server: usize, source: IpAddr, request: &SyncRequest) -> SyncReply {
        let bytes = request.encode().expect("a valid request");
        self.post_bytes(server, source, &bytes)
    }

    fn post_bytes(&mut self, server: usize, source: IpAddr, bytes: &[u8]) -> SyncReply {
        let now = server_time(self.now);
        let node = &mut self.servers[server];
        node.syncs += 1;
        let s = node.server.as_mut().expect("the server runs");
        let reply = s.sync(now, source, bytes, &mut node.app);
        if let (SyncReply::Ok(r), Ok(q)) = (&reply, SyncRequest::decode(bytes)) {
            self.wire.server_sent(server, &q, r);
        }
        reply
    }

    /// A central that the test controls connects to the device and enables notifications.
    /// `None` if the device does not accept a connection. `ack` answers every message with ACK.
    pub fn attack_connect(&mut self, dev: usize, ack: bool) -> Option<u64> {
        let link = self.open_link(dev, Central::Attacker, BleLink::default())?;
        self.attacks.insert(
            link,
            Attack {
                ack,
                ..Attack::default()
            },
        );
        let mtu = BleLink::default().att_mtu;
        self.device_event(
            dev,
            courier_device::Event::NotificationsEnabled { att_mtu: mtu },
        );
        Some(link)
    }

    pub fn attack_frame(&mut self, link: u64, frame: &Frame<'_>) {
        let mut b = [0u8; FRAME_MAX];
        let n = frame.encode(&mut b).expect("a valid frame");
        self.transfer(link, 1, b[..n].to_vec());
    }

    pub fn attack_message(&mut self, link: u64, entry: u8, msg: &[u8]) {
        let Some(a) = self.attacks.get_mut(&link) else {
            return;
        };
        let num = a.next;
        a.next = (num + 1) & 15;
        let mut s = Segmenter::new(msg, entry, num, BleLink::default().att_mtu).expect("size");
        let mut b = [0u8; FRAME_MAX];
        while let Some(n) = s.next_frame(&mut b) {
            self.transfer(link, 1, b[..n].to_vec());
        }
    }

    pub fn attack_disconnect(&mut self, link: u64) {
        self.link_down(link);
    }

    /// Traffic of the device on this connection since the last call.
    pub fn attack_received(&mut self, link: u64) -> Vec<Got> {
        let a = self.attacks.get_mut(&link);
        a.map(|a| std::mem::take(&mut a.got)).unwrap_or_default()
    }

    pub fn is_link_up(&self, link: u64) -> bool {
        self.links.contains_key(&link)
    }

    /// True if a gateway used up the 3 deliveries of a downlink for the EID that the device shows
    /// now (Section 6.4).
    pub fn deliveries_used_up(&self, dev: usize) -> bool {
        let sets = &self.devices[dev].radio.sets;
        let shown = sets.iter().filter_map(|s| {
            let (_, p) = courier_core::adv::parse(s.data.get(..s.len as usize)?)?;
            Some(p.eid)
        });
        let shown: Vec<_> = shown.collect();
        self.gateways.iter().any(|g| {
            let mut all = g.gw.snapshot(self.now).downlinks.into_iter();
            all.any(|d| {
                let mut sent = d.deliveries.iter();
                sent.any(|(e, n, _)| shown.contains(e) && *n >= DOWNLINK_SENDS_PER_EID)
            })
        })
    }

    /// The device has a connection.
    pub fn is_connected(&self, dev: usize) -> bool {
        self.devices[dev].link.is_some()
    }

    // --- Time ---------------------------------------------------------------------------------

    pub fn run(&mut self, d: Duration) {
        let end = self.now + d;
        self.run_until(d, |_| false);
        self.now = self.now.max(end);
    }

    /// Runs until `f` is true, for at most `limit`. Returns `false` at the limit.
    pub fn run_until(&mut self, limit: Duration, mut f: impl FnMut(&World) -> bool) -> bool {
        let end = self.now + limit;
        let mut same = 0;
        loop {
            if f(self) {
                return true;
            }
            let Some(t) = self.next_time().filter(|t| *t <= end) else {
                self.now = end;
                return false;
            };
            same = if t <= self.now { same + 1 } else { 0 };
            assert!(same < STEPS_PER_INSTANT, "no progress at {:?}", self.now);
            self.now = self.now.max(t);
            self.step();
        }
    }

    fn next_time(&self) -> Option<Instant> {
        let mut t = self.queue.first_key_value().map(|((t, _), _)| *t);
        for d in &self.devices {
            t = earliest(t, earliest(d.deadline, d.advertise_at));
        }
        for g in &self.gateways {
            t = earliest(t, g.deadline);
        }
        for s in &self.servers {
            t = earliest(t, answers_at(s));
        }
        t
    }

    /// Handles one thing that is due.
    fn step(&mut self) {
        self.steps += 1;
        let now = self.now;
        let due = |t: Option<Instant>| t.is_some_and(|t| now.reached(t));
        if self
            .queue
            .first_key_value()
            .is_some_and(|((t, _), _)| now.reached(*t))
        {
            if let Some((_, e)) = self.queue.pop_first() {
                self.event(e);
            }
        } else if let Some(i) = self.servers.iter().position(|s| due(answers_at(s))) {
            self.answer_waits(i);
        } else if let Some(i) = self.devices.iter().position(|d| due(d.deadline)) {
            self.device_event(i, courier_device::Event::Tick);
        } else if let Some(i) = self.gateways.iter().position(|g| due(g.deadline)) {
            self.gateway_event(i, courier_gateway::Event::Tick);
        } else if let Some(i) = self.devices.iter().position(|d| due(d.advertise_at)) {
            self.advertise(i);
        }
    }

    fn push(&mut self, t: Instant, e: Ev) {
        self.seq += 1;
        self.queue.insert((t, self.seq), e);
    }

    fn event(&mut self, e: Ev) {
        match e {
            Ev::Enter { dev, gw, quality } => self.enter_with(dev, gw, quality),
            Ev::Leave { dev, gw } => self.leave(dev, gw),
            Ev::Connect { gw, addr } => self.connect(gw, addr),
            Ev::Ready { link } => self.link_ready(link),
            Ev::ToDevice { link, frame } => {
                if let Some(dev) = self.links.get(&link).map(|l| l.dev) {
                    self.device_event(dev, courier_device::Event::Frame(&frame));
                    self.to_devices.push((dev, frame));
                }
            }
            Ev::ToCentral { link, frame } => match self.links.get(&link).map(|l| l.central) {
                Some(Central::Gateway(gw)) => self.gateway_event(
                    gw,
                    courier_gateway::Event::Frame {
                        conn: ConnId(link),
                        data: &frame,
                    },
                ),
                Some(Central::Attacker) => self.attacker_got(link, &frame),
                None => {}
            },
            Ev::WritesDone { link } => {
                if let Some(l) = self
                    .links
                    .get(&link)
                    .filter(|l| self.now.reached(l.free[1]))
                {
                    if let Central::Gateway(gw) = l.central {
                        let conn = ConnId(link);
                        self.gateway_event(gw, courier_gateway::Event::WritesDone { conn });
                    }
                }
            }
            Ev::Down { link } => self.link_down(link),
            Ev::Request {
                gw,
                id,
                request,
                answer,
            } => {
                if let NetRequest::Wait { name, body } = &request {
                    // A lost answer and a copy of the request open nothing.
                    if let Some(result) =
                        answer.then(|| self.open_wait(gw, id, name, body)).flatten()
                    {
                        self.reply(gw, id, result);
                    }
                    return;
                }
                let result = self.serve(gw, request);
                if answer {
                    let t = self.now + Duration(self.net_latency(gw));
                    self.push(t, Ev::Reply { gw, id, result });
                }
            }
            Ev::WaitEnd { server, wait } => {
                let node = &mut self.servers[server];
                if let Some((gw, id)) = node.waits.remove(&wait) {
                    node.server().close_wait(wait);
                    self.reply(gw, id, Ok(NetResponse::Sync(SyncResponse::default())));
                }
            }
            Ev::Reply { gw, id, mut result } => {
                let name = self.gateways[gw].in_flight.remove(&id).unwrap_or_default();
                if !self.gateways[gw].online {
                    result = Err(NetError::Failed);
                }
                if let (Ok(NetResponse::Sync(r)), Some(f)) =
                    (&mut result, &mut self.gateways[gw].on_response)
                {
                    f(&name, r);
                }
                self.gateway_event(gw, courier_gateway::Event::Net { id, result });
            }
        }
    }

    // --- Devices ------------------------------------------------------------------------------

    fn device_event(&mut self, i: usize, e: courier_device::Event<'_>) {
        let now = self.now;
        let node = &mut self.devices[i];
        let up = node.uptime(now);
        node.dev.handle(up, e, &mut node.radio, &mut node.app);
        node.deadline = node
            .dev
            .next_deadline()
            .map(|t| node.world_time(t).max(now));
        let frames = std::mem::take(&mut node.radio.frames);
        let disconnect = std::mem::take(&mut node.radio.disconnect);
        let changed = std::mem::take(&mut node.radio.changed);
        let link = node.link;
        for f in frames {
            self.observe(i, &f);
            if let Some(link) = link {
                self.transfer(link, 0, f);
            }
        }
        if let Some(link) = link.filter(|_| disconnect) {
            // The controller sends the queued notifications first.
            let t = self.links.get(&link).map_or(now, |l| l.arrival[0].max(now));
            self.push(t + Duration(1), Ev::Down { link });
        }
        if changed {
            self.schedule_advertising(i);
        }
    }

    fn observe(&mut self, dev: usize, frame: &[u8]) {
        let node = &mut self.devices[dev];
        let Ok(f) = Frame::parse(frame) else {
            self.wire
                .violations
                .push("malformed frame of a device".into());
            return;
        };
        if let Reassembly::Complete { entry, .. } = node.observed.push(&f, MSG_MAX) {
            if let Some(m) = node.observed.message().filter(|_| entry != ENTRY_INFO) {
                self.wire.device_sent(dev, m);
            }
        }
    }

    fn schedule_advertising(&mut self, dev: usize) {
        let node = &self.devices[dev];
        let heard = self.range.keys().any(|(d, _)| *d == dev);
        let interval = node.radio.sets.first().map(|s| s.interval_us as u64 / 1000);
        let at = match interval.filter(|_| heard) {
            Some(i) => Some(self.now + Duration(self.random((1, i)))),
            None => None,
        };
        self.devices[dev].advertise_at = at;
    }

    /// One advertising event.
    fn advertise(&mut self, dev: usize) {
        let node = &mut self.devices[dev];
        node.turn += 1;
        let n = node.radio.sets.len().max(1);
        let Some(set) = node.radio.sets.get(node.turn % n).copied() else {
            node.advertise_at = None;
            return;
        };
        let addr = address(dev, node.radio.address);
        let heard: Vec<(usize, BleLink)> = self
            .range
            .iter()
            .filter(|((d, _), _)| *d == dev)
            .map(|((_, g), q)| (*g, *q))
            .collect();
        if heard.is_empty() {
            self.devices[dev].advertise_at = None;
            return;
        }
        // The controller adds a random delay of up to 10 ms.
        let next = set.interval_us as u64 / 1000 + self.random((0, 10));
        self.devices[dev].advertise_at = Some(self.now + Duration(next));
        for (gw, q) in heard {
            if self.chance(q.advertisement_loss) {
                continue;
            }
            self.gateway_event(
                gw,
                courier_gateway::Event::Advertisement {
                    addr,
                    data: &set.data[..set.len as usize],
                    rssi: Some(-70),
                    connectable: set.connectable,
                },
            );
        }
    }

    // --- Links --------------------------------------------------------------------------------

    fn open_link(&mut self, dev: usize, central: Central, quality: BleLink) -> Option<u64> {
        let node = &self.devices[dev];
        if node.link.is_some() || !node.radio.sets.iter().any(|s| s.connectable) {
            return None;
        }
        self.next_link += 1;
        let id = self.next_link;
        self.links.insert(
            id,
            Link {
                dev,
                central,
                quality,
                ready: false,
                free: [self.now; 2],
                arrival: [self.now; 2],
            },
        );
        let node = &mut self.devices[dev];
        node.link = Some(id);
        node.sessions += 1;
        node.observed.reset();
        self.device_event(dev, courier_device::Event::Connected);
        Some(id)
    }

    fn connect(&mut self, gw: usize, addr: BleAddr) {
        let dev = (0..self.devices.len())
            .find(|d| address(*d, self.devices[*d].radio.address) == addr)
            .and_then(|d| Some((d, *self.range.get(&(d, gw))?)));
        let link = match dev {
            Some((_, q)) if self.chance(q.connect_failure) => None,
            Some((d, q)) => self.open_link(d, Central::Gateway(gw), q),
            None => None,
        };
        match link {
            Some(link) => {
                self.gateways[gw].connections += 1;
                // ATT MTU exchange, discovery and CCCD.
                let quality = self.links[&link].quality;
                let t = self.now + Duration(4 * self.random(quality.latency));
                self.push(t, Ev::Ready { link });
            }
            None => self.gateway_event(gw, courier_gateway::Event::ConnectFailed { addr }),
        }
    }

    fn link_ready(&mut self, link: u64) {
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        l.ready = true;
        let (dev, mtu) = (l.dev, l.quality.att_mtu);
        if let Central::Gateway(gw) = l.central {
            let addr = address(dev, self.devices[dev].radio.address);
            self.gateway_event(
                gw,
                courier_gateway::Event::Connected {
                    addr,
                    conn: ConnId(link),
                    att_mtu: mtu,
                },
            );
            self.device_event(
                dev,
                courier_device::Event::NotificationsEnabled { att_mtu: mtu },
            );
        }
    }

    /// Sends a frame. `to_device` is 0 or 1. The order of the frames stays (Section 4.3).
    fn transfer(&mut self, link: u64, to_device: usize, frame: Vec<u8>) {
        let Some(q) = self.links.get(&link).map(|l| l.quality) else {
            return;
        };
        let (lost, twice) = (self.chance(q.frame_loss), self.chance(q.frame_duplicate));
        let latency = self.random(q.latency);
        let now = self.now;
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        let air = (frame.len() as u64 + 11).div_ceil(q.bytes_per_ms.max(1));
        l.free[to_device] = l.free[to_device].max(now) + Duration(air);
        let t = (l.free[to_device] + Duration(latency)).max(l.arrival[to_device]);
        l.arrival[to_device] = t;
        for _ in 0..if lost { 0 } else { 1 + usize::from(twice) } {
            let frame = frame.clone();
            let e = if to_device == 1 {
                Ev::ToDevice { link, frame }
            } else {
                Ev::ToCentral { link, frame }
            };
            self.push(t, e);
        }
    }

    fn link_down(&mut self, link: u64) {
        let Some(l) = self.links.remove(&link) else {
            return;
        };
        self.devices[l.dev].link = None;
        self.device_event(l.dev, courier_device::Event::Disconnected);
        if let Central::Gateway(gw) = l.central {
            if l.ready {
                let conn = ConnId(link);
                return self.gateway_event(gw, courier_gateway::Event::Disconnected { conn });
            }
            // A connection that was not ready yet failed for the gateway.
            let addr = address(l.dev, self.devices[l.dev].radio.address);
            self.gateway_event(gw, courier_gateway::Event::ConnectFailed { addr });
        }
    }

    fn attacker_got(&mut self, link: u64, frame: &[u8]) {
        let Some(a) = self.attacks.get_mut(&link) else {
            return;
        };
        let Ok(f) = Frame::parse(frame) else { return };
        let mut ack = None;
        match f {
            Frame::Ack { num } => a.got.push(Got::Ack(num)),
            Frame::End => a.got.push(Got::End),
            _ => {
                let rx = a.rx.get_or_insert_with(Reassembler::new);
                if let Reassembly::Complete { entry, num } = rx.push(&f, MSG_MAX) {
                    let bytes = rx.message().unwrap_or_default().to_vec();
                    a.got.push(Got::Message { entry, num, bytes });
                    ack = a.ack.then_some(num);
                }
            }
        }
        if let Some(num) = ack {
            self.attack_frame(link, &Frame::Ack { num });
        }
    }

    // --- Gateways and servers -----------------------------------------------------------------

    fn gateway_event(&mut self, i: usize, e: courier_gateway::Event<'_>) {
        let mut actions = Vec::new();
        let node = &mut self.gateways[i];
        node.gw.handle(self.now, e, &mut actions);
        node.deadline = node.gw.next_deadline();
        let mut written = Vec::new();
        for a in actions {
            match a {
                Action::Connect { addr } => {
                    let q = self
                        .range
                        .iter()
                        .find(|((_, g), _)| *g == i)
                        .map_or(BleLink::default(), |(_, q)| *q);
                    let t = self.now + Duration(self.random(q.connect));
                    self.push(t, Ev::Connect { gw: i, addr });
                }
                Action::Write { conn, frame } => {
                    self.transfer(conn.0, 1, frame);
                    if !written.contains(&conn.0) {
                        written.push(conn.0);
                    }
                }
                Action::Disconnect { conn } => {
                    let t = self
                        .links
                        .get(&conn.0)
                        .map_or(self.now, |l| l.arrival[1].max(self.now));
                    self.push(t + Duration(1), Ev::Down { link: conn.0 });
                }
                Action::Net { id, request } => self.start_request(i, id, request),
                Action::Cancel { id } => self.cancel_request(i, id),
            }
        }
        for link in written {
            if let Some(t) = self.links.get(&link).map(|l| l.free[1]) {
                self.push(t, Ev::WritesDone { link });
            }
        }
    }

    fn reply(&mut self, gw: usize, id: RequestId, result: NetResult) {
        let t = self.now + Duration(self.net_latency(gw));
        self.push(t, Ev::Reply { gw, id, result });
    }

    fn cancel_request(&mut self, gw: usize, id: RequestId) {
        self.gateways[gw].in_flight.remove(&id);
        self.queue.retain(|_, e| match e {
            Ev::Request { gw: g, id: i, .. } | Ev::Reply { gw: g, id: i, .. } => {
                (*g, *i) != (gw, id)
            }
            _ => true,
        });
        for s in &mut self.servers {
            let open = s.waits.iter().find(|(_, w)| **w == (gw, id));
            if let Some(wait) = open.map(|(wait, _)| *wait) {
                s.waits.remove(&wait);
                s.server().close_wait(wait);
            }
        }
    }

    /// A wait request arrives. `None`: the server holds it open.
    fn open_wait(
        &mut self,
        gw: usize,
        id: RequestId,
        name: &ServerName,
        body: &WaitRequest,
    ) -> Option<NetResult> {
        let Some(Host::Server(server)) = self.dns.get(name.as_str()).copied() else {
            return Some(Err(NetError::Failed));
        };
        let node = &mut self.servers[server];
        if !node.up {
            return Some(Err(NetError::Connect));
        }
        let bytes = body.encode().expect("a valid request");
        let (now, source) = (server_time(self.now), self.gateways[gw].source);
        let s = node.server.as_mut().expect("the server runs");
        Some(match s.open_wait(now, source, &bytes, &mut node.app) {
            WaitReply::Now(r) => {
                self.wire.server_sent(server, &SyncRequest::default(), &r);
                Ok(NetResponse::Sync(r))
            }
            WaitReply::Open(wait) => {
                node.waits.insert(wait, (gw, id));
                let end = self.now + WAIT_TIME;
                self.push(end, Ev::WaitEnd { server, wait });
                return None;
            }
            WaitReply::Rejected => Err(NetError::Rejected),
            WaitReply::TooLarge => Err(NetError::TooLarge),
            WaitReply::Overloaded { retry_after_s } => Err(NetError::Overloaded {
                retry_after_s: Some(retry_after_s),
            }),
        })
    }

    fn answer_waits(&mut self, server: usize) {
        let now = server_time(self.now);
        for (wait, r) in self.servers[server].server().take_answers(now) {
            self.wire.server_sent(server, &SyncRequest::default(), &r);
            let b = r.encode().expect("a valid response");
            let r = SyncResponse::decode(&b).expect("a valid response");
            if let Some((gw, id)) = self.servers[server].waits.remove(&wait) {
                self.reply(gw, id, Ok(NetResponse::Sync(r)));
            }
        }
    }

    fn net_latency(&mut self, gw: usize) -> u64 {
        let l = self.gateways[gw].net.latency;
        self.random(l)
    }

    fn start_request(&mut self, gw: usize, id: RequestId, mut request: NetRequest) {
        let node = &mut self.gateways[gw];
        if let (NetRequest::Sync { body, .. }, Some(f)) = (&mut request, &mut node.on_request) {
            f(body);
        }
        node.in_flight.insert(id, host(&request).into());
        node.requests.push((self.now, request.clone()));
        let (net, online) = (node.net, node.online);
        let there = Duration(self.net_latency(gw));
        if !online {
            let result = Err(NetError::Offline);
            return self.push(self.now + there, Ev::Reply { gw, id, result });
        }
        if self.chance(net.request_loss) {
            let result = Err(NetError::Failed);
            return self.push(self.now + there + there, Ev::Reply { gw, id, result });
        }
        let lost = self.chance(net.response_loss);
        if self.chance(net.duplicate) {
            let t = self.now + there + Duration(self.net_latency(gw));
            let request = request.clone();
            self.push(
                t,
                Ev::Request {
                    gw,
                    id,
                    request,
                    answer: false,
                },
            );
        }
        self.push(
            self.now + there,
            Ev::Request {
                gw,
                id,
                request,
                answer: !lost,
            },
        );
        if lost {
            let result = Err(NetError::Failed);
            let t = self.now + there + Duration::from_secs(5);
            self.push(t, Ev::Reply { gw, id, result });
        }
    }

    /// The network and the server handle a request. The bodies travel as encoded bytes.
    fn serve(&mut self, gw: usize, request: NetRequest) -> NetResult {
        let name = host(&request);
        let server = match self.dns.get(name) {
            Some(Host::Server(s)) => *s,
            Some(Host::Foreign) => {
                self.foreign.push((self.now, request));
                return Err(NetError::Failed);
            }
            None => return Err(NetError::Connect),
        };
        if !self.servers[server].up {
            return Err(NetError::Connect);
        }
        let source = self.gateways[gw].source;
        let bad = |_| NetError::Failed;
        match request {
            NetRequest::Consent { .. } => {
                let b = self.servers[server]
                    .server()
                    .consent()
                    .encode()
                    .map_err(bad)?;
                Ok(NetResponse::Consent(Consent::decode(&b).map_err(bad)?))
            }
            NetRequest::Sync { body, .. } => {
                let bytes = body.encode().map_err(bad)?;
                match self.post_bytes(server, source, &bytes) {
                    SyncReply::Ok(r) => {
                        let b = r.encode().map_err(bad)?;
                        Ok(NetResponse::Sync(SyncResponse::decode(&b).map_err(bad)?))
                    }
                    SyncReply::Rejected => Err(NetError::Rejected),
                    SyncReply::TooLarge => Err(NetError::TooLarge),
                    SyncReply::Overloaded { retry_after_s } => Err(NetError::Overloaded {
                        retry_after_s: Some(retry_after_s),
                    }),
                }
            }
            // See `open_wait`.
            NetRequest::Wait { .. } => Err(NetError::Failed),
            NetRequest::BlobMap { blob_id, .. } => {
                let map = self.servers[server].server().blob_map(&blob_id);
                map.map(|m| NetResponse::Blob(m.to_vec()))
                    .ok_or(NetError::Failed)
            }
            NetRequest::BlobData {
                blob_id,
                offset,
                len,
                ..
            } => {
                let s = self.servers[server].server();
                let data = s.blob_data(&blob_id).ok_or(NetError::Failed)?;
                let end = data.len().min(offset as usize + len as usize);
                let part = data.get(offset as usize..end).ok_or(NetError::Failed)?;
                Ok(NetResponse::Blob(part.to_vec()))
            }
        }
    }

    // --- Checks -------------------------------------------------------------------------------

    /// Properties that hold at every moment: no key and nonce for two messages, no uplink and no
    /// downlink processed twice, and no result that the other endpoint did not cause.
    ///
    /// The payloads of a test are unique, and no test payload starts with `re:` or `did:`.
    pub fn check(&self) {
        assert_eq!(self.wire.violations, Vec::<String>::new());
        for (s, node) in self.servers.iter().enumerate() {
            let mut all = node.app.uplinks.clone();
            all.sort();
            let n = all.len();
            all.dedup();
            assert_eq!(all.len(), n, "server {s} processed an uplink twice");
        }
        for (d, node) in self.devices.iter().enumerate() {
            let mut all = self.executed(d);
            all.sort();
            let n = all.len();
            all.dedup();
            assert_eq!(all.len(), n, "device {d} executed a request twice");
            for (payload, r) in &node.app.results {
                if let Outcome::Response(_, p) = r {
                    assert_eq!(p, &[b"re:", &payload[..]].concat(), "device {d}");
                    let known = (0..self.servers.len())
                        .any(|s| self.received(s, d).iter().any(|x| x == payload));
                    assert!(known, "a result without processing at a server");
                }
            }
        }
        for node in &self.servers {
            for (_, r) in &node.app.done {
                let Outcome::Response(_, p) = r else { continue };
                if let Some(p) = p.strip_prefix(b"did:") {
                    let done =
                        (0..self.devices.len()).any(|d| self.executed(d).iter().any(|x| x == p));
                    assert!(done, "a response without execution at a device");
                }
            }
        }
    }
}
