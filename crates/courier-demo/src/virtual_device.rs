//! A device in the process of the gateway. It runs the device code without a radio, so the demo
//! works on a computer without BLE hardware and without the permission for it.

use crate::{Error, Log};
use courier_ble::BleEvent;
use courier_core::cbor::HomeRecord;
use courier_core::coap::{BodyBuilder, CODE_CHANGED, CODE_POST};
use courier_core::io::{Advertising, BlePeripheral};
use courier_core::Instant;
use courier_device::{
    AppResponse, Application, BindingEvent, BindingId, Body, Config, Device, Event, Freshness,
    Identity, UplinkId, UplinkResult,
};
use courier_gateway::{BleAddr, BleCentral, ConnId};
use courier_sim::MemStorage;
use rand_core::OsRng;
use std::time::Duration;
use tokio::sync::mpsc;

const ATT_MTU: u16 = 247;

pub enum Command {
    Connect(BleAddr),
    Write(ConnId, Vec<u8>),
    Disconnect(ConnId),
    /// The application of the device sends a text.
    Uplink(String),
}

/// The central that the gateway drives.
#[derive(Clone)]
pub struct Central(mpsc::UnboundedSender<Command>);

impl Central {
    pub fn uplink(&self, text: &str) {
        let _ = self.0.send(Command::Uplink(text.into()));
    }
}

impl BleCentral for Central {
    fn connect(&mut self, addr: BleAddr) {
        let _ = self.0.send(Command::Connect(addr));
    }
    fn write(&mut self, conn: ConnId, frame: &[u8]) {
        let _ = self.0.send(Command::Write(conn, frame.to_vec()));
    }
    fn disconnect(&mut self, conn: ConnId) {
        let _ = self.0.send(Command::Disconnect(conn));
    }
}

#[derive(Default)]
struct Radio {
    sets: Vec<Advertising>,
    address: u32,
    frames: Vec<Vec<u8>>,
    disconnect: bool,
}

impl BlePeripheral for Radio {
    type Error = ();
    fn advertise(&mut self, sets: &[Advertising]) -> Result<(), ()> {
        self.sets = sets.to_vec();
        Ok(())
    }
    fn rotate_address(&mut self) -> Result<(), ()> {
        self.address = self.address.wrapping_add(1);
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

impl Radio {
    fn addr(&self) -> BleAddr {
        let n = self.address.to_be_bytes();
        BleAddr([0x40, 0, n[0], n[1], n[2], n[3]])
    }
}

struct App(Log);

impl Application for App {
    fn freshness(&mut self, _: BindingId, _: u8, _: &Body<'_>) -> Freshness {
        // A text has an effect on the display of the demo only.
        Freshness::None
    }
    fn request(&mut self, _: BindingId, _: u8, r: &Body<'_>, _: &mut [u8]) -> AppResponse {
        let text = String::from_utf8_lossy(r.payload());
        (self.0)(format!("device: request {}", text.escape_debug()));
        AppResponse {
            code: CODE_CHANGED,
            len: 0,
        }
    }
    fn uplink_done(&mut self, _: UplinkId, result: UplinkResult<'_>) {
        let text = match result {
            UplinkResult::Response { body, .. } => {
                let text = String::from_utf8_lossy(body.payload());
                format!("device: response {}", text.escape_debug())
            }
            UplinkResult::Expired => "device: an uplink expired".into(),
        };
        (self.0)(text);
    }
    fn binding_event(&mut self, _: BindingId, e: BindingEvent) {
        (self.0)(format!("device: {e:?}"));
    }
}

struct Node {
    device: Device<MemStorage, OsRng>,
    radio: Radio,
    app: App,
    start: std::time::Instant,
    conn: Option<ConnId>,
    events: mpsc::Sender<BleEvent>,
}

impl Node {
    fn now(&self) -> Instant {
        Instant::from_millis(self.start.elapsed().as_millis() as u64)
    }

    /// Gives an event to the device and its output to the gateway.
    async fn handle(&mut self, e: Event<'_>) {
        let now = self.now();
        self.device.handle(now, e, &mut self.radio, &mut self.app);
        for data in std::mem::take(&mut self.radio.frames) {
            if let Some(conn) = self.conn {
                let _ = self.events.send(BleEvent::Frame { conn, data }).await;
            }
        }
        if std::mem::take(&mut self.radio.disconnect) {
            self.down().await;
        }
    }

    async fn down(&mut self) {
        if let Some(conn) = self.conn.take() {
            let now = self.now();
            let (radio, app) = (&mut self.radio, &mut self.app);
            self.device.handle(now, Event::Disconnected, radio, app);
            let _ = self.events.send(BleEvent::Disconnected { conn }).await;
        }
    }

    async fn connect(&mut self, addr: BleAddr, conn: ConnId) {
        let open = self.radio.sets.iter().any(|s| s.connectable);
        if self.conn.is_some() || !open || addr != self.radio.addr() {
            let _ = self.events.send(BleEvent::ConnectFailed { addr }).await;
            return;
        }
        self.conn = Some(conn);
        self.handle(Event::Connected).await;
        let att_mtu = ATT_MTU;
        let e = BleEvent::Connected {
            addr,
            conn,
            att_mtu,
        };
        let _ = self.events.send(e).await;
        self.handle(Event::NotificationsEnabled { att_mtu }).await;
    }

    fn uplink(&mut self, text: &str) {
        let mut b = vec![0; text.len() + 16];
        let n = BodyBuilder::new(&mut b)
            .path(&["text"])
            .payload(text.as_bytes())
            .unwrap_or(0);
        let now = self.now();
        let sent = Body::parse(&b[..n])
            .map_err(|e| format!("{e:?}"))
            .and_then(|body| {
                let r = self.device.send(now, BindingId(0), CODE_POST, &body, None);
                r.map_err(|e| format!("{e:?}"))
            });
        match sent {
            Ok(_) => (self.app.0)(format!("device: uplink {text}")),
            Err(e) => (self.app.0)(format!("device: no uplink, {e}")),
        }
    }
}

/// Starts the device. The task ends when the last [`Central`] is dropped.
pub fn start(
    identity: &Identity,
    home: &HomeRecord,
    events: mpsc::Sender<BleEvent>,
    log: Log,
) -> Result<Central, Error> {
    let mut device = Device::new(Config::default(), MemStorage::new(), OsRng);
    device
        .provision_identity(identity)
        .map_err(|e| format!("identity: {e:?}"))?;
    let node = Node {
        device,
        radio: Radio::default(),
        app: App(log),
        start: std::time::Instant::now(),
        conn: None,
        events,
    };
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(run(node, home.clone(), rx));
    Ok(Central(tx))
}

async fn run(mut n: Node, home: HomeRecord, mut commands: mpsc::UnboundedReceiver<Command>) {
    n.handle(Event::Boot).await;
    let now = n.now();
    if let Err(e) = n.device.provision_binding(now, &home) {
        return (n.app.0)(format!("device: no binding, {e:?}"));
    }
    n.handle(Event::Tick).await;
    let mut next_conn = 0;
    let mut advertise_at = tokio::time::Instant::now();
    loop {
        let deadline = n.device.next_deadline().map_or(60_000, |t| {
            t.since(n.now()).as_millis() // 0 if the time passed
        });
        tokio::select! {
            c = commands.recv() => match c {
                None => return,
                Some(Command::Connect(addr)) => {
                    next_conn += 1;
                    n.connect(addr, ConnId(next_conn)).await;
                }
                Some(Command::Write(conn, frame)) => {
                    if n.conn == Some(conn) {
                        n.handle(Event::Frame(&frame)).await;
                        let _ = n.events.send(BleEvent::WritesDone { conn }).await;
                    }
                }
                Some(Command::Disconnect(conn)) => {
                    if n.conn == Some(conn) {
                        n.down().await;
                    }
                }
                Some(Command::Uplink(text)) => {
                    n.uplink(&text);
                    n.handle(Event::Tick).await;
                }
            },
            () = tokio::time::sleep(Duration::from_millis(deadline)) => {
                n.handle(Event::Tick).await;
            }
            () = tokio::time::sleep_until(advertise_at) => {
                let mut wait = Duration::from_secs(1);
                for s in &n.radio.sets {
                    wait = Duration::from_micros(s.interval_us.into());
                    let e = BleEvent::Advertisement {
                        addr: n.radio.addr(),
                        data: s.data[..s.len as usize].to_vec(),
                        rssi: None,
                    };
                    let _ = n.events.try_send(e);
                }
                advertise_at = tokio::time::Instant::now() + wait;
            }
        }
    }
}
