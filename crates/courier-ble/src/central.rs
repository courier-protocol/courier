//! Scan and connections.

use crate::{advertising_data, transfer_characteristic, BleEvent};
use btleplug::api::{
    Central as _, CentralEvent, CentralState, CharPropFlags, Manager as _, Peripheral as _,
    ScanFilter, WriteType,
};
use btleplug::platform::{Adapter, Manager, Peripheral, PeripheralId};
use courier_core::consts::FRAME_MAX;
use courier_gateway::{BleAddr, BleCentral, ConnId};
use futures::StreamExt;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use tokio::sync::mpsc;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// CoreBluetooth connects while it scans.
const PAUSE_SCAN: bool = cfg!(target_os = "linux");
/// Many small computers have one radio for Bluetooth and Wi-Fi, and BlueZ scans without a gap. On a
/// Raspberry Pi 3 with Wi-Fi a page of 56 KB needs 1 s without the scan and does not load in 15 s with
/// it. The scan therefore pauses while a request to a server runs, and starts again after this time
/// without a request. A pause for each phase of a few seconds is no choice: BlueZ 5.55 then stops
/// to answer after some minutes.
const SCAN_RESUME: Duration = Duration::from_secs(1);
/// The scan runs at least so long between two pauses for the network, so that slow servers do not
/// hide the devices.
const SCAN_MIN: Duration = Duration::from_secs(3);
/// Refused changes of the scan, one after the other, until the adapter counts as gone.
const SCAN_REFUSED_MAX: u32 = 20;
const ADAPTER_CHECK: Duration = Duration::from_secs(30);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
/// `btleplug` reports this value if the platform does not know the ATT_MTU.
const MTU_DEFAULT: u16 = 23;
/// Devices with a handle. The oldest handle goes first.
const HANDLES_MAX: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no Bluetooth adapter")]
    NoAdapter,
    #[error(transparent)]
    Ble(#[from] btleplug::Error),
}

enum Command {
    Connect(BleAddr),
    Write(ConnId, Vec<u8>),
    Disconnect(ConnId),
    NetworkBusy(bool),
}

/// Driver of the gateway. The commands run in tasks of the runtime.
pub struct Central(mpsc::UnboundedSender<Command>);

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
    fn network_busy(&mut self, busy: bool) {
        let _ = self.0.send(Command::NetworkBusy(busy));
    }
}

/// Opens the first adapter and starts the scan. The operating system can ask the user for the
/// permission. Call it inside a tokio runtime.
///
/// The channel of the events ends if the adapter is switched off or removed. The caller then
/// opens the adapter again.
pub async fn open(events: mpsc::Sender<BleEvent>) -> Result<Central, Error> {
    let manager = Manager::new().await?;
    let adapter = manager.adapters().await?.into_iter().next();
    let adapter = adapter.ok_or(Error::NoAdapter)?;
    let scan = adapter.events().await?;
    // The filter is empty: Profile L has no service list in its advertisement (Section 4.1).
    // The adapter filters the service data.
    adapter.start_scan(ScanFilter::default()).await?;
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(run(adapter, scan, rx, events));
    Ok(Central(tx))
}

/// Handles in place of device addresses.
struct Handles<I> {
    next: u32,
    of: HashMap<I, BleAddr>,
    ids: HashMap<BleAddr, I>,
    order: VecDeque<BleAddr>,
}

impl<I: Clone + Eq + std::hash::Hash> Handles<I> {
    fn new() -> Self {
        Handles {
            next: 0,
            of: HashMap::new(),
            ids: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, id: &I) -> BleAddr {
        if let Some(a) = self.of.get(id) {
            return *a;
        }
        if self.order.len() >= HANDLES_MAX {
            if let Some(id) = self.order.pop_front().and_then(|a| self.ids.remove(&a)) {
                self.of.remove(&id);
            }
        }
        self.next = self.next.wrapping_add(1);
        let n = self.next.to_be_bytes();
        let addr = BleAddr([0, 0, n[0], n[1], n[2], n[3]]);
        self.of.insert(id.clone(), addr);
        self.ids.insert(addr, id.clone());
        self.order.push_back(addr);
        addr
    }
}

struct Link {
    id: PeripheralId,
    writes: mpsc::UnboundedSender<Vec<u8>>,
}

async fn run(
    adapter: Adapter,
    mut scan: impl futures::Stream<Item = CentralEvent> + Unpin,
    mut commands: mpsc::UnboundedReceiver<Command>,
    events: mpsc::Sender<BleEvent>,
) {
    let mut handles = Handles::new();
    let mut rssi: HashMap<PeripheralId, i16> = HashMap::new();
    let mut links: HashMap<ConnId, Link> = HashMap::new();
    let mut next = 0;
    // Linux starts a connection when the scan reports the device again. A scan with a filter for
    // duplicates reports each address once, so the attempt would wait for the next scan and often
    // time out. The scan pauses during an attempt, and Linux then listens for the device itself.
    let (attempt_over, mut attempts_over) = mpsc::unbounded_channel::<()>();
    let mut attempts = 0usize;
    // The adapter scans now.
    let mut scanning = true;
    let mut refused = 0;
    let mut busy = false;
    let mut free_since = tokio::time::Instant::now();
    let mut scan_since = free_since;
    // BlueZ sends no event when a USB adapter disappears.
    let mut check = tokio::time::interval(ADAPTER_CHECK);
    loop {
        let now = tokio::time::Instant::now();
        // The time of the next change without an event.
        let mut change_at = now + ADAPTER_CHECK;
        let quiet = if scanning {
            change_at = scan_since + SCAN_MIN;
            busy && now >= change_at
        } else {
            change_at = change_at.min(free_since + SCAN_RESUME);
            busy || now < free_since + SCAN_RESUME
        };
        let scan_wanted = !PAUSE_SCAN || (attempts == 0 && !quiet);
        if scan_wanted != scanning {
            // BlueZ refuses to start a scan that runs and to stop one that does not. The scan then
            // has the wanted state. The next change corrects every other case.
            scanning = scan_wanted;
            scan_since = now;
            let done = if scan_wanted {
                adapter.start_scan(ScanFilter::default()).await
            } else {
                adapter.stop_scan().await
            };
            refused = if done.is_ok() { 0 } else { refused + 1 };
            if let Err(e) = done {
                log::debug!("the scan does not change: {e}");
                if refused >= SCAN_REFUSED_MAX {
                    log::warn!("the scan does not start or stop: {e}");
                    return;
                }
            }
        }
        tokio::select! {
            () = tokio::time::sleep_until(change_at),
                if PAUSE_SCAN && attempts == 0 && (busy == scanning) => {}
            _ = check.tick() => {
                if matches!(adapter.adapter_state().await, Ok(CentralState::PoweredOff)) {
                    log::warn!("the Bluetooth adapter is off or gone");
                    return;
                }
            }
            e = scan.next() => match e {
                None => return,
                Some(CentralEvent::RssiUpdate { id, rssi: r }) => {
                    if rssi.len() >= HANDLES_MAX {
                        rssi.clear();
                    }
                    rssi.insert(id, r);
                }
                Some(CentralEvent::ServiceDataAdvertisement { id, service_data }) => {
                    let data = service_data.iter().find_map(|(u, d)| advertising_data(u, d));
                    if let Some(data) = data {
                        let (addr, rssi) = (handles.get(&id), rssi.get(&id).copied());
                        // A lost advertisement has no effect. The device repeats it.
                        let _ = events.try_send(BleEvent::Advertisement { addr, data, rssi });
                    }
                }
                Some(CentralEvent::StateUpdate(CentralState::PoweredOff)) => {
                    log::warn!("the Bluetooth adapter is off");
                    return;
                }
                Some(CentralEvent::DeviceDiscovered(id)) => {
                    // BlueZ reports the service data of the first advertisement only as a
                    // property of the new device. The device can be from its cache; an RSSI
                    // value exists only for a device that the scan heard.
                    let p = match adapter.peripheral(&id).await {
                        Ok(p) => p.properties().await.ok().flatten(),
                        Err(_) => None,
                    };
                    if let Some((p, r)) = p.and_then(|p| p.rssi.map(|r| (p, r))) {
                        let data = p.service_data.iter().find_map(|(u, d)| advertising_data(u, d));
                        if let Some(data) = data {
                            let addr = handles.get(&id);
                            let event = BleEvent::Advertisement { addr, data, rssi: Some(r) };
                            let _ = events.try_send(event);
                        }
                    }
                }
                Some(CentralEvent::DeviceDisconnected(id)) => {
                    // The end of the write queue ends the task of the connection.
                    links.retain(|_, l| l.id != id);
                }
                Some(_) => {}
            },
            Some(()) = attempts_over.recv() => attempts -= 1,
            c = commands.recv() => match c {
                None => {
                    let _ = adapter.stop_scan().await;
                    return;
                }
                Some(Command::Connect(addr)) => {
                    let id = handles.ids.get(&addr).cloned();
                    let peripheral = match &id {
                        Some(id) => adapter.peripheral(id).await.ok(),
                        None => None,
                    };
                    let (Some(id), Some(peripheral)) = (id, peripheral) else {
                        let _ = events.send(BleEvent::ConnectFailed { addr }).await;
                        continue;
                    };
                    links.retain(|_, l| !l.writes.is_closed());
                    next += 1;
                    let (writes, rx) = mpsc::unbounded_channel();
                    links.insert(ConnId(next), Link { id, writes });
                    if scanning && PAUSE_SCAN {
                        // Before the attempt starts.
                        if let Err(e) = adapter.stop_scan().await {
                            log::debug!("the scan does not pause: {e}");
                        }
                        scanning = false;
                    }
                    attempts += 1;
                    let over = attempt_over.clone();
                    let (conn, events) = (ConnId(next), events.clone());
                    tokio::spawn(async move {
                        let ready = prepare(&peripheral).await;
                        let _ = over.send(());
                        connection(peripheral, ready, addr, conn, rx, events).await;
                    });
                }
                Some(Command::Write(conn, frame)) => {
                    if let Some(l) = links.get(&conn) {
                        let _ = l.writes.send(frame);
                    }
                }
                Some(Command::Disconnect(conn)) => {
                    links.remove(&conn);
                }
                Some(Command::NetworkBusy(b)) => {
                    busy = b;
                    free_since = tokio::time::Instant::now();
                }
            },
        }
    }
}

type Notifications =
    std::pin::Pin<Box<dyn futures::Stream<Item = btleplug::api::ValueNotification> + Send>>;

/// Connects, finds the characteristic and enables the notifications (Section 4.4).
async fn prepare(
    p: &Peripheral,
) -> Result<(btleplug::api::Characteristic, Notifications), btleplug::Error> {
    p.connect_with_timeout(CONNECT_TIMEOUT).await?;
    p.discover_services_with_timeout(DISCOVERY_TIMEOUT).await?;
    let needed = CharPropFlags::WRITE_WITHOUT_RESPONSE | CharPropFlags::NOTIFY;
    let c = p
        .characteristics()
        .into_iter()
        .find(|c| c.uuid == transfer_characteristic() && c.properties.contains(needed))
        .ok_or(btleplug::Error::DeviceNotFound)?;
    // The stream exists before the first notification.
    let notifications = p.notifications().await?;
    p.subscribe(&c).await?;
    Ok((c, notifications))
}

/// One connection, from the result of the attempt to the end.
async fn connection(
    p: Peripheral,
    ready: Result<(btleplug::api::Characteristic, Notifications), btleplug::Error>,
    addr: BleAddr,
    conn: ConnId,
    mut writes: mpsc::UnboundedReceiver<Vec<u8>>,
    events: mpsc::Sender<BleEvent>,
) {
    let (c, mut notifications) = match ready {
        Ok(x) => x,
        Err(e) => {
            log::debug!("connection attempt: {e}");
            let _ = p.disconnect().await;
            let _ = events.send(BleEvent::ConnectFailed { addr }).await;
            return;
        }
    };
    let mut att_mtu = p.mtu();
    #[cfg(target_os = "linux")]
    if att_mtu <= MTU_DEFAULT {
        att_mtu = crate::bluez::att_mtu(p.id().to_string())
            .await
            .unwrap_or(att_mtu);
    }
    log::debug!("connected, ATT_MTU {att_mtu}");
    let ready = BleEvent::Connected {
        addr,
        conn,
        att_mtu,
    };
    if events.send(ready).await.is_err() {
        let _ = p.disconnect().await;
        return;
    }
    loop {
        let event = tokio::select! {
            n = notifications.next() => match n {
                None => break,
                Some(n) if n.uuid == c.uuid && n.value.len() <= FRAME_MAX => {
                    // A notification has 3 bytes of header. A longer one shows a larger
                    // ATT_MTU than the platform reported.
                    let seen = n.value.len() as u16 + 3;
                    if seen > att_mtu {
                        att_mtu = seen;
                        let changed = BleEvent::MtuChanged { conn, att_mtu };
                        if events.send(changed).await.is_err() {
                            break;
                        }
                    }
                    BleEvent::Frame { conn, data: n.value }
                }
                Some(_) => continue,
            },
            // The queue ends with `disconnect`, after the frames that were in it.
            w = writes.recv() => match w {
                None => break,
                Some(frame) => {
                    if let Err(e) = p.write(&c, &frame, WriteType::WithoutResponse).await {
                        log::debug!("write: {e}");
                        break;
                    }
                    if !writes.is_empty() {
                        continue;
                    }
                    BleEvent::WritesDone { conn }
                }
            },
        };
        if events.send(event).await.is_err() {
            break;
        }
    }
    let _ = p.disconnect().await;
    let _ = events.send(BleEvent::Disconnected { conn }).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_are_stable_and_bounded() {
        let mut h = Handles::new();
        let first = h.get(&0u32);
        assert_eq!(h.get(&0), first);
        for i in 1..=HANDLES_MAX as u32 {
            assert_ne!(h.get(&i), first);
        }
        assert_eq!((h.of.len(), h.ids.len()), (HANDLES_MAX, HANDLES_MAX));
        assert_eq!(h.ids.get(&first), None, "the oldest handle is gone");
        // The device gets a new handle. The old one leads to no other device.
        assert_ne!(h.get(&0), first);
    }
}
