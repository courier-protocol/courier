//! Loop of a gateway: events of BLE and network in, actions out.

use courier_ble::BleEvent;
use courier_gateway::{dispatch, Action, BleCentral, Event, Gateway, Instant, Transport};
use courier_gateway::{NetRequest, NetResult, RequestId};
use rand_core::OsRng;
use std::collections::HashSet;
use tokio::sync::mpsc;

/// Interval of the check for Internet access.
const ONLINE_CHECK: std::time::Duration = std::time::Duration::from_secs(5);

/// Runs until the BLE driver ends. The gateway counts as online all the time.
pub async fn run<B: BleCentral, T: Transport>(
    gateway: Gateway<OsRng>,
    ble: B,
    ble_events: mpsc::Receiver<BleEvent>,
    net: T,
    results: mpsc::UnboundedReceiver<(RequestId, NetResult)>,
) {
    run_with(gateway, ble, ble_events, net, results, || true).await;
}

/// Like [`run`]. `online` tells whether the host has Internet access. The loop asks every 5 s.
/// While it is false, the gateway keeps the messages of the devices and delivers them later.
///
/// The demo sends no `Event::PrepareOffline`: it does not know in advance that the access ends.
pub async fn run_with<B: BleCentral, T: Transport>(
    mut gateway: Gateway<OsRng>,
    mut ble: B,
    mut ble_events: mpsc::Receiver<BleEvent>,
    mut net: T,
    mut results: mpsc::UnboundedReceiver<(RequestId, NetResult)>,
    online: impl Fn() -> bool,
) {
    let start = tokio::time::Instant::now();
    let now = || Instant::from_millis(start.elapsed().as_millis() as u64);
    let mut actions = Vec::new();
    // A new machine is offline.
    let mut is_online = false;
    // Requests without a result. An open wait request sends nothing and does not count.
    let mut requests = HashSet::new();
    let mut check = tokio::time::interval(ONLINE_CHECK);
    loop {
        let idle = requests.is_empty();
        requests.extend(actions.iter().filter_map(|a| match a {
            Action::Net {
                request: NetRequest::Wait { .. },
                ..
            } => None,
            Action::Net { id, .. } => Some(*id),
            _ => None,
        }));
        if idle && !requests.is_empty() {
            ble.network_busy(true);
        }
        dispatch(&mut actions, &mut ble, &mut net);
        let deadline = gateway.next_deadline().map_or_else(
            || start + std::time::Duration::from_secs(u32::MAX.into()),
            |t| start + std::time::Duration::from_millis(t.as_millis()),
        );
        tokio::select! {
            e = ble_events.recv() => match e {
                Some(e) => gateway.handle(now(), e.as_event(), &mut actions),
                None => return,
            },
            Some((id, result)) = results.recv() => {
                if requests.remove(&id) && requests.is_empty() {
                    ble.network_busy(false);
                }
                if let Err(e) = &result {
                    log::info!("request to a server: {e}");
                }
                gateway.handle(now(), Event::Net { id, result }, &mut actions);
            }
            _ = check.tick() => {
                let o = online();
                if o != is_online {
                    is_online = o;
                    log::info!("{}", if o { "online" } else { "offline" });
                    gateway.handle(now(), Event::Online(o), &mut actions);
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                gateway.handle(now(), Event::Tick, &mut actions);
            }
        }
    }
}
