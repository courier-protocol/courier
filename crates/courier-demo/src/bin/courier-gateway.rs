//! Demo gateway: BLE with btleplug, HTTPS to the servers. It holds no keys.
//!
//! `courier-gateway [--ca FILE] [--resolve NAME=IP:PORT] [--allow-private] [--no-blob]
//!                  [--verbose] [--radio-bridge IP:PORT]
//!                  [--virtual-device DIR [--every SECONDS]]`
//!
//! Without options it serves all Courier devices near it and the servers that they name.
//! `--virtual-device` replaces the radio with a device in this process (feature `server`).
//! `--radio-bridge` is for tests with a virtual controller, see `courier_demo::bridge`.
//!
//! The program ends with an error if the Bluetooth adapter is lost. The service manager starts
//! it again (`deploy/raspberry-pi`).

use courier_demo::{args::Args, bridge, gateway, logger, Error};
use courier_gateway::{Config, Gateway};
use courier_net::client::{has_internet_access, ClientConfig, HttpsTransport};
use rand_core::OsRng;
use std::time::Duration;
use tokio::sync::mpsc;

/// Ends with SIGTERM or SIGINT.
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let mut args = Args::from_env();
    let mut client = ClientConfig {
        allow_private_addresses: args.switch("--allow-private"),
        ..Default::default()
    };
    if let Some(path) = args.value("--ca")? {
        let pem = std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
        client.roots = Some(reqwest::Certificate::from_pem_bundle(&pem)?);
    }
    while let Some(r) = args.value("--resolve")? {
        let (name, at) = r.split_once('=').ok_or("--resolve needs NAME=IP:PORT")?;
        client.hosts.insert(name.into(), at.parse()?);
    }
    let blob = !args.switch("--no-blob");
    let verbose = args.switch("--verbose");
    let radio = args.value("--radio-bridge")?;
    #[cfg(feature = "server")]
    let device = args.value("--virtual-device")?;
    #[cfg(feature = "server")]
    let every: u64 = args.value("--every")?.map_or(Ok(15), |v| v.parse())?;
    args.end()?;
    logger::start(verbose);

    let config = Config {
        allow_private_addresses: client.allow_private_addresses,
        blob,
        ..Config::default()
    };
    let machine = Gateway::new(config, OsRng);
    // A server on this host needs no network.
    let local = client.hosts.values().any(|a| a.ip().is_loopback());
    let online = move || local || has_internet_access();
    let (net, results) = HttpsTransport::new(client);
    let (events, ble_events) = mpsc::channel(1024);

    #[cfg(feature = "server")]
    if let Some(dir) = device {
        let (identity, home) = courier_demo::files::device(dir.as_ref())?;
        let log = Box::new(|line| println!("{line}"));
        let central = courier_demo::virtual_device::start(&identity, &home, events, log)?;
        let sender = central.clone();
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(every.max(1)));
            let mut n = 0u64;
            loop {
                timer.tick().await;
                n += 1;
                sender.uplink(&format!("reading {n}"));
            }
        });
        gateway::run_with(machine, central, ble_events, net, results, online).await;
        return Ok(());
    }

    let ended = |()| Err::<(), Error>("the radio ended".into());
    let result = if let Some(at) = radio {
        let central = bridge::open(at.parse()?, events).await?;
        println!("radio bridge open");
        tokio::select! {
            r = gateway::run_with(machine, central, ble_events, net, results, online) => ended(r),
            () = stop_signal() => Ok(()),
        }
    } else {
        let central = courier_ble::open(events).await?;
        println!("scan started");
        tokio::select! {
            r = gateway::run_with(machine, central, ble_events, net, results, online) => ended(r),
            () = stop_signal() => Ok(()),
        }
    };
    // The end of the driver above closes the connections and the scan. Its tasks need a moment.
    tokio::time::sleep(Duration::from_millis(500)).await;
    result
}
