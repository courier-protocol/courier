//! Device, gateway and server over real HTTPS on the loopback interface. No radio.
//!
//! The test waits for events. It has no fixed pauses. The device advertises every 150 ms.

use courier_demo::{files, gateway, server, virtual_device};
use courier_gateway::{Config, Gateway};
use courier_net::client::{ClientConfig, HttpsTransport};
use courier_net::server::{serve, tls_config};
use rand_core::OsRng;
use std::time::Duration;
use tokio::sync::mpsc;

const NAME: &str = "iot.example.com";

/// Directory below the target directory that the test removes at its end.
struct Dir(std::path::PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let d = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Dir(d)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn wait_for(lines: &mut mpsc::UnboundedReceiver<String>, text: &str) -> String {
    let mut seen = Vec::new();
    let found = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(l) = lines.recv().await {
            seen.push(l.clone());
            if l.contains(text) {
                return Some(l);
            }
        }
        None
    });
    let found = found.await.ok().flatten();
    found.unwrap_or_else(|| panic!("{text:?} is missing in {seen:?}"))
}

#[tokio::test]
async fn uplink_and_downlink_over_https() {
    let dir = Dir::new("e2e");
    files::create(&dir.0, NAME).unwrap();
    assert!(files::create(&dir.0, NAME).is_err(), "keeps existing keys");
    let f = files::server(&dir.0).unwrap();
    let (tx, mut server_lines) = mpsc::unbounded_channel();
    let log = Box::new(move |l| drop(tx.send(l)));
    let (demo, id) = server::create(&f, log).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let tls = tls_config(&f.chain, &f.tls_key).unwrap();
    tokio::spawn(serve(listener, tls, demo.clone()));

    let ca = std::fs::read(dir.0.join(files::CA)).unwrap();
    let mut client = ClientConfig::default();
    client.allow_private_addresses = true;
    client.roots = Some(reqwest::Certificate::from_pem_bundle(&ca).unwrap());
    client.hosts = [(NAME.to_string(), at)].into();
    let (net, results) = HttpsTransport::new(client);
    let (events, ble_events) = mpsc::channel(1024);
    let (tx, mut device_lines) = mpsc::unbounded_channel();
    let (identity, home) = files::device(&dir.0).unwrap();
    let log = Box::new(move |l| drop(tx.send(l)));
    let central = virtual_device::start(&identity, &home, events, log).unwrap();
    central.uplink("21.5");
    let machine = {
        let config = Config {
            wait: true,
            ..Config::default()
        };
        Gateway::new(config, OsRng)
    };
    tokio::spawn(gateway::run(
        machine,
        central.clone(),
        ble_events,
        net,
        results,
    ));

    let line = wait_for(&mut server_lines, "uplink").await;
    assert_eq!(line, format!("uplink from {}: 21.5", server::hex(&id)));
    wait_for(&mut device_lines, "device: response got 21.5").await;

    // The device has nothing to send. The gateway waits for requests of the server, so it does
    // not need the next sighting after 60 s.
    server::send(&demo, &id, "blink").unwrap();
    wait_for(&mut device_lines, "device: request blink").await;
    wait_for(&mut server_lines, "response 2.04").await;
}
