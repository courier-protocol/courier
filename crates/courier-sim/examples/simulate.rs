//! A short story in simulated time: key exchange, uplink through an offline gateway, downlink to
//! a device that moves. No radio and no network.
//!
//! `cargo run -p courier-sim --example simulate -- [seed]`

use courier_core::time::Duration;
use courier_sim::apps::PATH_CONFIG;
use courier_sim::{BleLink, World};

fn show(w: &World, start: courier_core::Instant, text: &str) {
    let s = w.now.since(start).as_secs();
    println!("{:3} h {:02} min  {text}", s / 3600, s / 60 % 60);
}

fn text(all: &[Vec<u8>]) -> Vec<String> {
    let s = all.iter().map(|p| String::from_utf8_lossy(p).into_owned());
    s.collect()
}

fn main() {
    let seed = match std::env::args().nth(1).map(|a| a.parse()) {
        None => 1,
        Some(Ok(n)) => n,
        Some(Err(_)) => {
            eprintln!("usage: simulate [seed]");
            std::process::exit(2);
        }
    };
    let link = BleLink {
        advertisement_loss: 0.3,
        connect_failure: 0.1,
        frame_loss: 0.01,
        ..BleLink::default()
    };
    let mut w = World::new(seed);
    let start = w.now;
    let server = w.add_server("iot.example.com");
    let house = w.add_gateway(true);
    let phone = w.add_gateway(false);
    let device = w.add_device(server);

    w.uplink(device, b"temperature 21.5");
    w.enter_with(device, house, link);
    w.run_until(Duration::from_hours(2), |w| {
        !w.received(server, device).is_empty()
    });
    show(&w, start, "The device agreed on keys with its server.");
    println!(
        "{:16}server received {:?}",
        "",
        text(&w.received(server, device))
    );
    w.run(Duration::from_mins(5));
    w.leave(device, house);

    w.run(Duration::from_hours(3));
    w.uplink(device, b"temperature 23.0");
    w.contact(device, phone, link, Duration(1), Duration::from_mins(10));
    w.run(Duration::from_mins(11));
    show(
        &w,
        start,
        "A phone without Internet access took the second uplink.",
    );
    println!(
        "{:16}server received {:?}",
        "",
        text(&w.received(server, device))
    );

    w.run(Duration::from_hours(4));
    w.set_online(phone, true);
    w.run(Duration::from_mins(1));
    show(&w, start, "The phone is online.");
    println!(
        "{:16}server received {:?}",
        "",
        text(&w.received(server, device))
    );

    match w.downlink(server, device, PATH_CONFIG, b"interval 60") {
        Ok(h) => {
            show(&w, start, "The server sends a request to the device.");
            w.enter_with(device, house, link);
            w.run_until(Duration::from_hours(6), |w| {
                !w.downlink_results(server, h).is_empty()
            });
            show(&w, start, "The device is near the first gateway again.");
            println!("{:16}device executed {:?}", "", text(&w.executed(device)));
            println!("{:16}server got {:?}", "", w.downlink_results(server, h));
        }
        Err(e) => println!("the server refused the request: {e:?}"),
    }
    w.check();
    println!(
        "{} sessions, {} syncs",
        w.devices[device].sessions, w.servers[server].syncs
    );
}
