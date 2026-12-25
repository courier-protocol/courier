//! Demo server with HTTPS. It shows the uplinks. The standard input takes commands:
//!
//! - `/device LINE` adds the device with this registration line. The next commands go to it.
//! - `/get PATH`, `/put PATH TEXT`, `/post PATH TEXT` send a request.
//! - `/offer DIR [wait]` offers a firmware update from `courier-suit-tool release`.
//! - `/activate SEQUENCE`, `/cancel SEQUENCE` control the update.
//! - `/status` shows whether the server has keys for the device.
//! - Any other line goes to the device as a text.
//!
//! `courier-server [--dir target/demo] [--listen 127.0.0.1:8443]`
//!
//! The state is in memory. After a restart the device needs a recovery (Section 8.5).

use courier_demo::{args::Args, files, logger, server, Error};
use courier_net::server::{serve, tls_config};
use tokio::io::{AsyncBufReadExt, BufReader};

#[tokio::main]
async fn main() -> Result<(), Error> {
    let mut args = Args::from_env();
    let files = files::server(&files::dir(&mut args)?)?;
    let listen = args.value("--listen")?;
    args.end()?;
    let listen = listen.unwrap_or_else(|| "127.0.0.1:8443".into());
    let tls = tls_config(&files.chain, &files.tls_key)?;
    let listener = std::net::TcpListener::bind(&listen)?;
    logger::start(false);
    println!("credential {}", hex::encode(&files.identity.cred_r));
    let (demo, mut device) = server::create(&files, Box::new(|line| println!("{line}")))?;
    println!(
        "{} on https://{}",
        files.name.as_str(),
        listener.local_addr()?
    );

    let timers = demo.clone();
    tokio::spawn(async move {
        loop {
            match timers.tick() {
                Ok(wait) => tokio::time::sleep(wait).await,
                Err(e) => {
                    // The state in memory can be half changed. The process ends.
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
    });
    let sender = demo.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            match server::command(&sender, &mut device, &line) {
                Ok(text) => println!("{text}"),
                Err(e) => println!("{e}"),
            }
        }
    });
    Ok(serve(listener, tls, demo).await?)
}
