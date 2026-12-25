//! Radio over TCP. TEST ONLY: a script with a virtual Bluetooth controller takes the place of
//! the radio (`scripts/sim` of the repository courier-zephyr). The connection has no protection,
//! so only a loopback address is accepted.
//!
//! One line per event or command. Bytes are hexadecimal, `conn` is a number of the gateway.
//!
//! - To the gateway: `adv <address> <advertising data>`, `connected <conn> <ATT_MTU>`,
//!   `connect-failed <address>`, `frame <conn> <frame>`, `written <conn>`,
//!   `disconnected <conn>`
//! - From the gateway: `connect <address> <conn>`, `write <conn> <frame>`, `disconnect <conn>`

use crate::Error;
use courier_ble::BleEvent;
use courier_gateway::{BleAddr, BleCentral, ConnId};
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub struct Bridge {
    lines: mpsc::UnboundedSender<String>,
    next: u64,
}

impl BleCentral for Bridge {
    fn connect(&mut self, addr: BleAddr) {
        self.next += 1;
        let line = format!("connect {} {}\n", hex::encode(addr.0), self.next);
        let _ = self.lines.send(line);
    }
    fn write(&mut self, conn: ConnId, frame: &[u8]) {
        let line = format!("write {} {}\n", conn.0, hex::encode(frame));
        let _ = self.lines.send(line);
    }
    fn disconnect(&mut self, conn: ConnId) {
        let _ = self.lines.send(format!("disconnect {}\n", conn.0));
    }
}

/// Connects to the script. The channel of the events ends with the connection.
pub async fn open(at: SocketAddr, events: mpsc::Sender<BleEvent>) -> Result<Bridge, Error> {
    if !at.ip().is_loopback() {
        return Err("--radio-bridge needs a loopback address".into());
    }
    let (read, mut write) = TcpStream::connect(at).await?.into_split();
    let (lines, mut out) = mpsc::unbounded_channel::<String>();
    // The address of a connection is in the command, not in the answer.
    let (opened, mut open) = mpsc::unbounded_channel::<(u64, BleAddr)>();
    tokio::spawn(async move {
        while let Some(line) = out.recv().await {
            let mut words = line.split_whitespace();
            if words.next() == Some("connect") {
                let addr = words.next().and_then(address);
                let conn = words.next().and_then(|n| n.parse().ok());
                if let (Some(a), Some(n)) = (addr, conn) {
                    let _ = opened.send((n, a));
                }
            }
            if write.write_all(line.as_bytes()).await.is_err() {
                return;
            }
        }
    });
    tokio::spawn(async move {
        let mut lines = BufReader::new(read).lines();
        let mut addresses = HashMap::new();
        while let Ok(Some(line)) = lines.next_line().await {
            while let Ok((n, a)) = open.try_recv() {
                addresses.insert(n, a);
            }
            let Some(event) = event(&line, &addresses) else {
                log::warn!("radio bridge: unknown line {line:?}");
                continue;
            };
            if let BleEvent::Disconnected { conn } = &event {
                addresses.remove(&conn.0);
            }
            if events.send(event).await.is_err() {
                return;
            }
        }
    });
    Ok(Bridge { lines, next: 0 })
}

fn address(text: &str) -> Option<BleAddr> {
    let mut a = [0; 6];
    hex::decode_to_slice(text, &mut a).ok()?;
    Some(BleAddr(a))
}

fn event(line: &str, addresses: &HashMap<u64, BleAddr>) -> Option<BleEvent> {
    let mut words = line.split_whitespace();
    let kind = words.next()?;
    let first = words.next()?;
    let conn = || first.parse().ok().map(ConnId);
    Some(match kind {
        "adv" => BleEvent::Advertisement {
            addr: address(first)?,
            data: hex::decode(words.next().unwrap_or_default()).ok()?,
            rssi: None,
        },
        "connected" => BleEvent::Connected {
            addr: *addresses.get(&conn()?.0)?,
            conn: conn()?,
            att_mtu: words.next()?.parse().ok()?,
        },
        "connect-failed" => BleEvent::ConnectFailed {
            addr: address(first)?,
        },
        "frame" => BleEvent::Frame {
            conn: conn()?,
            data: hex::decode(words.next()?).ok()?,
        },
        "written" => BleEvent::WritesDone { conn: conn()? },
        "disconnected" => BleEvent::Disconnected { conn: conn()? },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let a = BleAddr([1, 2, 3, 4, 5, 6]);
        let known = [(7, a)].into();
        let conn = ConnId(7);
        assert_eq!(
            event("connected 7 247", &known),
            Some(BleEvent::Connected {
                addr: a,
                conn,
                att_mtu: 247
            })
        );
        assert_eq!(
            event("frame 7 c0ff", &known),
            Some(BleEvent::Frame {
                conn,
                data: vec![0xc0, 0xff]
            })
        );
        for bad in [
            "",
            "frame",
            "frame 7 x",
            "connected 8 247",
            "adv 0102",
            "other 1",
        ] {
            assert_eq!(event(bad, &known), None, "{bad}");
        }
    }
}
