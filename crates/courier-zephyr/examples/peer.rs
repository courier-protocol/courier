//! Gateway and server for end-to-end tests of the Zephyr device. TEST TOOL: the gateway talks to
//! the server in the same process, without TLS and without a network. All keys are new at each
//! start.
//!
//! The program has no radio. A test script connects it to one: the scripts below
//! `tests/stack` of the repository courier-zephyr use the serial line of QEMU.
//!
//! Lines on stdin, binary values in hex:
//!
//! ```text
//! device <CRED_I>                        registers the device
//! adv <address> <connectable 0|1> <data> received advertisement
//! connected <att_mtu>                    result of `connect`, notifications are enabled
//! connect-failed
//! frame <data>                           notification
//! written                                all frames went out
//! disconnected
//! request <code> <path> <text>           the server sends a request to the device
//! offer <sequence> <size>                the server offers a signed, encrypted random image
//! ```
//!
//! Lines on stdout:
//!
//! ```text
//! cred_r <CRED_R>
//! author <public key>                    signs the images of `offer`; new at each start
//! fw-status <sequence> <state> <error>
//! connect <address> | write <data> | disconnect
//! context                                the server can send requests
//! uplink <c.dd> <path> <text>
//! response <c.dd> <text>
//! ```
//!
//! Usage: `peer <server name>`

use courier_core::cbor::ServerName;
use courier_core::coap::{BodyBuilder, CODE_CHANGED};
use courier_core::sync::{Consent, SyncResponse};
use courier_core::Instant;
use courier_gateway::{
    Action, BleAddr, ConnId, Event, Gateway, NetError, NetRequest, NetResponse, NetResult,
};
use courier_security::cred::{StaticKey, CRED_MAX};
use courier_server::fw::{status, FwOffer};
use courier_server::{
    AppResponse, Application, Config, DeviceId, DownlinkResult, Identity, RequestHandle,
    SendOptions, Server, SyncReply, UplinkRequest,
};
use courier_suit::author::{author_key, sign, ContentKey, Payload};
use p256::ecdsa::SigningKey;
use rand_core::{OsRng, RngCore};
use std::io::{BufRead, Write};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type Error = Box<dyn std::error::Error>;

fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    // A closed pipe means that the test ended.
    if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
        std::process::exit(0);
    }
}

fn code(c: u8) -> String {
    format!("{}.{:02}", c >> 5, c & 31)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).escape_debug().to_string()
}

struct App;

impl Application for App {
    fn uplink(&mut self, _: Instant, r: UplinkRequest<'_>) -> AppResponse {
        if let Some(s) = status(&r) {
            let error = s.error.unwrap_or(0);
            say(&format!(
                "fw-status {} {} {error}",
                s.sequence, s.state as u8
            ));
            return AppResponse {
                code: CODE_CHANGED,
                body: Vec::new(),
            };
        }
        let path: Vec<_> = r
            .body
            .options()
            .filter(|(number, _)| *number == courier_core::coap::OPT_URI_PATH)
            .map(|(_, v)| text(v))
            .collect();
        let payload = text(r.body.payload());
        say(&format!(
            "uplink {} {} {payload}",
            code(r.code),
            path.join("/")
        ));
        AppResponse {
            code: CODE_CHANGED,
            body: Vec::new(),
        }
    }
    fn downlink_done(&mut self, _: Instant, _: RequestHandle, r: DownlinkResult<'_>) {
        match r {
            DownlinkResult::Response { code: c, body } => {
                let payload = text(body.payload());
                say(&format!("response {} {payload}", code(c)));
            }
            other => say(&format!("no-response {other:?}")),
        }
    }
}

struct Peer {
    author: SigningKey,
    gateway: Gateway<OsRng>,
    server: Server<OsRng>,
    device: Option<DeviceId>,
    context: bool,
    conn: Option<ConnId>,
    conns: u64,
    target: BleAddr,
}

/// Milliseconds since 1970, for both machines.
fn now() -> Instant {
    let t = SystemTime::now().duration_since(UNIX_EPOCH);
    Instant::from_millis(t.map_or(0, |t| t.as_millis() as u64))
}

impl Peer {
    fn net(&mut self, request: NetRequest) -> NetResult {
        let bad = |_| NetError::Failed;
        match request {
            NetRequest::Consent { .. } => {
                let b = self.server.consent().encode().map_err(bad)?;
                Consent::decode(&b).map(NetResponse::Consent).map_err(bad)
            }
            NetRequest::Sync { body, .. } => {
                let b = body.encode().map_err(bad)?;
                let source = std::net::Ipv4Addr::LOCALHOST.into();
                match self.server.sync(now(), source, &b, &mut App) {
                    SyncReply::Ok(r) => {
                        let b = r.encode().map_err(bad)?;
                        SyncResponse::decode(&b).map(NetResponse::Sync).map_err(bad)
                    }
                    SyncReply::Rejected => Err(NetError::Rejected),
                    SyncReply::TooLarge => Err(NetError::TooLarge),
                    SyncReply::Overloaded { retry_after_s } => Err(NetError::Overloaded {
                        retry_after_s: Some(retry_after_s),
                    }),
                }
            }
            // `Config::wait` is off.
            NetRequest::Wait { .. } => Err(NetError::Failed),
            NetRequest::BlobMap { blob_id, .. } => {
                let map = self.server.blob_map(&blob_id).ok_or(NetError::Failed)?;
                Ok(NetResponse::Blob(map.to_vec()))
            }
            NetRequest::BlobData {
                blob_id,
                offset,
                len,
                ..
            } => {
                let data = self.server.blob_data(&blob_id).ok_or(NetError::Failed)?;
                let end = data.len().min((offset + len) as usize);
                let part = data.get(offset as usize..end).ok_or(NetError::Failed)?;
                Ok(NetResponse::Blob(part.to_vec()))
            }
        }
    }

    fn event(&mut self, event: Event<'_>) {
        let mut actions = Vec::new();
        self.gateway.handle(now(), event, &mut actions);
        let mut results = Vec::new();
        for action in actions {
            match action {
                Action::Connect { addr } => {
                    self.target = addr;
                    say(&format!("connect {}", hex::encode(addr.0)));
                }
                Action::Write { frame, .. } => say(&format!("write {}", hex::encode(frame))),
                Action::Disconnect { .. } => say("disconnect"),
                Action::Net { id, request } => results.push((id, self.net(request))),
                Action::Cancel { .. } => {}
            }
        }
        for (id, result) in results {
            self.event(Event::Net { id, result });
        }
        if let Some(d) = self.device.as_ref().filter(|_| !self.context) {
            if self.server.device_status(d).is_ok_and(|s| s.has_context) {
                self.context = true;
                say("context");
            }
        }
    }

    fn line(&mut self, line: &str) -> Result<(), Error> {
        let mut words = line.splitn(4, ' ');
        let command = words.next().unwrap_or_default();
        let mut word = || words.next().unwrap_or_default();
        match command {
            "device" => {
                let d = self.server.add_device(&hex::decode(word())?);
                self.device = Some(d.map_err(|e| format!("{e:?}"))?);
            }
            "adv" => {
                let addr = hex::decode(word())?.try_into().map_err(|_| "address")?;
                let connectable = word() == "1";
                self.event(Event::Advertisement {
                    addr: BleAddr(addr),
                    data: &hex::decode(word())?,
                    rssi: None,
                    connectable,
                });
            }
            "connected" => {
                self.conns += 1;
                self.conn = Some(ConnId(self.conns));
                self.event(Event::Connected {
                    addr: self.target,
                    conn: ConnId(self.conns),
                    att_mtu: word().parse()?,
                });
            }
            "connect-failed" => self.event(Event::ConnectFailed { addr: self.target }),
            "frame" => {
                let data = hex::decode(word())?;
                if let Some(conn) = self.conn {
                    self.event(Event::Frame { conn, data: &data });
                }
            }
            "written" => {
                if let Some(conn) = self.conn {
                    self.event(Event::WritesDone { conn });
                }
            }
            "disconnected" => {
                if let Some(conn) = self.conn.take() {
                    self.event(Event::Disconnected { conn });
                }
            }
            "request" => {
                let code: u8 = word().parse()?;
                let path = word();
                let payload = word();
                let mut body = [0; 256];
                let n = BodyBuilder::new(&mut body)
                    .path(&[path])
                    .payload(payload.as_bytes())
                    .map_err(|e| format!("{e:?}"))?;
                let device = self.device.as_ref().ok_or("no device")?;
                let options = SendOptions::default();
                self.server
                    .send_request(now(), device, code, &body[..n], options)
                    .map_err(|e| format!("{e:?}"))?;
            }
            "offer" => {
                let sequence = word().parse()?;
                let mut image = vec![0; word().parse()?];
                OsRng.fill_bytes(&mut image);
                let key = ContentKey::generate(&mut OsRng);
                let payload = Payload::new(&image, Some(&key)).map_err(|e| format!("{e:?}"))?;
                // Vendor and class: any value that the test device has too.
                let release = payload.release(sequence, [1; 16], [2; 16]);
                let envelope = sign(&release, &self.author, None).map_err(|e| format!("{e:?}"))?;
                let device = self.device.as_ref().ok_or("no device")?;
                let offer = FwOffer {
                    envelope: &envelope,
                    cek: Some(key.cek),
                    install: None,
                    server_check_h: None,
                };
                let (now, options) = (now(), SendOptions::default());
                self.server
                    .add_blob(payload.blob)
                    .and_then(|_| self.server.offer_firmware(now, device, &offer, options))
                    .map_err(|e| format!("{e:?}"))?;
            }
            _ => return Err("unknown command".into()),
        }
        Ok(())
    }
}

fn main() -> Result<(), Error> {
    let name = std::env::args().nth(1).ok_or("usage: peer <server name>")?;
    let name = ServerName::new(&name).map_err(|_| "no valid server name")?;
    let static_key = StaticKey::generate(&mut OsRng);
    let mut cred_r = vec![0; CRED_MAX];
    let n = static_key
        .ccs(name.as_str(), &[1], &mut cred_r)
        .map_err(|e| format!("{e:?}"))?;
    cred_r.truncate(n);
    say(&format!("cred_r {}", hex::encode(&cred_r)));

    let author = SigningKey::random(&mut OsRng);
    let public = author_key(author.verifying_key()).0;
    say(&format!("author {}", hex::encode(public)));

    let identity = Identity { static_key, cred_r };
    let gateway = courier_gateway::Config {
        blob: true,
        ..Default::default()
    };
    let server = Config {
        blobs: true,
        // A request for a device that has no session waits for the next sighting.
        sighting_interval_s: 60,
        ..Config::new(name)
    };
    let mut peer = Peer {
        author,
        gateway: Gateway::new(gateway, OsRng),
        server: Server::new(server, identity, OsRng),
        device: None,
        context: false,
        conn: None,
        conns: 0,
        target: BleAddr([0; 6]),
    };
    peer.event(Event::Online(true));

    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    loop {
        // The machines state their deadlines. A fixed step is enough for a test.
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => {
                if let Err(e) = peer.line(line.trim()) {
                    say(&format!("error {e}: {line}"));
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                peer.server.tick(now(), &mut App);
                peer.event(Event::Tick);
            }
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}
