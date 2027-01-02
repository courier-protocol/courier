//! The demo server: it shows uplinks and answers them.

use crate::files::ServerFiles;
use crate::{Error, Log};
use courier_core::coap::{
    BodyBuilder, CF_CBOR, CODE_CHANGED, CODE_CONTENT, CODE_POST, OPT_CONTENT_FORMAT, OPT_URI_PATH,
};
use courier_core::Instant;
use courier_net::server::Shared;
use courier_server::fw::{self, FwAction, FwControl, FwOffer, Install};
use courier_server::{
    AppResponse, Application, Config, DeviceId, DownlinkResult, MemoryStore, RequestHandle,
    SendOptions, Server, UplinkRequest,
};
use rand_core::OsRng;
use std::path::Path;
use std::sync::Arc;

/// Request codes of RFC 7252 that the core does not name.
const CODE_GET: u8 = 1;
const CODE_PUT: u8 = 3;

pub struct App(Log);

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).escape_debug().to_string()
}

/// The `kid` of the device credential.
pub fn hex(d: &DeviceId) -> String {
    hex::encode(&d.0)
}

impl Application for App {
    fn uplink(&mut self, _: Instant, r: UplinkRequest<'_>) -> AppResponse {
        if let Some(s) = fw::status(&r) {
            let mut line = format!(
                "fw-status from {}: sequence {}, state {} ({:?})",
                hex(r.device),
                s.sequence,
                s.state as u8,
                s.state
            );
            if let Some(b) = s.blocks {
                line += &format!(", {b} blocks");
            }
            if let Some(d) = s.running {
                line += &format!(", running {}", hex::encode(d));
            }
            if let Some(e) = s.error {
                line += &format!(", error {e}");
            }
            (self.0)(line);
            return AppResponse {
                code: CODE_CHANGED,
                body: Vec::new(),
            };
        }
        let payload = r.body.payload();
        let path: String = r
            .body
            .options()
            .filter(|(number, _)| *number == OPT_URI_PATH)
            .map(|(_, v)| format!("/{}", text(v)))
            .collect();
        // A text of the virtual device.
        let path = if path.is_empty() || path == "/text" {
            String::new()
        } else {
            format!(" to {path}")
        };
        (self.0)(format!(
            "uplink from {}{path}: {}",
            hex(r.device),
            text(payload)
        ));
        let mut body = vec![0; payload.len() + 16];
        let answer = [b"got ", payload].concat();
        let n = BodyBuilder::new(&mut body).payload(&answer).unwrap_or(0);
        body.truncate(n);
        AppResponse {
            code: CODE_CONTENT,
            body,
        }
    }
    fn downlink_done(&mut self, _: Instant, h: RequestHandle, r: DownlinkResult<'_>) {
        let result = match r {
            DownlinkResult::Response { code, body } => format!(
                "response {}.{:02} {}",
                code >> 5,
                code & 31,
                if body.option_uint(OPT_CONTENT_FORMAT) == Some(CF_CBOR as u32) {
                    format!("cbor:{}", hex::encode(body.payload()))
                } else {
                    text(body.payload())
                }
            ),
            DownlinkResult::Abandoned => "abandoned".into(),
            DownlinkResult::ContextDeleted => "lost, because the keys changed".into(),
        };
        (self.0)(format!("downlink {}: {result}", h.0));
    }
}

pub type Demo = Shared<OsRng, MemoryStore, App>;

/// Creates the server. It knows one device.
pub fn create(files: &ServerFiles, log: Log) -> Result<(Arc<Demo>, DeviceId), Error> {
    let config = Config {
        blobs: true,
        // A gateway that waits gets a downlink at once.
        wait: true,
        // Another gateway learns about it with a sighting. The default of 900 s is
        // for a server with many devices.
        sighting_interval_s: 60,
        ..Config::new(files.name.clone())
    };
    let mut server = Server::new(config, files.identity.clone(), OsRng);
    let device = server
        .add_device(&files.cred_i)
        .map_err(|e| format!("device credential: {e:?}"))?;
    Ok((Arc::new(Shared::new(server, App(log))), device))
}

/// Sends a text to the device. The device executes it once.
pub fn send(server: &Demo, device: &DeviceId, text: &str) -> Result<RequestHandle, Error> {
    request(server, device, CODE_POST, "text", text)
}

/// Sends a request. `path` has segments with `/` between them. `cbor:` and hexadecimal digits in
/// place of the text send these bytes with the Content-Format of CBOR.
pub fn request(
    server: &Demo,
    device: &DeviceId,
    code: u8,
    path: &str,
    text: &str,
) -> Result<RequestHandle, Error> {
    let mut body = vec![0; path.len() + text.len() + 64];
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let builder = BodyBuilder::new(&mut body).path(&segments);
    let n = match text.strip_prefix("cbor:") {
        Some(digits) => builder
            .option_uint(OPT_CONTENT_FORMAT, CF_CBOR as u32)
            .payload(&hex::decode(digits)?),
        None => builder.payload(text.as_bytes()),
    };
    let n = n.map_err(|_| "path or text too long")?;
    server
        .with(|s, _, now| s.send_request(now, device, code, &body[..n], SendOptions::default()))
        .map_err(|e| format!("the server refused the request: {e:?}").into())
}

/// Adds a device with the registration line that it prints, or with the credential in it.
pub fn register(server: &Demo, line: &str) -> Result<DeviceId, Error> {
    let credential = line.trim().trim_start_matches("courier-registration:1:");
    let credential = hex::decode(credential).map_err(|_| "no registration line")?;
    server
        .with(|s, _, _| s.add_device(&credential))
        .map_err(|e| format!("device credential: {e:?}").into())
}

/// Offers the update that `courier-suit-tool release` wrote to `dir`. The server does not check
/// the signature: only the device decides.
pub fn offer(
    server: &Demo,
    device: &DeviceId,
    dir: &Path,
    install: Install,
) -> Result<RequestHandle, Error> {
    let read = |name: &str| {
        let path = dir.join(name);
        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let (envelope, blob) = (read("manifest.suit")?, read("payload.bin")?);
    // An image without encryption has no key file.
    let cek = match dir.join("cek.bin").exists() {
        true => Some(
            <[u8; 16]>::try_from(read("cek.bin")?).map_err(|_| "cek.bin does not have 16 bytes")?,
        ),
        false => None,
    };
    let offer = FwOffer {
        envelope: &envelope,
        cek,
        install: Some(install),
        server_check_h: None,
    };
    server
        .with(|s, _, now| {
            s.add_blob(blob)?;
            s.offer_firmware(now, device, &offer, SendOptions::default())
        })
        .map_err(|e| format!("the server refused the offer: {e:?}").into())
}

/// Executes a line of the console. A line without `/` goes to the device as text.
pub fn command(server: &Demo, device: &mut DeviceId, line: &str) -> Result<String, Error> {
    let mut words = line.splitn(3, ' ');
    let name = words.next().unwrap_or_default();
    let (first, second) = (
        words.next().unwrap_or_default(),
        words.next().unwrap_or_default(),
    );
    let handle = match name {
        "/device" => {
            *device = register(server, first)?;
            return Ok(format!("device {}", hex(device)));
        }
        "/status" => {
            let s = server.with(|s, _, _| s.device_status(device));
            let s = s.map_err(|e| format!("{e:?}"))?;
            return Ok(format!(
                "status of {}: context {}, {} open requests",
                hex(device),
                if s.has_context { "yes" } else { "no" },
                s.open_requests
            ));
        }
        "/get" => request(server, device, CODE_GET, first, second)?,
        "/put" => request(server, device, CODE_PUT, first, second)?,
        "/post" => request(server, device, CODE_POST, first, second)?,
        "/offer" => {
            let install = match second {
                "" => Install::WhenComplete,
                "wait" => Install::Wait,
                _ => return Err("usage: /offer DIR [wait]".into()),
            };
            offer(server, device, first.as_ref(), install)?
        }
        "/activate" | "/cancel" => {
            let control = FwControl {
                action: if name == "/activate" {
                    FwAction::Activate
                } else {
                    FwAction::Cancel
                },
                sequence: first.parse()?,
            };
            server
                .with(|s, _, now| s.control_firmware(now, device, control, SendOptions::default()))
                .map_err(|e| format!("the server refused the request: {e:?}"))?
        }
        _ if name.starts_with('/') => return Err(format!("unknown command {name}").into()),
        _ => send(server, device, line)?,
    };
    Ok(format!("downlink {}: queued", handle.0))
}
