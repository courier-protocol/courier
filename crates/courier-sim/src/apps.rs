//! Applications of the simulated devices and servers. They record what they see.

use crate::firmware::{self, ManifestKey};
use courier_core::coap::{BodyBuilder, CODE_CHANGED, CODE_CONTENT, CODE_POST};
use courier_core::consts::{ECHO_LIFETIME_ACTION, ECHO_LIFETIME_DEFAULT};
use courier_core::time::Instant;
use courier_device as dev;
use courier_device::{BindingEvent, BindingId, Body, Freshness, FwKey, FwManifest, UplinkId};
use courier_server as srv;
use courier_server::fw::FwStatus;
use courier_server::{DeviceId, RequestHandle, Sighting, UplinkHandle};
use std::collections::{BTreeMap, HashMap};

/// Path of a request without a freshness requirement.
pub const PATH_READ: &str = "r";
/// Path of a request that changes a setting (Echo, 24 h).
pub const PATH_CONFIG: &str = "c";
/// Path of a request with a physical effect (Echo, 30 s).
pub const PATH_ACTION: &str = "a";

/// Encodes options and payload for a request.
pub fn body(path: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0; payload.len() + path.len() + 8];
    let n = BodyBuilder::new(&mut out)
        .path(&[path])
        .payload(payload)
        .expect("the buffer has space");
    out.truncate(n);
    out
}

/// Result of a request at its sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Verified response: code and payload.
    Response(u8, Vec<u8>),
    /// The uplink expired, or the server abandoned the downlink.
    Ended,
    /// The context set of the downlink was deleted.
    ContextDeleted,
}

/// Application of a device. It answers a request with `did:` and the payload.
#[derive(Default)]
pub struct DeviceApp {
    /// Payload of each uplink of this boot, by its handle.
    pub sent: HashMap<UplinkId, Vec<u8>>,
    /// Results by payload.
    pub results: Vec<(Vec<u8>, Outcome)>,
    /// Executed requests in their order.
    pub executed: Vec<(BindingId, Vec<u8>)>,
    pub events: Vec<(BindingId, BindingEvent)>,
    /// Firmware: author key, received image, running image.
    pub author: Option<ManifestKey>,
    pub image: BTreeMap<u32, Vec<u8>>,
    pub blocks_written: usize,
    pub installs: Vec<u64>,
    pub running: [u8; 32],
}

impl dev::Application for DeviceApp {
    fn freshness(&mut self, _: BindingId, _: u8, r: &Body<'_>) -> Freshness {
        if r.path_is(&[PATH_ACTION]) {
            Freshness::Echo(ECHO_LIFETIME_ACTION)
        } else if r.path_is(&[PATH_CONFIG]) {
            Freshness::Echo(ECHO_LIFETIME_DEFAULT)
        } else {
            Freshness::None
        }
    }

    fn request(&mut self, b: BindingId, _: u8, r: &Body<'_>, out: &mut [u8]) -> dev::AppResponse {
        self.executed.push((b, r.payload().to_vec()));
        let answer = [b"did:", r.payload()].concat();
        dev::AppResponse {
            code: CODE_CONTENT,
            len: BodyBuilder::new(out).payload(&answer).unwrap_or(0),
        }
    }

    fn uplink_done(&mut self, id: UplinkId, result: dev::UplinkResult<'_>) {
        let payload = self.sent.get(&id).cloned().unwrap_or_default();
        let outcome = match result {
            dev::UplinkResult::Response { code, body } => {
                Outcome::Response(code, body.payload().to_vec())
            }
            dev::UplinkResult::Expired => Outcome::Ended,
        };
        self.results.push((payload, outcome));
    }

    fn binding_event(&mut self, b: BindingId, e: BindingEvent) {
        self.events.push((b, e));
    }

    fn fw_verify_manifest(&mut self, envelope: &[u8]) -> Result<FwManifest, (u64, i32)> {
        let key = self.author.as_ref().ok_or((0, 1))?;
        firmware::verify(envelope, key).ok_or((0, 2))
    }

    fn fw_block(&mut self, _: &FwManifest, offset: u32, data: &[u8], key: Option<&FwKey>) -> bool {
        let mut plain = data.to_vec();
        if let Some(k) = key {
            firmware::ctr(&k.cek, &k.counter, offset, &mut plain);
        }
        self.blocks_written += 1;
        self.image.insert(offset, plain);
        true
    }

    fn fw_image_ok(&mut self, m: &FwManifest) -> bool {
        let image: Vec<u8> = self.image.values().flatten().copied().collect();
        image.len() == m.image_size as usize && courier_core::ids::sha256(&image) == m.image_digest
    }

    fn fw_install(&mut self, m: &FwManifest) {
        self.installs.push(m.sequence);
        self.running = m.image_digest;
    }

    fn fw_running_digest(&mut self) -> Option<[u8; 8]> {
        self.running[..8].try_into().ok()
    }
}

/// Application of a server. It answers an uplink with `re:` and the payload.
#[derive(Default)]
pub struct ServerApp {
    pub uplinks: Vec<(DeviceId, Vec<u8>)>,
    pub done: Vec<(RequestHandle, Outcome)>,
    pub sightings: Vec<(DeviceId, Sighting)>,
    pub firmware: Vec<(DeviceId, FwStatus)>,
    /// Respond later. The test calls `Server::respond`.
    pub later: bool,
    pub waiting: Vec<(UplinkHandle, Vec<u8>)>,
}

/// Answer to an uplink with this payload.
pub fn answer(payload: &[u8]) -> srv::AppResponse {
    let payload = [b"re:", payload].concat();
    let mut body = vec![0; payload.len() + 1];
    let n = BodyBuilder::new(&mut body)
        .payload(&payload)
        .expect("the buffer has space");
    body.truncate(n);
    srv::AppResponse {
        code: CODE_CONTENT,
        body,
    }
}

impl srv::Application for ServerApp {
    fn uplink(&mut self, _: Instant, r: srv::UplinkRequest<'_>) -> srv::AppResponse {
        if let Some(status) = srv::fw::status(&r) {
            self.firmware.push((r.device.clone(), status));
            return srv::AppResponse {
                code: CODE_CHANGED,
                body: Vec::new(),
            };
        }
        self.uplinks
            .push((r.device.clone(), r.body.payload().to_vec()));
        answer(r.body.payload())
    }

    fn uplink_or_later(
        &mut self,
        now: Instant,
        r: srv::UplinkRequest<'_>,
        handle: UplinkHandle,
    ) -> srv::UplinkReply {
        let answer = self.uplink(now, r);
        if self.later && r.code == CODE_POST {
            self.waiting.push((handle, r.body.payload().to_vec()));
            return srv::UplinkReply::Later;
        }
        srv::UplinkReply::Now(answer)
    }

    fn downlink_done(&mut self, _: Instant, h: RequestHandle, r: srv::DownlinkResult<'_>) {
        let outcome = match r {
            srv::DownlinkResult::Response { code, body } => {
                Outcome::Response(code, body.payload().to_vec())
            }
            srv::DownlinkResult::Abandoned => Outcome::Ended,
            srv::DownlinkResult::ContextDeleted => Outcome::ContextDeleted,
        };
        self.done.push((h, outcome));
    }

    fn sighting(&mut self, _: Instant, d: &DeviceId, s: &Sighting) {
        self.sightings.push((d.clone(), s.clone()));
    }
}
