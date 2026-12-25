//! Observer of all messages. It checks the rules that keep a key and nonce unique.

use courier_core::coap::Message;
use courier_core::ids::msg_id;
use courier_core::sync::{SyncRequest, SyncResponse};
use std::collections::BTreeMap;

/// Records every message that a device or a server released.
///
/// One derived context protects one request and one response (Section 8.4). Two different
/// ciphertexts under one `kid` would use a key and nonce twice.
#[derive(Default)]
pub struct Wire {
    /// OSCORE option of a request to its payload.
    requests: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Payload of the response of a server to a request, by the option of the request.
    server_responses: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Payload of the response of a device, by the 8-byte token of the server.
    device_responses: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Option of each uplink request by `msg-id`.
    options: BTreeMap<[u8; 8], Vec<u8>>,
    /// Messages of devices, in order: device and bytes.
    pub from_devices: Vec<(usize, Vec<u8>)>,
    /// Downlink messages of servers, in order: server and bytes.
    pub from_servers: Vec<(usize, Vec<u8>)>,
    pub violations: Vec<String>,
}

fn once(map: &mut BTreeMap<Vec<u8>, Vec<u8>>, key: &[u8], payload: &[u8]) -> bool {
    map.entry(key.to_vec())
        .or_insert_with(|| payload.to_vec())
        .as_slice()
        == payload
}

impl Wire {
    fn request(&mut self, m: &Message<'_>) {
        if let Some(option) = m.oscore_option() {
            if !once(&mut self.requests, option, m.body.payload()) {
                self.violations
                    .push(format!("two requests under option {option:02x?}"));
            }
        }
    }

    /// A message that a device wrote to a gateway.
    pub fn device_sent(&mut self, device: usize, msg: &[u8]) {
        let Ok(m) = Message::parse(msg) else {
            self.violations.push("malformed message of a device".into());
            return;
        };
        match m.oscore_option() {
            Some([]) => {
                if !once(&mut self.device_responses, m.token, m.body.payload()) {
                    self.violations
                        .push("two responses of a device to one request".into());
                }
            }
            Some(option) => {
                self.options.insert(msg_id(msg), option.to_vec());
                self.request(&m);
            }
            None => {}
        }
        self.from_devices.push((device, msg.to_vec()));
    }

    /// A sync response that a server released.
    pub fn server_sent(&mut self, server: usize, request: &SyncRequest, response: &SyncResponse) {
        for u in &request.uplinks {
            // A gateway can change the token of a copy. The option is the same.
            if let Ok(m) = Message::parse(&u.msg) {
                if let Some(o) = m.oscore_option() {
                    self.options.insert(msg_id(&u.msg), o.to_vec());
                }
            }
        }
        for d in &response.downlinks {
            let Ok(m) = Message::parse(&d.msg) else {
                self.violations.push("malformed message of a server".into());
                continue;
            };
            match (m.oscore_option(), d.response_to) {
                (Some([]), Some(id)) => {
                    let Some(option) = self.options.get(&id) else {
                        self.violations
                            .push("a response to an unknown uplink".into());
                        continue;
                    };
                    let option = option.clone();
                    if !once(&mut self.server_responses, &option, m.body.payload()) {
                        self.violations
                            .push("two responses of a server to one request".into());
                    }
                }
                (Some([]), None) => self.violations.push("a response without its msg-id".into()),
                (Some(_), _) => self.request(&m),
                (None, _) => {}
            }
            self.from_servers.push((server, d.msg.clone()));
        }
    }
}
