//! Courier gateway.
//!
//! The gateway logic is one state machine without I/O. A driver feeds it [`Event`]s with the
//! current [`Instant`] and executes the [`Action`]s that it returns. Two driver interfaces
//! exist: a BLE central, and the [`Transport`] to servers. The transport is HTTPS in version 1
//! (Section 6); the machine sees only [`NetRequest`] and [`NetResult`], so another transport can
//! replace it.
//!
//! A gateway treats messages as opaque bytes and holds no key material (Sections 2.2, 5.1).
//! This crate does not depend on the security layer.
//!
//! Not part of this crate:
//!
//! - The messages of the local claim (Section 8.7). The gateway answers them with NACK.
//!
//! Experimental. Not reviewed. See `ARCHITECTURE.md` for the plan of this crate.
#![forbid(unsafe_code)]

pub mod addr;
mod blob;
mod cache;
mod machine;
mod server;
mod session;
#[cfg(test)]
mod tests;
mod window;

pub use machine::Gateway;

pub use courier_core::adv::Profile;
pub use courier_core::cbor::ServerName;
pub use courier_core::ids::Eid;
pub use courier_core::sync::{Consent, Location, SyncRequest, SyncResponse, WaitRequest};
pub use courier_core::time::{Duration, Instant};

/// BLE device address as the central reports it. It changes with the EID (Section 3.3) and is
/// only a handle for a connection attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BleAddr(pub [u8; 6]);

/// Handle of one BLE connection, chosen by the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnId(pub u64);

/// Handle of one request to a server, chosen by the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId(pub u64);

/// Settings of the operator.
#[derive(Clone, Debug)]
pub struct Config {
    /// Profiles that the gateway scans for.
    pub profiles: Vec<Profile>,
    /// The gateway connects after a wake advertisement (Section 4.1). For phones in the
    /// background that do not receive the payload. Default false.
    pub wake: bool,
    /// Size of the message cache in bytes (Section 6.7).
    pub cache_bytes: usize,
    /// The operator allows location in sightings (Section 6.3). Off by default.
    pub send_location: bool,
    /// Round coordinates to 1e-2 degrees (Section 6.3).
    pub coarse_location: bool,
    /// Servers that get the exact position although `coarse_location` is set. Without effect
    /// while `send_location` is false.
    pub exact_location_for: Vec<ServerName>,
    /// Longest time between the measurement of a position and the last reception of an EID
    /// (Section 6.3). `None`: the operator configured a fixed position, and it does not expire.
    pub location_max_age: Option<Duration>,
    /// Switches the address filter of Section 6.1 off for a private deployment.
    pub allow_private_addresses: bool,
    /// Carry time in seconds that the gateway states when it expects to go offline
    /// (Section 6.3). 0 for a gateway that stays online.
    pub carry_time_s: u32,
    /// The gateway offers blob transfer (Section 7). It needs the feature `blob`. On a metered
    /// network the operator has to agree (Section 7.5).
    pub blob: bool,
    /// The gateway holds a wait request open at each server that offers it and whose devices it
    /// hears (Section 6.8). It also connects at once for a new downlink to a device that it heard
    /// in the last 60 s. Default false. The driver must handle [`Action::Cancel`].
    pub wait: bool,
    /// The gateway is a tool for the local claim and connects while `CLAIM` is set
    /// (Section 4.6).
    pub claim_tool: bool,
    /// Most BLE connections and connection attempts at the same time.
    pub max_connections: usize,
    /// Time for which the gateway collects sightings before a sync (Section 6.2, up to 2 s).
    pub collect_sightings: Duration,
    /// Registrable domain of a name from the public suffix list, if the platform provides the
    /// list. The gateway then checks at most 2 new names per domain and hour (Section 6.1).
    pub registrable_domain: Option<fn(&str) -> Option<&str>>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            profiles: vec![Profile::L],
            wake: false,
            cache_bytes: 4 * 1024 * 1024,
            send_location: false,
            coarse_location: true,
            exact_location_for: Vec::new(),
            location_max_age: Some(courier_core::consts::LOCATION_MAX_AGE),
            allow_private_addresses: false,
            carry_time_s: 0,
            blob: false,
            wait: false,
            claim_tool: false,
            max_connections: 4,
            collect_sightings: courier_core::consts::SYNC_SIGHTING_COLLECT,
            registrable_domain: None,
        }
    }
}

/// Request of the gateway to a server. Every request names the server. The transport runs
/// steps 1 to 3 of Section 6.1 (address filter, TLS 1.3, certificate check) for every
/// connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetRequest {
    /// `GET /.well-known/courier`.
    Consent { name: ServerName },
    /// `POST /.well-known/courier/sync`.
    Sync { name: ServerName, body: SyncRequest },
    /// `POST /.well-known/courier/wait`. The server answers after up to 50 s. The result is
    /// [`NetResponse::Sync`]; status 204 is an empty [`SyncResponse`]. The request does not count
    /// for [`BleCentral::network_busy`].
    Wait { name: ServerName, body: WaitRequest },
    /// `GET /.well-known/courier/blob/<id>/map`.
    BlobMap { name: ServerName, blob_id: [u8; 16] },
    /// `GET /.well-known/courier/blob/<id>/data` with a byte range.
    BlobData {
        name: ServerName,
        blob_id: [u8; 16],
        offset: u32,
        len: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetResponse {
    Consent(Consent),
    Sync(SyncResponse),
    Blob(Vec<u8>),
}

/// Failure of a request, in terms that do not depend on HTTP (Section 6.4 gives the mapping
/// for HTTPS).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NetError {
    /// Name resolution, address filter, TLS or certificate check failed, or a redirect was
    /// returned. No device data was sent.
    #[error("no trusted connection to the server")]
    Connect,
    /// Malformed request or unsupported version (HTTP 400).
    #[error("the server rejected the request")]
    Rejected,
    /// The body is too large (HTTP 413).
    #[error("request too large")]
    TooLarge,
    /// Overload (HTTP 429, 503). `retry_after_s` is the value of `Retry-After`.
    #[error("server overloaded")]
    Overloaded { retry_after_s: Option<u32> },
    /// Any other status, a body that does not parse, or a connection that failed after the
    /// request was sent.
    #[error("request failed")]
    Failed,
    /// The gateway has no Internet access.
    #[error("offline")]
    Offline,
}

pub type NetResult = Result<NetResponse, NetError>;

/// Transport from gateway to server. `courier-net` implements it with HTTPS; `courier-sim`
/// implements it in memory. An implementation MUST NOT send credentials, cookies, a client
/// certificate or an identifier of the gateway, MUST NOT follow redirects and MUST NOT use TLS
/// early data (Section 6).
pub trait Transport {
    /// Starts a request. The driver reports the result later with [`Event::Net`].
    fn start(&mut self, id: RequestId, request: NetRequest);
    /// Ends a request without a result. Only [`NetRequest::Wait`] is cancelled. The machine
    /// ignores a result that still arrives.
    fn cancel(&mut self, _id: RequestId) {}
}

/// BLE central driver of a gateway.
pub trait BleCentral {
    /// Connects, exchanges the ATT MTU and enables notifications (Section 4.4).
    fn connect(&mut self, addr: BleAddr);
    /// Sends one frame with Write Without Response.
    fn write(&mut self, conn: ConnId, frame: &[u8]);
    fn disconnect(&mut self, conn: ConnId);
    /// Requests to servers run, or the last one ended. A driver can pause its scan meanwhile: many
    /// small computers have one radio for Bluetooth and Wi-Fi.
    fn network_busy(&mut self, _busy: bool) {}
}

/// A measured position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fix {
    pub location: Location,
    /// Time since the measurement.
    pub age: Duration,
}

/// Input of the state machine.
#[derive(Clone, Debug, PartialEq)]
pub enum Event<'a> {
    /// The time passed. The driver sends it at [`Gateway::next_deadline`] at the latest.
    Tick,
    /// The scanner received advertising data.
    Advertisement {
        addr: BleAddr,
        data: &'a [u8],
        rssi: Option<i16>,
        connectable: bool,
    },
    /// A connection requested by [`Action::Connect`] is ready: notifications are enabled.
    Connected {
        addr: BleAddr,
        conn: ConnId,
        att_mtu: u16,
    },
    /// A connection attempt failed.
    ConnectFailed { addr: BleAddr },
    /// The ATT_MTU changed.
    MtuChanged { conn: ConnId, att_mtu: u16 },
    /// The device sent one notification: one frame (Section 4.3).
    Frame { conn: ConnId, data: &'a [u8] },
    /// All frames of the earlier [`Action::Write`]s of this connection went to the link. The
    /// machine sends the next unit of a blob after this event. The driver sends it each time its
    /// write queue becomes empty. Without blob transfer the event has no effect.
    WritesDone { conn: ConnId },
    /// The connection ended.
    Disconnected { conn: ConnId },
    /// The gateway gained or lost Internet access. A new machine is offline.
    Online(bool),
    /// The gateway expects to lose Internet access for `carry_time_s` seconds. It asks the
    /// servers of the devices that it heard for downlinks to carry (Sections 6.2, 6.6). The
    /// value replaces [`Config::carry_time_s`].
    PrepareOffline { carry_time_s: u32 },
    /// Result of a request.
    Net { id: RequestId, result: NetResult },
    /// Position of the gateway. `None` deletes the position and every position that the machine
    /// attached to an EID.
    Position(Option<Fix>),
}

/// Output of the state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Connect {
        addr: BleAddr,
    },
    Write {
        conn: ConnId,
        frame: Vec<u8>,
    },
    Disconnect {
        conn: ConnId,
    },
    Net {
        id: RequestId,
        request: NetRequest,
    },
    /// Ends the wait request with this identifier.
    Cancel {
        id: RequestId,
    },
}

/// Observer of a [`Gateway`]: each event that the machine handles, then each action that it
/// returns for this event. For recording tools. The data holds no key (Section 2.2). It holds
/// BLE addresses, EIDs, server names and messages.
pub trait Tap: Send {
    fn event(&mut self, now: Instant, event: &Event<'_>);
    fn action(&mut self, now: Instant, action: &Action);
}

/// Name with a cached success of the consent check, for non-volatile memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedName {
    pub name: ServerName,
    /// The server offers blobs.
    pub blobs: bool,
    /// The server offers wait requests.
    pub waits: bool,
    /// Rest of the validity.
    pub valid_for: Duration,
}

/// Uplink of the cache, for non-volatile memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedUplink {
    pub name: ServerName,
    pub eid: Eid,
    pub age: Duration,
    pub msg: Vec<u8>,
}

/// Downlink of the cache, for non-volatile memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedDownlink {
    pub name: ServerName,
    pub tags: Vec<[u8; 8]>,
    pub msg: Vec<u8>,
    /// Rest of the TTL.
    pub valid_for: Duration,
    pub wake: bool,
    pub response_to: Vec<[u8; 8]>,
    /// EID as advertised, number of deliveries, ACK received.
    pub deliveries: Vec<(Eid, u8, bool)>,
}

/// Content of the caches (Section 6.7, SHOULD keep in non-volatile memory). The driver encodes
/// and stores it. It has no absolute times, because an [`Instant`] has no meaning after a
/// restart.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub names: Vec<SavedName>,
    pub uplinks: Vec<SavedUplink>,
    pub downlinks: Vec<SavedDownlink>,
}

/// Executes actions on the two drivers. Adapters and the simulator use the same loop.
pub fn dispatch<B: BleCentral, T: Transport>(actions: &mut Vec<Action>, ble: &mut B, net: &mut T) {
    for action in actions.drain(..) {
        match action {
            Action::Connect { addr } => ble.connect(addr),
            Action::Write { conn, frame } => ble.write(conn, &frame),
            Action::Disconnect { conn } => ble.disconnect(conn),
            Action::Net { id, request } => net.start(id, request),
            Action::Cancel { id } => net.cancel(id),
        }
    }
}
