//! Courier server.
//!
//! The server logic has no I/O. A transport adapter (`courier-net` for HTTPS, `courier-sim` in
//! memory) passes each consent and sync request with the current [`Instant`] and the source
//! address. The application reaches devices through [`Server::send_request`] and receives
//! uplinks through [`Application`].
//!
//! A server never uses a statement of a gateway (sighting, location, age) for a security
//! decision (Section 2.2).
//!
//! | Module | Content |
//! |--------|---------|
//! | `server` | [`Server`]: endpoints, contexts, duplicates, downlink distribution |
//! | `eid` | EID window and search index (Section 3.3) |
//! | `session` | Handshake sessions and their limits (Section 8.3) |
//! | `limits` | [`Limits`] and the rate limit per source |
//! | `store` | [`Store`]: transactional storage, [`MemoryStore`] |
//! | `record` | Encoding of the stored records |
//!
//! **Instances.** One `Server` value owns the state of its devices. Every transaction that uses
//! an index or records a request compares the stored contexts with the expected ones, so a second
//! instance on the same store cannot use a key and nonce again. The slower instance loads its
//! state again. This protects against an accidental double start. It is no load balancing:
//! an instance does not see the changes of another one before such a conflict.
//!
//! Experimental. Not reviewed.
#![forbid(unsafe_code)]

#[cfg(feature = "blob")]
mod blob;
mod eid;
#[cfg(feature = "fw-update")]
pub mod fw;
mod limits;
mod record;
mod server;
mod session;
pub mod store;

use std::net::IpAddr;

#[cfg(feature = "blob")]
pub use blob::BlobRef;
pub use limits::Limits;
pub use server::{Server, WaitId, WaitReply};
pub use store::{MemoryStore, Store};

pub use courier_core::cbor::{CtlUp, HomeRecord, ServerName};
pub use courier_core::coap::Body;
pub use courier_core::sync::{Consent, Location, Sighting, SyncRequest, SyncResponse};
pub use courier_core::time::{Duration, Instant};
pub use rand_core::{CryptoRng, RngCore};

/// Identifier of a device on this server: the `kid_I` of its credential (Section 3.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(pub Vec<u8>);

/// Handle of a downlink request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestHandle(pub u64);

/// Source prefix for the limits of Sections 6.6 and 8.3: IPv4 /24, IPv6 /48.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SourcePrefix {
    V4([u8; 3]),
    V6([u8; 6]),
}

impl From<IpAddr> for SourcePrefix {
    fn from(addr: IpAddr) -> Self {
        // An IPv4-mapped address of a dual-stack socket is an IPv4 address.
        match addr.to_canonical() {
            IpAddr::V4(a) => {
                let o = a.octets();
                SourcePrefix::V4([o[0], o[1], o[2]])
            }
            IpAddr::V6(a) => {
                let o = a.octets();
                SourcePrefix::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        }
    }
}

/// Settings of the operator.
#[derive(Clone, Debug)]
pub struct Config {
    pub name: ServerName,
    /// Validity of the consent in seconds (Section 6.1).
    pub consent_validity_s: u32,
    /// Default of the per-device setting for offline delivery with tags (Section 6.6). The
    /// specification leaves the default open; the current choice of the author is `true`.
    pub offline_delivery_default: bool,
    /// Least time between two sightings of one EID that the server asks for (Section 6.4).
    pub sighting_interval_s: u32,
    /// The server offers the blobs of `Server::add_blob` (feature `blob`).
    pub blobs: bool,
    /// The server offers the wait resource (Section 6.8). The host must implement it.
    pub wait: bool,
    /// Answer a request with an unknown `kid` with an unprotected 4.01. It is a hint for the
    /// recovery of a device whose contexts the server lost (Section 8.5).
    pub unknown_context_hint: bool,
    pub limits: Limits,
}

impl Config {
    /// The defaults of the specification.
    pub fn new(name: ServerName) -> Self {
        Config {
            name,
            consent_validity_s: courier_core::consts::CONSENT_VALIDITY_DEFAULT_S,
            offline_delivery_default: true,
            sighting_interval_s: courier_core::consts::SIGHTING_INTERVAL_DEFAULT_S,
            blobs: false,
            wait: false,
            unknown_context_hint: true,
            limits: Limits::default(),
        }
    }
}

/// Static key and credential of the server (Section 8.1).
#[derive(Clone)]
pub struct Identity {
    pub static_key: courier_security::cred::StaticKey,
    /// `CRED_R`, a CCS with a 1-byte `kid_R`.
    pub cred_r: Vec<u8>,
}

/// Answer of the transport-neutral sync entry point. `courier-net` maps it to HTTP status codes
/// (Section 6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncReply {
    /// Status 200 with this body.
    Ok(SyncResponse),
    /// Malformed request or unsupported version (status 400).
    Rejected,
    /// The body is too large (status 413).
    TooLarge,
    /// Overload (status 429 or 503) with a `Retry-After` value in seconds.
    Overloaded { retry_after_s: u32 },
}

/// A verified request of a device, for the application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkRequest<'a> {
    pub device: &'a DeviceId,
    pub code: u8,
    pub body: Body<'a>,
}

/// Response of the application to an uplink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppResponse {
    pub code: u8,
    /// Inner options and payload.
    pub body: Vec<u8>,
}

/// Handle of an uplink whose response follows later. It does not survive a restart of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UplinkHandle {
    pub(crate) device: [u8; 8],
    pub(crate) set: u32,
    pub(crate) index: u32,
}

/// Answer of the application to an uplink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UplinkReply {
    Now(AppResponse),
    /// The application calls [`Server::respond`] later. The gateway gets status 2 (Section 6.4).
    Later,
}

/// Result of a downlink request for the application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownlinkResult<'a> {
    /// The server verified the OSCORE response. A 4.09 response means that the device did not
    /// execute the request (Section 5.5).
    Response { code: u8, body: Body<'a> },
    /// The application abandoned the request (Section 6.6).
    Abandoned,
    /// The context set of the request was deleted (Section 8.5). The device can have executed the
    /// request. The application sends it again if it is still wanted.
    ContextDeleted,
}

/// The application could not write its effect. See [`TransactionalApplication::uplink_in`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectFailed;

/// The application on the server.
///
/// The server records an uplink before it calls the application, so the application gets it at
/// most once. The uplink is lost for the application if
///
/// - the server stops between the record and the call,
/// - the application panics, or
/// - the storage reports an error for the record although the write took effect.
///
/// An application that must not lose an uplink implements [`TransactionalApplication`].
///
/// The server calls these functions while it holds its state, and a transactional application also
/// while a transaction of the storage is open. All other requests wait. So the functions must
/// not do slow work, and the storage needs a time limit for a transaction. After a panic in one of
/// them the server loads its state from the store again.
pub trait Application {
    /// Processes a verified uplink request once (Section 5.2).
    fn uplink(&mut self, now: Instant, request: UplinkRequest<'_>) -> AppResponse;
    /// Like [`Self::uplink`], with the choice to respond later. The server calls this function;
    /// the default calls [`Self::uplink`]. The server SHOULD answer a sync within 2 s
    /// (Section 6.4).
    fn uplink_or_later(
        &mut self,
        now: Instant,
        request: UplinkRequest<'_>,
        _handle: UplinkHandle,
    ) -> UplinkReply {
        UplinkReply::Now(self.uplink(now, request))
    }
    /// False if the application has no room for another uplink of this device. The server then
    /// records nothing, and the gateway keeps the uplink (status 1 in Section 6.4). The server
    /// asks after it verified the uplink. Handshake and control messages do not depend on it.
    fn admits(&mut self, _now: Instant, _device: &DeviceId) -> bool {
        true
    }
    /// Reports the end of a downlink request. A request that the application abandoned can still
    /// report its response. After a crash of the server a result can be reported twice.
    ///
    /// The server handles a 4.01 response with an Echo value itself: it sends the request again
    /// with this value (Section 5.5) under the same handle.
    fn downlink_done(&mut self, now: Instant, handle: RequestHandle, result: DownlinkResult<'_>);
    /// Reports a resolved sighting. `age`, RSSI and location are untrusted statements of the
    /// gateway (Section 6.3).
    fn sighting(&mut self, _now: Instant, _device: &DeviceId, _sighting: &Sighting) {}
}

/// An application that writes the effect of an uplink in the transaction in which the server
/// records the uplink and stores the response (Section 5.4). Give it to the server as
/// [`Transactional`]. `Tx` is [`store::Store::Tx`] of the storage.
///
/// ALL effects of [`Self::uplink_in`] MUST go through `tx`. If the transaction fails, the server
/// calls the function again for a later copy of the uplink, so another effect can happen more than
/// once. The compiler cannot check this. A store whose `Tx` is `()`, for example [`MemoryStore`],
/// gives no way to write an effect, and an application that has effects must not use it here.
///
/// The notes of [`Application`] about slow work and panics apply.
pub trait TransactionalApplication<Tx: ?Sized> {
    /// Processes a verified uplink request inside the open transaction. The writes through `tx`
    /// become durable together with the record of the uplink, or not at all. An effect outside of
    /// the storage belongs into [`Self::uplink_done`]. This includes the start of the work for
    /// [`UplinkReply::Later`].
    ///
    /// `Err` takes everything back. The gateway keeps the uplink and offers it again, until its
    /// lifetime ends. An application that cannot process an uplink at all answers with an error
    /// code instead. If the function panics twice for one uplink, the server answers this uplink
    /// with 5.00 and does not call the function for it again.
    fn uplink_in(
        &mut self,
        now: Instant,
        request: UplinkRequest<'_>,
        handle: UplinkHandle,
        tx: &mut Tx,
    ) -> Result<UplinkReply, EffectFailed>;
    /// The transaction of an [`Self::uplink_in`] is durable. If the storage reported an error and
    /// the write took effect, the call follows with the next [`Server::tick`] or
    /// [`Server::sync`].
    ///
    /// The call is missing if the server stops before it. An application that must not lose the
    /// effect writes its intent through `tx` and looks for it after a start.
    fn uplink_done(&mut self, _now: Instant, _handle: UplinkHandle) {}
    /// See [`Application::admits`].
    fn admits(&mut self, _now: Instant, _device: &DeviceId) -> bool {
        true
    }
    /// See [`Application::downlink_done`].
    fn downlink_done(&mut self, now: Instant, handle: RequestHandle, result: DownlinkResult<'_>);
    /// See [`Application::sighting`].
    fn sighting(&mut self, _now: Instant, _device: &DeviceId, _sighting: &Sighting) {}
}

/// Tells the server that the application is a [`TransactionalApplication`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Transactional<A>(pub A);

/// What the server calls. Every [`Application`] and every [`Transactional`] has it. Implement one
/// of the two, not this trait.
pub trait Handler<Tx: ?Sized> {
    fn transactional(&self) -> bool;
    /// `tx` is `Some` if [`Self::transactional`] is true.
    fn uplink(
        &mut self,
        now: Instant,
        request: UplinkRequest<'_>,
        handle: UplinkHandle,
        tx: Option<&mut Tx>,
    ) -> Result<UplinkReply, EffectFailed>;
    fn uplink_done(&mut self, now: Instant, handle: UplinkHandle);
    fn admits(&mut self, now: Instant, device: &DeviceId) -> bool;
    fn downlink_done(&mut self, now: Instant, handle: RequestHandle, result: DownlinkResult<'_>);
    fn sighting(&mut self, now: Instant, device: &DeviceId, sighting: &Sighting);
}

impl<Tx: ?Sized, A: Application> Handler<Tx> for A {
    fn transactional(&self) -> bool {
        false
    }
    fn uplink(
        &mut self,
        now: Instant,
        request: UplinkRequest<'_>,
        handle: UplinkHandle,
        _tx: Option<&mut Tx>,
    ) -> Result<UplinkReply, EffectFailed> {
        Ok(self.uplink_or_later(now, request, handle))
    }
    fn uplink_done(&mut self, _now: Instant, _handle: UplinkHandle) {}
    fn admits(&mut self, now: Instant, device: &DeviceId) -> bool {
        Application::admits(self, now, device)
    }
    fn downlink_done(&mut self, now: Instant, handle: RequestHandle, result: DownlinkResult<'_>) {
        Application::downlink_done(self, now, handle, result);
    }
    fn sighting(&mut self, now: Instant, device: &DeviceId, sighting: &Sighting) {
        Application::sighting(self, now, device, sighting);
    }
}

impl<Tx: ?Sized, A: TransactionalApplication<Tx>> Handler<Tx> for Transactional<A> {
    fn transactional(&self) -> bool {
        true
    }
    fn uplink(
        &mut self,
        now: Instant,
        request: UplinkRequest<'_>,
        handle: UplinkHandle,
        tx: Option<&mut Tx>,
    ) -> Result<UplinkReply, EffectFailed> {
        self.0
            .uplink_in(now, request, handle, tx.ok_or(EffectFailed)?)
    }
    fn uplink_done(&mut self, now: Instant, handle: UplinkHandle) {
        self.0.uplink_done(now, handle);
    }
    fn admits(&mut self, now: Instant, device: &DeviceId) -> bool {
        self.0.admits(now, device)
    }
    fn downlink_done(&mut self, now: Instant, handle: RequestHandle, result: DownlinkResult<'_>) {
        self.0.downlink_done(now, handle, result);
    }
    fn sighting(&mut self, now: Instant, device: &DeviceId, sighting: &Sighting) {
        self.0.sighting(now, device, sighting);
    }
}

/// Observer of a [`Server`]. For recording tools.
pub trait Tap: Send {
    /// One call of [`Server::sync`]: the body as received, and the reply.
    fn sync(&mut self, now: Instant, source: IpAddr, body: &[u8], reply: &SyncReply);
    /// SECRET. The server stored this context set.
    #[cfg(feature = "keylog")]
    fn context_set(&mut self, _now: Instant, _keys: &KeyExport<'_>) {}
}

/// SECRET. The keys of one context set (Section 8.4).
#[cfg(feature = "keylog")]
pub struct KeyExport<'a> {
    /// SHA-256(`message_1`) of the handshake.
    pub message_1_hash: &'a [u8; 32],
    /// `kid_I` of the device.
    pub device: &'a [u8],
    pub c_i: &'a [u8],
    pub c_r: &'a [u8],
    pub keys: &'a courier_security::ContextSet,
}

/// State of a device on this server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceStatus {
    /// The server can send downlink requests.
    pub has_context: bool,
    /// Downlink requests that are neither complete nor abandoned.
    pub open_requests: usize,
    /// Largest message for the device in bytes.
    pub message_limit: usize,
    /// Home record version that the device reported.
    pub home_version: Option<u64>,
}

/// Options of a downlink request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendOptions {
    /// Sets `wake` in the downlink (Section 6.4).
    pub wake: bool,
    /// TTL in gateways in seconds, at most 86400.
    pub ttl_s: u32,
}

impl Default for SendOptions {
    fn default() -> Self {
        SendOptions {
            wake: true,
            ttl_s: courier_core::consts::DOWNLINK_TTL_MAX_S,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("unknown device")]
    UnknownDevice,
    #[error("the device has no context that the server may use for downlinks")]
    NoContext,
    #[error("4 downlink requests of this binding are not complete")]
    TooManyOpen,
    /// The device verified none of the last requests, or the index range ends (Section 8.4).
    /// Only a key update request can still be possible: [`Server::send_control`] with `rekey`.
    #[error("the downlink index window is used up")]
    IndexWindow,
    #[error("unknown or completed request")]
    UnknownRequest,
    #[error("malformed options or payload")]
    Format,
    #[error("the device already has this or a newer home record")]
    OldHomeRecord,
    #[error("the message is longer than the limit of the device")]
    TooLarge,
    #[error("invalid credential")]
    Credential,
    #[error("the persistent storage failed")]
    Storage,
}

#[cfg(test)]
mod prefix_tests {
    use super::*;

    #[test]
    fn source_prefix() {
        let a: IpAddr = "192.0.2.17".parse().unwrap();
        let b: IpAddr = "192.0.2.200".parse().unwrap();
        let c: IpAddr = "192.0.3.17".parse().unwrap();
        assert_eq!(SourcePrefix::from(a), SourcePrefix::from(b));
        assert_ne!(SourcePrefix::from(a), SourcePrefix::from(c));
        let d: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let e: IpAddr = "2001:db8:1:ffff::9".parse().unwrap();
        let f: IpAddr = "2001:db8:2::1".parse().unwrap();
        assert_eq!(SourcePrefix::from(d), SourcePrefix::from(e));
        assert_ne!(SourcePrefix::from(d), SourcePrefix::from(f));
        let mapped: IpAddr = "::ffff:192.0.2.9".parse().unwrap();
        assert_eq!(SourcePrefix::from(mapped), SourcePrefix::from(a));
    }
}
