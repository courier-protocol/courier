//! Network adapters for the current gateway to server transport: HTTP over TLS 1.3 (Section 6).
//!
//! Thin layers without protocol logic:
//!
//! - `client` implements `courier_gateway::Transport`: name resolution, the address filter of
//!   `courier_gateway::addr`, a TLS 1.3 connection to a checked address without a second
//!   resolution, no redirects, no cookies, no early data.
//! - `server` maps HTTP requests to `courier_server::Server` and `SyncReply` to status codes.
//!
//! Another transport replaces this crate. The state machines do not change.
//! Tested on the loopback interface only, not against a public server.
#![forbid(unsafe_code)]

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "server")]
pub mod server;

/// Media type of all CBOR bodies (Section 6).
pub const MEDIA_TYPE_CBOR: &str = "application/cbor";
/// Media type of blob representations (Section 7.2).
pub const MEDIA_TYPE_BLOB: &str = "application/octet-stream";
/// TCP port (Section 6).
pub const PORT: u16 = 443;
/// Largest sync response body that a gateway reads.
pub const SYNC_RESPONSE_MAX: usize = 256 * 1024;
/// Largest consent body that a gateway reads.
pub const CONSENT_MAX: usize = 4096;
