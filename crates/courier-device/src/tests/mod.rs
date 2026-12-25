//! Tests of the state machine against a gateway and a server that use the security layer of the
//! server side. Time is simulated.

#[cfg(feature = "blob")]
mod blob;
mod change;
mod claim;
mod downlinks;
#[cfg(feature = "fw-update")]
mod fw;
mod handshake;
mod malformed;
mod power;
mod sessions;
#[cfg(feature = "suit")]
mod suit;
mod uplinks;
mod world;
