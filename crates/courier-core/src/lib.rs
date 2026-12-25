//! Courier protocol core: constants, identifiers, byte layouts and CBOR messages.
//!
//! The crate has no I/O and no clock. It builds for `no_std` targets without a heap.
//! The feature `alloc` adds the messages of the gateway and server interface (Section 6). The
//! feature `fw-update` adds the messages of the firmware update profile (Appendix A).
//!
//! Section numbers in the documentation refer to `spec.md`.
//! Experimental. Not reviewed. See `ARCHITECTURE.md`.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod adv;
pub mod blob;
pub mod cbor;
pub mod coap;
pub mod consts;
pub mod frame;
#[cfg(feature = "fw-update")]
pub mod fw;
pub mod ids;
pub mod io;
#[cfg(feature = "alloc")]
pub mod sync;
pub mod time;

pub use ids::Eid;
pub use time::{Duration, Instant};

/// Protocol version of this implementation (Section 2.4).
pub const VERSION: u8 = 1;
