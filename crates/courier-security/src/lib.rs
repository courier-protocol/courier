//! Courier security layer.
//!
//! The crate adds no cryptographic primitive. It connects three parts:
//!
//! - EDHOC [RFC9528], method 3, cipher suite 2, from the `lakers` crate ([`edhoc`]).
//! - OSCORE [RFC8613] message protection from the `liboscore` crate ([`oscore`]).
//! - The key schedule of Section 8.4 of `spec.md`, HKDF-Expand from the `hkdf` crate ([`keys`]).
//!
//! **Experimental. Not reviewed.** The context per request, the response cache in front of
//! OSCORE and the EDHOC session that survives a failed `message_3` are new mechanisms of the
//! specification without cryptographic review (Section 2.3).
//!
//! Two levels exist:
//!
//! - [`device::DeviceContexts`] and `server::ServerContexts` (feature `alloc`) hold the context
//!   sets of one binding with their indexes, windows, response caches and the key update
//!   (Sections 5.4, 8.4, 8.5). They write every record before they use it. The device and the
//!   server use this level.
//! - [`oscore`] and [`edhoc`] are stateless. A caller of [`oscore::OscoreContext`] must itself
//!   make sure that a context protects one request and one response, and that a request is
//!   recorded before it is processed. Only the base context needs this level.
//!
//! # Build requirement: no overflow checks in `lakers-shared`
//!
//! Every workspace that builds this crate MUST contain these profile entries, for every
//! profile that it uses:
//!
//! ```toml
//! [profile.dev.package.lakers-shared]
//! overflow-checks = false
//! [profile.release.package.lakers-shared]
//! overflow-checks = false
//! ```
//!
//! `lakers-shared` 0.8.0 has integer arithmetic in the CBOR decoder of `plaintext_2` that
//! overflows on input of an unauthenticated peer. With overflow checks the device panics on a
//! crafted `message_2`. Without them the value wraps and the decoder returns an error or data
//! that fails the later checks. Profile entries of a dependency have no effect: Cargo reads
//! them only from the workspace root. Debug builds enable the checks by default, and a
//! product can enable them for release builds. This crate cannot check the input first,
//! because `lakers` decrypts and decodes `plaintext_2` in one function. The test
//! `edhoc::vectors::chosen_plaintexts_do_not_panic` fails in a workspace without the entries.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

pub mod cred;
pub mod device;
pub mod edhoc;
pub mod index;
pub mod keys;
pub mod oscore;
#[cfg(any(feature = "alloc", test))]
pub mod server;
pub mod ticket;
pub mod transport;

pub use keys::{ContextSet, Direction, SetId};
pub use oscore::{OscoreContext, OscoreError, Plain};
pub use ticket::ResponseTicket;

#[cfg(test)]
mod context_tests;

/// Constant-time comparison, for example of the claim code hash (Section 8.7).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
