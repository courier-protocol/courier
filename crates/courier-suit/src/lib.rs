//! SUIT manifest processor for the Courier firmware update profile.
//!
//! The profile is `docs/zephyr.md`, Section 7.3. It is a subset of
//! draft-ietf-suit-manifest-38 with the algorithms of the profile
//! `suit-sha256-esp256-ecdh-a128ctr` of draft-ietf-suit-mti-23. Both documents are in the RFC
//! Editor queue and have no RFC number on 2026-12-23. The profile is not stable.
//!
//! The crate is `no_std`, uses no heap and does no I/O. It writes no cryptographic primitive:
//! ECDSA P-256 comes from `p256`, SHA-256 from `sha2`.
//!
//! Experimental. No cryptographic review.
//!
//! # Processing rules
//!
//! 1. Input is untrusted. The functions do not panic and do not read past the input.
//! 2. Only the deterministic encoding of the profile is accepted. An unknown key, a second
//!    component, a second signature, an unknown command or a severed member is an error.
//!    A manifest outside the profile is rejected as a whole. Nothing is skipped.
//! 3. Order: size limit, envelope structure, digest of the manifest, signature over the digest
//!    with one key of [`Trust::author_keys`], then the content of the manifest.
//!    No field of the manifest is used before the signature is verified.
//! 4. The vendor and class identifiers of the manifest equal [`Trust::vendor_id`] and
//!    [`Trust::class_id`]. The comparison takes constant time.
//! 5. The function does not compare the sequence number. `courier-device` applies rule 1 of
//!    Appendix A with its stored numbers.
//!
//! # What is not signed
//!
//! The tag 107 of the envelope and the `kid` are outside the signature. A server can add, change
//! or remove them. They have no effect on the result. An ECDSA signature `(r, s)` has a second
//! valid form `(r, n - s)`. The device therefore identifies a manifest by [`Manifest::digest`]
//! and never by the bytes of the envelope.
//!
//! # COSE library
//!
//! `coset`, the maintained COSE crate, needs `alloc` (checked for 0.4.2). The profile has one
//! fixed `COSE_Sign1` structure, so this crate reads it with `minicbor` and builds the
//! `Sig_structure` itself. The signature verification is that of `p256`.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "author")]
pub mod author;
mod image;
mod manifest;
mod reader;

pub use courier_core::fw::FetchArgs;
pub use image::ImageCheck;

use manifest::{Content, Parts};
use subtle::ConstantTimeEq;

/// Largest envelope of the profile in bytes: tag 107, a `kid` of [`KID_MAX`] bytes, a sequence
/// number of 9 bytes, `suit-invoke` and encryption. The test `largest_envelope` builds it.
///
/// An offer (`fw-offer`) with this envelope, the content key and all options fits one OSCORE
/// message of `courier_device::limits::MAX_MSG` (512) bytes.
pub const ENVELOPE_MAX: usize = 343;

/// Largest `kid` in the unprotected header of the signature, in bytes.
pub const KID_MAX: usize = 32;

/// COSE algorithm ESP256 (RFC 9864): ECDSA with P-256 and SHA-256.
pub const ALG_ESP256: i32 = -9;
/// COSE algorithm of the SUIT digest: SHA-256.
pub const ALG_SHA256: i32 = -16;

/// Author key slots of a device (Appendix A, rule 8: at least two).
pub const AUTHOR_KEYS: usize = 2;

/// Public key of an author: a P-256 point in the uncompressed SEC1 encoding, `04 || X || Y`.
/// This is public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorKey(pub [u8; 65]);

/// What the device trusts. The values come from the firmware image or from protected storage.
/// No message of a server changes them (Appendix A, rule 8).
#[derive(Clone, Copy, Debug)]
pub struct Trust<'a> {
    /// Keys that may sign a manifest. An empty slice rejects every manifest.
    pub author_keys: &'a [AuthorKey],
    /// `suit-parameter-vendor-identifier` of this product: a UUID as 16 bytes.
    pub vendor_id: [u8; 16],
    /// `suit-parameter-class-identifier` of this product: a UUID as 16 bytes.
    pub class_id: [u8; 16],
}

/// Content of a verified manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// `suit-manifest-sequence-number`.
    pub sequence: u64,
    /// The value of the SUIT digest that the signature covers: SHA-256 of the manifest as a CBOR
    /// byte string, with the head of the byte string.
    pub digest: [u8; 32],
    /// SHA-256 of the plaintext image.
    pub image_digest: [u8; 32],
    /// Size of the plaintext image in bytes.
    pub image_size: u32,
    /// Blob reference from `suit-parameter-fetch-arguments`.
    pub fetch: FetchArgs,
    /// Index in [`Trust::author_keys`] of the key that verified the signature.
    pub author_key: u8,
}

/// Reason of a rejection. The numeric values go into `fw-status`, key 5 (error code), in the
/// range -20 to -29. `courier-device` uses -1 to -7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Error {
    /// The input is well-formed in this place, but uses a part of SUIT outside the profile:
    /// another algorithm, member, command, order or number of elements.
    Unsupported = -20,
    /// The envelope is larger than [`ENVELOPE_MAX`].
    TooLarge = -21,
    /// The bytes are no CBOR in the deterministic encoding, or an item has another type or
    /// length than the profile.
    Format = -22,
    /// The digest in the authentication wrapper is not the digest of the manifest.
    Digest = -23,
    /// No author key of the device verifies the signature.
    Signature = -24,
    /// The manifest names another vendor or another class.
    WrongProduct = -25,
    /// The fetch arguments are no valid `courier-fetch-args`, or a size is out of range.
    Fetch = -26,
}

impl Error {
    /// The error code for `fw-status`.
    pub fn code(self) -> i32 {
        self as i32
    }
}

/// Verifies a SUIT envelope against the trust of the device and returns the content that the
/// update needs. See the processing rules in the documentation of the crate.
pub fn verify(envelope: &[u8], trust: &Trust<'_>) -> Result<Manifest, Error> {
    if envelope.len() > ENVELOPE_MAX {
        return Err(Error::TooLarge);
    }
    let p = Parts::read(envelope)?;
    let digest = manifest::manifest_digest(p.manifest);
    if digest != p.digest {
        return Err(Error::Digest);
    }
    let message = manifest::sig_structure(&manifest::PROTECTED, p.digest_bytes);
    let author_key =
        manifest::signer(&message, p.signature, trust.author_keys).ok_or(Error::Signature)?;

    let c = Content::read(p.manifest)?;
    let product = c.vendor_id.ct_eq(&trust.vendor_id) & c.class_id.ct_eq(&trust.class_id);
    if !bool::from(product) {
        return Err(Error::WrongProduct);
    }
    Ok(Manifest {
        sequence: c.sequence,
        digest,
        image_digest: c.image_digest,
        image_size: c.image_size,
        fetch: c.fetch,
        author_key,
    })
}

/// Reads the sequence number of an envelope without any verification.
///
/// The value is untrusted. It serves only for the `fw-status` of a rejected offer. `None` if
/// the bytes are no envelope of the profile.
pub fn unverified_sequence(envelope: &[u8]) -> Option<u64> {
    if envelope.len() > ENVELOPE_MAX {
        return None;
    }
    let p = Parts::read(envelope).ok()?;
    manifest::sequence(p.manifest).ok()
}

#[cfg(test)]
mod tests;
