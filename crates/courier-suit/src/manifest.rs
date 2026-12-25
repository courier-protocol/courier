//! Envelope and manifest of the profile (`docs/zephyr.md`, Section 7.3).

use crate::reader::{fixed_by_profile, head_len, Reader};
use crate::{AuthorKey, Error, ALG_ESP256, ALG_SHA256, KID_MAX};
use courier_core::consts::BLOB_MAX;
use courier_core::fw::{FetchArgs, ALG_A128CTR};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Code points of draft-ietf-suit-manifest-38, Appendix A.
pub(crate) mod code {
    pub const TAG_ENVELOPE: u64 = 107;
    pub const TAG_SIGN1: u64 = 18;
    pub const AUTHENTICATION: u64 = 2;
    pub const MANIFEST: u64 = 3;

    pub const VERSION: u64 = 1;
    pub const SEQUENCE: u64 = 2;
    pub const COMMON: u64 = 3;
    pub const VALIDATE: u64 = 7;
    pub const INVOKE: u64 = 9;
    pub const INSTALL: u64 = 20;

    pub const COMPONENTS: u64 = 2;
    pub const SHARED_SEQUENCE: u64 = 4;

    pub const COND_VENDOR: u64 = 1;
    pub const COND_CLASS: u64 = 2;
    pub const COND_IMAGE_MATCH: u64 = 3;
    pub const OVERRIDE_PARAMETERS: u64 = 20;
    pub const FETCH: u64 = 21;
    pub const DO_INVOKE: u64 = 23;

    pub const PARAM_VENDOR: u64 = 1;
    pub const PARAM_CLASS: u64 = 2;
    pub const PARAM_IMAGE_DIGEST: u64 = 3;
    pub const PARAM_IMAGE_SIZE: u64 = 14;
    pub const PARAM_FETCH_ARGS: u64 = 25;

    /// Reporting policies of the examples in the draft: conditions 15, directives 2.
    pub const REPORT_CONDITION: u64 = 15;
    pub const REPORT_DIRECTIVE: u64 = 2;
}
use code::*;

/// Encoded protected header `{ 1: -9 }`.
pub(crate) const PROTECTED: [u8; 3] = [0xa1, 0x01, 0x28];
const _: () = assert!(ALG_ESP256 == -9);

/// Length of an encoded `SUIT_Digest` with SHA-256.
pub(crate) const DIGEST_LEN: usize = 36;

/// Parts of an envelope. Nothing is verified.
pub(crate) struct Parts<'a> {
    /// The encoded `SUIT_Digest`: the detached payload of the signature.
    pub digest_bytes: &'a [u8; DIGEST_LEN],
    pub digest: [u8; 32],
    pub signature: &'a [u8],
    pub manifest: &'a [u8],
}

fn digest(mut r: Reader<'_>) -> Result<[u8; 32], Error> {
    r.array(2)?;
    r.expect_negative(ALG_SHA256)?;
    let d = r.fixed()?;
    r.end()?;
    Ok(d)
}

impl<'a> Parts<'a> {
    pub fn read(envelope: &'a [u8]) -> Result<Self, Error> {
        let mut e = Reader::new(envelope);
        // The draft defines the envelope with and without the tag. The tag is not signed.
        if e.next_is_tag() {
            e.tag(TAG_ENVELOPE)?;
        }
        fixed_by_profile(e.map()? == 2)?;
        e.expect(AUTHENTICATION)?;
        let mut a = e.nested()?;
        e.expect(MANIFEST)?;
        let manifest = e.bytes()?;
        e.end()?;

        a.array(2)?;
        let digest_bytes = a.bytes()?;
        let digest = digest(Reader::new(digest_bytes))?;
        let mut s = a.nested()?;
        a.end()?;

        s.tag(TAG_SIGN1)?;
        s.array(4)?;
        fixed_by_profile(s.bytes()? == PROTECTED)?;
        match s.map()? {
            0 => {}
            1 => {
                // `kid`, a hint outside the signature. The device tries every key, so the value
                // has no effect.
                s.expect(4)?;
                if !(1..=KID_MAX).contains(&s.bytes()?.len()) {
                    return Err(Error::Format);
                }
            }
            _ => return Err(Error::Unsupported),
        }
        s.null()?;
        let signature = s.bytes()?;
        s.end()?;
        if signature.len() != 64 {
            return Err(Error::Format);
        }
        Ok(Parts {
            digest_bytes: digest_bytes.try_into().map_err(|_| Error::Format)?,
            digest,
            signature,
            manifest,
        })
    }
}

/// SHA-256 over the manifest as a byte string, with the head of the byte string.
///
/// Draft 38, Section 8.3: "computed over the bstr-wrapped SUIT_Manifest". The examples of the
/// draft confirm that the head is part of the input (test `draft_examples`).
pub(crate) fn manifest_digest(manifest: &[u8]) -> [u8; 32] {
    let len = manifest.len() as u64;
    let mut head = [0u8; 9];
    let n = head_len(len);
    match n {
        1 => head[0] = 0x40 | len as u8,
        2 => head[..2].copy_from_slice(&[0x58, len as u8]),
        3 => {
            head[0] = 0x59;
            head[1..3].copy_from_slice(&(len as u16).to_be_bytes());
        }
        5 => {
            head[0] = 0x5a;
            head[1..5].copy_from_slice(&(len as u32).to_be_bytes());
        }
        _ => {
            head[0] = 0x5b;
            head[1..9].copy_from_slice(&len.to_be_bytes());
        }
    }
    let mut h = Sha256::new();
    h.update(&head[..n]);
    h.update(manifest);
    h.finalize().into()
}

/// `Sig_structure` of RFC 9052, Section 4.4: context "Signature1", protected header, empty
/// external data, and the encoded `SUIT_Digest` as payload.
pub(crate) fn sig_structure(protected: &[u8; 3], digest: &[u8; DIGEST_LEN]) -> [u8; 55] {
    let mut s = [0u8; 55];
    s[..12].copy_from_slice(b"\x84\x6aSignature1");
    s[12] = 0x43;
    s[13..16].copy_from_slice(protected);
    s[16] = 0x40;
    s[17..19].copy_from_slice(&[0x58, DIGEST_LEN as u8]);
    s[19..].copy_from_slice(digest);
    s
}

/// Index of the key that verifies the signature. A slot without a valid point verifies nothing.
pub(crate) fn signer(message: &[u8], signature: &[u8], keys: &[AuthorKey]) -> Option<u8> {
    let signature = Signature::from_slice(signature).ok()?;
    keys.iter().zip(0..=u8::MAX).find_map(|(k, i)| {
        let key = VerifyingKey::from_sec1_bytes(&k.0).ok()?;
        key.verify(message, &signature).ok().map(|()| i)
    })
}

/// Content of a manifest. The caller verified the signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Content {
    pub sequence: u64,
    pub vendor_id: [u8; 16],
    pub class_id: [u8; 16],
    pub image_digest: [u8; 32],
    pub image_size: u32,
    pub fetch: FetchArgs,
}

/// Version and sequence number at the start of a manifest. Returns the number of members too.
fn start(m: &mut Reader<'_>) -> Result<(u64, u64), Error> {
    let members = m.map()?;
    m.expect(VERSION)?;
    m.expect(1)?;
    m.expect(SEQUENCE)?;
    Ok((members, m.uint()?))
}

pub(crate) fn sequence(manifest: &[u8]) -> Result<u64, Error> {
    start(&mut Reader::new(manifest)).map(|(_, s)| s)
}

impl Content {
    pub fn read(manifest: &[u8]) -> Result<Self, Error> {
        let mut m = Reader::new(manifest);
        let (members, sequence) = start(&mut m)?;
        let invoke = match members {
            5 => false,
            6 => true,
            _ => return Err(Error::Unsupported),
        };

        m.expect(COMMON)?;
        let mut c = m.nested()?;
        fixed_by_profile(c.map()? == 2)?;
        c.expect(COMPONENTS)?;
        c.array(1)?;
        c.array(1)?;
        fixed_by_profile(c.bytes()? == [0])?;
        c.expect(SHARED_SEQUENCE)?;
        let mut s = c.nested()?;
        c.end()?;
        s.array(6)?;
        s.expect(OVERRIDE_PARAMETERS)?;
        fixed_by_profile(s.map()? == 4)?;
        s.expect(PARAM_VENDOR)?;
        let vendor_id = s.fixed()?;
        s.expect(PARAM_CLASS)?;
        let class_id = s.fixed()?;
        s.expect(PARAM_IMAGE_DIGEST)?;
        let image_digest = digest(s.nested()?)?;
        s.expect(PARAM_IMAGE_SIZE)?;
        let image_size = s.uint()?;
        for condition in [COND_VENDOR, COND_CLASS] {
            s.expect(condition)?;
            s.expect(REPORT_CONDITION)?;
        }
        s.end()?;

        m.expect(VALIDATE)?;
        command(m.nested()?, COND_IMAGE_MATCH, REPORT_CONDITION)?;
        if invoke {
            m.expect(INVOKE)?;
            command(m.nested()?, DO_INVOKE, REPORT_DIRECTIVE)?;
        }

        m.expect(INSTALL)?;
        let mut i = m.nested()?;
        m.end()?;
        i.array(6)?;
        i.expect(OVERRIDE_PARAMETERS)?;
        fixed_by_profile(i.map()? == 1)?;
        i.expect(PARAM_FETCH_ARGS)?;
        let fetch = i.bytes()?;
        i.expect(FETCH)?;
        i.expect(REPORT_DIRECTIVE)?;
        i.expect(COND_IMAGE_MATCH)?;
        i.expect(REPORT_CONDITION)?;
        i.end()?;

        let fetch = fetch_args(fetch).map_err(|_| Error::Fetch)?;
        // The blob is the image, or its ciphertext in counter mode, which has the same length.
        if !(1..=BLOB_MAX).contains(&fetch.size) || u64::from(fetch.size) != image_size {
            return Err(Error::Fetch);
        }
        Ok(Content {
            sequence,
            vendor_id,
            class_id,
            image_digest,
            image_size: fetch.size,
            fetch,
        })
    }
}

/// A command sequence with one command.
fn command(mut r: Reader<'_>, code: u64, policy: u64) -> Result<(), Error> {
    r.array(2)?;
    r.expect(code)?;
    r.expect(policy)?;
    r.end()
}

/// `courier-fetch-args`. `FetchArgs::decode` of `courier-core` permits unknown keys and heads
/// that are not the shortest, so it does not fit here.
fn fetch_args(b: &[u8]) -> Result<FetchArgs, Error> {
    let mut r = Reader::new(b);
    let n = r.map()?;
    r.expect(1)?;
    let blob_id = r.fixed()?;
    r.expect(2)?;
    let size = u32::try_from(r.uint()?).map_err(|_| Error::Format)?;
    let counter = match n {
        2 => None,
        4 => {
            r.expect(3)?;
            r.expect_negative(ALG_A128CTR)?;
            r.expect(4)?;
            Some(r.fixed()?)
        }
        _ => return Err(Error::Unsupported),
    };
    r.end()?;
    Ok(FetchArgs {
        blob_id,
        size,
        counter,
    })
}
