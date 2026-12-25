//! Builds and signs envelopes of the profile. Feature `author`: for author tools and tests, never
//! in a device build.
//!
//! [`Unsigned`] gives the bytes to sign, so that the private key can stay in a hardware module.
//! [`sign`] is the short form for a key in memory.

use crate::manifest::{code::*, manifest_digest, sig_structure, DIGEST_LEN, PROTECTED};
use crate::{AuthorKey, Trust, ALG_SHA256, KID_MAX};
use aes::cipher::{KeyIvInit, StreamCipher};
use courier_core::blob::{blob_id, block_hash};
use courier_core::consts::{BLOB_BLOCK, BLOB_MAX};
use courier_core::fw::FetchArgs;
use minicbor::data::Tag;
use minicbor::Encoder;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::fmt;
use std::vec::Vec;

/// Reason why a release cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorError {
    /// The sequence number is 0. A device uses 0 for "no image recorded".
    Sequence,
    /// The image is empty or larger than 1 MiB, or image size and blob size differ.
    Size,
    /// The `kid` is empty or longer than [`KID_MAX`].
    Kid,
    /// The signature does not verify with the public key.
    Signature,
}

impl fmt::Display for AuthorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AuthorError::Sequence => "the sequence number must be at least 1",
            AuthorError::Size => "the image must have 1 to 1048576 bytes",
            AuthorError::Kid => "the key identifier must have 1 to 32 bytes",
            AuthorError::Signature => "the signature does not verify with the public key",
        })
    }
}

impl std::error::Error for AuthorError {}

/// Content of a manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    pub sequence: u64,
    pub vendor_id: [u8; 16],
    pub class_id: [u8; 16],
    /// SHA-256 and size of the plaintext image.
    pub image_digest: [u8; 32],
    pub image_size: u32,
    pub fetch: FetchArgs,
    /// Adds `suit-invoke`. A Courier device treats both forms in the same way.
    pub invoke: bool,
}

type Writer = Encoder<Vec<u8>>;
type Encoded = Result<Vec<u8>, minicbor::encode::Error<Infallible>>;

/// Runs an encoder. Writing to a `Vec` has no error case.
fn encode(
    f: impl FnOnce(&mut Writer) -> Result<(), minicbor::encode::Error<Infallible>>,
) -> Encoded {
    let mut e = Encoder::new(Vec::new());
    f(&mut e)?;
    Ok(e.into_writer())
}

fn digest_bytes(digest: &[u8; 32]) -> [u8; DIGEST_LEN] {
    const { assert!(ALG_SHA256 == -16) };
    let mut b = [0u8; DIGEST_LEN];
    b[..4].copy_from_slice(&[0x82, 0x2f, 0x58, 0x20]);
    b[4..].copy_from_slice(digest);
    b
}

fn command(code: u64, policy: u64) -> Encoded {
    encode(|e| e.array(2)?.u64(code)?.u64(policy)?.ok())
}

impl Release {
    fn check(&self) -> Result<(), AuthorError> {
        if self.sequence == 0 {
            return Err(AuthorError::Sequence);
        }
        if !(1..=BLOB_MAX).contains(&self.image_size) || self.fetch.size != self.image_size {
            return Err(AuthorError::Size);
        }
        Ok(())
    }

    /// The encoded `SUIT_Manifest`, without a check of the values.
    pub(crate) fn encode(&self) -> Encoded {
        let shared = encode(|e| {
            e.array(6)?.u64(OVERRIDE_PARAMETERS)?.map(4)?;
            e.u64(PARAM_VENDOR)?.bytes(&self.vendor_id)?;
            e.u64(PARAM_CLASS)?.bytes(&self.class_id)?;
            e.u64(PARAM_IMAGE_DIGEST)?
                .bytes(&digest_bytes(&self.image_digest))?;
            e.u64(PARAM_IMAGE_SIZE)?.u32(self.image_size)?;
            e.u64(COND_VENDOR)?.u64(REPORT_CONDITION)?;
            e.u64(COND_CLASS)?.u64(REPORT_CONDITION)?.ok()
        })?;
        let common = encode(|e| {
            e.map(2)?.u64(COMPONENTS)?.array(1)?.array(1)?.bytes(&[0])?;
            e.u64(SHARED_SEQUENCE)?.bytes(&shared)?.ok()
        })?;
        let mut args = [0u8; 64];
        // At most 1 + 18 + 6 + 6 + 18 bytes.
        let n = self
            .fetch
            .encode(&mut args)
            .map_err(|_| minicbor::encode::Error::message("fetch arguments"))?;
        let install = encode(|e| {
            e.array(6)?.u64(OVERRIDE_PARAMETERS)?.map(1)?;
            e.u64(PARAM_FETCH_ARGS)?.bytes(&args[..n])?;
            e.u64(FETCH)?.u64(REPORT_DIRECTIVE)?;
            e.u64(COND_IMAGE_MATCH)?.u64(REPORT_CONDITION)?.ok()
        })?;
        encode(|e| {
            e.map(5 + u64::from(self.invoke))?;
            e.u64(VERSION)?.u64(1)?;
            e.u64(SEQUENCE)?.u64(self.sequence)?;
            e.u64(COMMON)?.bytes(&common)?;
            e.u64(VALIDATE)?
                .bytes(&command(COND_IMAGE_MATCH, REPORT_CONDITION)?)?;
            if self.invoke {
                e.u64(INVOKE)?
                    .bytes(&command(DO_INVOKE, REPORT_DIRECTIVE)?)?;
            }
            e.u64(INSTALL)?.bytes(&install)?.ok()
        })
    }
}

/// A manifest that waits for its signature.
#[derive(Clone, Debug)]
pub struct Unsigned {
    manifest: Vec<u8>,
    digest: [u8; 32],
}

impl Unsigned {
    pub fn new(release: &Release) -> Result<Self, AuthorError> {
        release.check()?;
        let manifest = release.encode().map_err(|_| AuthorError::Size)?;
        Ok(Self::of(manifest))
    }

    /// Any bytes as manifest. The tests build manifests outside the profile with it.
    pub(crate) fn of(manifest: Vec<u8>) -> Self {
        let digest = manifest_digest(&manifest);
        Unsigned { manifest, digest }
    }

    /// The digest that identifies the manifest ([`crate::Manifest::digest`]).
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The input of ECDSA P-256 with SHA-256: the COSE `Sig_structure`, not hashed.
    pub fn to_be_signed(&self) -> Vec<u8> {
        sig_structure(&PROTECTED, &digest_bytes(&self.digest)).to_vec()
    }

    /// Builds the envelope with the signature `r || s`.
    pub fn finish(&self, signature: &[u8; 64], kid: Option<&[u8]>) -> Result<Vec<u8>, AuthorError> {
        if kid.is_some_and(|k| !(1..=KID_MAX).contains(&k.len())) {
            return Err(AuthorError::Kid);
        }
        self.envelope(&PROTECTED, kid, signature)
            .map_err(|_| AuthorError::Size)
    }

    pub(crate) fn envelope(
        &self,
        protected: &[u8],
        kid: Option<&[u8]>,
        signature: &[u8],
    ) -> Encoded {
        let sign1 = encode(|e| {
            e.tag(Tag::new(TAG_SIGN1))?.array(4)?.bytes(protected)?;
            match kid {
                None => e.map(0)?,
                Some(k) => e.map(1)?.u8(4)?.bytes(k)?,
            };
            e.null()?.bytes(signature)?.ok()
        })?;
        let authentication = encode(|e| {
            e.array(2)?.bytes(&digest_bytes(&self.digest))?;
            e.bytes(&sign1)?.ok()
        })?;
        encode(|e| {
            e.tag(Tag::new(TAG_ENVELOPE))?.map(2)?;
            e.u64(AUTHENTICATION)?.bytes(&authentication)?;
            e.u64(MANIFEST)?.bytes(&self.manifest)?.ok()
        })
    }
}

/// Builds and signs an envelope with a key in memory. The signature is deterministic (RFC 6979).
pub fn sign(
    release: &Release,
    key: &SigningKey,
    kid: Option<&[u8]>,
) -> Result<Vec<u8>, AuthorError> {
    let unsigned = Unsigned::new(release)?;
    let signature: Signature = key.sign(&unsigned.to_be_signed());
    let envelope = unsigned.finish(&signature.to_bytes().into(), kid)?;
    // A faulty signature must not leave the tool.
    let trust = Trust {
        author_keys: &[author_key(key.verifying_key())],
        vendor_id: release.vendor_id,
        class_id: release.class_id,
    };
    crate::verify(&envelope, &trust).map_err(|_| AuthorError::Signature)?;
    Ok(envelope)
}

/// The form of a public key in the key slots of a device.
pub fn author_key(key: &VerifyingKey) -> AuthorKey {
    let mut k = [0u8; 65];
    k.copy_from_slice(key.to_encoded_point(false).as_bytes());
    AuthorKey(k)
}

/// Content key and initial counter block of an encrypted image.
///
/// Both values are new and random for every release (Appendix A, rule 7). With the same pair for
/// two images, the XOR of the two images is public.
#[derive(Clone)]
pub struct ContentKey {
    pub cek: [u8; 16],
    pub counter: [u8; 16],
}

impl ContentKey {
    pub fn generate(rng: &mut (impl rand_core::RngCore + rand_core::CryptoRng)) -> Self {
        let mut k = ContentKey {
            cek: [0; 16],
            counter: [0; 16],
        };
        rng.fill_bytes(&mut k.cek);
        rng.fill_bytes(&mut k.counter);
        k
    }
}

/// An image in the form in which a gateway transports it.
#[derive(Clone, Debug)]
pub struct Payload {
    /// The blob: the image, or its ciphertext.
    pub blob: Vec<u8>,
    /// Hashes of the blocks (`spec.md`, Section 7.1).
    pub map: Vec<u8>,
    pub fetch: FetchArgs,
    pub image_digest: [u8; 32],
    pub image_size: u32,
}

impl Payload {
    /// `key` encrypts the image with AES-128 in counter mode.
    pub fn new(image: &[u8], key: Option<&ContentKey>) -> Result<Self, AuthorError> {
        let size = u32::try_from(image.len())
            .ok()
            .filter(|n| (1..=BLOB_MAX).contains(n))
            .ok_or(AuthorError::Size)?;
        let mut blob = image.to_vec();
        if let Some(k) = key {
            ctr::Ctr128BE::<aes::Aes128>::new(&k.cek.into(), &k.counter.into())
                .apply_keystream(&mut blob);
        }
        let map: Vec<u8> = blob
            .chunks(BLOB_BLOCK as usize)
            .flat_map(block_hash)
            .collect();
        Ok(Payload {
            fetch: FetchArgs {
                blob_id: blob_id(&map),
                size,
                counter: key.map(|k| k.counter),
            },
            image_digest: Sha256::digest(image).into(),
            image_size: size,
            blob,
            map,
        })
    }

    /// The release of this payload for one product.
    pub fn release(&self, sequence: u64, vendor_id: [u8; 16], class_id: [u8; 16]) -> Release {
        Release {
            sequence,
            vendor_id,
            class_id,
            image_digest: self.image_digest,
            image_size: self.image_size,
            fetch: self.fetch,
            invoke: false,
        }
    }
}
