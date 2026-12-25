//! Firmware images and signed manifests for the simulation.
//!
//! The envelope is NOT a SUIT envelope. No SUIT library is selected (Appendix A depends on
//! drafts), so the simulation uses a fixed layout with an ES256 signature. It tests the transfer
//! and the state machine of the device with a real signature check. A product must not use it.

use aes::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use courier_core::blob::{blob_id, block_hash};
use courier_core::consts::BLOB_BLOCK;
use courier_core::fw::FetchArgs;
use courier_core::ids::sha256;
use courier_device::FwManifest;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};

/// Verification key of an author.
pub type ManifestKey = VerifyingKey;

const HEAD: &[u8; 16] = b"courier-sim-fw-1";
const LEN: usize = 16 + 8 + 32 + 4 + 16 + 4 + 16;

/// A release: the encrypted image, its content key and the signed manifest.
pub struct Release {
    pub sequence: u64,
    pub image: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub cek: [u8; 16],
    pub envelope: Vec<u8>,
}

/// AES-128-CTR from `offset` on. The same function encrypts and decrypts.
pub fn ctr(cek: &[u8; 16], counter: &[u8; 16], offset: u32, data: &mut [u8]) {
    let mut c = ctr::Ctr128BE::<aes::Aes128>::new(cek.into(), counter.into());
    c.seek(offset);
    c.apply_keystream(data);
}

/// Creates a release of `size` bytes with a new content key.
pub fn release<R: RngCore + CryptoRng>(
    rng: &mut R,
    author: &SigningKey,
    sequence: u64,
    size: usize,
) -> Release {
    let (mut cek, mut counter) = ([0u8; 16], [0u8; 16]);
    rng.fill_bytes(&mut cek);
    rng.fill_bytes(&mut counter);
    let mut image = vec![0; size];
    rng.fill_bytes(&mut image);
    let mut ciphertext = image.clone();
    ctr(&cek, &counter, 0, &mut ciphertext);
    let map: Vec<u8> = ciphertext
        .chunks(BLOB_BLOCK as usize)
        .flat_map(block_hash)
        .collect();
    let mut envelope = Vec::with_capacity(LEN + 64);
    envelope.extend_from_slice(HEAD);
    envelope.extend_from_slice(&sequence.to_be_bytes());
    envelope.extend_from_slice(&sha256(&image));
    envelope.extend_from_slice(&(size as u32).to_be_bytes());
    envelope.extend_from_slice(&blob_id(&map));
    envelope.extend_from_slice(&(size as u32).to_be_bytes());
    envelope.extend_from_slice(&counter);
    let signature: Signature = author.sign(&envelope);
    envelope.extend_from_slice(&signature.to_bytes());
    Release {
        sequence,
        image,
        ciphertext,
        cek,
        envelope,
    }
}

/// Checks signature and layout.
pub fn verify(envelope: &[u8], key: &ManifestKey) -> Option<FwManifest> {
    let (signed, signature) = envelope.split_at_checked(LEN)?;
    key.verify(signed, &Signature::from_slice(signature).ok()?)
        .ok()?;
    let mut rest = signed.strip_prefix(HEAD)?;
    let mut take = |n: usize| {
        let (a, b) = rest.split_at(n);
        rest = b;
        a
    };
    Some(FwManifest {
        sequence: u64::from_be_bytes(take(8).try_into().ok()?),
        digest: sha256(signed),
        image_digest: take(32).try_into().ok()?,
        image_size: u32::from_be_bytes(take(4).try_into().ok()?),
        fetch: FetchArgs {
            blob_id: take(16).try_into().ok()?,
            size: u32::from_be_bytes(take(4).try_into().ok()?),
            counter: Some(take(16).try_into().ok()?),
        },
    })
}
