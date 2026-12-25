//! Firmware images in the two slots of the bootloader. This module contains no `unsafe` code.
//!
//! The C part only reads and writes the flash memory. Decryption, digests and the image format
//! are here, where host tests can reach them. AES-CTR and SHA-256 come from RustCrypto, as in the
//! rest of the stack.

use crate::port::app::{fw_read, fw_write};
use aes::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use courier_device::{FwKey, FwManifest};
use sha2::{Digest, Sha256};

/// Slot of the running image.
pub const RUNNING: u8 = 0;
/// Slot for the new image.
pub const NEW: u8 = 1;
/// Bytes on the stack per step. A multiple of the write unit of every supported memory.
const CHUNK: usize = 256;

/// Decrypts and stores a block whose hash is verified. True if the complete block is durable.
///
/// A repeated call writes the same bytes again. The memory needs no erase before a write; the C
/// part refuses other memories.
pub fn store_block(offset: u32, data: &[u8], key: Option<&FwKey>) -> bool {
    let mut cipher =
        key.map(|k| ctr::Ctr128BE::<aes::Aes128>::new(&k.cek.into(), &k.counter.into()));
    if let Some(c) = cipher.as_mut() {
        if c.try_seek(offset).is_err() {
            return false;
        }
    }
    let mut at = offset;
    let mut buf = [0u8; CHUNK];
    for part in data.chunks(CHUNK) {
        let plain = &mut buf[..part.len()];
        plain.copy_from_slice(part);
        if let Some(c) = cipher.as_mut() {
            if c.try_apply_keystream(plain).is_err() {
                return false;
            }
        }
        if !fw_write(at, plain) {
            return false;
        }
        // A blob has at most 1 MiB, so the sum fits.
        at += part.len() as u32;
    }
    true
}

/// SHA-256 over the first `size` bytes of a slot. `None` if the memory cannot be read.
fn digest(slot: u8, size: u32) -> Option<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut buf = [0u8; CHUNK];
    let mut at = 0u32;
    while at < size {
        let part = &mut buf[..(size - at).min(CHUNK as u32) as usize];
        if !fw_read(slot, at, part) {
            return None;
        }
        hash.update(&*part);
        at += part.len() as u32;
    }
    Some(hash.finalize().into())
}

/// Compares size and digest of the image in a slot with a verified manifest.
pub fn matches(slot: u8, m: &FwManifest) -> bool {
    m.image_size > 0 && digest(slot, m.image_size) == Some(m.image_digest)
}

/// Length of an MCUboot image: header, code, protected and other TLVs. `None` if the slot has no
/// image.
fn image_len(slot: u8) -> Option<u32> {
    const HEADER_MAGIC: u32 = 0x96f3_b83d;
    const TLV_MAGIC: u16 = 0x6907;
    let mut h = [0u8; 16];
    if !fw_read(slot, 0, &mut h) {
        return None;
    }
    let u16_at = |b: &[u8], i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
    let u32_at = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    if u32_at(0) != HEADER_MAGIC {
        return None;
    }
    let tlv = u32::from(u16_at(&h, 8))
        .checked_add(u32::from(u16_at(&h, 10)))?
        .checked_add(u32_at(12))?;
    let mut t = [0u8; 4];
    if !fw_read(slot, tlv, &mut t) || u16_at(&t, 0) != TLV_MAGIC {
        return None;
    }
    tlv.checked_add(u32::from(u16_at(&t, 2)))
}

/// First 8 bytes of the digest of the running image. The digest covers the same bytes as
/// `suit-parameter-image-digest`: the signed image with its TLVs.
pub fn running_digest() -> Option<[u8; 8]> {
    let d = digest(RUNNING, image_len(RUNNING)?)?;
    d.first_chunk().copied()
}
