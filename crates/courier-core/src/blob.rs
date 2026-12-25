//! Blob format (Section 7.1). Blob transfer is OPTIONAL.

use crate::consts::{BLOB_BLOCK, BLOB_HASH_LEN, BLOB_MAX};
use sha2::{Digest, Sha256};

/// `block-hash = SHA-256(block)[0..15]`.
pub fn block_hash(block: &[u8]) -> [u8; BLOB_HASH_LEN] {
    let mut out = [0u8; BLOB_HASH_LEN];
    out.copy_from_slice(&Sha256::digest(block)[..BLOB_HASH_LEN]);
    out
}

/// `blob-id = SHA-256(blob-map)[0..15]`.
pub fn blob_id(blob_map: &[u8]) -> [u8; BLOB_HASH_LEN] {
    block_hash(blob_map)
}

/// Number of blocks of a blob. `None` if the size is 0 or above 1 MiB.
pub fn block_count(blob_size: u32) -> Option<u32> {
    if blob_size == 0 || blob_size > BLOB_MAX {
        return None;
    }
    Some(blob_size.div_ceil(BLOB_BLOCK))
}

/// Number of units: the map plus the blocks.
pub fn unit_count(blob_size: u32) -> Option<u32> {
    block_count(blob_size).map(|b| b + 1)
}

/// Length in bytes of unit `unit`. Unit 0 is the blob map; unit u is block u - 1.
pub fn unit_len(blob_size: u32, unit: u32) -> Option<u32> {
    let blocks = block_count(blob_size)?;
    if unit == 0 {
        Some(blocks * BLOB_HASH_LEN as u32)
    } else if unit < blocks {
        Some(BLOB_BLOCK)
    } else if unit == blocks {
        Some(blob_size - (blocks - 1) * BLOB_BLOCK)
    } else {
        None
    }
}

/// Verifies a block against the blob map. `block_index` counts from 0.
pub fn verify_block(blob_map: &[u8], block_index: u32, block: &[u8]) -> bool {
    let start = block_index as usize * BLOB_HASH_LEN;
    match blob_map.get(start..start + BLOB_HASH_LEN) {
        Some(h) => h == block_hash(block),
        None => false,
    }
}

/// Encodes a `blob-id` as 32 lowercase hexadecimal digits (Section 7.2).
pub fn id_hex(id: &[u8; BLOB_HASH_LEN]) -> [u8; 32] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 32];
    for (i, b) in id.iter().enumerate() {
        out[2 * i] = HEX[(b >> 4) as usize];
        out[2 * i + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_lengths() {
        assert_eq!(block_count(0), None);
        assert_eq!(block_count(BLOB_MAX + 1), None);
        assert_eq!(block_count(1), Some(1));
        assert_eq!(block_count(4096), Some(1));
        assert_eq!(block_count(4097), Some(2));
        assert_eq!(block_count(BLOB_MAX), Some(256));
        assert_eq!(unit_len(BLOB_MAX, 0), Some(4096)); // the largest map
        assert_eq!(unit_len(4097, 0), Some(32));
        assert_eq!(unit_len(4097, 1), Some(4096));
        assert_eq!(unit_len(4097, 2), Some(1));
        assert_eq!(unit_len(4097, 3), None);
        assert_eq!(unit_len(8192, 2), Some(4096));
        assert_eq!(unit_count(8192), Some(3));
    }

    #[test]
    fn hashes() {
        // SHA-256("abc") = ba7816bf 8f01cfea 414140de 5dae2223 ... (FIPS 180-2)
        let mut want = [0u8; 16];
        hex::decode_to_slice("ba7816bf8f01cfea414140de5dae2223", &mut want).unwrap();
        assert_eq!(block_hash(b"abc"), want);
        let mut map = [0u8; 32];
        map[..16].copy_from_slice(&block_hash(b"abc"));
        map[16..].copy_from_slice(&block_hash(b"abd"));
        assert!(verify_block(&map, 0, b"abc"));
        assert!(verify_block(&map, 1, b"abd"));
        assert!(!verify_block(&map, 1, b"abc"));
        assert!(!verify_block(&map, 2, b"abc"));
        assert_eq!(&id_hex(&want)[..8], b"ba7816bf");
        assert_ne!(blob_id(&map), block_hash(b"abc"));
    }
}
