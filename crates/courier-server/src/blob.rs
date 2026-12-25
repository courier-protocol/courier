//! Blobs that the server offers (Section 7.2). Feature `blob`.
//!
//! The blobs are in memory. The operator adds them again after a restart. A transport adapter
//! serves [`Server::blob_map`] and [`Server::blob_data`] and implements the range requests.

use crate::{Error, RngCore, Server, Store};
use courier_core::blob::{blob_id, block_count, block_hash};
use courier_core::consts::BLOB_BLOCK;
use rand_core::CryptoRng;

/// Reference to a blob. A device needs both values in an OSCORE-protected message (Section 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobRef {
    pub id: [u8; 16],
    pub size: u32,
}

pub(crate) struct Blob {
    map: Vec<u8>,
    data: Vec<u8>,
}

impl<R: RngCore + CryptoRng, S: Store> Server<R, S> {
    /// Offers a blob of 1 byte to 1 MiB. Confidential content MUST be encrypted before
    /// (Section 7.1): every gateway can load the blob.
    pub fn add_blob(&mut self, data: Vec<u8>) -> Result<BlobRef, Error> {
        let size = u32::try_from(data.len()).map_err(|_| Error::TooLarge)?;
        block_count(size).ok_or(Error::TooLarge)?;
        let map: Vec<u8> = data
            .chunks(BLOB_BLOCK as usize)
            .flat_map(block_hash)
            .collect();
        let id = blob_id(&map);
        self.blobs.insert(id, Blob { map, data });
        Ok(BlobRef { id, size })
    }

    /// Returns `false` if the server does not have the blob.
    pub fn remove_blob(&mut self, id: &[u8; 16]) -> bool {
        self.blobs.remove(id).is_some()
    }

    /// The blobs that the server offers now. A front end uses it to keep copies outside the
    /// lock of the server.
    pub fn blob_ids(&self) -> impl Iterator<Item = [u8; 16]> + '_ {
        let offered = self.config().blobs;
        self.blobs.keys().copied().filter(move |_| offered)
    }

    /// `GET /.well-known/courier/blob/<id>/map`.
    pub fn blob_map(&self, id: &[u8; 16]) -> Option<&[u8]> {
        let b = self.blobs.get(id).filter(|_| self.config().blobs)?;
        Some(&b.map)
    }

    /// `GET /.well-known/courier/blob/<id>/data`, all blocks.
    pub fn blob_data(&self, id: &[u8; 16]) -> Option<&[u8]> {
        let b = self.blobs.get(id).filter(|_| self.config().blobs)?;
        Some(&b.data)
    }
}
