//! Check of the plaintext image against the signed size and digest.

use sha2::{Digest, Sha256};

/// Compares an image with `image_size` and `image_digest` of a verified manifest.
///
/// The caller reads the image back from the storage from which the bootloader installs it, and
/// passes the parts in order. A digest over the received data would not find a write error.
#[derive(Clone)]
pub struct ImageCheck {
    hash: Sha256,
    /// Missing bytes. `None` after too many bytes.
    missing: Option<u32>,
    digest: [u8; 32],
}

impl ImageCheck {
    pub fn new(image_size: u32, image_digest: &[u8; 32]) -> Self {
        ImageCheck {
            hash: Sha256::new(),
            missing: Some(image_size),
            digest: *image_digest,
        }
    }

    pub fn update(&mut self, part: &[u8]) {
        self.missing = self
            .missing
            .zip(u32::try_from(part.len()).ok())
            .and_then(|(m, n)| m.checked_sub(n));
        self.hash.update(part);
    }

    /// True if size and digest are those of the manifest.
    #[must_use]
    pub fn finish(self) -> bool {
        self.missing == Some(0) && self.hash.finalize()[..] == self.digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_and_digest() {
        let image = [7u8; 1000];
        let digest: [u8; 32] = Sha256::digest(image).into();
        let check = |size, digest: &[u8; 32], parts: &[&[u8]]| {
            let mut c = ImageCheck::new(size, digest);
            parts.iter().for_each(|p| c.update(p));
            c.finish()
        };
        assert!(check(1000, &digest, &[&image]));
        assert!(check(1000, &digest, &[&image[..1], &[], &image[1..]]));
        assert!(!check(1000, &digest, &[&image[..999]]));
        assert!(!check(999, &digest, &[&image]));
        assert!(!check(1001, &digest, &[&image]));
        assert!(!check(1000, &[0; 32], &[&image]));
        // Too many bytes stay an error.
        assert!(!check(5, &digest, &[&image, &image]));
        assert!(!check(1000, &digest, &[]));
    }
}
