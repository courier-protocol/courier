//! Credentials of Section 8.1: static P-256 keys and CWT Claims Sets (CCS).

use lakers::Credential;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

/// Largest credential in bytes. `lakers` 0.8.0 panics when it builds `ID_CRED_x` by value for
/// a credential above 190 bytes, and an unauthenticated peer can trigger that path. Larger
/// credentials are rejected before the library sees them.
pub const CRED_MAX: usize = courier_core::cbor::CRED_MAX;
/// Longest `kid` of a credential that `lakers` accepts.
pub const KID_MAX: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredError {
    /// The bytes are not a CCS in the form that the EDHOC library accepts.
    Format,
    /// A field or the output buffer has the wrong size.
    Size,
    /// The public key is not a point on P-256.
    Key,
}

/// A static Diffie-Hellman key pair on P-256. Used for EDHOC only (Section 8.1).
#[derive(Clone)]
pub struct StaticKey {
    private: [u8; 32],
    pub public_x: [u8; 32],
    pub public_y: [u8; 32],
}

impl StaticKey {
    /// Generates a key pair with the `p256` crate.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> StaticKey {
        let secret = p256::SecretKey::random(rng);
        Self::from_secret(&secret)
    }

    /// Restores a key pair from the stored private key.
    pub fn from_private(private: &[u8; 32]) -> Result<StaticKey, CredError> {
        let secret = p256::SecretKey::from_slice(private).map_err(|_| CredError::Key)?;
        Ok(Self::from_secret(&secret))
    }

    fn from_secret(secret: &p256::SecretKey) -> StaticKey {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let point = secret.public_key().to_encoded_point(false);
        let mut key = StaticKey {
            private: [0; 32],
            public_x: [0; 32],
            public_y: [0; 32],
        };
        key.private.copy_from_slice(&secret.to_bytes());
        // An uncompressed point of a valid key always has both coordinates.
        if let (Some(x), Some(y)) = (point.x(), point.y()) {
            key.public_x.copy_from_slice(x);
            key.public_y.copy_from_slice(y);
        }
        key
    }

    /// The private key, for storage. The bytes are secret.
    pub fn private_bytes(&self) -> &[u8; 32] {
        &self.private
    }

    /// Builds the CCS of this key: `{2: sub, 8: {1: {1: 2, 2: kid, -1: 1, -2: x, -3: y}}}`
    /// ([RFC9528] Section 3.5.2). Returns the length, at most [`CRED_MAX`].
    pub fn ccs(&self, subject: &str, kid: &[u8], out: &mut [u8]) -> Result<usize, CredError> {
        if kid.is_empty() || kid.len() > KID_MAX || subject.len() > CRED_MAX {
            return Err(CredError::Size);
        }
        let mut w = Writer { out, pos: 0 };
        w.put(&[0xa2, 0x02])?;
        if subject.len() < 24 {
            w.put(&[0x60 | subject.len() as u8])?;
        } else {
            w.put(&[0x78, subject.len() as u8])?;
        }
        w.put(subject.as_bytes())?;
        w.put(&[
            0x08,
            0xa1,
            0x01,
            0xa5,
            0x01,
            0x02,
            0x02,
            0x40 | kid.len() as u8,
        ])?;
        w.put(kid)?;
        w.put(&[0x20, 0x01, 0x21, 0x58, 0x20])?;
        w.put(&self.public_x)?;
        w.put(&[0x22, 0x58, 0x20])?;
        w.put(&self.public_y)?;
        let n = w.pos;
        parse(&out[..n])?;
        Ok(n)
    }
}

impl Drop for StaticKey {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

impl core::fmt::Debug for StaticKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("StaticKey { .. }")
    }
}

struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn put(&mut self, b: &[u8]) -> Result<(), CredError> {
        let end = self.pos + b.len();
        self.out
            .get_mut(self.pos..end)
            .ok_or(CredError::Size)?
            .copy_from_slice(b);
        self.pos = end;
        Ok(())
    }
}

/// A parsed credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredInfo {
    pub kid: heapless::Vec<u8, KID_MAX>,
    pub public_x: [u8; 32],
}

/// True if `x` is the x coordinate of a point on P-256.
///
/// `lakers-crypto-rustcrypto` 0.8.0 panics in its Diffie-Hellman function when a public key is
/// no point of the curve. Every public key from outside (ephemeral keys in `message_1` and
/// `message_2`, static keys in credentials) passes this check before the library sees it.
pub(crate) fn valid_x(x: &[u8; 32]) -> bool {
    let mut sec1 = [0u8; 33];
    sec1[0] = 0x02;
    sec1[1..].copy_from_slice(x);
    p256::PublicKey::from_sec1_bytes(&sec1).is_ok()
}

pub(crate) fn parse_lakers(ccs: &[u8]) -> Result<Credential, CredError> {
    if ccs.len() > CRED_MAX {
        return Err(CredError::Size);
    }
    let cred = Credential::parse_ccs(ccs).map_err(|_| CredError::Format)?;
    match cred.public_key() {
        Some(x) if valid_x(&x) => {}
        Some(_) => return Err(CredError::Key),
        None => return Err(CredError::Format),
    }
    // Courier identifies credentials by `kid` (Section 8.2). A credential without one is not
    // usable.
    match &cred.kid {
        Some(kid) if !kid.as_slice().is_empty() => Ok(cred),
        _ => Err(CredError::Format),
    }
}

/// Parses and checks a CCS. A device checks every `CRED_R` of a home record with this function
/// before it stores the record; a server checks every `CRED_I` of its list.
pub fn parse(ccs: &[u8]) -> Result<CredInfo, CredError> {
    let cred = parse_lakers(ccs)?;
    let public_x = cred.public_key().ok_or(CredError::Format)?;
    let kid = cred.kid.as_ref().ok_or(CredError::Format)?;
    Ok(CredInfo {
        kid: heapless::Vec::from_slice(kid.as_slice()).map_err(|_| CredError::Size)?,
        public_x,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn build_and_parse_ccs() {
        let key = StaticKey::generate(&mut OsRng);
        let mut out = [0u8; CRED_MAX];
        let kid = [1, 2, 3, 4, 5, 6, 7, 8];
        let n = key.ccs("", &kid, &mut out).unwrap();
        assert_eq!(n, 91);
        let info = parse(&out[..n]).unwrap();
        assert_eq!(
            (info.kid.as_slice(), info.public_x),
            (&kid[..], key.public_x)
        );
        // CRED_R with a 1-byte kid.
        let n = key.ccs("srv", &[0x0a], &mut out).unwrap();
        assert_eq!(parse(&out[..n]).unwrap().kid.as_slice(), &[0x0a]);
        // The stored private key restores the same public key.
        let again = StaticKey::from_private(key.private_bytes()).unwrap();
        assert_eq!(
            (again.public_x, again.public_y),
            (key.public_x, key.public_y)
        );
        assert_eq!(
            StaticKey::from_private(&[0; 32]).map(|_| ()),
            Err(CredError::Key)
        );
        assert_eq!(
            StaticKey::from_private(&[0xff; 32]).map(|_| ()),
            Err(CredError::Key)
        );
    }

    #[test]
    fn rejects_bad_credentials() {
        let key = StaticKey::generate(&mut OsRng);
        let mut out = [0u8; CRED_MAX];
        let n = key.ccs("", &[7], &mut out).unwrap();
        for cut in 0..n {
            assert!(parse(&out[..cut]).is_err(), "cut {cut}");
        }
        assert_eq!(parse(&[0u8; CRED_MAX + 1]), Err(CredError::Size));
        assert_eq!(key.ccs("", &[], &mut out), Err(CredError::Size));
        assert_eq!(key.ccs("", &[0; 17], &mut out), Err(CredError::Size));
        assert_eq!(key.ccs("", &[1], &mut [0u8; 50]), Err(CredError::Size));
        // An x coordinate that is no point of the curve. Search a few values: about half of
        // all x values are not on the curve.
        let mut found = false;
        for v in 0u8..16 {
            let bad = StaticKey {
                private: [1; 32],
                public_x: [v; 32],
                public_y: [0; 32],
            };
            let mut buf = [0u8; CRED_MAX];
            if bad.ccs("", &[1], &mut buf) == Err(CredError::Key) {
                found = true;
            }
        }
        assert!(found);
        // A CCS without kid: {8: {1: {1: 2, -1: 1, -2: x}}}
        let mut no_kid = heapless::Vec::<u8, 64>::new();
        no_kid
            .extend_from_slice(&[
                0xa1, 0x08, 0xa1, 0x01, 0xa3, 0x01, 0x02, 0x20, 0x01, 0x21, 0x58, 0x20,
            ])
            .unwrap();
        no_kid.extend_from_slice(&key.public_x).unwrap();
        assert_eq!(parse(&no_kid), Err(CredError::Format));
    }
}
