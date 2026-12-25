//! Content seal: the device encrypts the payload of an application message for a key that only
//! the cloud of the customer has. The Courier server stores and forwards the sealed payload and
//! cannot read it.
//!
//! The seal is inside the protection of Courier (OSCORE). It does not replace it.
//!
//! The crate writes no cryptographic primitive. It uses HPKE (RFC 9180) from the crate `hpke`:
//! mode Auth, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM. Each message has a new
//! ephemeral key. COSE-HPKE was still an Internet-Draft on 2026-12-24, so the format is a fixed
//! header and not a COSE object. A later version of the format has another first byte.
//!
//! Experimental. No cryptographic review.
//!
//! # Format, version 1
//!
//! | Offset | Bytes | Content |
//! |---|---|---|
//! | 0 | 1 | Version, 1 |
//! | 1 | 4 | Start of SHA-256 over the public key of the receiver. Selects the key, proves nothing. |
//! | 5 | 8 | Number of the message, big endian |
//! | 13 | 65 | `enc` of HPKE, uncompressed point |
//! | 78 | n + 16 | Ciphertext and tag |
//!
//! `info` is `courier-seal v1`. `aad` is the header without `enc` (13 bytes), the direction
//! (1 byte), the identifier of the device (8 bytes) and the path.
//!
//! # What the receiver has to do
//!
//! 1. Take the public key of the device from the factory data, not from the Courier server.
//!    A server that can exchange this key can write messages in the name of the device.
//! 2. Refuse a number that it accepted before. The seal does not detect a repetition.
//!
//! # What the seal does not do
//!
//! - It hides neither the device, the path, the time nor the length.
//! - It has no forward secrecy towards the receiver: the private key of the customer opens all
//!   earlier messages of the devices.
//! - Whoever has the private key of a receiver can also write messages for this receiver in the
//!   name of any sender (RFC 9180, section 9.1.1).
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;

use hpke::aead::{AeadTag, AesGcm128};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256;
use hpke::kem::DhP256HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

type K = DhP256HkdfSha256;
type Sk = <K as Kem>::PrivateKey;
type Pk = <K as Kem>::PublicKey;
type Enc = <K as Kem>::EncappedKey;

const VERSION: u8 = 1;
const INFO: &[u8] = b"courier-seal v1";
const HEAD: usize = 13;
const ENC: usize = 65;
const TAG: usize = 16;

/// Bytes that the seal adds to a payload.
pub const OVERHEAD: usize = HEAD + ENC + TAG;
/// Length of a public key: an uncompressed point (SEC 1).
pub const PUBLIC_LEN: usize = 65;
/// Length of a private key.
pub const PRIVATE_LEN: usize = 32;
/// Longest path in bytes.
pub const PATH_MAX: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    /// The key is not a valid key of P-256.
    Key,
    /// The output buffer is too small or the path is too long.
    Size,
    /// Not a sealed message, or a version that this crate does not know.
    Format,
    /// The message is for another key.
    OtherKey,
    /// The message was changed, belongs to another place or comes from another sender.
    Refused,
}

impl core::fmt::Display for SealError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            SealError::Key => "the key is not valid",
            SealError::Size => "the message or the path is too long",
            SealError::Format => "this is not a sealed message of a known version",
            SealError::OtherKey => "the message is for another key",
            SealError::Refused => "the message was changed or comes from another sender",
        })
    }
}

impl core::error::Error for SealError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    FromDevice = 1,
    ToDevice = 2,
}

/// The place that a message belongs to. A message opens only at its own place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place<'a> {
    pub direction: Direction,
    /// Identifier of the device in Courier (credential identifier).
    pub device: [u8; 8],
    /// Path without a slash at the start, for example `app/orders`.
    pub path: &'a str,
}

/// Public key of the other side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    key: Pk,
    id: [u8; 4],
}

impl PublicKey {
    /// Checks that the bytes are a point on the curve.
    pub fn from_bytes(bytes: &[u8]) -> Result<PublicKey, SealError> {
        let key = Pk::from_bytes(bytes).map_err(|_| SealError::Key)?;
        Ok(PublicKey {
            id: key_id(&key),
            key,
        })
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_LEN] {
        let mut out = [0; PUBLIC_LEN];
        self.key.write_exact(&mut out);
        out
    }

    pub fn id(&self) -> [u8; 4] {
        self.id
    }
}

fn key_id(key: &Pk) -> [u8; 4] {
    let mut bytes = [0; PUBLIC_LEN];
    key.write_exact(&mut bytes);
    let d = Sha256::digest(bytes);
    [d[0], d[1], d[2], d[3]]
}

/// Own key pair. Use it for the seal only, not for EDHOC or signatures.
#[derive(Clone)]
pub struct KeyPair {
    private: Sk,
    public: PublicKey,
}

impl core::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyPair")
            .field("id", &self.public.id)
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> KeyPair {
        let (private, key) = K::gen_keypair_with_rng(&mut Rng(rng));
        KeyPair {
            private,
            public: PublicKey {
                id: key_id(&key),
                key,
            },
        }
    }

    pub fn from_private(bytes: &[u8]) -> Result<KeyPair, SealError> {
        let private = Sk::from_bytes(bytes).map_err(|_| SealError::Key)?;
        let key = K::sk_to_pk(&private);
        Ok(KeyPair {
            private,
            public: PublicKey {
                id: key_id(&key),
                key,
            },
        })
    }

    pub fn private_bytes(&self) -> Zeroizing<[u8; PRIVATE_LEN]> {
        let mut out = Zeroizing::new([0; PRIVATE_LEN]);
        self.private.write_exact(&mut out[..]);
        out
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }
}

/// `hpke` uses rand_core 0.10, the Courier core 0.6.
struct Rng<'a, R>(&'a mut R);

impl<R: RngCore> hpke::rand_core::TryRng for Rng<'_, R> {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.next_u32())
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.0.next_u64())
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}
impl<R: RngCore + CryptoRng> hpke::rand_core::TryCryptoRng for Rng<'_, R> {}

struct Aad {
    bytes: [u8; HEAD + 9 + PATH_MAX],
    len: usize,
}

impl Aad {
    fn new(head: &[u8; HEAD], place: &Place<'_>) -> Result<Aad, SealError> {
        let path = place.path.as_bytes();
        if path.len() > PATH_MAX {
            return Err(SealError::Size);
        }
        let mut bytes = [0; HEAD + 9 + PATH_MAX];
        let len = HEAD + 9 + path.len();
        bytes[..HEAD].copy_from_slice(head);
        bytes[HEAD] = place.direction as u8;
        bytes[HEAD + 1..HEAD + 9].copy_from_slice(&place.device);
        bytes[HEAD + 9..len].copy_from_slice(path);
        Ok(Aad { bytes, len })
    }
    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Seals `payload` for `receiver` into `out` and returns the length.
///
/// `number` must be new for every message of this sender. The receiver uses it to refuse a
/// repetition. The seal itself stays safe if a number occurs twice.
pub fn seal<R: RngCore + CryptoRng>(
    sender: &KeyPair,
    receiver: &PublicKey,
    place: &Place<'_>,
    number: u64,
    payload: &[u8],
    rng: &mut R,
    out: &mut [u8],
) -> Result<usize, SealError> {
    let len = payload.len().checked_add(OVERHEAD).ok_or(SealError::Size)?;
    let out = out.get_mut(..len).ok_or(SealError::Size)?;
    let mut head = [0; HEAD];
    head[0] = VERSION;
    head[1..5].copy_from_slice(&receiver.id);
    head[5..].copy_from_slice(&number.to_be_bytes());
    let aad = Aad::new(&head, place)?;
    let (start, rest) = out.split_at_mut(HEAD + ENC);
    let (body, tag_out) = rest.split_at_mut(payload.len());
    body.copy_from_slice(payload);
    let mode = OpModeS::Auth((sender.private.clone(), sender.public.key.clone()));
    let sealed = hpke::single_shot_seal_inout_detached_with_rng::<AesGcm128, HkdfSha256, K>(
        &mode,
        &receiver.key,
        INFO,
        InOutBuf::from(&mut *body),
        aad.get(),
        &mut Rng(rng),
    );
    let Ok((enc, tag)) = sealed else {
        body.zeroize();
        return Err(SealError::Key);
    };
    start[..HEAD].copy_from_slice(&head);
    enc.write_exact(&mut start[HEAD..]);
    tag.write_exact(tag_out);
    Ok(len)
}

/// Header of a sealed message. Not verified before [`open`] succeeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub receiver: [u8; 4],
    pub number: u64,
}

/// Reads the header, for example to select the key.
pub fn header(sealed: &[u8]) -> Result<Header, SealError> {
    if sealed.len() < OVERHEAD || sealed[0] != VERSION || sealed[HEAD] != 4 {
        return Err(SealError::Format);
    }
    let mut receiver = [0; 4];
    receiver.copy_from_slice(&sealed[1..5]);
    let mut number = [0; 8];
    number.copy_from_slice(&sealed[5..HEAD]);
    Ok(Header {
        receiver,
        number: u64::from_be_bytes(number),
    })
}

/// Opens a message into `out`. Returns the length and the verified number.
///
/// The caller refuses a number that it accepted before. On an error `out` holds zeros.
pub fn open(
    receiver: &KeyPair,
    sender: &PublicKey,
    place: &Place<'_>,
    sealed: &[u8],
    out: &mut [u8],
) -> Result<(usize, u64), SealError> {
    let h = header(sealed)?;
    if h.receiver != receiver.public.id {
        return Err(SealError::OtherKey);
    }
    let mut head = [0; HEAD];
    head.copy_from_slice(&sealed[..HEAD]);
    let aad = Aad::new(&head, place)?;
    let enc = Enc::from_bytes(&sealed[HEAD..HEAD + ENC]).map_err(|_| SealError::Refused)?;
    let (body, tag) = sealed[HEAD + ENC..].split_at(sealed.len() - OVERHEAD);
    let tag = AeadTag::<AesGcm128>::from_bytes(tag).map_err(|_| SealError::Format)?;
    let out = out.get_mut(..body.len()).ok_or(SealError::Size)?;
    out.copy_from_slice(body);
    let mode = OpModeR::Auth(sender.key.clone());
    hpke::single_shot_open_inout_detached::<AesGcm128, HkdfSha256, K>(
        &mode,
        &receiver.private,
        &enc,
        INFO,
        InOutBuf::from(&mut *out),
        aad.get(),
        &tag,
    )
    .map_err(|_| {
        out.zeroize();
        SealError::Refused
    })?;
    Ok((body.len(), h.number))
}
