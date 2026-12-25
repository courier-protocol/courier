//! Strict reader for the deterministic encoding of CBOR (RFC 8949, Section 4.2.1).
//!
//! `minicbor` decodes the items. It accepts heads that are not the shortest. The reader compares
//! the number of consumed bytes with the length of the shortest head, so that a value has one
//! encoding only.

use crate::Error;
use minicbor::Decoder;

pub(crate) struct Reader<'a>(Decoder<'a>);

/// Length of the shortest head for an argument.
pub(crate) const fn head_len(argument: u64) -> usize {
    match argument {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader(Decoder::new(b))
    }

    /// Reads one head with `read` and checks its length.
    fn head(
        &mut self,
        read: impl FnOnce(&mut Decoder<'a>) -> Result<u64, minicbor::decode::Error>,
    ) -> Result<u64, Error> {
        let start = self.0.position();
        let v = read(&mut self.0).map_err(|_| Error::Format)?;
        if self.0.position() - start == head_len(v) {
            Ok(v)
        } else {
            Err(Error::Format)
        }
    }

    pub fn uint(&mut self) -> Result<u64, Error> {
        self.head(|d| d.u64())
    }

    /// A negative integer -1 - n. Returns n.
    pub fn nint(&mut self) -> Result<u64, Error> {
        self.head(|d| {
            let v = d.i64()?;
            u64::try_from(-1 - v).map_err(|_| minicbor::decode::Error::message("sign"))
        })
    }

    /// Reads an unsigned integer that the profile fixes.
    pub fn expect(&mut self, v: u64) -> Result<(), Error> {
        fixed_by_profile(self.uint()? == v)
    }

    /// Reads a negative integer that the profile fixes.
    pub fn expect_negative(&mut self, v: i32) -> Result<(), Error> {
        fixed_by_profile(i64::try_from(self.nint()?) == Ok(-1 - i64::from(v)))
    }

    /// Head of a map with a definite length.
    pub fn map(&mut self) -> Result<u64, Error> {
        self.head(|d| {
            d.map()?
                .ok_or(minicbor::decode::Error::message("indefinite"))
        })
    }

    /// Head of an array with the number of elements that the profile fixes.
    pub fn array(&mut self, n: u64) -> Result<(), Error> {
        let len = self.head(|d| {
            d.array()?
                .ok_or(minicbor::decode::Error::message("indefinite"))
        })?;
        fixed_by_profile(len == n)
    }

    pub fn tag(&mut self, tag: u64) -> Result<(), Error> {
        let v = self.head(|d| Ok(d.tag()?.as_u64()))?;
        fixed_by_profile(v == tag)
    }

    pub fn next_is_tag(&self) -> bool {
        matches!(self.0.datatype(), Ok(minicbor::data::Type::Tag))
    }

    pub fn null(&mut self) -> Result<(), Error> {
        self.0.null().map_err(|_| Error::Format)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let start = self.0.position();
        // `bytes` returns an error for an indefinite length and for a length beyond the input.
        let b = self.0.bytes().map_err(|_| Error::Format)?;
        if self.0.position() - start == head_len(b.len() as u64) + b.len() {
            Ok(b)
        } else {
            Err(Error::Format)
        }
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.bytes()?.try_into().map_err(|_| Error::Format)
    }

    /// A byte string that holds one encoded item. The caller calls [`Reader::end`] on the result.
    pub fn nested(&mut self) -> Result<Reader<'a>, Error> {
        self.bytes().map(Reader::new)
    }

    /// No byte follows.
    pub fn end(&self) -> Result<(), Error> {
        if self.0.position() == self.0.input().len() {
            Ok(())
        } else {
            Err(Error::Format)
        }
    }
}

/// The item is well-formed, but the profile has another value in this place.
pub(crate) fn fixed_by_profile(same: bool) -> Result<(), Error> {
    if same {
        Ok(())
    } else {
        Err(Error::Unsupported)
    }
}
