//! CoAP message format of Section 5.1: [RFC8323] Section 4.2 with Len = 0.
//!
//! ```text
//! | Len=0 | TKL | Code | Token | Options | 0xFF | Payload |
//! ```
//!
//! A [`Message`] is the header plus a [`Body`]. A `Body` is the options and the payload. The
//! same `Body` encoding carries the plaintext that OSCORE protects (`courier-security`).
//! Gateways never use this module on messages: a message is opaque to them (Section 5.1).

pub const CODE_POST: u8 = 0x02;
pub const CODE_CHANGED: u8 = 0x44; // 2.04
pub const CODE_CONTENT: u8 = 0x45; // 2.05
pub const CODE_BAD_REQUEST: u8 = 0x80; // 4.00
pub const CODE_UNAUTHORIZED: u8 = 0x81; // 4.01
pub const CODE_BAD_OPTION: u8 = 0x82; // 4.02
pub const CODE_NOT_FOUND: u8 = 0x84; // 4.04
pub const CODE_METHOD_NOT_ALLOWED: u8 = 0x85; // 4.05
pub const CODE_CONFLICT: u8 = 0x89; // 4.09
pub const CODE_UNSUPPORTED_FORMAT: u8 = 0x8f; // 4.15
pub const CODE_INTERNAL_ERROR: u8 = 0xa0; // 5.00

pub const OPT_OSCORE: u16 = 9;
pub const OPT_URI_PATH: u16 = 11;
pub const OPT_CONTENT_FORMAT: u16 = 12;
pub const OPT_EDHOC: u16 = 21;
pub const OPT_BLOCK2: u16 = 23;
pub const OPT_BLOCK1: u16 = 27;
pub const OPT_ECHO: u16 = 252;
pub const OPT_OBSERVE: u16 = 6;

pub const CF_CBOR: u16 = 60;
pub const CF_EDHOC: u16 = 64;
pub const CF_CID_EDHOC: u16 = 65;

/// True for request codes 0.01 to 0.31.
pub const fn is_request(code: u8) -> bool {
    code >> 5 == 0 && code != 0
}

/// True for response codes 2.xx to 5.xx.
pub const fn is_response(code: u8) -> bool {
    matches!(code >> 5, 2..=5)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoapError {
    /// Fewer bytes than the fixed fields need.
    Truncated,
    /// The Len nibble is not 0 or TKL is above 8.
    Header,
    /// An option uses a reserved nibble or runs past the end.
    Option,
    /// A payload marker without payload.
    Payload,
    /// The output buffer is too small.
    Space,
    /// Options were added out of order.
    Order,
}

/// Options and payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Body<'a> {
    options: &'a [u8],
    payload: &'a [u8],
}

impl<'a> Body<'a> {
    pub const EMPTY: Body<'static> = Body {
        options: &[],
        payload: &[],
    };

    /// Parses and validates options and payload.
    pub fn parse(b: &'a [u8]) -> Result<Body<'a>, CoapError> {
        let mut pos = 0usize;
        let mut number = 0u32;
        while pos < b.len() {
            if b[pos] == 0xff {
                if pos + 1 == b.len() {
                    return Err(CoapError::Payload);
                }
                return Ok(Body {
                    options: &b[..pos],
                    payload: &b[pos + 1..],
                });
            }
            let (delta, len, next) = option_header(b, pos)?;
            number = number
                .checked_add(delta)
                .filter(|n| *n <= 0xffff)
                .ok_or(CoapError::Option)?;
            pos = next
                .checked_add(len)
                .filter(|e| *e <= b.len())
                .ok_or(CoapError::Option)?;
        }
        Ok(Body {
            options: b,
            payload: &[],
        })
    }

    /// The encoded options, without the payload marker.
    pub fn options_raw(&self) -> &'a [u8] {
        self.options
    }
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
    pub fn options(&self) -> OptionIter<'a> {
        OptionIter {
            b: self.options,
            pos: 0,
            number: 0,
        }
    }
    /// The first option with this number.
    pub fn option(&self, number: u16) -> Option<&'a [u8]> {
        self.options().find(|(n, _)| *n == number).map(|(_, v)| v)
    }
    pub fn has_option(&self, number: u16) -> bool {
        self.option(number).is_some()
    }
    /// The value of a uint option. `None` if absent or longer than 4 bytes.
    pub fn option_uint(&self, number: u16) -> Option<u32> {
        let v = self.option(number)?;
        if v.len() > 4 {
            return None;
        }
        Some(v.iter().fold(0u32, |acc, b| (acc << 8) | *b as u32))
    }
    /// True if the Uri-Path options equal `segments`.
    pub fn path_is(&self, segments: &[&str]) -> bool {
        let mut it = self
            .options()
            .filter(|(n, _)| *n == OPT_URI_PATH)
            .map(|(_, v)| v);
        segments.iter().all(|s| it.next() == Some(s.as_bytes())) && it.next().is_none()
    }
}

fn ext(b: &[u8], pos: &mut usize, nibble: u8) -> Result<u32, CoapError> {
    match nibble {
        0..=12 => Ok(nibble as u32),
        13 => {
            let v = *b.get(*pos).ok_or(CoapError::Option)? as u32 + 13;
            *pos += 1;
            Ok(v)
        }
        14 => {
            let hi = *b.get(*pos).ok_or(CoapError::Option)? as u32;
            let lo = *b.get(*pos + 1).ok_or(CoapError::Option)? as u32;
            *pos += 2;
            Ok(((hi << 8) | lo) + 269)
        }
        _ => Err(CoapError::Option),
    }
}

/// Returns (delta, value length, position of the value).
fn option_header(b: &[u8], pos: usize) -> Result<(u32, usize, usize), CoapError> {
    let h = *b.get(pos).ok_or(CoapError::Option)?;
    let mut p = pos + 1;
    let delta = ext(b, &mut p, h >> 4)?;
    let len = ext(b, &mut p, h & 0x0f)? as usize;
    Ok((delta, len, p))
}

/// Iterator over validated options: (number, value).
#[derive(Clone, Debug)]
pub struct OptionIter<'a> {
    b: &'a [u8],
    pos: usize,
    number: u32,
}

impl<'a> Iterator for OptionIter<'a> {
    type Item = (u16, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.b.len() {
            return None;
        }
        // The bytes were validated by `Body::parse`. A failure here ends the iteration.
        let (delta, len, start) = option_header(self.b, self.pos).ok()?;
        let end = start.checked_add(len)?;
        let value = self.b.get(start..end)?;
        self.number = self.number.checked_add(delta)?;
        self.pos = end;
        Some((u16::try_from(self.number).ok()?, value))
    }
}

/// A complete message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub code: u8,
    pub token: &'a [u8],
    pub body: Body<'a>,
    /// Options and payload as received (the bytes after the token).
    pub rest: &'a [u8],
}

impl<'a> Message<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Message<'a>, CoapError> {
        let (code, token, rest) = split(b)?;
        Ok(Message {
            code,
            token,
            body: Body::parse(rest)?,
            rest,
        })
    }
    /// The value of the OSCORE option, if the message has one.
    pub fn oscore_option(&self) -> Option<&'a [u8]> {
        self.body.option(OPT_OSCORE)
    }
    /// `req-hash` of Section 5.4. `None` without an OSCORE option.
    pub fn req_hash(&self) -> Option<[u8; 32]> {
        crate::ids::req_hash(self.oscore_option()?, self.body.payload())
    }
}

/// Splits a message into code, token and the rest (options and payload) without parsing the
/// options. The response cache stores `code` and `rest` and adds the token of each copy
/// (Section 5.4).
pub fn split(b: &[u8]) -> Result<(u8, &[u8], &[u8]), CoapError> {
    if b.len() < 2 {
        return Err(CoapError::Truncated);
    }
    let tkl = (b[0] & 0x0f) as usize;
    if b[0] >> 4 != 0 || tkl > 8 {
        return Err(CoapError::Header);
    }
    let rest = b.get(2 + tkl..).ok_or(CoapError::Truncated)?;
    Ok((b[1], &b[2..2 + tkl], rest))
}

/// Writes header, token and `rest` (encoded options and payload). Returns the length.
pub fn assemble(out: &mut [u8], code: u8, token: &[u8], rest: &[u8]) -> Result<usize, CoapError> {
    if token.len() > 8 {
        return Err(CoapError::Header);
    }
    let n = 2 + token.len() + rest.len();
    let o = out.get_mut(..n).ok_or(CoapError::Space)?;
    o[0] = token.len() as u8;
    o[1] = code;
    o[2..2 + token.len()].copy_from_slice(token);
    o[2 + token.len()..].copy_from_slice(rest);
    Ok(n)
}

/// Writes options in ascending order and an optional payload into a buffer.
#[derive(Debug)]
pub struct BodyBuilder<'a> {
    out: &'a mut [u8],
    pos: usize,
    last: u16,
    err: Option<CoapError>,
}

impl<'a> BodyBuilder<'a> {
    pub fn new(out: &'a mut [u8]) -> Self {
        BodyBuilder {
            out,
            pos: 0,
            last: 0,
            err: None,
        }
    }

    fn put(&mut self, b: &[u8]) {
        if self.err.is_some() {
            return;
        }
        match self
            .pos
            .checked_add(b.len())
            .and_then(|e| self.out.get_mut(self.pos..e))
        {
            Some(dst) => {
                dst.copy_from_slice(b);
                self.pos += b.len();
            }
            None => self.err = Some(CoapError::Space),
        }
    }

    /// Adds an option. Numbers MUST NOT decrease.
    pub fn option(mut self, number: u16, value: &[u8]) -> Self {
        if number < self.last {
            self.err.get_or_insert(CoapError::Order);
            return self;
        }
        if value.len() > 65535 + 269 {
            self.err.get_or_insert(CoapError::Option);
            return self;
        }
        let (dn, de, dl) = nibble((number - self.last) as u32);
        let (ln, le, ll) = nibble(value.len() as u32);
        self.put(&[(dn << 4) | ln]);
        self.put(&de[..dl]);
        self.put(&le[..ll]);
        self.put(value);
        self.last = number;
        self
    }

    /// Adds a uint option in the shortest form.
    pub fn option_uint(self, number: u16, value: u32) -> Self {
        let b = value.to_be_bytes();
        let skip = b.iter().take_while(|x| **x == 0).count();
        self.option(number, &b[skip..])
    }

    /// Adds one Uri-Path option per segment.
    pub fn path(mut self, segments: &[&str]) -> Self {
        for s in segments {
            self = self.option(OPT_URI_PATH, s.as_bytes());
        }
        self
    }

    /// Copies already encoded options. Only valid as the first and only source of options:
    /// option deltas are relative, so no option can be added before or after.
    pub fn raw_options(mut self, encoded: &[u8]) -> Self {
        if self.last != 0 || self.pos != 0 {
            self.err.get_or_insert(CoapError::Order);
            return self;
        }
        self.put(encoded);
        self.last = u16::MAX;
        self
    }

    /// Ends the body with a payload (no marker for an empty payload). Returns the length.
    pub fn payload(mut self, payload: &[u8]) -> Result<usize, CoapError> {
        if !payload.is_empty() {
            self.put(&[0xff]);
            self.put(payload);
        }
        self.finish()
    }

    pub fn finish(self) -> Result<usize, CoapError> {
        match self.err {
            Some(e) => Err(e),
            None => Ok(self.pos),
        }
    }
}

fn nibble(v: u32) -> (u8, [u8; 2], usize) {
    if v < 13 {
        (v as u8, [0; 2], 0)
    } else if v < 269 {
        (13, [(v - 13) as u8, 0], 1)
    } else {
        (14, ((v - 269) as u16).to_be_bytes(), 2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_parse() {
        let mut body = [0u8; 64];
        let n = BodyBuilder::new(&mut body)
            .option(OPT_OSCORE, &[0x09, 0x00, 1, 2, 3, 4, 5, 6, 7])
            .path(&[".well-known", "courier"])
            .option_uint(OPT_CONTENT_FORMAT, CF_CBOR as u32)
            .option(OPT_EDHOC, &[])
            .option(OPT_ECHO, &[1, 2, 3, 4])
            .payload(&[0xa0])
            .unwrap();
        let mut msg = [0u8; 80];
        let m = assemble(&mut msg, CODE_POST, &[0xaa, 0xbb], &body[..n]).unwrap();
        let p = Message::parse(&msg[..m]).unwrap();
        assert_eq!((p.code, p.token), (CODE_POST, &[0xaa, 0xbb][..]));
        assert_eq!(p.oscore_option().unwrap().len(), 9);
        assert!(p.body.path_is(&[".well-known", "courier"]));
        assert!(!p.body.path_is(&[".well-known"]));
        assert!(!p.body.path_is(&[".well-known", "courier", "fw"]));
        assert_eq!(p.body.option_uint(OPT_CONTENT_FORMAT), Some(60));
        assert_eq!(p.body.option(OPT_EDHOC), Some(&[][..]));
        assert_eq!(p.body.option(OPT_ECHO), Some(&[1, 2, 3, 4][..]));
        assert_eq!(p.body.payload(), &[0xa0]);
        assert_eq!(p.body.options().count(), 6);
        assert_eq!(
            split(&msg[..m]).unwrap(),
            (CODE_POST, &[0xaa, 0xbb][..], &body[..n])
        );
    }

    #[test]
    fn long_option_and_empty() {
        let mut body = [0u8; 400];
        let value = [7u8; 300];
        let n = BodyBuilder::new(&mut body)
            .option(2000, &value)
            .finish()
            .unwrap();
        let b = Body::parse(&body[..n]).unwrap();
        assert_eq!(b.option(2000), Some(&value[..]));
        assert_eq!(Body::parse(&[]).unwrap(), Body::EMPTY);
        let m = Message::parse(&[0x00, CODE_CHANGED]).unwrap();
        assert_eq!((m.token.len(), m.body.payload().len()), (0, 0));
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(Message::parse(&[]), Err(CoapError::Truncated));
        assert_eq!(Message::parse(&[0x02]), Err(CoapError::Truncated));
        assert_eq!(
            Message::parse(&[0x02, 0x02, 0xaa]),
            Err(CoapError::Truncated)
        );
        assert_eq!(Message::parse(&[0x09, 0x02]), Err(CoapError::Header));
        assert_eq!(Message::parse(&[0x10, 0x02]), Err(CoapError::Header));
        // payload marker without payload
        assert_eq!(Message::parse(&[0x00, 0x02, 0xff]), Err(CoapError::Payload));
        // option length runs past the end
        assert_eq!(
            Message::parse(&[0x00, 0x02, 0x95, 1, 2]),
            Err(CoapError::Option)
        );
        // reserved nibble 15 in delta or length
        assert_eq!(
            Message::parse(&[0x00, 0x02, 0xf1, 0]),
            Err(CoapError::Option)
        );
        assert_eq!(
            Message::parse(&[0x00, 0x02, 0x1f, 0]),
            Err(CoapError::Option)
        );
        // extended delta truncated
        assert_eq!(Message::parse(&[0x00, 0x02, 0xd0]), Err(CoapError::Option));
        // option number above 65535
        assert_eq!(
            Message::parse(&[0x00, 0x02, 0xe0, 0xff, 0xff, 0xe0, 0xff, 0xff]),
            Err(CoapError::Option)
        );
        // builder errors
        let mut small = [0u8; 4];
        assert_eq!(
            BodyBuilder::new(&mut small).option(9, &[0; 9]).finish(),
            Err(CoapError::Space)
        );
        let mut buf = [0u8; 16];
        assert_eq!(
            BodyBuilder::new(&mut buf)
                .option(11, b"a")
                .option(9, &[])
                .finish(),
            Err(CoapError::Order)
        );
        assert_eq!(assemble(&mut buf, 1, &[0; 9], &[]), Err(CoapError::Header));
        assert_eq!(
            assemble(&mut small, 1, &[0; 2], &[0; 4]),
            Err(CoapError::Space)
        );
    }

    #[test]
    fn parse_never_panics_on_short_inputs() {
        for a in 0u8..=255 {
            for b in [0u8, 0x0d, 0x0e, 0xd0, 0xe0, 0xdd, 0xee, 0xff, 0x95] {
                let _ = Message::parse(&[0x00, 0x02, a, b]);
                let _ = Message::parse(&[0x00, 0x02, b, a, a]);
                let _ = Body::parse(&[a, b, a]);
            }
        }
    }
}
