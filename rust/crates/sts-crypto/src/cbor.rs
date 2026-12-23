// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_status_codec.ts`'s CBOR (RFC 8949): what a CWT status list, a
//! COSE_Sign1, an mdoc and a selective-disclosure Data Integrity proof are
//! read and written with.
//!
//! The reader refuses what the encodings it serves never carry: an
//! indefinite length, a reserved or unknown simple value, an argument past
//! JavaScript's safe integers, a repeated map key, more nesting than
//! [`CBOR_MAX_DEPTH`], a count the bytes left cannot hold, and anything
//! after the item. The writer writes the shortest heads.
//!
//! A NUMBER IS JAVASCRIPT'S. A float with no fraction reads as the integer
//! it equals, and is written as one.
//!
//! THIS IS A HOT PATH, called for every item of every mdoc, so it carries
//! no span.

use crate::sigstore::{js_number, js_string};
use crate::{CryptoError, CryptoResult};

/// How deep a CBOR item may nest (`vc_status_codec.ts`).
pub const CBOR_MAX_DEPTH: usize = 64;

/// `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// A CBOR data item.
#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Int(i64),
    /// A number that is not a safe integer.
    Float(f64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    /// In the order written.
    Map(Vec<(Cbor, Cbor)>),
    Tag(Tagged),
    Bool(bool),
    Null,
    Undefined,
}

/// A tagged item. One that was read keeps the bytes it was read from, and
/// is written back as those: a digest and a signature cover the bytes, not
/// the value.
#[derive(Debug, Clone, PartialEq)]
pub struct Tagged {
    pub tag: u64,
    pub value: Box<Cbor>,
    raw: Option<Vec<u8>>,
}

impl Tagged {
    /// A tag to be written.
    pub fn new(tag: u64, value: Cbor) -> Tagged {
        Tagged {
            tag,
            value: Box::new(value),
            raw: None,
        }
    }

    /// The bytes it was read from, its head included.
    pub fn raw(&self) -> Option<&[u8]> {
        self.raw.as_deref()
    }
}

impl From<&str> for Cbor {
    fn from(text: &str) -> Cbor {
        Cbor::Text(text.to_string())
    }
}

impl From<String> for Cbor {
    fn from(text: String) -> Cbor {
        Cbor::Text(text)
    }
}

impl From<i64> for Cbor {
    fn from(n: i64) -> Cbor {
        Cbor::Int(n)
    }
}

impl From<Vec<u8>> for Cbor {
    fn from(bytes: Vec<u8>) -> Cbor {
        Cbor::Bytes(bytes)
    }
}

impl Cbor {
    /// A tagged item to be written.
    pub fn tagged(tag: u64, value: Cbor) -> Cbor {
        Cbor::Tag(Tagged::new(tag, value))
    }

    /// A map's value under an integer label.
    pub fn at(&self, label: i64) -> Option<&Cbor> {
        self.entry(|key| *key == Cbor::Int(label))
    }

    /// A map's value under a text key.
    pub fn get(&self, name: &str) -> Option<&Cbor> {
        self.entry(|key| matches!(key, Cbor::Text(t) if t == name))
    }

    fn entry(&self, wanted: impl Fn(&Cbor) -> bool) -> Option<&Cbor> {
        let entries = self.as_map()?;
        entries.iter().find(|(k, _)| wanted(k)).map(|(_, v)| v)
    }

    pub fn as_map(&self) -> Option<&[(Cbor, Cbor)]> {
        match self {
            Cbor::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Cbor]> {
        match self {
            Cbor::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Cbor::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Cbor::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// `typeof value === 'number'`, and the number.
    pub fn as_number(&self) -> Option<f64> {
        match self {
            Cbor::Int(n) => Some(*n as f64),
            Cbor::Float(f) => Some(*f),
            _ => None,
        }
    }

    pub fn as_tag(&self) -> Option<&Tagged> {
        match self {
            Cbor::Tag(tagged) => Some(tagged),
            _ => None,
        }
    }
}

/// A float as JavaScript holds it: an integer where it is a safe one.
fn number(f: f64) -> Cbor {
    if f.fract() == 0.0 && f.abs() <= MAX_SAFE_INTEGER as f64 {
        Cbor::Int(f as i64)
    } else {
        Cbor::Float(f)
    }
}

fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let top = major << 5;
    if value < 24 {
        out.push(top | value as u8);
    } else if let Ok(n) = u8::try_from(value) {
        out.extend([top | 24, n]);
    } else if let Ok(n) = u16::try_from(value) {
        out.push(top | 25);
        out.extend(n.to_be_bytes());
    } else if let Ok(n) = u32::try_from(value) {
        out.push(top | 26);
        out.extend(n.to_be_bytes());
    } else {
        out.push(top | 27);
        out.extend(value.to_be_bytes());
    }
}

fn write(out: &mut Vec<u8>, item: &Cbor, depth: usize) -> CryptoResult<()> {
    if depth > CBOR_MAX_DEPTH {
        return Err(too_deep());
    }
    match item {
        Cbor::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Cbor::Null => out.push(0xf6),
        Cbor::Undefined => out.push(0xf7),
        Cbor::Int(n) => {
            if n.unsigned_abs() > MAX_SAFE_INTEGER {
                return Err(unsafe_integer(*n as f64));
            }
            if *n >= 0 {
                head(out, 0, n.unsigned_abs());
            } else {
                head(out, 1, n.unsigned_abs() - 1);
            }
        }
        Cbor::Float(f) => {
            if f.is_finite() && f.fract() == 0.0 {
                return match number(*f) {
                    whole @ Cbor::Int(_) => write(out, &whole, depth),
                    _ => Err(unsafe_integer(*f)),
                };
            }
            out.push(0xfb);
            out.extend(f.to_be_bytes());
        }
        Cbor::Bytes(bytes) => {
            head(out, 2, bytes.len() as u64);
            out.extend(bytes);
        }
        Cbor::Text(text) => {
            head(out, 3, text.len() as u64);
            out.extend(text.as_bytes());
        }
        Cbor::Array(items) => {
            head(out, 4, items.len() as u64);
            for one in items {
                write(out, one, depth + 1)?;
            }
        }
        Cbor::Map(entries) => {
            head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                write(out, k, depth + 1)?;
                write(out, v, depth + 1)?;
            }
        }
        Cbor::Tag(tagged) => match &tagged.raw {
            Some(raw) => out.extend(raw),
            None => {
                head(out, 6, tagged.tag);
                write(out, &tagged.value, depth + 1)?;
            }
        },
    }
    Ok(())
}

fn too_deep() -> CryptoError {
    CryptoError::new(format!("CBOR: nested deeper than {}.", CBOR_MAX_DEPTH))
}

fn unsafe_integer(n: f64) -> CryptoError {
    CryptoError::new(format!(
        "CBOR: {} is not a safe integer; pass a bigint.",
        js_number(n)
    ))
}

/// `cborEncode()`.
pub fn encode(value: &Cbor) -> CryptoResult<Vec<u8>> {
    let mut out = Vec::new();
    write(&mut out, value, 0)?;
    Ok(out)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn need(&self, n: u64) -> CryptoResult<()> {
        if n > (self.buf.len() - self.pos) as u64 {
            return Err(CryptoError::new(format!(
                "CBOR: truncated at byte {}.",
                self.pos
            )));
        }
        Ok(())
    }

    fn take(&mut self, n: u64) -> CryptoResult<&'a [u8]> {
        self.need(n)?;
        let from = self.pos;
        self.pos += n as usize;
        Ok(&self.buf[from..self.pos])
    }

    fn big_endian(&mut self, n: u64) -> CryptoResult<u64> {
        let bytes = self.take(n)?;
        Ok(bytes.iter().fold(0, |sum, b| (sum << 8) | u64::from(*b)))
    }

    fn item(&mut self, depth: usize) -> CryptoResult<Cbor> {
        if depth > CBOR_MAX_DEPTH {
            return Err(too_deep());
        }
        let start = self.pos;
        let first = self.big_endian(1)? as u8;
        let (major, info) = (first >> 5, first & 31);
        let arg = match info {
            0..=23 => u64::from(info),
            24 => self.big_endian(1)?,
            25 => self.big_endian(2)?,
            26 => self.big_endian(4)?,
            27 => self.big_endian(8)?,
            _ => {
                return Err(CryptoError::new(format!(
                    "CBOR: indefinite lengths and reserved values are not \
                     accepted (info {}).",
                    info
                )))
            }
        };
        if major == 7 {
            return simple(info, arg);
        }
        if arg > MAX_SAFE_INTEGER {
            return Err(CryptoError::new(format!(
                "CBOR: an argument larger than {} is not accepted.",
                MAX_SAFE_INTEGER
            )));
        }
        Ok(match major {
            0 => Cbor::Int(arg as i64),
            1 => Cbor::Int(-1 - arg as i64),
            2 => Cbor::Bytes(self.take(arg)?.to_vec()),
            3 => Cbor::Text(
                String::from_utf8_lossy(self.take(arg)?).into_owned(),
            ),
            4 => {
                self.need(arg)?;
                let mut items = Vec::new();
                for _ in 0..arg {
                    items.push(self.item(depth + 1)?);
                }
                Cbor::Array(items)
            }
            5 => {
                self.need(arg * 2)?;
                let mut entries: Vec<(Cbor, Cbor)> = Vec::new();
                let mut seen = std::collections::HashSet::new();
                for _ in 0..arg {
                    let key = self.item(depth + 1)?;
                    if let Some(scalar) = scalar_key(&key) {
                        if !seen.insert(scalar) {
                            return Err(CryptoError::new(format!(
                                "CBOR: a map repeats the key {}.",
                                spelled(&key).unwrap_or_default()
                            )));
                        }
                    }
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                Cbor::Map(entries)
            }
            _ => {
                let value = self.item(depth + 1)?;
                Cbor::Tag(Tagged {
                    tag: arg,
                    value: Box::new(value),
                    raw: Some(self.buf[start..self.pos].to_vec()),
                })
            }
        })
    }
}

/// A key a JavaScript `Map` tells apart by value, spelled so that no two
/// kinds are spelled alike; `None` for one it tells apart by identity, a
/// byte string or a structure, which never repeats.
fn scalar_key(key: &Cbor) -> Option<String> {
    Some(match key {
        Cbor::Float(f) if !f.is_finite() => f.to_string(),
        Cbor::Undefined => "undefined".to_string(),
        other => spelled(other)?,
    })
}

/// `JSON.stringify` of such a key.
fn spelled(key: &Cbor) -> Option<String> {
    Some(match key {
        Cbor::Int(n) => n.to_string(),
        Cbor::Float(f) if f.is_finite() => js_number(*f),
        Cbor::Text(t) => js_string(t),
        Cbor::Bool(b) => b.to_string(),
        Cbor::Null | Cbor::Float(_) => "null".to_string(),
        Cbor::Undefined => "undefined".to_string(),
        _ => return None,
    })
}

fn simple(info: u8, arg: u64) -> CryptoResult<Cbor> {
    Ok(match info {
        20 => Cbor::Bool(false),
        21 => Cbor::Bool(true),
        22 => Cbor::Null,
        23 => Cbor::Undefined,
        25 => number(half(arg as u16)),
        26 => number(f64::from(f32::from_bits(arg as u32))),
        27 => number(f64::from_bits(arg)),
        _ => {
            return Err(CryptoError::new(format!(
                "CBOR: simple value {} is not accepted.",
                arg
            )))
        }
    })
}

/// A half-precision float. A subnormal is scaled by 2^-14, as Node scales
/// it.
fn half(bits: u16) -> f64 {
    let exp = i32::from((bits >> 10) & 0x1f);
    let mant = f64::from(bits & 0x3ff);
    let size = match exp {
        0 => mant * 2f64.powi(-14),
        31 if mant != 0.0 => f64::NAN,
        31 => f64::INFINITY,
        _ => (mant + 1024.0) * 2f64.powi(exp - 25),
    };
    if bits & 0x8000 != 0 {
        -size
    } else {
        size
    }
}

/// `cborDecode()`: exactly one item.
pub fn decode(input: &[u8]) -> CryptoResult<Cbor> {
    let mut reader = Reader { buf: input, pos: 0 };
    let out = reader.item(0)?;
    if reader.pos != input.len() {
        return Err(CryptoError::new(format!(
            "CBOR: {} byte(s) follow the item.",
            input.len() - reader.pos
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tagged_item_is_written_back_as_it_was_read() {
        // Tag 24 with a two-byte head where one would do.
        let bytes = [0xd8, 0x18, 0x58, 0x01, 0x05];
        let read = decode(&bytes).unwrap();
        assert_eq!(encode(&read).unwrap(), bytes);
        assert_eq!(read.as_tag().unwrap().raw(), Some(&bytes[..]));
    }

    #[test]
    fn hostile_counts_and_nesting_are_refused() {
        assert!(decode(&[0x9a, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(decode(&[0xbb, 0, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
            .is_err());
        assert!(decode(&[0x81; 200]).unwrap_err().0.contains("nested"));
        assert!(decode(&[0xd8; 0]).is_err());
    }
}
