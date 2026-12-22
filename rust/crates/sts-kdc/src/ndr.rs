// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! NDR, as much of it as a PAC needs: `kerberos/krb5_ndr.js`.
//!
//! Five rules make it, and each is silent when wrong:
//!
//! 1. It is LITTLE-endian, unlike everything else in Kerberos.
//! 2. A field is aligned to its own size, from the start of the stream.
//! 3. A `FILETIME` is two 32-bit halves, aligned to FOUR and not eight.
//! 4. A pointer is a referent id: non-zero says the data is present and
//!    comes LATER, in field order; an array's fixed parts all come before
//!    any element's referents.
//! 5. A conformant array carries its own count again, and that count
//!    governs the read.
//!
//! The reader is bounded: a maximum stream, a credible array size, and
//! every read checked against the buffer. These bytes come out of a ticket
//! somebody else's KDC may have issued.
//!
//! **A STRING IS UTF-16 CODE UNITS** ([`WideString`]), as a JavaScript
//! string is, and not a Rust `String`: a PAC may hold a lone surrogate,
//! and a name read, replaced by U+FFFD and written back would be a
//! different name under a signature that says otherwise.

use std::fmt;

use serde::{Serialize, Serializer};
use sts_kerberos::time::KrbTime;
use sts_kerberos::{Krb5Error, Krb5Result};

/// The most NDR this reader takes: `properties.ts`' `MAX_NDR_BYTES`.
pub const MAX_NDR_BYTES: usize = 1024 * 1024;

/// A PAC listing more groups than this is not a PAC, and an unbounded
/// count is an allocation an attacker chooses.
pub const MAX_ARRAY_ELEMENTS: u32 = 8192;

/// Milliseconds between 1601-01-01 and 1970-01-01.
pub const FILETIME_EPOCH_DIFFERENCE_MS: i64 = 11_644_473_600_000;

/// The [MS-RPCE] type-marshalling headers in front of a structure
/// serialized on its own.
pub const TYPE_MARSHALLING_HEADER_BYTES: usize = 16;

/// An `Err` with this sentence.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn refuse<T>(message: impl Into<String>) -> Krb5Result<T> {
    Err(Krb5Error::new(message))
}

/// A string as Windows and JavaScript hold it: UTF-16 code units, which
/// need not be well-formed UTF-16.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct WideString(pub Vec<u16>);

impl WideString {
    // A hot path: called for every string of every PAC; no span.
    pub fn units(&self) -> &[u16] {
        &self.0
    }

    // A hot path: called for every string of every PAC; no span.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Text to show or compare: a lone surrogate becomes U+FFFD.
    // A hot path: called for every string of every PAC; no span.
    pub fn to_text(&self) -> String {
        String::from_utf16_lossy(&self.0)
    }
}

impl From<&str> for WideString {
    fn from(text: &str) -> Self {
        WideString(text.encode_utf16().collect())
    }
}

impl From<String> for WideString {
    fn from(text: String) -> Self {
        WideString::from(text.as_str())
    }
}

impl fmt::Display for WideString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl fmt::Debug for WideString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_text(), f)
    }
}

impl Serialize for WideString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_text())
    }
}

/// A 64-bit field in the two halves it is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct U64 {
    pub low: u32,
    pub high: u32,
}

impl U64 {
    /// The value as Node holds it, a double: an offset past 2^53 is
    /// rounded, and a refusal naming it prints the rounded number.
    // A hot path: called for every 64-bit field of a PAC; no span.
    pub fn number(&self) -> f64 {
        f64::from(self.high) * 4_294_967_296.0 + f64::from(self.low)
    }
}

/// Node's `createReader()`.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(b: &'a [u8]) -> Krb5Result<Self> {
        if b.len() > MAX_NDR_BYTES {
            return refuse(format!(
                "krb5: refusing to read {} bytes of NDR (limit {})",
                b.len(),
                MAX_NDR_BYTES
            ));
        }
        Ok(Reader { b, at: 0 })
    }

    /// The next `n` bytes, or the refusal naming what ran out.
    fn take(&mut self, n: usize, what: &str) -> Krb5Result<&'a [u8]> {
        let rest = &self.b[self.at..];
        if n > rest.len() {
            return refuse(format!(
                "krb5: NDR ran off the end reading {} at offset {} ({} \
                 byte(s) remain of {})",
                what,
                self.at,
                rest.len(),
                self.b.len()
            ));
        }
        self.at += n;
        Ok(&rest[..n])
    }

    // A hot path: called for every field of every NDR stream; no span.
    pub fn offset(&self) -> usize {
        self.at
    }

    // A hot path: called for every field of every NDR stream; no span.
    pub fn remaining(&self) -> usize {
        self.b.len() - self.at
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn seek(&mut self, n: usize) -> Krb5Result<()> {
        if n > self.b.len() {
            return refuse(format!(
                "krb5: cannot seek to {} in a {}-byte NDR stream",
                n,
                self.b.len()
            ));
        }
        self.at = n;
        Ok(())
    }

    // A hot path: called for every field of every NDR stream; no span.
    pub fn align(&mut self, size: usize) -> Krb5Result<()> {
        let pad = (size - (self.at % size)) % size;
        self.take(pad, "alignment padding").map(|_| ())
    }

    // A hot path: called for every field of every NDR stream; no span.
    pub fn u8(&mut self) -> Krb5Result<u8> {
        Ok(self.take(1, "a byte")?[0])
    }

    // A hot path: called for every field of every NDR stream; no span.
    pub fn u16(&mut self) -> Krb5Result<u16> {
        self.align(2)?;
        let b = self.take(2, "a 16-bit value")?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    // A hot path: called for every field of every NDR stream; no span.
    pub fn u32(&mut self) -> Krb5Result<u32> {
        self.align(4)?;
        let b = self.take(4, "a 32-bit value")?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A genuine 8-aligned ULONG64: the PACTYPE's own header has one,
    /// KERB_VALIDATION_INFO does not (rule 3).
    // A hot path: called for every field of every NDR stream; no span.
    pub fn u64(&mut self) -> Krb5Result<U64> {
        self.align(8)?;
        let b = self.take(8, "a 64-bit value")?;
        Ok(U64 {
            low: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            high: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        })
    }

    // A hot path: called for every field of every NDR stream; no span.
    pub fn bytes(&mut self, n: usize) -> Krb5Result<&'a [u8]> {
        self.take(n, &format!("{} bytes", n))
    }

    /// Whether a referent follows (rule 4).
    // A hot path: called for every field of every NDR stream; no span.
    pub fn pointer(&mut self) -> Krb5Result<bool> {
        Ok(self.u32()? != 0)
    }

    /// An array's own count (rule 5), refused when it is not credible.
    // A hot path: called for every array of every NDR stream; no span.
    pub fn array_count(&mut self, what: &str) -> Krb5Result<u32> {
        let n = self.u32()?;
        if n > MAX_ARRAY_ELEMENTS {
            return refuse(format!(
                "krb5: an NDR array of {} {} is not credible (limit {}). \
                 Check the byte order — NDR is LITTLE-endian, unlike the \
                 rest of Kerberos.",
                n, what, MAX_ARRAY_ELEMENTS
            ));
        }
        Ok(n)
    }
}

/// A FILETIME that was read: its halves, and what they mean. Two values
/// are sentinels, and rendering one as a date in the year 30828 would be
/// technically right and useless.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileTime {
    pub low: u32,
    pub high: u32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub never: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unset: bool,
    pub text: String,
    /// The instant, in milliseconds since the Unix epoch.
    #[serde(serialize_with = "ser_date")]
    pub date: Option<i64>,
}

fn ser_date<S: Serializer>(ms: &Option<i64>, s: S) -> Result<S::Ok, S::Error> {
    match ms {
        Some(ms) => s.serialize_str(&iso_ms(*ms)),
        None => s.serialize_none(),
    }
}

/// `Date.prototype.toISOString()` of an instant in milliseconds.
#[tracing::instrument(level = "debug", skip_all)]
pub fn iso_ms(ms: i64) -> String {
    let whole = KrbTime(ms.div_euclid(1000)).iso();
    format!(
        "{}.{:03}Z",
        whole.strip_suffix(".000Z").unwrap_or(&whole),
        ms.rem_euclid(1000)
    )
}

/// Node's `readFileTime()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_file_time(r: &mut Reader<'_>) -> Krb5Result<FileTime> {
    let low = r.u32()?;
    let high = r.u32()?;
    let mut out = FileTime {
        low,
        high,
        never: false,
        unset: false,
        text: String::new(),
        date: None,
    };
    if high == 0x7fff_ffff && low == 0xffff_ffff {
        out.never = true;
        out.text = "(never — 0x7FFFFFFFFFFFFFFF)".to_string();
        return Ok(out);
    }
    if high == 0 && low == 0 {
        out.unset = true;
        out.text = "(not set — zero)".to_string();
        return Ok(out);
    }
    // In doubles, as Node computes it, and truncated as `new Date()` does.
    // The largest FILETIME is still a legal JavaScript date.
    let ms = U64 { low, high }.number() / 10_000.0
        - FILETIME_EPOCH_DIFFERENCE_MS as f64;
    let ms = ms.trunc() as i64;
    out.text = iso_ms(ms);
    out.date = Some(ms);
    Ok(out)
}

/// A FILETIME to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileTimeSpec {
    /// Zero: the field has no value.
    #[default]
    Unset,
    /// 0x7FFFFFFFFFFFFFFF.
    Never,
    /// An instant, in milliseconds since the Unix epoch.
    At(i64),
}

impl FileTimeSpec {
    /// The two halves: Node's `fileTimeFromDate()`, in doubles as there
    /// (exact until the year 2057, rounded to the double's step after).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn halves(&self) -> (u32, u32) {
        match self {
            FileTimeSpec::Unset => (0, 0),
            FileTimeSpec::Never => (0xffff_ffff, 0x7fff_ffff),
            FileTimeSpec::At(ms) => {
                let t = *ms as f64 + FILETIME_EPOCH_DIFFERENCE_MS as f64;
                let ticks = t * 10_000.0;
                let two32 = 4_294_967_296.0;
                // `as i64 as u32` is JavaScript's modulo-2^32 conversion,
                // for an instant before 1601.
                (
                    (ticks % two32) as i64 as u32,
                    (ticks / two32).floor() as i64 as u32,
                )
            }
        }
    }
}

/// The fixed half of an RPC_UNICODE_STRING: lengths in BYTES, and whether
/// the characters follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnicodeStringHeader {
    pub length: u16,
    pub maximum_length: u16,
    pub present: bool,
}

/// Node's `readUnicodeStringHeader()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_unicode_string_header(
    r: &mut Reader<'_>,
) -> Krb5Result<UnicodeStringHeader> {
    Ok(UnicodeStringHeader {
        length: r.u16()?,
        maximum_length: r.u16()?,
        present: r.pointer()?,
    })
}

/// The deferred half: Node's `readUnicodeStringValue()`. A conformant
/// VARYING array, so a maximum count, an offset and an actual count.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_unicode_string_value(
    r: &mut Reader<'_>,
    present: bool,
) -> Krb5Result<Option<WideString>> {
    if !present {
        return Ok(None);
    }
    let max = r.array_count("UTF-16 code unit(s)")?;
    let offset = r.u32()?;
    let actual = r.array_count("UTF-16 code unit(s)")?;
    if offset != 0 {
        // Legal NDR that Windows does not emit: honouring it silently would
        // conceal a structure that is really being misread.
        return refuse(format!(
            "krb5: an RPC_UNICODE_STRING with a non-zero array offset ({}) \
             — Windows does not emit that, so this PAC is malformed or is \
             being read at the wrong offset",
            offset
        ));
    }
    if actual > max {
        return refuse(format!(
            "krb5: an RPC_UNICODE_STRING claims {} characters in an array \
             of at most {}",
            actual, max
        ));
    }
    let mut units = Vec::with_capacity(actual as usize);
    for _ in 0..actual {
        units.push(r.u16()?);
    }
    // Some producers count a terminator. Only TRAILING NULs go: one in the
    // middle is corruption worth seeing.
    while units.last() == Some(&0) {
        units.pop();
    }
    Ok(Some(WideString(units)))
}

/// A SID, and the display form a service authorizes against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sid {
    pub revision: u64,
    pub authority: u64,
    pub sub_authorities: Vec<u64>,
    pub text: String,
}

/// Node's `readSid()`: an RPC_SID with no conformance ahead of it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_sid(r: &mut Reader<'_>) -> Krb5Result<Sid> {
    let revision = r.u8()?;
    let count = r.u8()?;
    if count > 15 {
        return refuse(format!(
            "krb5: a SID with {} sub-authorities (the maximum is 15) — this \
             is not a SID, or it is being read at the wrong offset",
            count
        ));
    }
    // The identifier authority is the ONE big-endian field here.
    let authority = r
        .bytes(6)?
        .iter()
        .fold(0u64, |a, b| a * 256 + u64::from(*b));
    let mut sub_authorities = Vec::with_capacity(usize::from(count));
    let mut text = format!("S-{}-{}", revision, authority);
    for _ in 0..count {
        let sub = r.u32()?;
        text.push_str(&format!("-{}", sub));
        sub_authorities.push(u64::from(sub));
    }
    Ok(Sid {
        revision: u64::from(revision),
        authority,
        sub_authorities,
        text,
    })
}

/// Node's `readConformantSid()`: a pointed-to SID, whose count appears
/// ahead of the structure as well as inside it, and must agree.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_conformant_sid(r: &mut Reader<'_>) -> Krb5Result<Sid> {
    let declared = r.array_count("SID sub-authorit(ies)")?;
    let sid = read_sid(r)?;
    if declared as usize != sid.sub_authorities.len() {
        return refuse(format!(
            "krb5: a SID's conformant count ({}) does not match its own \
             sub-authority count ({})",
            declared,
            sid.sub_authorities.len()
        ));
    }
    Ok(sid)
}

/// `String.prototype.trim()`, whose white space is not Rust's: it has the
/// byte order mark and not U+0085.
// A hot path: run for every SID and claim value read; no span.
pub(crate) fn js_trim(text: &str) -> &str {
    text.trim_matches(|c: char| {
        (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
    })
}

/// Node's `Number(digits)`: a double, so past 2^53 it is rounded.
fn js_digits(digits: &str) -> u64 {
    digits.parse::<f64>().map(|n| n as u64).unwrap_or(0)
}

impl Sid {
    /// Node's `parseSidText()`: `S-R-A-S…`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse(given: &str) -> Krb5Result<Sid> {
        let text = js_trim(given);
        let parts: Vec<&str> = text.split('-').collect();
        let digits =
            |p: &&str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        if parts.len() < 3 || parts[0] != "S" || !parts[1..].iter().all(digits)
        {
            return refuse(format!(
                "krb5: '{}' is not a SID in S-R-A-S… form",
                given
            ));
        }
        if parts.len() > 3 + 15 {
            return refuse("krb5: a SID may have at most 15 sub-authorities");
        }
        Ok(Sid {
            revision: js_digits(parts[1]),
            authority: js_digits(parts[2]),
            sub_authorities: parts[3..].iter().map(|p| js_digits(p)).collect(),
            text: text.to_string(),
        })
    }

    /// Node's `sidWithRid()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn with_rid(&self, rid: u32) -> String {
        format!("{}-{}", self.text, rid)
    }
}

/// Node's `createWriter()`.
#[derive(Debug, Clone)]
pub struct Writer {
    out: Vec<u8>,
    next_referent: u32,
}

impl Default for Writer {
    fn default() -> Self {
        Writer::new()
    }
}

impl Writer {
    /// An empty stream. Referent ids are arbitrary; Windows hands them out
    /// from 0x00020000 in steps of four, and so does this.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new() -> Self {
        Writer {
            out: Vec::new(),
            next_referent: 0x0002_0000,
        }
    }

    // A hot path: called for every field written; no span.
    pub fn offset(&self) -> usize {
        self.out.len()
    }

    // A hot path: called for every field written; no span.
    pub fn align(&mut self, size: usize) {
        let pad = (size - (self.out.len() % size)) % size;
        self.zeros(pad);
    }

    // A hot path: called for every field written; no span.
    pub fn u8(&mut self, v: u8) {
        self.out.push(v);
    }

    // A hot path: called for every field written; no span.
    pub fn u16(&mut self, v: u16) {
        self.align(2);
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    // A hot path: called for every field written; no span.
    pub fn u32(&mut self, v: u32) {
        self.align(4);
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    // A hot path: called for every field written; no span.
    pub fn u64(&mut self, v: u64) {
        self.align(8);
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    // A hot path: called for every field written; no span.
    pub fn bytes(&mut self, b: &[u8]) {
        self.out.extend_from_slice(b);
    }

    // A hot path: called for every field written; no span.
    pub fn zeros(&mut self, n: usize) {
        self.out.resize(self.out.len() + n, 0);
    }

    /// A fresh referent id, or NULL.
    // A hot path: called for every field written; no span.
    pub fn pointer(&mut self, present: bool) {
        if !present {
            self.u32(0);
            return;
        }
        let id = self.next_referent;
        self.next_referent += 4;
        self.u32(id);
    }

    /// Two 32-bit halves, never an 8-aligned value (rule 3).
    // A hot path: called for every field written; no span.
    pub fn file_time(&mut self, at: FileTimeSpec) {
        let (low, high) = at.halves();
        self.u32(low);
        self.u32(high);
    }

    /// Overwrite four bytes already written, for a length known only once
    /// the rest is encoded.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn patch_u32(&mut self, offset: usize, v: u32) {
        self.out[offset..offset + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn build(self) -> Vec<u8> {
        self.out
    }

    /// The fixed half of an RPC_UNICODE_STRING. Windows sets MaximumLength
    /// to Length. A string past 32,767 units wraps the 16-bit length, as
    /// in Node.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unicode_string_header(&mut self, value: Option<&WideString>) {
        let bytes = value.map(|v| v.0.len() * 2).unwrap_or(0) as u16;
        self.u16(bytes);
        self.u16(bytes);
        self.pointer(value.is_some());
    }

    /// The deferred half.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unicode_string_value(&mut self, value: Option<&WideString>) {
        let Some(value) = value else {
            return;
        };
        let n = value.0.len() as u32;
        self.u32(n);
        self.u32(0);
        self.u32(n);
        for unit in &value.0 {
            self.u16(*unit);
        }
    }

    /// Node's `writeSid()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sid(&mut self, sid: &Sid) {
        self.u8(sid.revision as u8);
        self.u8(sid.sub_authorities.len() as u8);
        self.bytes(&sid.authority.to_be_bytes()[2..]);
        for sub in &sid.sub_authorities {
            self.u32(*sub as u32);
        }
    }

    /// Node's `writeConformantSid()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn conformant_sid(&mut self, sid: &Sid) {
        self.u32(sid.sub_authorities.len() as u32);
        self.sid(sid);
    }

    /// Node's `writeTypeMarshallingHeaders()`: the sixteen bytes that say
    /// what follows is NDR. The object's length is patched in by
    /// [`Writer::finish_marshalled`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn type_marshalling_headers(&mut self) {
        self.u8(1);
        self.u8(0x10);
        self.u16(8);
        self.bytes(&[0xcc; 4]);
        self.u32(0);
        self.u32(0);
    }

    /// The end every type-serialized structure has: padded to a multiple
    /// of eight, and ObjectBufferLength counting what follows the headers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn finish_marshalled(mut self) -> Vec<u8> {
        self.align(8);
        let length = self.offset() - TYPE_MARSHALLING_HEADER_BYTES;
        self.patch_u32(8, length as u32);
        self.build()
    }
}

/// The type-marshalling headers as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MarshallingHeaders {
    pub version: u8,
    pub endianness: u8,
    pub object_buffer_length: u32,
    pub filler: String,
}

/// Node's `readTypeMarshallingHeaders()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_type_marshalling_headers(
    r: &mut Reader<'_>,
) -> Krb5Result<MarshallingHeaders> {
    let version = r.u8()?;
    let endianness = r.u8()?;
    let common = r.u16()?;
    let filler = r.bytes(4)?;
    let object_buffer_length = r.u32()?;
    r.u32()?;
    if version != 1 {
        return refuse(format!(
            "krb5: NDR type-marshalling version {}, expected 1",
            version
        ));
    }
    if endianness != 0x10 {
        return refuse(format!(
            "krb5: this NDR stream declares byte order 0x{:x}; only 0x10 \
             (little-endian, ASCII) is handled. 0x00 would be big-endian \
             NDR, which Windows does not emit.",
            endianness
        ));
    }
    if common != 8 {
        return refuse(format!(
            "krb5: NDR common header length {}, expected 8",
            common
        ));
    }
    Ok(MarshallingHeaders {
        version,
        endianness,
        object_buffer_length,
        filler: sts_kerberos::primitives::to_hex(filler),
    })
}
