// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Claims in a PAC (PAC_CLIENT_CLAIMS_INFO, PAC_DEVICE_CLAIMS_INFO): the
//! CLAIMS half of `kerberos/krb5_pac.js`. [MS-ADTS] section 2.2.18's
//! CLAIMS_SET_METADATA wrapping a CLAIMS_SET.
//!
//! **Two NDR streams, one inside the other**: the metadata's `ClaimsSet` is
//! an opaque byte array, and those bytes are a second type-serialized
//! stream with headers of its own, possibly compressed. Four things in it
//! are silent when wrong: every enum is SIXTEEN bits; the union's
//! discriminant is marshalled again after `Type`; an id is a `[string]`
//! whose counts INCLUDE the NUL; and the 64-bit values are 8-aligned after
//! their 4-byte count.
//!
//! Compression ([MS-XCA] section 2.2, XPRESS Huffman) is READ and never
//! written: an uncompressed set is always valid.

use serde::{Serialize, Serializer};
use sts_kerberos::primitives::to_hex;
use sts_kerberos::Krb5Result;

use crate::ndr::{
    self, js_trim, refuse, MarshallingHeaders, Reader, WideString, Writer,
};

/// CLAIM_TYPE.
pub mod claim_type {
    pub const INT64: u16 = 1;
    pub const UINT64: u16 = 2;
    pub const STRING: u16 = 3;
    pub const BOOLEAN: u16 = 6;
}

/// CLAIMS_SOURCE_TYPE.
pub mod source_type {
    pub const AD: u16 = 1;
    pub const CERTIFICATE: u16 = 2;
}

/// CLAIMS_COMPRESSION_FORMAT.
pub mod compression {
    pub const NONE: u16 = 0;
    pub const LZNT1: u16 = 2;
    pub const XPRESS: u16 = 3;
    pub const XPRESS_HUFF: u16 = 4;
}

/// The IDL's own range on every size, and what a DECOMPRESSED size is held
/// to before anything is allocated: whoever compressed the set chose it.
pub const CLAIMS_MAX_SIZE: u32 = 10 * 1024 * 1024;

fn defined_type(t: u16) -> Option<&'static str> {
    Some(match t {
        claim_type::INT64 => "INT64",
        claim_type::UINT64 => "UINT64",
        claim_type::STRING => "STRING",
        claim_type::BOOLEAN => "BOOLEAN",
        _ => return None,
    })
}

/// Node's `claimTypeName()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn claim_type_name(t: u16) -> String {
    match defined_type(t) {
        Some(name) => name.to_string(),
        None => format!("claim type {}", t),
    }
}

fn source_type_name(t: u16) -> String {
    match t {
        source_type::AD => "AD".to_string(),
        source_type::CERTIFICATE => "CERTIFICATE".to_string(),
        t => format!("source type {}", t),
    }
}

fn compression_name(t: u16) -> String {
    match t {
        compression::NONE => "COMPRESSION_FORMAT_NONE".to_string(),
        compression::LZNT1 => "COMPRESSION_FORMAT_LZNT1".to_string(),
        compression::XPRESS => "COMPRESSION_FORMAT_XPRESS".to_string(),
        compression::XPRESS_HUFF => {
            "COMPRESSION_FORMAT_XPRESS_HUFF".to_string()
        }
        t => format!("compression format {}", t),
    }
}

/// A claim's value as a caller has it: Node takes a string, a number or a
/// boolean for any type and converts, or refuses by name.
#[derive(Debug, Clone, PartialEq)]
pub enum ClaimInput {
    Null,
    Text(String),
    Number(f64),
    Bool(bool),
}

impl ClaimInput {
    /// JavaScript's `String(value)`.
    fn js_string(&self) -> String {
        match self {
            ClaimInput::Null => "null".to_string(),
            ClaimInput::Text(s) => s.clone(),
            ClaimInput::Number(n) if n.is_nan() => "NaN".to_string(),
            ClaimInput::Number(n) if n.is_infinite() => {
                if *n > 0.0 { "Infinity" } else { "-Infinity" }.to_string()
            }
            // `-0` prints as `0` in JavaScript.
            ClaimInput::Number(0.0) => "0".to_string(),
            ClaimInput::Number(n) => format!("{}", n),
            ClaimInput::Bool(b) => b.to_string(),
        }
    }
}

/// One claim to write.
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimSpec {
    pub id: String,
    pub r#type: u16,
    pub values: Vec<ClaimInput>,
}

/// One claims array to write, one per source.
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimsArraySpec {
    pub source_type: u16,
    pub claims: Vec<ClaimSpec>,
}

/// A claims set to write.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ClaimsSpec {
    pub arrays: Vec<ClaimsArraySpec>,
}

/// A value as it goes on the wire.
enum Prepared {
    Text(WideString),
    Bits(u64),
}

/// Node's `claimBigInt()`: held to the type's range, the refusal naming
/// the claim, because a KDC has to say which configured claim it could not
/// put in a ticket.
fn claim_integer(value: &ClaimInput, r#type: u16, id: &str) -> Krb5Result<u64> {
    let bad = |why: &str| {
        refuse(format!(
            "krb5: the claim {} has the value '{}', which is not a {}: {}",
            id,
            value.js_string(),
            claim_type_name(r#type),
            why
        ))
    };
    let text = match value {
        ClaimInput::Number(n) if n.fract() != 0.0 || !n.is_finite() => {
            return bad("not an integer");
        }
        ClaimInput::Number(n) => format!("{:.0}", n),
        other => js_trim(&other.js_string()).to_string(),
    };
    let (minus, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.as_str()),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return bad("not a decimal integer");
    }
    // What `BigInt(text)` prints: no leading zeros and no negative zero.
    let digits = match digits.trim_start_matches('0') {
        "" => "0",
        d => d,
    };
    let shown = format!(
        "{}{}",
        if minus && digits != "0" { "-" } else { "" },
        digits
    );
    let bits = if r#type == claim_type::INT64 {
        // Two's complement, which is what Node writes a negative as.
        shown.parse::<i64>().ok().map(|v| v as u64)
    } else {
        shown.parse::<u64>().ok()
    };
    match bits {
        Some(bits) => Ok(bits),
        // The digits are checked, so all that is left is the range.
        None => refuse(format!(
            "krb5: the claim {} has the value {}, which is outside the \
             range of a {}",
            id,
            shown,
            claim_type_name(r#type)
        )),
    }
}

/// Node's `claimValuesFor()`.
fn claim_values(claim: &ClaimSpec) -> Krb5Result<Vec<Prepared>> {
    if claim.values.is_empty() {
        return refuse(format!(
            "krb5: the claim {} has no values; [MS-ADTS] 2.2.18.4 requires \
             at least one",
            claim.id
        ));
    }
    claim
        .values
        .iter()
        .map(|value| match claim.r#type {
            claim_type::STRING => {
                if *value == ClaimInput::Null {
                    return refuse(format!(
                        "krb5: the claim {} has an empty string value",
                        claim.id
                    ));
                }
                let s = value.js_string();
                if s.contains('\0') {
                    return refuse(format!(
                        "krb5: the claim {} has a value containing NUL, \
                         which a [string] LPWSTR cannot carry",
                        claim.id
                    ));
                }
                Ok(Prepared::Text(WideString::from(s)))
            }
            claim_type::BOOLEAN => match value {
                ClaimInput::Bool(b) => Ok(Prepared::Bits(u64::from(*b))),
                ClaimInput::Number(1.0) => Ok(Prepared::Bits(1)),
                ClaimInput::Number(0.0) => Ok(Prepared::Bits(0)),
                ClaimInput::Text(s) if s == "true" || s == "1" => {
                    Ok(Prepared::Bits(1))
                }
                ClaimInput::Text(s) if s == "false" || s == "0" => {
                    Ok(Prepared::Bits(0))
                }
                _ => refuse(format!(
                    "krb5: the claim {} has the value '{}', which is not a \
                     BOOLEAN",
                    claim.id,
                    value.js_string()
                )),
            },
            t => claim_integer(value, t, &claim.id).map(Prepared::Bits),
        })
        .collect()
}

/// A `[string]` LPWSTR's deferred half: all three counts include the NUL.
fn write_terminated(w: &mut Writer, s: &WideString) {
    let n = s.units().len() as u32 + 1;
    w.u32(n);
    w.u32(0);
    w.u32(n);
    for unit in s.units() {
        w.u16(*unit);
    }
    w.u16(0);
}

/// Node's `encodeClaimsSet()`. Everything is validated before a byte is
/// written. A set with no arrays is written with a count of zero, which
/// [MS-ADTS] forbids, so the KDC writes no buffer in that case.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encode_claims_set(spec: &ClaimsSpec) -> Krb5Result<Vec<u8>> {
    let mut prepared = Vec::with_capacity(spec.arrays.len());
    for array in &spec.arrays {
        let mut claims = Vec::with_capacity(array.claims.len());
        for claim in &array.claims {
            if claim.id.is_empty() {
                return refuse("krb5: a claim with no id");
            }
            if defined_type(claim.r#type).is_none() {
                return refuse(format!(
                    "krb5: the claim {} has the type {}, which is not one \
                     of INT64 (1), UINT64 (2), STRING (3) or BOOLEAN (6)",
                    claim.id, claim.r#type
                ));
            }
            claims.push((
                WideString::from(claim.id.as_str()),
                claim.r#type,
                claim_values(claim)?,
            ));
        }
        prepared.push((array.source_type, claims));
    }
    let mut w = Writer::new();
    w.type_marshalling_headers();
    w.pointer(true);
    w.u32(prepared.len() as u32);
    w.pointer(!prepared.is_empty());
    w.u16(0); // usReservedType
    w.u32(0); // ulReservedFieldSize
    w.pointer(false); // ReservedField
    if !prepared.is_empty() {
        w.u32(prepared.len() as u32);
        for (source, claims) in &prepared {
            w.u16(*source);
            w.u32(claims.len() as u32);
            w.pointer(!claims.is_empty());
        }
    }
    for (_, claims) in prepared.iter().filter(|(_, c)| !c.is_empty()) {
        w.u32(claims.len() as u32);
        // Every entry's fixed part first, then each entry's referents.
        for (_, r#type, values) in claims {
            w.pointer(true);
            w.u16(*r#type);
            w.u16(*r#type); // the union's discriminant
            w.u32(values.len() as u32);
            w.pointer(true);
        }
        for (id, _, values) in claims {
            write_terminated(&mut w, id);
            w.u32(values.len() as u32);
            for value in values {
                if let Prepared::Text(_) = value {
                    w.pointer(true);
                }
            }
            for value in values {
                match value {
                    Prepared::Text(s) => write_terminated(&mut w, s),
                    Prepared::Bits(bits) => w.u64(*bits),
                }
            }
        }
    }
    Ok(w.finish_marshalled())
}

/// Node's `encodeClaimsSetMetadata()`: the buffer a KDC puts in a PAC as
/// type 13, around an UNCOMPRESSED set.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encode_claims_set_metadata(spec: &ClaimsSpec) -> Krb5Result<Vec<u8>> {
    let inner = encode_claims_set(spec)?;
    let size = inner.len() as u32;
    let mut w = Writer::new();
    w.type_marshalling_headers();
    w.pointer(true);
    w.u32(size); // ulClaimsSetSize
    w.pointer(true); // ClaimsSet
    w.u16(compression::NONE);
    w.u32(size); // ulUncompressedClaimsSetSize
    w.u16(0); // usReservedType
    w.u32(0); // ulReservedFieldSize
    w.pointer(false); // ReservedField
    w.u32(size); // the conformant count
    w.bytes(&inner);
    Ok(w.finish_marshalled())
}

/// A value as it was read. A 64-bit integer is a DECIMAL STRING, so it
/// survives JSON exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimValue {
    Null,
    Text(WideString),
    Integer(String),
    Bool(bool),
}

impl Serialize for ClaimValue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            ClaimValue::Null => s.serialize_none(),
            ClaimValue::Text(t) => t.serialize(s),
            ClaimValue::Integer(t) => s.serialize_str(t),
            ClaimValue::Bool(b) => s.serialize_bool(*b),
        }
    }
}

/// One claim as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Claim {
    pub id: Option<WideString>,
    pub r#type: u16,
    pub type_name: String,
    pub values: Vec<ClaimValue>,
}

/// One claims array as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimsArray {
    pub source_type: u16,
    pub source_type_name: String,
    pub claims_count: u32,
    pub claims: Vec<Claim>,
}

/// A claims set as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimsSet {
    pub ndr: MarshallingHeaders,
    pub arrays: Vec<ClaimsArray>,
    pub reserved_type: u16,
    pub reserved_field_size: u32,
    pub reserved_field: Option<String>,
    pub bytes_unread: usize,
}

/// A claim with the source it came from: Node's `claimsOf()` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourcedClaim {
    pub source_type: u16,
    #[serde(flatten)]
    pub claim: Claim,
}

impl ClaimsSet {
    /// Every claim, flattened: Node's `claimsOf()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn claims(&self) -> Vec<SourcedClaim> {
        self.arrays
            .iter()
            .flat_map(|array| {
                array.claims.iter().map(|claim| SourcedClaim {
                    source_type: array.source_type,
                    claim: claim.clone(),
                })
            })
            .collect()
    }
}

fn read_terminated(r: &mut Reader<'_>) -> Krb5Result<WideString> {
    // Always present here, so there is always a value.
    Ok(ndr::read_unicode_string_value(r, true)?.unwrap_or_default())
}

/// The fixed part of one CLAIM_ENTRY.
struct Entry {
    id_present: bool,
    r#type: u16,
    value_count: u32,
    values_present: bool,
}

fn read_entry_values(
    r: &mut Reader<'_>,
    entry: &Entry,
    id: &str,
) -> Krb5Result<Vec<ClaimValue>> {
    let n = r.array_count("claim value(s)")?;
    if n != entry.value_count {
        return refuse(format!(
            "krb5: the claim {} declares {} value(s) and its array holds {}",
            id, entry.value_count, n
        ));
    }
    let mut values = Vec::new();
    match entry.r#type {
        claim_type::STRING => {
            let mut present = Vec::with_capacity(n as usize);
            for _ in 0..n {
                present.push(r.pointer()?);
            }
            for p in present {
                values.push(if p {
                    ClaimValue::Text(read_terminated(r)?)
                } else {
                    ClaimValue::Null
                });
            }
        }
        claim_type::INT64 | claim_type::UINT64 | claim_type::BOOLEAN => {
            for _ in 0..n {
                r.align(8)?;
                let low = u64::from(r.u32()?);
                let v = (u64::from(r.u32()?) << 32) | low;
                values.push(match entry.r#type {
                    claim_type::BOOLEAN => ClaimValue::Bool(v != 0),
                    claim_type::INT64 => {
                        ClaimValue::Integer((v as i64).to_string())
                    }
                    _ => ClaimValue::Integer(v.to_string()),
                });
            }
        }
        t => {
            return refuse(format!(
                "krb5: the claim {} has the type {}, which [MS-ADTS] \
                 2.2.18.2 does not define",
                id, t
            ));
        }
    }
    Ok(values)
}

fn read_claims(r: &mut Reader<'_>, count: u32) -> Krb5Result<Vec<Claim>> {
    let n = r.array_count("claim entr(ies)")?;
    if n != count {
        return refuse(format!(
            "krb5: ulClaimsCount is {} but the entries' own conformant \
             count is {}",
            count, n
        ));
    }
    let mut fixed = Vec::new();
    for _ in 0..n {
        let id_present = r.pointer()?;
        let r#type = r.u16()?;
        let discriminant = r.u16()?;
        if discriminant != r#type {
            return refuse(format!(
                "krb5: a claim entry's Type is {} and its union's \
                 discriminant is {}",
                r#type, discriminant
            ));
        }
        fixed.push(Entry {
            id_present,
            r#type,
            value_count: r.u32()?,
            values_present: r.pointer()?,
        });
    }
    let mut out = Vec::with_capacity(fixed.len());
    for entry in &fixed {
        let id = if entry.id_present {
            Some(read_terminated(r)?)
        } else {
            None
        };
        let shown = match &id {
            Some(id) => id.to_text(),
            None => "null".to_string(),
        };
        let values = if entry.values_present {
            read_entry_values(r, entry, &shown)?
        } else {
            Vec::new()
        };
        out.push(Claim {
            id,
            r#type: entry.r#type,
            type_name: claim_type_name(entry.r#type),
            values,
        });
    }
    Ok(out)
}

/// Node's `parseClaimsSet()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse_claims_set(bytes: &[u8]) -> Krb5Result<ClaimsSet> {
    let mut r = Reader::new(bytes)?;
    let headers = ndr::read_type_marshalling_headers(&mut r)?;
    if !r.pointer()? {
        return refuse("krb5: the claims set's top-level pointer is NULL");
    }
    let array_count = r.u32()?;
    let arrays_present = r.pointer()?;
    let reserved_type = r.u16()?;
    let reserved_field_size = r.u32()?;
    let reserved_present = r.pointer()?;
    let mut arrays = Vec::new();
    if arrays_present {
        let declared = r.array_count("claims array(s)")?;
        if declared != array_count {
            return refuse(format!(
                "krb5: ulClaimsArrayCount is {} but the array's own \
                 conformant count is {}",
                array_count, declared
            ));
        }
        let mut present = Vec::new();
        for _ in 0..declared {
            let source_type = r.u16()?;
            let claims_count = r.u32()?;
            present.push(r.pointer()?);
            arrays.push(ClaimsArray {
                source_type,
                source_type_name: source_type_name(source_type),
                claims_count,
                claims: Vec::new(),
            });
        }
        for (array, present) in arrays.iter_mut().zip(present) {
            if present {
                array.claims = read_claims(&mut r, array.claims_count)?;
            } else if array.claims_count != 0 {
                return refuse(format!(
                    "krb5: a claims array declares {} claim(s) and a NULL \
                     entries pointer",
                    array.claims_count
                ));
            }
        }
    }
    let reserved_field = if reserved_present {
        let n = r.array_count("reserved byte(s)")?;
        Some(to_hex(r.bytes(n as usize)?))
    } else {
        None
    };
    // The stream's padding to a multiple of eight is not unread content.
    if (8 - r.offset() % 8) % 8 <= r.remaining() {
        r.align(8)?;
    }
    Ok(ClaimsSet {
        ndr: headers,
        arrays,
        reserved_type,
        reserved_field_size,
        reserved_field,
        bytes_unread: r.remaining(),
    })
}

/// The metadata around a claims set, as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimsMetadata {
    pub ndr: MarshallingHeaders,
    pub claims_set_size: u32,
    pub compression_name: String,
    pub uncompressed_claims_set_size: u32,
    pub reserved_type: u16,
    pub reserved_field_size: u32,
}

/// PAC_CLIENT_CLAIMS_INFO or PAC_DEVICE_CLAIMS_INFO, as read. An EMPTY
/// buffer is legal and means "no claims".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimsInfo {
    pub empty: bool,
    pub compression_format: Option<u16>,
    #[serde(flatten)]
    pub metadata: Option<ClaimsMetadata>,
    pub claims_set: Option<ClaimsSet>,
    pub claims: Vec<SourcedClaim>,
}

/// Node's `parseClaimsInfo()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse_claims_info(bytes: &[u8]) -> Krb5Result<ClaimsInfo> {
    if bytes.is_empty() {
        return Ok(ClaimsInfo {
            empty: true,
            compression_format: None,
            metadata: None,
            claims_set: None,
            claims: Vec::new(),
        });
    }
    let mut r = Reader::new(bytes)?;
    let headers = ndr::read_type_marshalling_headers(&mut r)?;
    if !r.pointer()? {
        return refuse("krb5: the claims metadata's top-level pointer is NULL");
    }
    let claims_set_size = r.u32()?;
    let set_present = r.pointer()?;
    let format = r.u16()?;
    let uncompressed = r.u32()?;
    let reserved_type = r.u16()?;
    let reserved_field_size = r.u32()?;
    let reserved_present = r.pointer()?;
    let mut raw = None;
    if set_present {
        let declared = r.u32()?;
        if declared != claims_set_size {
            return refuse(format!(
                "krb5: ulClaimsSetSize is {} but the array's own \
                 conformant count is {}",
                claims_set_size, declared
            ));
        }
        raw = Some(r.bytes(declared as usize)?);
    }
    if reserved_present {
        let n = r.u32()?;
        r.bytes(n as usize)?;
    }
    let name = compression_name(format);
    let claims_set = match raw {
        None => None,
        Some(raw) if format == compression::NONE => {
            Some(parse_claims_set(raw)?)
        }
        Some(raw) if format == compression::XPRESS_HUFF => Some(
            parse_claims_set(&decompress_xpress_huffman(raw, uncompressed)?)?,
        ),
        Some(_) => {
            return refuse(format!(
                "krb5: this claims set is compressed with {}, which no KDC \
                 uses for claims and this codec does not decode; only \
                 COMPRESSION_FORMAT_XPRESS_HUFF is read",
                name
            ));
        }
    };
    Ok(ClaimsInfo {
        empty: false,
        compression_format: Some(format),
        metadata: Some(ClaimsMetadata {
            ndr: headers,
            claims_set_size,
            compression_name: name,
            uncompressed_claims_set_size: uncompressed,
            reserved_type,
            reserved_field_size,
        }),
        claims: claims_set
            .as_ref()
            .map(ClaimsSet::claims)
            .unwrap_or_default(),
        claims_set,
    })
}

/// How many fifteen-bit patterns a table decodes.
const PATTERNS: usize = 1 << 15;

/// A canonical Huffman code, from the 256 bytes of four-bit lengths in
/// front of a chunk: Node's `buildXpressHuffmanTable()`. An incomplete code
/// is refused, because one with holes decodes some patterns to nothing.
fn huffman_table(table: &[u8]) -> Krb5Result<(Vec<u16>, [u8; 512])> {
    let mut lengths = [0u8; 512];
    for (i, b) in table.iter().take(256).enumerate() {
        lengths[2 * i] = b & 0x0f;
        lengths[2 * i + 1] = b >> 4;
    }
    let mut symbols: Vec<u16> = (0..512u16)
        .filter(|s| lengths[usize::from(*s)] != 0)
        .collect();
    let Some(shortest) = symbols.iter().map(|s| lengths[usize::from(*s)]).min()
    else {
        return refuse(
            "krb5: an XPRESS Huffman chunk whose table declares no symbol",
        );
    };
    symbols.sort_by_key(|s| (lengths[usize::from(*s)], *s));
    let mut decode = vec![0u16; PATTERNS];
    let mut code = 0usize;
    let mut length = shortest;
    let mut filled = 0usize;
    for symbol in symbols {
        let own = lengths[usize::from(symbol)];
        code <<= own - length;
        length = own;
        let span = 1usize << (15 - length);
        let start = code * span;
        if start + span > PATTERNS {
            return refuse(
                "krb5: an XPRESS Huffman table that oversubscribes its \
                 code space",
            );
        }
        decode[start..start + span].fill(symbol);
        filled += span;
        code += 1;
    }
    if filled != PATTERNS {
        return refuse(format!(
            "krb5: an XPRESS Huffman table that is not a complete code ({} \
             of {} patterns decode)",
            filled, PATTERNS
        ));
    }
    Ok((decode, lengths))
}

/// The input of [`decompress_xpress_huffman`]: little-endian 16-bit words,
/// most significant bit first, with whole bytes read from between them.
struct Bits<'a> {
    src: &'a [u8],
    at: usize,
    bits: u32,
    extra: i32,
}

impl Bits<'_> {
    /// Past the end reads as zero: the stream's last word may be padding,
    /// and every read is bounded by the output size instead.
    fn byte(&self, at: usize) -> u32 {
        self.src.get(at).copied().map(u32::from).unwrap_or(0)
    }

    fn word(&self, at: usize) -> u32 {
        self.byte(at) | (self.byte(at + 1) << 8)
    }

    fn start(&mut self) {
        self.bits = (self.word(self.at) << 16) | self.word(self.at + 2);
        self.at += 4;
        self.extra = 16;
    }

    fn consume(&mut self, n: u32) {
        self.bits <<= n;
        self.extra -= n as i32;
        if self.extra < 0 {
            self.bits |= self.word(self.at) << self.extra.unsigned_abs();
            self.at += 2;
            self.extra += 16;
        }
    }

    /// A match length past fourteen: a byte, a word or two words, read
    /// from the input and NOT out of the bit stream.
    fn long_length(&mut self) -> Krb5Result<u64> {
        let mut n = self.byte(self.at);
        self.at += 1;
        if n == 255 {
            n = self.word(self.at);
            self.at += 2;
            if n == 0 {
                n = self.word(self.at) | (self.word(self.at + 2) << 16);
                self.at += 4;
            }
            if n < 15 {
                return refuse(
                    "krb5: an XPRESS Huffman match length that underflows",
                );
            }
            n -= 15;
        }
        Ok(u64::from(n) + 15)
    }
}

/// Node's `decompressXpressHuffman()`: [MS-XCA] section 2.2. Bounded by the
/// declared output size, which is held to [`CLAIMS_MAX_SIZE`] first.
///
/// CPU work: the caller is the KDC reading a foreign PAC.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decompress_xpress_huffman(
    src: &[u8],
    output_size: u32,
) -> Krb5Result<Vec<u8>> {
    if output_size == 0 || output_size > CLAIMS_MAX_SIZE {
        return refuse(format!(
            "krb5: a compressed claims set declares an uncompressed size of \
             {} (it must be 1 to {})",
            output_size, CLAIMS_MAX_SIZE
        ));
    }
    let size = output_size as usize;
    let mut out: Vec<u8> = Vec::with_capacity(size);
    let mut input = Bits {
        src,
        at: 0,
        bits: 0,
        extra: 0,
    };
    while out.len() < size {
        if input.at + 260 > src.len() {
            return refuse(format!(
                "krb5: a compressed claims set ends at byte {} with {} \
                 byte(s) still to produce",
                input.at,
                size - out.len()
            ));
        }
        let (decode, lengths) = huffman_table(&src[input.at..input.at + 256])?;
        input.at += 256;
        input.start();
        let chunk_end = (out.len() + 65_536).min(size);
        while out.len() < chunk_end {
            let symbol = decode[(input.bits >> 17) as usize];
            input.consume(u32::from(lengths[usize::from(symbol)]));
            if symbol < 256 {
                out.push(symbol as u8);
                continue;
            }
            let symbol = symbol - 256;
            let mut length = u64::from(symbol & 15);
            let offset_bits = u32::from(symbol >> 4);
            if length == 15 {
                length = input.long_length()?;
            }
            length += 3;
            let mut offset = 1usize << offset_bits;
            if offset_bits > 0 {
                offset += (input.bits >> (32 - offset_bits)) as usize;
                input.consume(offset_bits);
            }
            if offset > out.len() || out.len() as u64 + length > size as u64 {
                return refuse(format!(
                    "krb5: an XPRESS Huffman match of {} byte(s) at \
                     distance {} from output position {} reaches outside \
                     the {}-byte output",
                    length,
                    offset,
                    out.len(),
                    size
                ));
            }
            for _ in 0..length {
                out.push(out[out.len() - offset]);
            }
        }
    }
    Ok(out)
}
