// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_status_codec.ts`: the Token Status List (draft-ietf-oauth-status-
//! list) in its JWT and CWT forms, and W3C's Bitstring Status List v1.0.
//! The two pack their bits in opposite orders: a Token Status List from the
//! least significant bit, a bitstring from the most.
//!
//! An expansion is bounded: a compressed list is a few bytes that may ask
//! for gigabytes.

use std::io::{Read, Write};

use flate2::{Compression, Decompress, FlushDecompress, GzBuilder, Status};
use serde_json::{json, Map, Value as Json};
use sts_oauth::js::{node_base64url, number, truthy};

use crate::cbor::{decode, encode, Cbor};
use crate::cose_sign1::{self, Check, Unsigned};
use crate::js;
use crate::ports::CoseSigner;
use crate::properties::{BITSTRING_MIN_ENTRIES, DEFAULT_MAX_INFLATED, X5CHAIN};
use crate::{VcError, VcResult};

/// A status in a Token Status List (section 7.1).
pub mod status {
    pub const VALID: u64 = 0;
    pub const INVALID: u64 = 1;
    pub const SUSPENDED: u64 = 2;
}

/// The CWT form's type.
pub const CWT_TYPE: &str = "application/statuslist+cwt";
/// The JWT form's `typ`.
pub const JWT_TYPE: &str = "statuslist+jwt";
/// The purposes a Bitstring Status List may have.
pub const BITSTRING_PURPOSES: [&str; 4] =
    ["refresh", "revocation", "suspension", "message"];

/// The CWT claims (RFC 8392) and header parameters a status list uses.
mod label {
    pub const SUB: i64 = 2;
    pub const EXP: i64 = 4;
    pub const IAT: i64 = 6;
    pub const STATUS_LIST: i64 = 65533;
    pub const TTL: i64 = 65534;
    pub const TYPE: i64 = 16;
    pub const KID: i64 = 4;
}

/// `checkBits()`: a width of 1, 2, 4 or 8.
fn check_bits(bits: f64, said: &str) -> VcResult<u8> {
    [1u8, 2, 4, 8]
        .into_iter()
        .find(|n| f64::from(*n) == bits)
        .ok_or_else(|| {
            VcError::new(format!(
                "a Token Status List has 1, 2, 4 or 8 bits per token (section \
                 4.1); this one says {}.",
                said
            ))
        })
}

fn width_of(bits: u8) -> VcResult<u64> {
    check_bits(f64::from(bits), &bits.to_string()).map(u64::from)
}

fn check_index(idx: u64) -> VcResult<u64> {
    if idx > js::MAX_SAFE_INTEGER {
        return Err(VcError::new(format!(
            "a status list index is a non-negative integer; this is {}.",
            idx
        )));
    }
    Ok(idx)
}

/// Zeroed bytes for `count` entries of `width` bits.
fn zeroed(count: u64, width: u64) -> VcResult<Vec<u8>> {
    let too_long =
        || VcError::new(format!("a list of {} entries is too long.", count));
    let length = count
        .checked_mul(width)
        .map(|bits| bits.div_ceil(8))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(too_long)?;
    let mut out = Vec::new();
    out.try_reserve_exact(length).map_err(|_| too_long())?;
    out.resize(length, 0);
    Ok(out)
}

fn does_not_fit(value: u64, width: u64) -> VcError {
    VcError::new(format!(
        "status {} does not fit in {} bit(s).",
        value, width
    ))
}

/// `packTsl()`: `(index, status)` pairs into a list of `size` tokens. An
/// index named twice keeps every bit set.
#[tracing::instrument(level = "debug", skip(values))]
pub fn pack_tsl(
    values: &[(u64, u64)],
    bits: u8,
    size: u64,
) -> VcResult<Vec<u8>> {
    let width = width_of(bits)?;
    let count = check_index(size)?;
    let mut out = zeroed(count, width)?;
    for (idx, value) in values.iter().filter(|(_, value)| *value != 0) {
        if *idx >= count {
            return Err(VcError::new(format!(
                "index {} is outside a list of {} tokens.",
                idx, count
            )));
        }
        if *value >= 1 << width {
            return Err(does_not_fit(*value, width));
        }
        let bit = idx * width;
        out[(bit / 8) as usize] |= (*value as u8) << (bit % 8);
    }
    Ok(out)
}

/// `unpackTslValue()`: section 8.3 step 6 refuses an index past the end.
#[tracing::instrument(level = "debug", skip(bytes))]
pub fn unpack_tsl_value(bytes: &[u8], bits: u8, idx: u64) -> VcResult<u64> {
    let width = width_of(bits)?;
    let tokens = bytes.len() as u64 * 8 / width;
    if check_index(idx)? >= tokens {
        return Err(VcError::new(format!(
            "index {} is outside this status list ({} tokens).",
            idx, tokens
        )));
    }
    let at = idx * width;
    let byte = u64::from(bytes[(at / 8) as usize]);
    Ok((byte >> (at % 8)) & ((1 << width) - 1))
}

fn io_failed(e: std::io::Error) -> VcError {
    VcError::new(format!("the list could not be compressed ({}).", e))
}

/// `compress()`: a ZLIB stream (RFC 1950) at level 9. CPU work for a long
/// list. The stream is not byte for byte zlib's; it inflates to the same
/// list.
#[tracing::instrument(level = "debug", skip_all)]
pub fn compress(bytes: &[u8]) -> VcResult<Vec<u8>> {
    let mut out =
        flate2::write::ZlibEncoder::new(Vec::new(), Compression::best());
    out.write_all(bytes).map_err(io_failed)?;
    out.finish().map_err(io_failed)
}

fn too_large(limit: usize) -> String {
    format!("it expands to more than {} bytes", limit)
}

fn inflate(bytes: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut stream = Decompress::new(true);
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let from = usize::try_from(stream.total_in())
            .ok()
            .and_then(|n| bytes.get(n..))
            .unwrap_or_default();
        let before = (stream.total_in(), stream.total_out());
        let status = stream
            .decompress(from, &mut chunk, FlushDecompress::None)
            .map_err(|e| e.to_string())?;
        let made = (stream.total_out() - before.1) as usize;
        if out.len() + made > limit {
            return Err(too_large(limit));
        }
        out.extend(&chunk[..made]);
        if status == Status::StreamEnd {
            return Ok(out);
        }
        if (stream.total_in(), stream.total_out()) == before {
            return Err("unexpected end of file".to_string());
        }
    }
}

/// `maxOutputLength || DEFAULT_MAX_INFLATED`.
fn limit_of(limit: Option<usize>) -> usize {
    limit.filter(|n| *n > 0).unwrap_or(DEFAULT_MAX_INFLATED)
}

/// `decompress()`: at most `limit` bytes. CPU work for a long list.
#[tracing::instrument(level = "debug", skip(bytes))]
pub fn decompress(bytes: &[u8], limit: Option<usize>) -> VcResult<Vec<u8>> {
    inflate(bytes, limit_of(limit)).map_err(|why| {
        VcError::new(format!(
            "the status list is not a ZLIB stream this service will inflate \
             ({}).",
            why
        ))
    })
}

/// A Token Status List to publish.
#[derive(Debug, Clone, Default)]
pub struct StatusList<'a> {
    pub bits: u8,
    pub bytes: &'a [u8],
    /// The list already compressed, kept by the caller.
    pub compressed: Option<&'a [u8]>,
    pub aggregation_uri: Option<&'a str>,
}

impl StatusList<'_> {
    fn listed(&self) -> VcResult<Vec<u8>> {
        match self.compressed {
            Some(kept) if !kept.is_empty() => Ok(kept.to_vec()),
            _ => compress(self.bytes),
        }
    }

    fn aggregation(&self) -> Option<&str> {
        self.aggregation_uri.filter(|uri| !uri.is_empty())
    }

    /// `tslJson()`: the `status_list` claim (section 4.2).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> VcResult<Json> {
        width_of(self.bits)?;
        let mut out = Map::new();
        out.insert("bits".to_string(), json!(self.bits));
        out.insert(
            "lst".to_string(),
            json!(sts_crypto::b64::encode(&self.listed()?)),
        );
        if let Some(uri) = self.aggregation() {
            out.insert("aggregation_uri".to_string(), json!(uri));
        }
        Ok(Json::Object(out))
    }

    /// `tslCborMap()`: the StatusList map (section 4.3).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_cbor(&self) -> VcResult<Cbor> {
        width_of(self.bits)?;
        let mut out = vec![
            ("bits".into(), Cbor::Int(i64::from(self.bits))),
            ("lst".into(), Cbor::Bytes(self.listed()?)),
        ];
        if let Some(uri) = self.aggregation() {
            out.push(("aggregation_uri".into(), uri.into()));
        }
        Ok(Cbor::Map(out))
    }
}

/// A Token Status List that was read. Its signature is another matter: see
/// [`TokenClaims`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadList {
    pub bits: u8,
    pub bytes: Vec<u8>,
    pub aggregation_uri: Option<String>,
}

/// `tslFromJson()`.
#[tracing::instrument(level = "debug", skip(list))]
pub fn tsl_from_json(
    list: Option<&Json>,
    limit: Option<usize>,
) -> VcResult<ReadList> {
    let lst = list
        .and_then(|one| one.get("lst"))
        .and_then(Json::as_str)
        .filter(|lst| is_base64url(lst))
        .ok_or_else(|| {
            VcError::new(
                "a status_list is an object with bits and a base64url lst \
                 (section 4.2).",
            )
        })?;
    let named = list.and_then(|one| one.get("bits"));
    let bits =
        check_bits(js::integer(named).unwrap_or(-1.0), &js::text(named))?;
    let aggregation_uri = match list.and_then(|o| o.get("aggregation_uri")) {
        None => None,
        Some(Json::String(uri)) => Some(uri.clone()),
        Some(_) => {
            return Err(VcError::new(
                "aggregation_uri is a string (section 4.2).",
            ))
        }
    };
    Ok(ReadList {
        bits,
        bytes: decompress(&node_base64url(lst), limit)?,
        aggregation_uri,
    })
}

/// `/^[A-Za-z0-9_-]+$/`.
fn is_base64url(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `tslFromCborMap()`.
#[tracing::instrument(level = "debug", skip(list))]
pub fn tsl_from_cbor(
    list: Option<&Cbor>,
    limit: Option<usize>,
) -> VcResult<ReadList> {
    let member = |name: &str| list.and_then(|map| map.get(name));
    let lst = member("lst").and_then(Cbor::as_bytes).ok_or_else(|| {
        VcError::new(
            "a StatusList is a CBOR map with bits and a byte string lst \
             (section 4.3).",
        )
    })?;
    let aggregation_uri = match member("aggregation_uri") {
        None | Some(Cbor::Undefined) => None,
        Some(Cbor::Text(uri)) => Some(uri.clone()),
        Some(_) => {
            return Err(VcError::new(
                "aggregation_uri is a text string (section 4.3).",
            ))
        }
    };
    let named = member("bits").and_then(Cbor::as_number);
    let said = named.map_or("undefined".to_string(), js::js_number);
    Ok(ReadList {
        bits: check_bits(named.unwrap_or(-1.0), &said)?,
        bytes: decompress(lst, limit)?,
        aggregation_uri,
    })
}

/// A Status List Token to be signed.
#[derive(Debug, Clone, Default)]
pub struct StatusListToken<'a> {
    pub sub: &'a str,
    pub iat: i64,
    pub exp: Option<i64>,
    pub ttl: Option<i64>,
    pub list: StatusList<'a>,
}

impl StatusListToken<'_> {
    fn check(&self, section: &str) -> VcResult<()> {
        if self.sub.is_empty() {
            return Err(VcError::new(format!(
                "a Status List Token needs sub and iat (section {}).",
                section
            )));
        }
        if self.ttl.is_some_and(|ttl| ttl <= 0) {
            return Err(VcError::new(format!(
                "ttl is a positive number (section {}).",
                section
            )));
        }
        Ok(())
    }

    /// `statusListJwtPayload()`: the claims the JWT form carries, for the
    /// caller to sign with `typ` [`JWT_TYPE`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn jwt_payload(&self) -> VcResult<Json> {
        self.check("5.1")?;
        let mut out = Map::new();
        out.insert("sub".to_string(), json!(self.sub));
        out.insert("iat".to_string(), json!(self.iat));
        if let Some(exp) = self.exp {
            out.insert("exp".to_string(), json!(exp));
        }
        if let Some(ttl) = self.ttl {
            out.insert("ttl".to_string(), json!(ttl));
        }
        out.insert("status_list".to_string(), self.list.to_json()?);
        Ok(Json::Object(out))
    }

    /// `cwtInput()`: the CWT form before its signature, naming its key by a
    /// certificate or else by `kid`.
    #[tracing::instrument(level = "debug", skip_all, fields(alg))]
    pub fn cwt(
        &self,
        alg: &str,
        x5chain: Option<&[u8]>,
        kid: &str,
    ) -> VcResult<Unsigned> {
        self.check("5.2")?;
        let mut claims = vec![
            (Cbor::Int(label::SUB), Cbor::from(self.sub)),
            (Cbor::Int(label::IAT), Cbor::Int(self.iat)),
        ];
        if let Some(exp) = self.exp {
            claims.push((Cbor::Int(label::EXP), Cbor::Int(exp)));
        }
        if let Some(ttl) = self.ttl {
            claims.push((Cbor::Int(label::TTL), Cbor::Int(ttl)));
        }
        claims.push((Cbor::Int(label::STATUS_LIST), self.list.to_cbor()?));
        let mut unprotected = Vec::new();
        if let Some(chain) = x5chain {
            unprotected.push((Cbor::Int(X5CHAIN), Cbor::Bytes(chain.to_vec())));
        } else if !kid.is_empty() {
            unprotected.push((
                Cbor::Int(label::KID),
                Cbor::Bytes(kid.as_bytes().to_vec()),
            ));
        }
        Unsigned::new(
            alg,
            vec![(Cbor::Int(label::TYPE), CWT_TYPE.into())],
            unprotected,
            encode(&Cbor::Map(claims))?,
        )
    }

    /// `statusListCwtAsync()`: signed, as COSE_Sign1_Tagged bytes.
    #[tracing::instrument(level = "debug", skip_all, fields(alg))]
    pub async fn sign_cwt(
        &self,
        alg: &str,
        x5chain: Option<&[u8]>,
        kid: &str,
        signer: &dyn CoseSigner,
    ) -> VcResult<Vec<u8>> {
        let signed = self.cwt(alg, x5chain, kid)?.sign(signer).await?;
        cose_sign1::tagged(signed)
    }
}

/// What a Status List Token says. A CWT's come only from
/// [`read_status_list_cwt`], which checked the signature; a JWT's from
/// [`read_status_list_jwt_payload`], whose caller did.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenClaims {
    pub sub: String,
    pub iat: f64,
    pub exp: Option<f64>,
    pub ttl: Option<f64>,
    pub list: ReadList,
}

/// A claim: absent, a number, or something else.
enum Claim {
    Absent,
    Number(f64),
    Other,
}

fn json_claim(value: Option<&Json>) -> Claim {
    match value {
        None => Claim::Absent,
        Some(Json::Number(n)) => n.as_f64().map_or(Claim::Other, Claim::Number),
        Some(_) => Claim::Other,
    }
}

fn cbor_claim(value: Option<&Cbor>) -> Claim {
    match value {
        None | Some(Cbor::Undefined) => Claim::Absent,
        Some(one) => one.as_number().map_or(Claim::Other, Claim::Number),
    }
}

/// `exp` and `ttl`, checked: an expired token is refused (section 8.3 step
/// 4c), and so is a `ttl` that is not positive.
fn times(
    exp: Claim,
    ttl: Claim,
    now_s: i64,
    ttl_refused: &str,
) -> VcResult<(Option<f64>, Option<f64>)> {
    let exp = match exp {
        Claim::Absent => None,
        Claim::Number(at) if at > now_s as f64 => Some(at),
        _ => {
            return Err(VcError::new(
                "the Status List Token has expired (section 8.3 step 4c).",
            ))
        }
    };
    let ttl = match ttl {
        Claim::Absent => None,
        Claim::Number(n) if n > 0.0 => Some(n),
        _ => return Err(VcError::new(ttl_refused)),
    };
    Ok((exp, ttl))
}

/// `readStatusListCwt()`: the signature, the type and the claims. CPU work.
#[tracing::instrument(level = "debug", skip(bytes, check))]
pub fn read_status_list_cwt(
    bytes: &[u8],
    check: Check,
    now_s: i64,
    limit: Option<usize>,
) -> VcResult<(TokenClaims, &'static str)> {
    let verified = cose_sign1::verify(bytes, check)?;
    let typed = verified.protected().at(label::TYPE).and_then(Cbor::as_text);
    if typed != Some(CWT_TYPE) {
        return Err(VcError::new(format!(
            "a Status List Token in CWT form carries type {} in protected \
             header 16 (section 5.2).",
            CWT_TYPE
        )));
    }
    let claims = decode(verified.payload())?;
    if claims.as_tag().is_some() {
        return Err(VcError::new(
            "a Status List Token MUST NOT be CWT-tagged (section 5.2).",
        ));
    }
    if claims.as_map().is_none() {
        return Err(VcError::new("the CWT claims set is not a map."));
    }
    let sub = claims
        .at(label::SUB)
        .and_then(Cbor::as_text)
        .filter(|sub| !sub.is_empty());
    let iat = claims.at(label::IAT).and_then(Cbor::as_number);
    let (Some(sub), Some(iat)) = (sub, iat) else {
        return Err(VcError::new(
            "a Status List Token carries subject (2) and issued at (6) \
             (section 5.2).",
        ));
    };
    let (exp, ttl) = times(
        cbor_claim(claims.at(label::EXP)),
        cbor_claim(claims.at(label::TTL)),
        now_s,
        "ttl (65534) is a positive number (section 5.2).",
    )?;
    let list = tsl_from_cbor(claims.at(label::STATUS_LIST), limit)?;
    let read = TokenClaims {
        sub: sub.to_string(),
        iat,
        exp,
        ttl,
        list,
    };
    Ok((read, verified.alg()))
}

/// `readStatusListJwtPayload()`: the header and claims of a JWT whose
/// signature the CALLER has verified.
#[tracing::instrument(level = "debug", skip(header, claims))]
pub fn read_status_list_jwt_payload(
    header: &Json,
    claims: &Json,
    now_s: i64,
    limit: Option<usize>,
) -> VcResult<TokenClaims> {
    if header.get("typ").and_then(Json::as_str) != Some(JWT_TYPE) {
        return Err(VcError::new(format!(
            "a Status List Token in JWT form has typ {} (section 5.1).",
            JWT_TYPE
        )));
    }
    let sub = claims
        .get("sub")
        .and_then(Json::as_str)
        .filter(|sub| !sub.is_empty());
    let iat = claims.get("iat").and_then(Json::as_f64);
    let (Some(sub), Some(iat)) = (sub, iat) else {
        return Err(VcError::new(
            "a Status List Token carries sub and iat (section 5.1).",
        ));
    };
    let (exp, ttl) = times(
        json_claim(claims.get("exp")),
        json_claim(claims.get("ttl")),
        now_s,
        "ttl is a positive number (section 5.1).",
    )?;
    Ok(TokenClaims {
        sub: sub.to_string(),
        iat,
        exp,
        ttl,
        list: tsl_from_json(claims.get("status_list"), limit)?,
    })
}

/// Where a credential's status is (section 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    idx: u64,
    uri: String,
}

impl Reference {
    /// `checkReference()`.
    #[tracing::instrument(level = "debug")]
    pub fn new(idx: u64, uri: &str) -> VcResult<Reference> {
        Reference::checked(Some(idx), Some(uri))
    }

    fn checked(idx: Option<u64>, uri: Option<&str>) -> VcResult<Reference> {
        match (idx, uri) {
            (Some(idx), Some(uri))
                if idx <= js::MAX_SAFE_INTEGER && js::is_uri(uri) =>
            {
                Ok(Reference {
                    idx,
                    uri: uri.to_string(),
                })
            }
            _ => Err(VcError::new(
                "a status_list reference is a non-negative integer idx and a \
                 URI (section 6.2).",
            )),
        }
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn idx(&self) -> u64 {
        self.idx
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The `status` claim (section 6.2).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({ "status_list": { "idx": self.idx, "uri": self.uri } })
    }

    /// `coseStatus()`: the Status map (section 6.3).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_cbor(&self) -> Cbor {
        let info = Cbor::Map(vec![
            ("idx".into(), Cbor::Int(self.idx as i64)),
            ("uri".into(), Cbor::from(self.uri.as_str())),
        ]);
        Cbor::Map(vec![("status_list".into(), info)])
    }
}

/// `referenceOf()`: a JWT credential's Token Status List reference; `None`
/// for one with no status, or another mechanism's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn reference_of(payload: &Json) -> VcResult<Option<Reference>> {
    let refused =
        || VcError::new("the status claim is a JSON object (section 6.2).");
    // No payload at all is refused, not read as one with no status.
    if !truthy(Some(payload)) {
        return Err(refused());
    }
    let Some(status) = payload.get("status") else {
        return Ok(None);
    };
    if !status.is_object() {
        return Err(refused());
    }
    match status.get("status_list") {
        None => Ok(None),
        Some(list) => Reference::checked(
            js::safe_index(list.get("idx")),
            list.get("uri").and_then(Json::as_str),
        )
        .map(Some),
    }
}

/// `referenceOfCose()`: an mdoc's (section 6.3).
#[tracing::instrument(level = "debug", skip_all)]
pub fn reference_of_cose(status: Option<&Cbor>) -> VcResult<Option<Reference>> {
    let status = match status {
        None | Some(Cbor::Undefined) => return Ok(None),
        Some(status) => status,
    };
    if status.as_map().is_none() {
        return Err(VcError::new(
            "the Status structure is a CBOR map (section 6.3).",
        ));
    }
    let list = match status.get("status_list") {
        None | Some(Cbor::Undefined) => return Ok(None),
        Some(list) => list,
    };
    if list.as_map().is_none() {
        return Err(VcError::new(
            "StatusListInfo is a CBOR map (section 6.3).",
        ));
    }
    let idx = list.get("idx").and_then(Cbor::as_int);
    Reference::checked(
        idx.and_then(|n| u64::try_from(n).ok()),
        list.get("uri").and_then(Cbor::as_text),
    )
    .map(Some)
}

/// `packBitstring()`: `(index, status)` pairs into a bitstring of `size`
/// entries, `width` bits each.
#[tracing::instrument(level = "debug", skip(values))]
pub fn pack_bitstring(
    values: &[(u64, u64)],
    size: u64,
    width: u8,
) -> VcResult<Vec<u8>> {
    if !(1..=8).contains(&width) {
        return Err(VcError::new("statusSize is an integer from 1 to 8 here."));
    }
    let width = u64::from(width);
    let count = check_index(size)?;
    if count < BITSTRING_MIN_ENTRIES {
        return Err(VcError::new(format!(
            "a Bitstring Status List has at least {} entries (section 3.2).",
            BITSTRING_MIN_ENTRIES
        )));
    }
    let mut out = zeroed(count, width)?;
    for (idx, value) in values.iter().filter(|(_, value)| *value != 0) {
        if *idx >= count {
            return Err(VcError::new(format!(
                "index {} is outside a list of {} entries.",
                idx, count
            )));
        }
        if *value >= 1 << width {
            return Err(does_not_fit(*value, width));
        }
        for b in (0..width).filter(|b| (value >> (width - 1 - b)) & 1 == 1) {
            let bit = idx * width + b;
            out[(bit / 8) as usize] |= 0x80 >> (bit % 8);
        }
    }
    Ok(out)
}

/// `bitstringValue()`: an index past the end is section 3.2's
/// `RANGE_ERROR`.
#[tracing::instrument(level = "debug", skip(bytes))]
pub fn bitstring_value(bytes: &[u8], idx: u64, width: u64) -> VcResult<u64> {
    let bits = bytes.len() as u64 * 8;
    let end = check_index(idx)?
        .checked_add(1)
        .and_then(|n| n.checked_mul(width));
    if !(1..=8).contains(&width) || end.is_none_or(|end| end > bits) {
        return Err(VcError::new(format!(
            "RANGE_ERROR: index {} is outside this status list.",
            idx
        )));
    }
    Ok((idx * width..(idx + 1) * width).fold(0, |value, bit| {
        let byte = u64::from(bytes[(bit / 8) as usize]);
        (value << 1) | ((byte >> (7 - bit % 8)) & 1)
    }))
}

/// `encodedList()`: a GZIP stream in multibase base64url. CPU work for a
/// long list.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encoded_list(bytes: &[u8]) -> VcResult<String> {
    // The header Node writes: no time, and Unix.
    let mut out = GzBuilder::new()
        .operating_system(3)
        .write(Vec::new(), Compression::best());
    out.write_all(bytes).map_err(io_failed)?;
    let zipped = out.finish().map_err(io_failed)?;
    Ok(format!("u{}", sts_crypto::b64::encode(&zipped)))
}

/// Every member of a GZIP stream; zeros after one are padding, and anything
/// else must be another member, as Node reads it.
fn gunzip(bytes: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = bytes;
    loop {
        let mut member = flate2::bufread::GzDecoder::new(rest);
        let left = (limit - out.len()) as u64 + 1;
        member
            .by_ref()
            .take(left)
            .read_to_end(&mut out)
            .map_err(|e| e.to_string())?;
        if out.len() > limit {
            return Err(too_large(limit));
        }
        rest = member.into_inner();
        if rest.first().is_none_or(|b| *b == 0) {
            return Ok(out);
        }
    }
}

/// `decodeEncodedList()`: at most `limit` bytes. CPU work for a long list.
#[tracing::instrument(level = "debug", skip(value))]
pub fn decode_encoded_list(
    value: &str,
    limit: Option<usize>,
) -> VcResult<Vec<u8>> {
    let body = value
        .strip_prefix('u')
        .filter(|body| is_base64url(body))
        .ok_or_else(|| {
            VcError::new(
                "encodedList is multibase base64url with no padding (the \
                 \"u\" prefix, section 2.2).",
            )
        })?;
    gunzip(&node_base64url(body), limit_of(limit)).map_err(|why| {
        VcError::new(format!(
            "encodedList is not a GZIP stream this service will expand ({}).",
            why
        ))
    })
}

/// A BitstringStatusListEntry to write.
#[derive(Debug, Clone, Default)]
pub struct NewEntry<'a> {
    pub id: &'a str,
    pub purpose: &'a str,
    pub index: u64,
    pub credential: &'a str,
    pub size: Option<u64>,
    pub messages: Option<Json>,
}

/// `bitstringEntry()`: refused where [`read_bitstring_entry`] would refuse
/// it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn bitstring_entry(input: &NewEntry) -> VcResult<Json> {
    let mut out = Map::new();
    let mut put = |name: &str, value: Json| {
        out.insert(name.to_string(), value);
    };
    if !input.id.is_empty() {
        put("id", json!(input.id));
    }
    put("type", json!("BitstringStatusListEntry"));
    put("statusPurpose", json!(input.purpose));
    put(
        "statusListIndex",
        json!(check_index(input.index)?.to_string()),
    );
    put("statusListCredential", json!(input.credential));
    if let Some(size) = input.size {
        put("statusSize", json!(size));
    }
    if let Some(messages) = &input.messages {
        put("statusMessage", messages.clone());
    }
    let entry = Json::Object(out);
    read_bitstring_entry(&entry)?;
    Ok(entry)
}

/// `bitstringStatusListSubject()`: a status list credential's subject.
#[tracing::instrument(level = "debug", skip(encoded))]
pub fn bitstring_subject(
    id: &str,
    purpose: &str,
    encoded: &str,
    ttl: Option<i64>,
) -> Json {
    let mut out = json!({
        "id": id,
        "type": "BitstringStatusList",
        "statusPurpose": purpose,
        "encodedList": encoded,
    });
    if let Some(ttl) = ttl {
        out["ttl"] = json!(ttl);
    }
    out
}

/// A credential's `credentialStatus`, read and well formed.
#[derive(Debug, Clone, PartialEq)]
pub struct BitstringEntry {
    pub purpose: String,
    pub index: u64,
    pub credential: String,
    /// `statusSize`; [`bitstring_value`] refuses one past eight.
    pub size: f64,
    pub messages: Option<Vec<Json>>,
}

impl BitstringEntry {
    /// The size as JSON writes it.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn size_json(&self) -> Json {
        number(self.size)
    }
}

/// `readBitstringEntry()`: section 3.2's `MALFORMED_VALUE_ERROR` for
/// anything else.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_bitstring_entry(entry: &Json) -> VcResult<BitstringEntry> {
    let fail = |why: String| {
        Err(VcError::new(format!("MALFORMED_VALUE_ERROR: {}", why)))
    };
    let member = |name: &str| entry.get(name).and_then(Json::as_str);
    if member("type") != Some("BitstringStatusListEntry") {
        return fail(
            "the entry type is not BitstringStatusListEntry.".to_string(),
        );
    }
    let purpose =
        member("statusPurpose").filter(|one| BITSTRING_PURPOSES.contains(one));
    let Some(purpose) = purpose else {
        return fail(format!(
            "statusPurpose \"{}\" is not one of {}.",
            js::text(entry.get("statusPurpose")),
            BITSTRING_PURPOSES.join(", ")
        ));
    };
    let index = member("statusListIndex")
        .filter(|t| {
            !t.is_empty()
                && t.bytes().all(|b| b.is_ascii_digit())
                && (t.len() == 1 || !t.starts_with('0'))
        })
        .and_then(|t| t.parse::<u64>().ok())
        .filter(|n| *n <= js::MAX_SAFE_INTEGER);
    let Some(index) = index else {
        return fail(
            "statusListIndex is a base-10 integer in a string.".to_string(),
        );
    };
    let credential =
        member("statusListCredential").filter(|url| js::is_uri(url));
    let Some(credential) = credential else {
        return fail("statusListCredential is a URL.".to_string());
    };
    let size = match entry.get("statusSize") {
        None => 1.0,
        named => match js::integer(named).filter(|n| *n >= 1.0) {
            Some(size) => size,
            None => {
                return fail(
                    "statusSize is an integer greater than zero.".to_string(),
                )
            }
        },
    };
    let messages = match entry.get("statusMessage") {
        None => None,
        Some(Json::Array(list)) if list.len() as f64 == size.exp2() => {
            Some(list.clone())
        }
        Some(_) => {
            return fail("statusMessage has 2^statusSize elements.".to_string())
        }
    };
    if size > 1.0 && messages.is_none() {
        return fail(
            "statusMessage is required when statusSize is above one."
                .to_string(),
        );
    }
    Ok(BitstringEntry {
        purpose: purpose.to_string(),
        index,
        credential: credential.to_string(),
        size,
        messages,
    })
}
