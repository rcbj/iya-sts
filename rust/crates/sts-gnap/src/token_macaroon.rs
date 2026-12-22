// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! MACAROON ACCESS TOKENS (`gnap/token_macaroon.ts`): a token model written
//! as first-party caveats, the libmacaroons v2 binary codec, and the HMAC
//! chain, whose hash is `sts-crypto`'s.
//!
//! **An unknown caveat is never skipped.** The authority section runs to the
//! first `gnap:access`, says each thing once, and only `exp`, `nbf`, `aud`
//! and `access` may follow it, each of which can only narrow.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::raw_sig::hmac_sha256;
use sts_crypto::secrets::constant_time_equals;

use crate::access::{
    self, actor_chain, check_presentation, nest_actors, normalise,
    validate_model, Confirmation, Narrowed, Presentation,
};
use crate::js;
use crate::refusal::Refusal;
use crate::tokens::{Minted, Verified};

/// What a macaroon's identifier opens with; the token's `jti` follows.
pub const IDENTIFIER_PREFIX: &str = "gnap:v1:";
/// The shortest root key.
pub const MIN_ROOT_KEY_BYTES: usize = 32;

const KEY_GENERATOR: &[u8] = b"macaroons-key-generator";
const FIELD_EOS: u8 = 0;
const FIELD_LOCATION: u8 = 1;
const FIELD_IDENTIFIER: u8 = 2;
const FIELD_VID: u8 = 4;
const FIELD_SIGNATURE: u8 = 6;
const MAX_FIELD: u64 = 0xffff_ffff;
const MAX_VARINT_BYTES: usize = 5;
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

const ATTENUATING: [&str; 4] = ["exp", "nbf", "aud", "access"];

fn refuse<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::new(code, why))
}

/// One caveat of a macaroon as it is on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireCaveat {
    pub identifier: Vec<u8>,
    /// A third party's verification id.
    pub vid: Option<Vec<u8>>,
}

/// A macaroon.
#[derive(Clone, PartialEq, Eq)]
pub struct Macaroon {
    pub location: String,
    pub identifier: Vec<u8>,
    pub caveats: Vec<WireCaveat>,
    signature: Vec<u8>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Result<u8, String> {
        self.bytes
            .get(self.at)
            .copied()
            .ok_or_else(|| "Read past end of buffer".to_string())
    }

    fn uvarint(&mut self) -> Result<usize, String> {
        let mut value = 0u64;
        for n in 0..MAX_VARINT_BYTES {
            let byte = self.peek()?;
            self.at += 1;
            value |= u64::from(byte & 0x7f) << (7 * n);
            if byte < 0x80 {
                if value > MAX_FIELD {
                    break;
                }
                return usize::try_from(value).map_err(|e| e.to_string());
            }
        }
        Err("Overflow error decoding varint".to_string())
    }

    fn field(&mut self, kind: u8) -> Result<&'a [u8], String> {
        let got = self.peek()?;
        self.at += 1;
        if got != kind {
            return Err(format!(
                "Unexpected field type, got {got} want {kind}"
            ));
        }
        if kind == FIELD_EOS {
            return Ok(&[]);
        }
        let length = self.uvarint()?;
        let data = self.bytes[self.at..]
            .get(..length)
            .ok_or("Read past end of buffer")?;
        self.at += length;
        Ok(data)
    }

    fn optional(&mut self, kind: u8) -> Result<Option<&'a [u8]>, String> {
        if self.peek()? == kind {
            self.field(kind).map(Some)
        } else {
            Ok(None)
        }
    }

    fn location(&mut self, what: &str) -> Result<String, String> {
        let bytes = self.optional(FIELD_LOCATION)?.unwrap_or_default();
        String::from_utf8(bytes.to_vec())
            .map_err(|_| format!("{what} is not well-formed UTF-8"))
    }
}

fn field(out: &mut Vec<u8>, kind: u8, data: &[u8]) {
    out.push(kind);
    let mut length = data.len();
    while length >= 0x80 {
        out.push((length & 0x7f) as u8 | 0x80);
        length >>= 7;
    }
    out.push(length as u8);
    out.extend_from_slice(data);
}

fn step(signature: &[u8], caveat: &[u8]) -> Result<Vec<u8>, String> {
    hmac_sha256(signature, caveat).map_err(|e| e.to_string())
}

impl Macaroon {
    /// A new macaroon under a root key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mint(
        root_key: &[u8],
        identifier: &str,
        location: &str,
        caveats: &[String],
    ) -> Result<Macaroon, String> {
        let mut out = Macaroon {
            location: location.to_string(),
            identifier: identifier.as_bytes().to_vec(),
            caveats: Vec::new(),
            signature: step(
                &step(KEY_GENERATOR, root_key)?,
                identifier.as_bytes(),
            )?,
        };
        out.narrow(caveats)?;
        Ok(out)
    }

    /// Append caveats, which needs no key.
    fn narrow(&mut self, caveats: &[String]) -> Result<(), String> {
        for caveat in caveats {
            self.signature = step(&self.signature, caveat.as_bytes())?;
            self.caveats.push(WireCaveat {
                identifier: caveat.as_bytes().to_vec(),
                vid: None,
            });
        }
        Ok(())
    }

    /// `macaroonDecodeV2(bytes)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decode(bytes: &[u8]) -> Result<Macaroon, String> {
        match bytes.first() {
            None => return Err("Empty macaroon data".to_string()),
            Some(2) => {}
            Some(b'0'..=b':' | b'a'..=b'f') => {
                return Err("Version 1 binary format not supported".into())
            }
            Some(_) => {
                return Err("Cannot determine data format of \
                            binary-encoded macaroon"
                    .to_string())
            }
        }
        let mut read = Reader { bytes, at: 1 };
        let location = read.location("The macaroon location")?;
        let identifier = read.field(FIELD_IDENTIFIER)?.to_vec();
        read.field(FIELD_EOS)?;
        let mut caveats = Vec::new();
        while read.optional(FIELD_EOS)?.is_none() {
            // A first party's caveat has no use for a location.
            read.location("A caveat location")?;
            let identifier = read.field(FIELD_IDENTIFIER)?.to_vec();
            let vid = read.optional(FIELD_VID)?.map(<[u8]>::to_vec);
            read.field(FIELD_EOS)?;
            caveats.push(WireCaveat { identifier, vid });
        }
        let signature = read.field(FIELD_SIGNATURE)?.to_vec();
        if read.at != bytes.len() {
            return Err("unexpected extra data at end of macaroon".into());
        }
        Ok(Macaroon {
            location,
            identifier,
            caveats,
            signature,
        })
    }

    /// `encodeBinaryV2(mac)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![2];
        if !self.location.is_empty() {
            field(&mut out, FIELD_LOCATION, self.location.as_bytes());
        }
        field(&mut out, FIELD_IDENTIFIER, &self.identifier);
        out.push(FIELD_EOS);
        for caveat in &self.caveats {
            field(&mut out, FIELD_IDENTIFIER, &caveat.identifier);
            if let Some(vid) = &caveat.vid {
                field(&mut out, FIELD_VID, vid);
            }
            out.push(FIELD_EOS);
        }
        out.push(FIELD_EOS);
        field(&mut out, FIELD_SIGNATURE, &self.signature);
        out
    }

    /// `macaroonVerify(bytes, rootKey)`: the chain, from the root key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verify(&self, root_key: &[u8]) -> bool {
        let chain = || -> Result<Vec<u8>, String> {
            let first = step(KEY_GENERATOR, root_key)?;
            self.caveats
                .iter()
                .try_fold(step(&first, &self.identifier)?, |sig, caveat| {
                    step(&sig, &caveat.identifier)
                })
        };
        if self.caveats.iter().any(|c| {
            c.vid.is_some() || std::str::from_utf8(&c.identifier).is_err()
        }) {
            return false;
        }
        match chain() {
            Ok(expected) => constant_time_equals(&expected, &self.signature),
            Err(e) => {
                tracing::debug!("Macaroon::verify(): {e}");
                false
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The caveats.
// ---------------------------------------------------------------------------

/// One caveat, read.
#[derive(Debug, Clone, PartialEq)]
pub struct Caveat {
    pub kind: &'static str,
    pub value: Json,
}

fn integer(text: &str) -> Option<Json> {
    let shaped = (1..=16).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    let value: i64 = text.parse().ok().filter(|_| shaped)?;
    (value <= MAX_SAFE_INTEGER).then(|| json!(value))
}

fn words(
    text: &str,
    between: char,
    fits: impl Fn(char) -> bool,
) -> Option<Json> {
    let list: Vec<&str> = text.split(between).collect();
    list.iter()
        .all(|w| !w.is_empty() && w.chars().all(&fits))
        .then(|| json!(list))
}

fn b64u_json(text: &str) -> Option<Json> {
    let bytes = canonical_bytes(text)?;
    serde_json::from_str(&String::from_utf8_lossy(&bytes)).ok()
}

/// Unpadded base64url written the one way it can be.
fn canonical_bytes(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(text)
        .ok()
        .filter(|bytes| !bytes.is_empty())
}

/// `parseCaveat(text)`: `None` for one that is not in the grammar.
#[tracing::instrument(level = "trace", skip_all)]
pub fn parse_caveat(text: &str) -> Option<Caveat> {
    let rest = text.strip_prefix("gnap:")?;
    if rest == "bearer" {
        return Some(Caveat {
            kind: "bearer",
            value: json!(true),
        });
    }
    let of = |kind: &'static str, value: Option<Json>| {
        value.map(|value| Caveat { kind, value })
    };
    if let Some(value) = rest.strip_prefix("exp<") {
        return of("exp", integer(value));
    }
    if let Some(value) = rest.strip_prefix("nbf>=") {
        return of("nbf", integer(value));
    }
    let (kind, value) = rest.split_once('=')?;
    let plain =
        || (!value.is_empty() && !js::has_control(value)).then(|| json!(value));
    match kind {
        "iss" => of("iss", plain()),
        "sub" => of("sub", plain()),
        "client" => of("client", plain()),
        "label" => of("label", plain()),
        "grant" => of("grant", plain()),
        "iat" => of("iat", integer(value)),
        "cnf" => {
            plain()?;
            of("cnf", Confirmation::from_text(value).map(|c| c.to_json()))
        }
        "flags" => of("flags", words(value, ',', |c| c.is_ascii_lowercase())),
        "aud" => of(
            "aud",
            // JavaScript's `\s`, which has U+FEFF and not U+0085.
            words(value, ' ', |c| {
                c == '\u{85}' || !(c.is_whitespace() || c == '\u{feff}')
            }),
        ),
        "act" => {
            let read = b64u_json(value).filter(|act| !act.is_null())?;
            let chain = actor_chain(Some(&read)).filter(|c| !c.is_empty())?;
            of("act", Some(nest_actors(&chain)))
        }
        "access" => {
            let read = b64u_json(value)?;
            of("access", normalise(Some(&read)).ok().map(Json::Array))
        }
        _ => None,
    }
}

fn b64u_of(value: &Json) -> String {
    URL_SAFE_NO_PAD.encode(js::stringify(value))
}

/// `caveatsFor(model)`: a valid model as caveats that read back as it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn caveats_for(model: &Json) -> Result<Vec<String>, Refusal> {
    let text = |name: &str| js::string_of(model.get(name));
    let given = |name: &str| !model[name].is_null();
    let list = |name: &str, between: &str| {
        js::string_list(&model[name])
            .unwrap_or_default()
            .join(between)
    };
    let mut out = vec![
        format!("gnap:iss={}", text("iss")),
        format!("gnap:iat={}", text("iat")),
    ];
    if given("sub") {
        out.push(format!("gnap:sub={}", text("sub")));
    }
    out.push(format!("gnap:client={}", text("instanceId")));
    out.push(match Confirmation::from_json(&model["cnf"]) {
        Ok(cnf) => format!("gnap:cnf={}", cnf.to_text()),
        Err(_) => "gnap:bearer".to_string(),
    });
    let flags = list("flags", ",");
    if !flags.is_empty() {
        out.push(format!("gnap:flags={flags}"));
    }
    if given("label") {
        out.push(format!("gnap:label={}", text("label")));
    }
    out.push(format!("gnap:exp<{}", text("exp")));
    if given("nbf") {
        out.push(format!("gnap:nbf>={}", text("nbf")));
    }
    let audience = list("aud", " ");
    if !audience.is_empty() {
        out.push(format!("gnap:aud={audience}"));
    }
    if given("grant") {
        out.push(format!("gnap:grant={}", text("grant")));
    }
    if given("act") {
        out.push(format!("gnap:act={}", b64u_of(&model["act"])));
    }
    out.push(format!("gnap:access={}", b64u_of(&model["access"])));
    let conditions: Vec<Option<&str>> =
        out.iter().map(|one| Some(one.as_str())).collect();
    let same = read_caveats(&conditions, &text("jti"))
        .is_ok_and(|read| js::canonical(&read.model) == js::canonical(model));
    if !same {
        return refuse(
            codes::STS_GNAP_0310,
            "the token model cannot be written as macaroon caveats that read \
             back as the same model (an audience with whitespace in it, a \
             label with a control character, for example).",
        );
    }
    Ok(out)
}

struct Read {
    model: Json,
    narrowed: Narrowed,
    attenuated: bool,
}

fn read_caveats(
    conditions: &[Option<&str>],
    jti: &str,
) -> Result<Read, Refusal> {
    let mut authority = serde_json::Map::new();
    let mut audience: Vec<Vec<String>> = Vec::new();
    let mut access = Vec::new();
    let mut exp: Option<i64> = None;
    let mut nbf: Option<i64> = None;
    let mut boundary = None;
    for (i, text) in conditions.iter().enumerate() {
        let Some(caveat) = text.and_then(parse_caveat) else {
            return refuse(
                codes::STS_GNAP_0315,
                format!(
                    "macaroon caveat {i} is not in this service's caveat \
                     grammar, and an unknown caveat is never skipped."
                ),
            );
        };
        if boundary.is_some() {
            if !ATTENUATING.contains(&caveat.kind) {
                return refuse(
                    codes::STS_GNAP_0316,
                    format!(
                        "macaroon caveat {i} (gnap:{}) follows the authority \
                         section, where only exp, nbf, aud and access may be \
                         added.",
                        caveat.kind
                    ),
                );
            }
        } else {
            let (kind, value) = match caveat.kind {
                "bearer" => ("cnf", Json::Null),
                kind => (kind, caveat.value.clone()),
            };
            if authority.contains_key(kind) {
                return refuse(
                    codes::STS_GNAP_0316,
                    format!(
                        "the macaroon's authority section repeats gnap:{kind}."
                    ),
                );
            }
            authority.insert(kind.to_string(), value);
            if kind == "access" {
                boundary = Some(i);
            }
        }
        match caveat.kind {
            "aud" => audience.push(
                js::string_list(&caveat.value)
                    .unwrap_or_default()
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            ),
            "access" => access.push(caveat.value),
            "exp" => {
                let at = caveat.value.as_i64();
                exp = exp.or(at).min(at);
            }
            "nbf" => nbf = nbf.max(caveat.value.as_i64()),
            _ => {}
        }
    }
    let missing: Vec<&str> = ["iss", "iat", "client", "exp", "cnf", "access"]
        .into_iter()
        .filter(|k| !authority.contains_key(*k))
        .collect();
    if !missing.is_empty() {
        return refuse(
            codes::STS_GNAP_0316,
            format!(
                "the macaroon's authority section lacks gnap:{}.",
                missing.join(", gnap:")
            ),
        );
    }
    let of = |name: &str| authority.get(name).cloned().unwrap_or(Json::Null);
    let list = |name: &str| authority.get(name).cloned().unwrap_or(json!([]));
    let model = json!({
        "jti": jti, "iss": of("iss"), "sub": of("sub"), "aud": list("aud"),
        "instanceId": of("client"), "access": of("access"),
        "flags": list("flags"), "cnf": of("cnf"), "iat": of("iat"),
        "nbf": of("nbf"), "exp": of("exp"), "label": of("label"),
        "act": of("act"), "grant": of("grant"),
    });
    let model = match access::validate_model(&model) {
        Ok(model) => model,
        Err(e) => {
            return refuse(
                codes::STS_GNAP_0316,
                format!(
                    "the macaroon's authority section is not a valid token \
                     model: {}",
                    e.why
                ),
            )
        }
    };
    Ok(Read {
        model,
        narrowed: Narrowed {
            exp,
            nbf,
            audience: Some(audience),
            access: Some(access),
        },
        attenuated: boundary.is_some_and(|at| at + 1 < conditions.len()),
    })
}

// ---------------------------------------------------------------------------
// The token.
// ---------------------------------------------------------------------------

fn usable(root_key: &[u8]) -> Result<(), Refusal> {
    if root_key.len() < MIN_ROOT_KEY_BYTES {
        return refuse(
            codes::STS_GNAP_0310,
            format!(
                "a macaroon root key must be at least {MIN_ROOT_KEY_BYTES} \
                 bytes."
            ),
        );
    }
    Ok(())
}

/// `mint(model, { rootKey, location })`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn mint(
    model: &Json,
    root_key: &[u8],
    location: Option<&str>,
) -> Result<Minted, Refusal> {
    let model = validate_model(model)?;
    usable(root_key)?;
    let caveats = caveats_for(&model)?;
    let jti = js::string_of(model.get("jti"));
    let iss = js::string_of(model.get("iss"));
    let minted = Macaroon::mint(
        root_key,
        &format!("{IDENTIFIER_PREFIX}{jti}"),
        location.unwrap_or(&iss),
        &caveats,
    );
    match minted {
        Ok(mac) => Ok(Minted::new(
            URL_SAFE_NO_PAD.encode(mac.encode()),
            "macaroon",
            jti,
        )),
        Err(e) => {
            tracing::warn!(
                "{}macaroon minting failed: {e}",
                tag(codes::STS_GNAP_0310)
            );
            refuse(
                codes::STS_GNAP_0310,
                format!("the macaroon could not be minted: {e}"),
            )
        }
    }
}

fn import(value: &str) -> Result<Macaroon, Refusal> {
    let Some(bytes) = canonical_bytes(value) else {
        return refuse(
            codes::STS_GNAP_0311,
            "the token value is not unpadded base64url.",
        );
    };
    let mac = match Macaroon::decode(&bytes) {
        Ok(mac) => mac,
        Err(e) => {
            return refuse(
                codes::STS_GNAP_0311,
                format!(
                    "the token value is not a libmacaroons v2 binary \
                     macaroon: {e}"
                ),
            )
        }
    };
    if mac.caveats.iter().any(|c| c.vid.is_some()) {
        return refuse(
            codes::STS_GNAP_0313,
            "the macaroon carries a third-party caveat, which needs a \
             discharge macaroon this token format does not carry.",
        );
    }
    Ok(mac)
}

/// `verify(value, { rootKey }, context)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify(
    value: &str,
    root_key: &[u8],
    with: &Presentation,
) -> Result<Verified, Refusal> {
    usable(root_key)?;
    let mac = import(value)?;
    let jti = std::str::from_utf8(&mac.identifier)
        .ok()
        .and_then(|id| id.strip_prefix(IDENTIFIER_PREFIX))
        .filter(|jti| !jti.is_empty());
    let Some(jti) = jti else {
        return refuse(
            codes::STS_GNAP_0312,
            format!(
                "the macaroon identifier is not \"{IDENTIFIER_PREFIX}<jti>\", \
                 so this is not a GNAP macaroon this service minted."
            ),
        );
    };
    if !mac.verify(root_key) {
        return refuse(
            codes::STS_GNAP_0314,
            "the macaroon's HMAC chain does not verify under this \
             authorization server's root key — it was altered, a caveat was \
             removed, or another key minted it.",
        );
    }
    let conditions: Vec<Option<&str>> = mac
        .caveats
        .iter()
        .map(|c| std::str::from_utf8(&c.identifier).ok())
        .collect();
    let read = read_caveats(&conditions, jti)?;
    check_presentation(&read.model, with, &read.narrowed)?;
    Ok(Verified {
        model: read.model,
        attenuated: read.attenuated,
    })
}

/// `attenuate(value, caveats)`: narrow a token, which needs no key. A caveat
/// is its text, or one of `exp`, `nbf`, `aud` and `access` as an object.
#[tracing::instrument(level = "debug", skip_all)]
pub fn attenuate(value: &str, caveats: &[Json]) -> Result<String, Refusal> {
    if caveats.is_empty() {
        return refuse(
            codes::STS_GNAP_0317,
            "an attenuation is a non-empty array of caveats.",
        );
    }
    let mut texts = Vec::new();
    for (i, caveat) in caveats.iter().enumerate() {
        let text = caveat_text(caveat).filter(|text| {
            parse_caveat(text).is_some_and(|c| ATTENUATING.contains(&c.kind))
        });
        match text {
            Some(text) => texts.push(text),
            None => {
                return refuse(
                    codes::STS_GNAP_0317,
                    format!(
                        "attenuation {i} is not an exp, nbf, aud or access \
                         caveat in this service's grammar."
                    ),
                )
            }
        }
    }
    let mut mac = import(value)?;
    if let Err(e) = mac.narrow(&texts) {
        tracing::warn!(
            "{}macaroon attenuation failed: {e}",
            tag(codes::STS_GNAP_0317)
        );
        return refuse(
            codes::STS_GNAP_0317,
            format!("the macaroon could not be attenuated: {e}"),
        );
    }
    Ok(URL_SAFE_NO_PAD.encode(mac.encode()))
}

fn caveat_text(caveat: &Json) -> Option<String> {
    if let Some(text) = caveat.as_str() {
        return Some(text.to_string());
    }
    let object = caveat.as_object().filter(|o| o.len() == 1)?;
    let (name, value) = object.iter().next()?;
    match (name.as_str(), value) {
        ("exp", at) => Some(format!("gnap:exp<{}", js::string(at))),
        ("nbf", at) => Some(format!("gnap:nbf>={}", js::string(at))),
        ("aud", Json::Array(list)) => {
            let list: Vec<String> = list.iter().map(js::string).collect();
            Some(format!("gnap:aud={}", list.join(" ")))
        }
        ("access", rights) => Some(format!("gnap:access={}", b64u_of(rights))),
        _ => None,
    }
}
