// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_jose_cose.ts`: a W3C verifiable credential or presentation secured
//! as a JWT, an SD-JWT or a COSE_Sign1 (VC-JOSE-COSE), and the envelope that
//! carries one in a presentation.
//!
//! A verifier here takes a public key named by the caller, or one a did:key
//! or did:jwk IS; it fetches none. [`Report::verified`] is the one way from
//! what was read to a [`VerifiedDocument`].

use std::collections::{HashMap, HashSet};

use serde_json::{json, Map, Value as Json};
use sts_crypto::algorithms::{Registry, SignaturePolicy, Surface};
use sts_crypto::jws::{verify_compact_under, VerifyOptions};
use sts_crypto::jws_alg::Hash;
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_crypto::webauthn::{CoseKey, CoseOptions};
use sts_oauth::js::{iso_instant, node_base64url, node_segment_json};

use crate::cbor::{self, Cbor};
use crate::cose_sign1;
use crate::js;
use crate::jws::sign_compact;
use crate::multikey::resolve_verification_method;
use crate::ports::{CoseSigner, HeldKey, Randomness};
use crate::{VcError, VcResult};

/// The classical algorithms, in the order they are preferred.
pub const ALGORITHMS: [&str; 10] = [
    "ES256", "ES384", "ES512", "EdDSA", "PS256", "PS384", "PS512", "RS256",
    "RS384", "RS512",
];

const V2: &str = "https://www.w3.org/ns/credentials/v2";

/// How deep a payload may nest once its Disclosures are put back. Each
/// value alone is held to the JSON parser's 128.
const DISCLOSED_DEPTH: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Credential,
    Presentation,
}

impl Kind {
    #[tracing::instrument(level = "trace")]
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Credential => "vc",
            Kind::Presentation => "vp",
        }
    }

    fn word(self) -> &'static str {
        match self {
            Kind::Credential => "credential",
            Kind::Presentation => "presentation",
        }
    }
}

/// The securing mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Jwt,
    SdJwt,
    Cose,
}

/// The type header a mechanism carries for a kind.
#[tracing::instrument(level = "trace")]
pub fn media_type(form: Form, kind: Kind) -> &'static str {
    match (form, kind) {
        (Form::Jwt, Kind::Credential) => "vc+jwt",
        (Form::Jwt, Kind::Presentation) => "vp+jwt",
        (Form::SdJwt, Kind::Credential) => "vc+sd-jwt",
        (Form::SdJwt, Kind::Presentation) => "vp+sd-jwt",
        (Form::Cose, Kind::Credential) => "application/vc+cose",
        (Form::Cose, Kind::Presentation) => "application/vp+cose",
    }
}

/// The media type a `data:` URL carries.
fn data_type(form: Form, kind: Kind) -> String {
    match form {
        Form::Cose => media_type(form, kind).to_string(),
        _ => format!("application/{}", media_type(form, kind)),
    }
}

fn content_type(kind: Kind) -> &'static str {
    match kind {
        Kind::Credential => "application/vc",
        Kind::Presentation => "application/vp",
    }
}

/// `algFor()`: the algorithm a public JWK signs with here.
#[tracing::instrument(level = "debug", skip_all)]
pub fn alg_for(jwk: &Json) -> String {
    match (jwk["kty"].as_str(), jwk["crv"].as_str()) {
        (Some("AKP"), _) => js::or_empty(jwk.get("alg")),
        (Some("OKP"), _) => "EdDSA".to_string(),
        (_, Some("P-384")) => "ES384".to_string(),
        (_, Some("P-521")) => "ES512".to_string(),
        _ => "ES256".to_string(),
    }
}

/// `joseAlgorithms()`.
#[tracing::instrument(level = "debug")]
pub fn jose_algorithms(post_quantum_on: bool) -> Vec<String> {
    let mut out: Vec<String> = ALGORITHMS.map(str::to_string).to_vec();
    if post_quantum_on {
        out.extend(Registry::get().post_quantum_jose_names());
    }
    out
}

/// `coseAlgorithms()`: with the post-quantum ones a COSE_Sign1 is verified
/// with, the strongest first.
#[tracing::instrument(level = "debug")]
pub fn cose_algorithms(post_quantum_on: bool) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = ALGORITHMS.to_vec();
    if post_quantum_on {
        out.extend(["ML-DSA-87", "ML-DSA-65", "ML-DSA-44"]);
        for name in cose_sign1::algorithm_names() {
            let row = Registry::get().by_id(name);
            if row.is_some_and(|row| row.is_post_quantum())
                && !out.contains(&name)
            {
                out.push(name);
            }
        }
    }
    out
}

fn signable(policy: &dyn SignaturePolicy, alg: &str) -> VcResult<()> {
    match policy.sign_cause(Surface::Jose, alg) {
        Some(cause) => Err(VcError::coded(cause.message, cause.code)),
        None => Ok(()),
    }
}

/// Signs a document as this service's JWSs are framed: with an `iat` when it
/// has none.
async fn sign_document(
    mut document: Map<String, Json>,
    form: Form,
    kind: Kind,
    key: &dyn HeldKey,
    policy: &dyn SignaturePolicy,
    now_s: i64,
) -> VcResult<String> {
    signable(policy, key.alg())?;
    let mut header = Map::new();
    for (name, value) in [
        ("typ", media_type(form, kind)),
        ("alg", key.alg()),
        ("kid", key.kid()),
        ("cty", kind.as_str()),
    ] {
        header.insert(name.to_string(), Json::from(value));
    }
    document.entry("iat").or_insert_with(|| Json::from(now_s));
    sign_compact(header, &Json::Object(document), key).await
}

fn object(document: &Json) -> VcResult<Map<String, Json>> {
    document
        .as_object()
        .cloned()
        .ok_or_else(|| VcError::new("the document is not a JSON object."))
}

/// `secureJwt()`. The key signs with [`alg_for`] of its public half; the
/// signature is awaited CPU work.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn secure_jwt(
    document: &Json,
    kind: Kind,
    key: &dyn HeldKey,
    policy: &dyn SignaturePolicy,
    now_s: i64,
) -> VcResult<String> {
    let document = object(document)?;
    sign_document(document, Form::Jwt, kind, key, policy, now_s).await
}

/// `secureCose()`: COSE_Sign1_Tagged bytes. Awaited CPU work, whose signer
/// asks the realm's `cose` sign cause.
#[tracing::instrument(level = "debug", skip(document, signer))]
pub async fn secure_cose(
    document: &Json,
    kind: Kind,
    alg: &str,
    kid: &str,
    signer: &dyn CoseSigner,
) -> VcResult<Vec<u8>> {
    let unsigned = cose_sign1::Unsigned::new(
        alg,
        vec![
            (Cbor::Int(3), Cbor::from(content_type(kind))),
            (Cbor::Int(4), Cbor::Bytes(kid.as_bytes().to_vec())),
            (Cbor::Int(16), Cbor::from(media_type(Form::Cose, kind))),
        ],
        Vec::new(),
        js::stringify(Some(document)).into_bytes(),
    )?;
    cose_sign1::tagged(unsigned.sign(signer).await?)
}

/// One step of a disclosure path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    Name(String),
    Index(usize),
}

impl std::fmt::Display for Segment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Segment::Name(name) => f.write_str(name),
            Segment::Index(at) => write!(f, "{}", at),
        }
    }
}

/// `parsePath()`: `a.b[0].c`.
#[tracing::instrument(level = "debug")]
pub fn parse_path(path: &str) -> VcResult<Vec<Segment>> {
    let mut out = Vec::new();
    let mut rest = path;
    while !rest.is_empty() {
        let end = rest.find(['.', '[', ']']).unwrap_or(rest.len());
        if end > 0 {
            out.push(Segment::Name(rest[..end].to_string()));
            rest = &rest[end..];
            continue;
        }
        let index = rest.strip_prefix('[').and_then(|body| {
            let (digits, after) = body.split_once(']')?;
            let all = !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit());
            Some((all.then(|| digits.parse().ok()).flatten()?, after))
        });
        match index {
            Some((at, after)) => {
                out.push(Segment::Index(at));
                rest = after;
            }
            // A separator on its own says nothing.
            None => rest = &rest[1..],
        }
    }
    if out.is_empty() {
        return Err(VcError::new(format!(
            "\"{}\" is not a disclosure path.",
            path
        )));
    }
    Ok(out)
}

/// The digest of a Disclosure, as `_sd` and `...` carry it.
#[tracing::instrument(level = "trace", skip_all)]
pub fn disclosure_digest(disclosure: &str) -> String {
    sts_crypto::b64::encode(&Hash::Sha256.digest(disclosure.as_bytes()))
}

fn step<'a>(node: &'a mut Json, segment: &Segment) -> Option<&'a mut Json> {
    match (node, segment) {
        (Json::Object(map), Segment::Name(name)) => map.get_mut(name),
        (Json::Object(map), Segment::Index(at)) => map.get_mut(&at.to_string()),
        (Json::Array(list), Segment::Index(at)) => list.get_mut(*at),
        (Json::Array(list), Segment::Name(name)) => {
            let at = name.parse::<usize>().ok()?;
            (at.to_string() == *name)
                .then(|| list.get_mut(at))
                .flatten()
        }
        _ => None,
    }
}

/// `[salt, name?, value]` as a Disclosure.
#[tracing::instrument(level = "trace", skip_all)]
pub fn disclosure(salt: &[u8], name: Option<&str>, value: &Json) -> String {
    let mut parts = vec![Json::from(sts_crypto::b64::encode(salt))];
    parts.extend(name.map(Json::from));
    parts.push(value.clone());
    let text = js::stringify(Some(&Json::Array(parts)));
    sts_crypto::b64::encode(text.as_bytes())
}

/// Puts a digest in an object's `_sd`, which stays sorted.
fn add_digest(object: &mut Map<String, Json>, digest: String) {
    let mut digests: Vec<Json> =
        js::many(object.get("_sd")).into_iter().cloned().collect();
    digests.push(Json::from(digest));
    digests.sort_by_key(|one| js::text(Some(one)));
    object.insert("_sd".to_string(), Json::Array(digests));
}

/// `secureSdJwt()`: the document with each path named hidden behind a
/// Disclosure, the deepest first so that a hidden value may hold another.
/// Awaited CPU work.
#[tracing::instrument(level = "debug", skip_all, fields(paths = paths.len()))]
pub async fn secure_sd_jwt(
    document: &Json,
    kind: Kind,
    key: &dyn HeldKey,
    paths: &[&str],
    policy: &dyn SignaturePolicy,
    random: &dyn Randomness,
    now_s: i64,
) -> VcResult<String> {
    let mut payload = Json::Object(object(document)?);
    let mut parsed: Vec<Vec<Segment>> = paths
        .iter()
        .map(|path| parse_path(path))
        .collect::<VcResult<_>>()?;
    parsed.sort_by_key(|one| std::cmp::Reverse(one.len()));
    let mut out = Vec::new();
    for segments in &parsed {
        let words: Vec<String> =
            segments.iter().map(Segment::to_string).collect();
        let nothing = || {
            VcError::new(format!(
                "the disclosure path \"{}\" names nothing in the document.",
                words.join(".")
            ))
        };
        let (last, above) = segments.split_last().ok_or_else(nothing)?;
        let mut parent = &mut payload;
        for segment in above {
            parent = step(parent, segment).ok_or_else(nothing)?;
        }
        let value = step(parent, last).ok_or_else(nothing)?.clone();
        let mandatory =
            ["@context", "type", "issuer"].contains(&words[0].as_str());
        if above.is_empty() && mandatory && kind == Kind::Credential {
            return Err(VcError::new(format!(
                "\"{}\" is mandatory to disclose (VC-JOSE-COSE section \
                 3.2.1).",
                last
            )));
        }
        let salt = random.bytes(16)?;
        match (parent, last) {
            (Json::Array(list), Segment::Index(at)) => {
                let made = disclosure(&salt, None, &value);
                list[*at] = json!({ "...": disclosure_digest(&made) });
                out.push(made);
            }
            (_, Segment::Index(_)) => {
                return Err(VcError::new(format!(
                    "\"{}\" indexes a non-array.",
                    words.join(".")
                )))
            }
            (Json::Object(map), Segment::Name(name)) => {
                let made = disclosure(&salt, Some(name), &value);
                map.shift_remove(name);
                add_digest(map, disclosure_digest(&made));
                out.push(made);
            }
            // An element of an array is hidden by its index and not by a
            // name.
            _ => return Err(nothing()),
        }
    }
    let mut payload = object(&payload)?;
    payload.insert("_sd_alg".to_string(), Json::from("sha-256"));
    let jwt =
        sign_document(payload, Form::SdJwt, kind, key, policy, now_s).await?;
    let mut all = vec![jwt];
    all.extend(out);
    Ok(format!("{}~", all.join("~")))
}

/// Disclosures by digest, and what of them was used.
struct Disclosed {
    by_digest: HashMap<String, Vec<Json>>,
    used: HashSet<String>,
    seen: HashSet<String>,
}

impl Disclosed {
    fn read(disclosures: &[&str]) -> VcResult<Disclosed> {
        let mut by_digest = HashMap::new();
        for one in disclosures {
            let alphabet = one
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
            if one.is_empty() || !alphabet {
                return Err(VcError::new("a Disclosure is not base64url."));
            }
            let parsed = node_segment_json(one)
                .map_err(|_| VcError::new("a Disclosure is not JSON."))?;
            let parts = parsed
                .as_array()
                .filter(|parts| match parts.as_slice() {
                    [salt, _] => salt.is_string(),
                    [salt, name, _] => salt.is_string() && name.is_string(),
                    _ => false,
                })
                .ok_or_else(|| {
                    VcError::new(
                        "a Disclosure is [salt, name, value] or [salt, \
                         value].",
                    )
                })?;
            if parts.len() == 3 && (parts[1] == "_sd" || parts[1] == "...") {
                return Err(VcError::new(format!(
                    "a Disclosure may not name \"{}\".",
                    js::text(parts.get(1))
                )));
            }
            let digest = disclosure_digest(one);
            if by_digest.insert(digest, parts.clone()).is_some() {
                return Err(VcError::new("a Disclosure was presented twice."));
            }
        }
        Ok(Disclosed {
            by_digest,
            used: HashSet::new(),
            seen: HashSet::new(),
        })
    }

    /// The Disclosure a digest is of, which appears once.
    fn at(&mut self, digest: &str) -> VcResult<Option<Vec<Json>>> {
        if !self.seen.insert(digest.to_string()) {
            return Err(VcError::new(format!(
                "the digest {} appears twice.",
                digest
            )));
        }
        Ok(self.by_digest.get(digest).cloned())
    }

    fn walk(&mut self, node: &Json, depth: usize) -> VcResult<Json> {
        if depth > DISCLOSED_DEPTH {
            return Err(VcError::new(format!(
                "its Disclosures nest more than {} deep.",
                DISCLOSED_DEPTH
            )));
        }
        match node {
            Json::Array(list) => {
                let mut out = Vec::new();
                for element in list {
                    let hidden = element
                        .as_object()
                        .filter(|map| map.len() == 1)
                        .and_then(|map| map.get("...")?.as_str());
                    let Some(digest) = hidden else {
                        out.push(self.walk(element, depth + 1)?);
                        continue;
                    };
                    let Some(parts) = self.at(digest)? else {
                        continue;
                    };
                    let [_, value] = parts.as_slice() else {
                        return Err(VcError::new(
                            "an array element's Disclosure names a claim.",
                        ));
                    };
                    self.used.insert(digest.to_string());
                    out.push(self.walk(value, depth + 1)?);
                }
                Ok(Json::Array(out))
            }
            Json::Object(map) => self.walk_object(map, depth),
            other => Ok(other.clone()),
        }
    }

    fn walk_object(
        &mut self,
        map: &Map<String, Json>,
        depth: usize,
    ) -> VcResult<Json> {
        let mut out = Map::new();
        for (name, value) in map {
            if name != "_sd" && name != "_sd_alg" {
                out.insert(name.clone(), self.walk(value, depth + 1)?);
            }
        }
        let Some(digests) = map.get("_sd") else {
            return Ok(Json::Object(out));
        };
        let digests = digests
            .as_array()
            .ok_or_else(|| VcError::new("_sd is an array of digests."))?;
        for digest in digests {
            let digest = digest.as_str().ok_or_else(|| {
                VcError::new("a digest in _sd is not a string.")
            })?;
            let Some(parts) = self.at(digest)? else {
                continue;
            };
            let [_, name, value] = parts.as_slice() else {
                return Err(VcError::new(
                    "an object member's Disclosure names no claim.",
                ));
            };
            let name = js::text(Some(name));
            if out.contains_key(&name) {
                return Err(VcError::new(format!(
                    "the Disclosure of \"{}\" names a claim already present.",
                    name
                )));
            }
            self.used.insert(digest.to_string());
            let value = self.walk(value, depth + 1)?;
            out.insert(name, value);
        }
        Ok(Json::Object(out))
    }
}

/// `processDisclosures()` (RFC 9901 section 7.1): the payload with every
/// Disclosure put back, and every one of them used.
#[tracing::instrument(level = "debug", skip_all)]
pub fn process_disclosures(
    payload: &Json,
    disclosures: &[&str],
) -> VcResult<Json> {
    if let Some(alg) = payload.get("_sd_alg").filter(|alg| *alg != "sha-256") {
        return Err(VcError::new(format!(
            "_sd_alg \"{}\" is not one this verifier supports (sha-256).",
            js::text(Some(alg))
        )));
    }
    let mut disclosed = Disclosed::read(disclosures)?;
    let processed = disclosed.walk(payload, 0)?;
    let unused = disclosed.by_digest.len() - disclosed.used.len();
    if unused > 0 {
        return Err(VcError::new(format!(
            "{} Disclosure(s) hash to no digest in the signed payload.",
            unused
        )));
    }
    Ok(processed)
}

/// `envelope()`: a secured document as an `Enveloped…` object.
#[tracing::instrument(level = "debug", skip(secured))]
pub fn envelope(form: Form, kind: Kind, secured: &[u8]) -> Json {
    let named = data_type(form, kind);
    let data = match form {
        Form::Cose => {
            use base64::Engine as _;
            let engine = base64::engine::general_purpose::STANDARD;
            format!("{};base64,{}", named, engine.encode(secured))
        }
        _ => format!("{},{}", named, String::from_utf8_lossy(secured)),
    };
    json!({
        "@context": V2,
        "id": format!("data:{}", data),
        "type": match kind {
            Kind::Credential => "EnvelopedVerifiableCredential",
            Kind::Presentation => "EnvelopedVerifiablePresentation",
        },
    })
}

/// What a secured document is verified under.
pub struct Verifier<'a> {
    pub post_quantum_on: bool,
    /// The realm's accept lists.
    pub policy: &'a dyn SignaturePolicy,
    /// The mode's key floors.
    pub key_policy: KeyPolicy,
    pub now_ms: i64,
    pub clock_skew_s: i64,
    /// The verification method the caller names, or its JWK; without one the
    /// `kid` must be a did:key or did:jwk.
    pub verification_method: Option<&'a Json>,
}

/// What was read of a secured document, and why it does not verify.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// What it says it is.
    pub kind: Option<Kind>,
    /// The document as it was read: to be shown, and evidence of nothing
    /// until [`Report::verified`] answers it.
    pub document: Option<Json>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// A document whose signature, type and dates were checked.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedDocument {
    kind: Kind,
    document: Json,
}

impl VerifiedDocument {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn document(&self) -> &Json {
        &self.document
    }
}

impl Report {
    fn refused(why: impl Into<String>) -> Report {
        Report {
            kind: None,
            document: None,
            errors: vec![why.into()],
            warnings: Vec::new(),
        }
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// The document, when nothing was wrong with it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verified(self) -> Option<VerifiedDocument> {
        if !self.ok() {
            return None;
        }
        Some(VerifiedDocument {
            kind: self.kind?,
            document: self.document?,
        })
    }
}

/// `kindOf()`: from the type header, or from the caller where it has none.
fn kind_of(
    typ: Option<&str>,
    written: impl Fn() -> String,
    form: Form,
    expected: Option<Kind>,
) -> VcResult<Kind> {
    let (vc, vp) = (
        media_type(form, Kind::Credential),
        media_type(form, Kind::Presentation),
    );
    match typ {
        None => expected.ok_or_else(|| {
            VcError::new(
                "it carries no type header, and nothing else says whether it \
                 is a credential or a presentation.",
            )
        }),
        Some(typ) if typ == vc => Ok(Kind::Credential),
        Some(typ) if typ == vp => Ok(Kind::Presentation),
        Some(_) => Err(VcError::new(format!(
            "its type header is {}; this mechanism is {} or {} \
             (VC-JOSE-COSE section 3).",
            written(),
            vc,
            vp
        ))),
    }
}

/// `base64Strict()`: base64 or base64url, padded or not.
fn base64_strict(text: &str) -> VcResult<Vec<u8>> {
    let clean: String = text.chars().filter(|c| !js::is_space(*c)).collect();
    let body = clean
        .strip_suffix("==")
        .or_else(|| clean.strip_suffix('='))
        .unwrap_or(&clean);
    let alphabet = body.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
    });
    if body.is_empty() || !alphabet || clean.len() % 4 == 1 {
        return Err(VcError::new("the COSE value is not base64."));
    }
    Ok(node_base64url(body))
}

/// A CBOR header value in a sentence.
fn written(value: &Cbor) -> String {
    match value {
        Cbor::Text(text) => js::js_string(text),
        Cbor::Int(n) => n.to_string(),
        _ => "of another type".to_string(),
    }
}

impl Verifier<'_> {
    /// `keyFor()`.
    fn key_for(&self, kid: &str) -> VcResult<Json> {
        let Some(given) = self.verification_method else {
            if !(kid.starts_with("did:key:") || kid.starts_with("did:jwk:")) {
                return Err(VcError::new(format!(
                    "the kid \"{}\" is not a did:key or did:jwk URL, and no \
                     verification method was named; this verifier fetches no \
                     key.",
                    kid
                )));
            }
            return Ok(resolve_verification_method(kid)?.jwk);
        };
        let jwk = given
            .get("publicKeyJwk")
            .filter(|jwk| sts_oauth::js::truthy(Some(jwk)))
            .unwrap_or(given);
        let private = ["d", "priv"].iter().any(|m| jwk.get(m).is_some())
            || ["secretKeyJwk", "privateKeyJwk"]
                .iter()
                .any(|m| given.get(m).is_some());
        if !jwk.is_object() || private {
            return Err(VcError::new(
                "the verification method named carries a private key, or no \
                 public JWK; this verifier takes public keys only.",
            ));
        }
        Ok(jwk.clone())
    }

    /// `timeClaims()`.
    fn time_claims(&self, claims: &Json, report: &mut Report) {
        let now = self.now_ms.div_euclid(1000) as f64;
        let skew = self.clock_skew_s as f64;
        let instant = |seconds: f64| {
            // The range a date has; anything past it is as far as it goes.
            const LAST: f64 = 8_640_000_000_000_000.0;
            iso_instant((seconds * 1000.0).clamp(-LAST, LAST) as i64)
        };
        for name in ["exp", "nbf"] {
            let Some(value) = claims.get(name) else {
                continue;
            };
            let Some(at) = value.as_f64().filter(|at| at.is_finite()) else {
                report.errors.push(format!(
                    "{} is not a NumericDate (RFC 7519 section 2).",
                    name
                ));
                continue;
            };
            if name == "exp" && now > at + skew {
                report.errors.push(format!(
                    "it expired at {} (exp, RFC 7519 section 4.1.4).",
                    instant(at)
                ));
            } else if name == "nbf" && now + skew < at {
                report.errors.push(format!(
                    "it is not valid before {} (nbf, RFC 7519 section \
                     4.1.5).",
                    instant(at)
                ));
            }
        }
        if let Some(iat) = claims.get("iat").filter(|iat| !iat.is_number()) {
            report.warnings.push(format!(
                "iat is {}, not a NumericDate (RFC 7519 section 4.1.6); it \
                 was ignored.",
                js::stringify(Some(iat))
            ));
        }
    }

    fn read_jose(
        &self,
        form: Form,
        text: &str,
        expected: Option<Kind>,
        report: &mut Report,
    ) -> VcResult<Json> {
        let text = text.trim_matches(js::is_space);
        let mut parts = text.split('~');
        let jws = match form {
            Form::SdJwt => parts.next().unwrap_or(""),
            _ => text,
        };
        let header = node_segment_json(jws.split('.').next().unwrap_or(""))
            .map_err(|e| VcError::new(e.to_string()))?;
        if header.is_null() {
            return Err(VcError::new("its header is null."));
        }
        let typ = header.get("typ");
        // A type that is not text is none of the two, and is said as it is.
        let kind = kind_of(
            typ.map(|typ| typ.as_str().unwrap_or("")),
            || js::stringify(typ),
            form,
            expected,
        )?;
        report.kind = Some(kind);
        if let Some(cty) = header.get("cty").filter(|c| *c != kind.as_str()) {
            return Err(VcError::new(format!(
                "its cty is {}, not {}.",
                js::stringify(Some(cty)),
                kind.as_str()
            )));
        }
        let jwk = self.key_for(&js::or_empty(header.get("kid")))?;
        let key = JwsKey::from_jwk(&jwk)?;
        let algorithms = jose_algorithms(self.post_quantum_on);
        let algorithms: Vec<&str> =
            algorithms.iter().map(String::as_str).collect();
        let options = VerifyOptions {
            algorithms: &algorithms,
            empty_payload: false,
            policy: self.key_policy,
        };
        let verified = verify_compact_under(jws, &key, &options, self.policy)?;
        let mut payload = verified.claims.unwrap_or(Json::Null);
        if form == Form::SdJwt {
            let mut rest: Vec<&str> = parts.collect();
            let binding = rest.pop().ok_or_else(|| {
                VcError::new("an SD-JWT ends with \"~\" (RFC 9901 section 4).")
            })?;
            if !binding.is_empty() {
                report.warnings.push(
                    "a Key Binding JWT was presented and not checked: this \
                     verifier asked for none."
                        .to_string(),
                );
            }
            rest.retain(|one| !one.is_empty());
            payload = process_disclosures(&payload, &rest)?;
        }
        self.time_claims(&payload, report);
        Ok(payload)
    }

    fn read_cose(
        &self,
        bytes: &[u8],
        expected: Option<Kind>,
        report: &mut Report,
    ) -> VcResult<Json> {
        let peek = cbor::decode(bytes)?;
        let protected = peek
            .as_tag()
            .and_then(|tagged| tagged.value.as_array()?.first()?.as_bytes())
            .map_or(Ok(Cbor::Map(Vec::new())), cbor::decode)?;
        if protected.as_map().is_none() {
            return Err(VcError::new(
                "not a COSE_Sign1 with a protected header map.",
            ));
        }
        let typ = protected.at(16);
        let kind = kind_of(
            typ.map(|typ| typ.as_text().unwrap_or("")),
            || typ.map(written).unwrap_or_default(),
            Form::Cose,
            expected,
        )?;
        report.kind = Some(kind);
        let content = protected
            .at(3)
            .filter(|one| one.as_text() != Some(content_type(kind)));
        if let Some(content) = content {
            return Err(VcError::new(format!(
                "its content type (header 3) is {}, not {}.",
                written(content),
                content_type(kind)
            )));
        }
        let kid = match protected.at(4) {
            Some(Cbor::Bytes(kid)) => String::from_utf8_lossy(kid).into(),
            Some(Cbor::Text(kid)) => kid.clone(),
            Some(Cbor::Int(n)) if *n != 0 => n.to_string(),
            _ => String::new(),
        };
        let jwk = self.key_for(&kid)?;
        let options = CoseOptions {
            policy: self.key_policy,
            ..CoseOptions::default()
        };
        let verified = cose_sign1::verify(
            bytes,
            cose_sign1::Check {
                key: CoseKey::Jwk(&jwk),
                algorithms: &cose_algorithms(self.post_quantum_on),
                options: &options,
                policy: self.policy,
            },
        )?;
        let text = String::from_utf8_lossy(verified.payload());
        serde_json::from_str(&text).map_err(|e| VcError::new(e.to_string()))
    }

    fn report(
        &self,
        expected: Option<Kind>,
        read: impl FnOnce(&mut Report) -> VcResult<Json>,
    ) -> Report {
        let mut report = Report {
            kind: None,
            document: None,
            errors: Vec::new(),
            warnings: Vec::new(),
        };
        let document = match read(&mut report) {
            Ok(document) => document,
            Err(e) => {
                report.errors.push(e.message);
                return report;
            }
        };
        report.document = Some(document);
        if let (Some(found), Some(kind)) = (report.kind, expected) {
            if found != kind {
                report.errors.push(format!(
                    "this is a {} where a {} was expected.",
                    found.word(),
                    kind.word()
                ));
                return report;
            }
        }
        let members = report.document.as_ref().and_then(Json::as_object);
        let legacy = members.map(|document| {
            document.contains_key("vc") || document.contains_key("vp")
        });
        match legacy {
            None => report
                .errors
                .push("the payload is not a JSON object.".to_string()),
            Some(true) => report.errors.push(
                "the payload carries a \"vc\" or \"vp\" claim, which a VCDM \
                 2.0 envelope MUST NOT (VC-JOSE-COSE section 1.1.2.1)."
                    .to_string(),
            ),
            Some(false) => {}
        }
        report
    }

    /// `verify()` of a JWT or an SD-JWT, or of a COSE_Sign1 in base64. CPU
    /// work.
    #[tracing::instrument(level = "debug", skip(self, secured))]
    pub fn verify(
        &self,
        form: Form,
        secured: &str,
        expected: Option<Kind>,
    ) -> Report {
        self.report(expected, |report| match form {
            Form::Cose => {
                self.read_cose(&base64_strict(secured)?, expected, report)
            }
            _ => self.read_jose(form, secured, expected, report),
        })
    }

    /// `verify()` of a COSE_Sign1's bytes. CPU work.
    #[tracing::instrument(level = "debug", skip(self, secured))]
    pub fn verify_cose(
        &self,
        secured: &[u8],
        expected: Option<Kind>,
    ) -> Report {
        self.report(expected, |report| {
            self.read_cose(secured, expected, report)
        })
    }

    /// `verifyEnvelope()`: the document in an envelope's `data:` URL. CPU
    /// work.
    #[tracing::instrument(level = "debug", skip(self, envelope))]
    pub fn verify_envelope(&self, envelope: &Json, kind: Kind) -> Report {
        let id = js::or_empty(envelope.get("id"));
        let split = id.strip_prefix("data:").and_then(|rest| {
            let (head, body) = rest.split_once(',')?;
            match head.split_once(';') {
                None => Some((head, false, body)),
                Some((media, "base64")) => Some((media, true, body)),
                Some(_) => None,
            }
        });
        let Some((media, base64, body)) = split else {
            return Report::refused(
                "the envelope's id is not a data: URL (RFC 2397).",
            );
        };
        let form = [Form::Jwt, Form::SdJwt, Form::Cose]
            .into_iter()
            .find(|form| data_type(*form, kind) == media)
            .or_else(|| (media == "application/jwt").then_some(Form::Jwt));
        let Some(form) = form else {
            return Report::refused(format!(
                "the envelope's media type \"{}\" is not a {} securing \
                 mechanism this verifier reads.",
                media,
                kind.word()
            ));
        };
        let expected = Some(kind);
        if form == Form::Cose && !base64 {
            return match crate::did_resolver::decode_uri_component(body) {
                // `latin1`: each code unit is one byte.
                Some(text) => {
                    let bytes: Vec<u8> =
                        text.encode_utf16().map(|unit| unit as u8).collect();
                    self.verify_cose(&bytes, expected)
                }
                None => Report::refused("URI malformed"),
            };
        }
        if form != Form::Cose && base64 {
            return match base64_strict(body) {
                Ok(bytes) => self.verify(
                    form,
                    &String::from_utf8_lossy(&bytes),
                    expected,
                ),
                Err(e) => Report::refused(e.message),
            };
        }
        self.verify(form, body, expected)
    }
}
