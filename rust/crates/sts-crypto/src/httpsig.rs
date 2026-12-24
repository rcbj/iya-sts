// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! HTTP MESSAGE SIGNATURES (RFC 9421) AND CONTENT-DIGEST (RFC 9530), as
//! `common/crypto.js` verifies them: for GNAP's `httpsig` proof (RFC 9635
//! section 7.3.1), and for whatever else signs a request.
//!
//! The signature base is built here and the bytes are verified by
//! [`crate::jws`]: every algorithm of the HTTP Signature Algorithms registry
//! is one of RFC 7518's under another name, so one verifier serves both.
//! The message is a request; a component of a response is refused.
//!
//! Verifying is CPU work (rust/DESIGN.md D22): the caller runs it on the
//! crypto threads. Nothing here waits.

use std::sync::LazyLock;

use crate::algorithms::{SignaturePolicy, Surface};
use crate::jws::verify_input;
use crate::jws_alg::{Family, Hash, JwsAlg, ALGS};
use crate::keys::{peer_rsa_key_problem, JwsKey, KeyPolicy, Material};
use crate::raw_sig::public_key_from_spki;
use crate::secrets::constant_time_equals;
use regex::Regex;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;

use crate::structured_fields::{
    self as sf, Bare, InnerList, Item, Member, Params,
};

/// Why a signature or a digest is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsigRefusal {
    pub code: ErrorCode,
    pub why: String,
}

/// A value as JSON writes a string.
fn quoted(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}

type Checked<T> = Result<T, HttpsigRefusal>;

fn refuse<T>(code: ErrorCode, why: impl Into<String>) -> Checked<T> {
    let why = why.into();
    tracing::warn!("{}{why}", tag(code));
    Err(HttpsigRefusal { code, why })
}

/// A request as it arrived. Header names are compared without case; a
/// value's characters are the octets received.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    /// The absolute URI it was sent to.
    pub target_uri: &'a str,
    pub headers: &'a [(String, String)],
}

impl<'a> Request<'a> {
    /// Every line of one field, in order.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn lines(&self, name: &str) -> Vec<&'a str> {
        self.headers
            .iter()
            .filter(|h| h.0.eq_ignore_ascii_case(name))
            .map(|h| h.1.as_str())
            .collect()
    }

    /// One field's combined value, when it was sent.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn field(&self, name: &str) -> Option<String> {
        let lines = self.lines(name);
        (!lines.is_empty()).then(|| lines.join(", "))
    }
}

fn digest_of(name: &str) -> Option<Hash> {
    match name {
        "sha-256" => Some(Hash::Sha256),
        "sha-512" => Some(Hash::Sha512),
        _ => None,
    }
}

/// `verifyContentDigest(value, body, { accepted })`: every digest in an
/// accepted algorithm matches the content, and there is at least one.
#[tracing::instrument(level = "debug", skip(value, body))]
pub fn verify_content_digest(
    value: Option<&str>,
    body: &[u8],
    accepted: &[&str],
) -> Checked<Vec<String>> {
    if let Some(name) = accepted.iter().find(|a| digest_of(a).is_none()) {
        return refuse(
            codes::STS_KEYS_0107,
            format!(
                "The verifier was configured to accept the Content-Digest \
                 algorithm \"{name}\", which is not supported; only sha-256 \
                 and sha-512 are."
            ),
        );
    }
    let Some(text) = value.filter(|v| !v.trim().is_empty()) else {
        return refuse(
            codes::STS_KEYS_0108,
            "The message has no Content-Digest field to validate against \
             its content (RFC 9530 section 2).",
        );
    };
    let dictionary = match sf::parse_dictionary(text) {
        Ok(found) => found,
        Err(e) => {
            return refuse(
                codes::STS_KEYS_0109,
                format!(
                    "The Content-Digest field is not a Structured Field \
                     Dictionary: {e}"
                ),
            )
        }
    };
    let mut matched = Vec::new();
    for (name, member) in &dictionary.members {
        let Some(hash) =
            digest_of(name).filter(|_| accepted.contains(&name.as_str()))
        else {
            continue;
        };
        let Member::Item(Item {
            value: Bare::Bytes(sent),
            ..
        }) = member
        else {
            return refuse(
                codes::STS_KEYS_0110,
                format!(
                    "The Content-Digest member \"{name}\" is a {}, not the \
                     Byte Sequence RFC 9530 section 2 requires.",
                    member.kind()
                ),
            );
        };
        if !constant_time_equals(&hash.digest(body), sent) {
            return refuse(
                codes::STS_KEYS_0111,
                format!(
                    "The Content-Digest member \"{name}\" does not match the \
                     content: the body was changed, or the digest was \
                     computed over something other than the bytes sent."
                ),
            );
        }
        matched.push(name.clone());
    }
    if matched.is_empty() {
        let carried: Vec<&str> =
            dictionary.members.iter().map(|m| m.0.as_str()).collect();
        return refuse(
            codes::STS_KEYS_0112,
            format!(
                "The Content-Digest field carries no digest in an accepted \
                 algorithm ({}); it carries {}.",
                accepted.join(", "),
                if carried.is_empty() {
                    "no members".to_string()
                } else {
                    carried.join(", ")
                }
            ),
        );
    }
    Ok(matched)
}

// ---------------------------------------------------------------------------
// The signature base.
// ---------------------------------------------------------------------------

/// The Structured Field type of the fields whose type is known.
fn field_type(name: &str) -> Option<&'static str> {
    Some(match name {
        "signature"
        | "signature-input"
        | "accept-signature"
        | "content-digest"
        | "repr-digest"
        | "want-content-digest"
        | "want-repr-digest"
        | "priority" => "dictionary",
        "client-cert" => "item",
        "client-cert-chain" | "cache-status" | "proxy-status" => "list",
        _ => return None,
    })
}

const REQUEST_COMPONENTS: [&str; 8] = [
    "@method",
    "@target-uri",
    "@authority",
    "@scheme",
    "@request-target",
    "@path",
    "@query",
    "@query-param",
];

fn name_of(item: &Item) -> Option<&str> {
    match &item.value {
        Bare::String(name) => Some(name),
        _ => None,
    }
}

fn check_component(item: &Item) -> Checked<&str> {
    let Some(name) = name_of(item) else {
        return refuse(
            codes::STS_KEYS_0113,
            format!(
                "A covered component identifier is malformed: a component \
                 name is an sf-string (RFC 9421 section 2.5), and this is a \
                 {}.",
                item.value.kind()
            ),
        );
    };
    let field = !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || b"!#$%&'*+-.^_`|~".contains(&b)
        });
    if !(field || (name.starts_with('@') && name.len() > 1)) {
        return refuse(
            codes::STS_KEYS_0113,
            format!(
                "The component name \"{name}\" is neither a derived \
                 component name nor a lowercased HTTP field name (RFC 9421 \
                 sections 2.1 and 2.2)."
            ),
        );
    }
    Ok(name)
}

/// What makes two component identifiers the same: the name and the
/// parameters, in any order.
fn identity_of(item: &Item) -> (String, Vec<String>) {
    let mut params: Vec<String> = item
        .params
        .iter()
        .map(|p| sf::params_text(&vec![p.clone()]))
        .collect();
    params.sort();
    (sf::bare_text(&item.value), params)
}

fn check_params(name: &str, params: &Params, allowed: &[&str]) -> Checked<()> {
    for (key, value) in params {
        if !allowed.contains(&key.as_str()) {
            return refuse(
                codes::STS_KEYS_0114,
                format!(
                    "The parameter \"{key}\" is not understood on the \
                     component \"{name}\" (RFC 9421 section 2.5 step 2.5)."
                ),
            );
        }
        let flag = ["sf", "bs", "req", "tr"].contains(&key.as_str());
        if flag && *value != Bare::Boolean(true) {
            return refuse(
                codes::STS_KEYS_0114,
                format!(
                    "The parameter \"{key}\" on \"{name}\" is a Boolean flag \
                     and is only meaningful as true (RFC 9421 sections 2.1 \
                     and 6.5.2)."
                ),
            );
        }
        if !flag && !matches!(value, Bare::String(_)) {
            return refuse(
                codes::STS_KEYS_0114,
                format!(
                    "The parameter \"{key}\" on \"{name}\" must be a String, \
                     not a {} (RFC 9421 sections 2.1.2 and 2.2.8).",
                    value.kind()
                ),
            );
        }
    }
    Ok(())
}

struct Target<'a> {
    whole: &'a str,
    scheme: String,
    authority: String,
    path: &'a str,
    query: Option<&'a str>,
}

fn target_of(raw: &str) -> Option<Target<'_>> {
    let (scheme, rest) = raw.split_once("://")?;
    let mut letters = scheme.bytes();
    if !letters.next()?.is_ascii_alphabetic()
        || !letters.all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
    {
        return None;
    }
    let url = url::Url::parse(raw).ok()?;
    let host = url.host_str()?;
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let whole = raw.split('#').next().unwrap_or(raw);
    let rest = rest.split('#').next().unwrap_or(rest);
    let (before, query) = match rest.split_once('?') {
        Some((before, query)) => (before, Some(query)),
        None => (rest, None),
    };
    let path = before.find('/').map_or("/", |at| &before[at..]);
    Some(Target {
        whole,
        scheme: scheme.to_lowercase(),
        authority: authority.to_lowercase(),
        path,
        query,
    })
}

/// A query name or value, decoded and encoded again as RFC 9421 section
/// 2.2.8 asks.
fn recoded(text: &str) -> String {
    let bytes = text.replace('+', " ").into_bytes();
    let hex = |b: Option<&u8>| {
        b.and_then(|b| char::from(*b).to_digit(16)).map(|d| d as u8)
    };
    let mut raw = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let pair = (hex(bytes.get(at + 1)), hex(bytes.get(at + 2)));
        match (bytes[at], pair) {
            (b'%', (Some(high), Some(low))) => {
                raw.push(high << 4 | low);
                at += 3;
            }
            (b, _) => {
                raw.push(b);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&raw)
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"*-._".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn query_params(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|one| !one.is_empty())
        .map(|one| {
            let (name, value) = one.split_once('=').unwrap_or((one, ""));
            (recoded(name), recoded(value))
        })
        .collect()
}

fn derived_value(
    request: &Request,
    name: &str,
    params: &Params,
) -> Checked<String> {
    if name == "@status" {
        check_params(name, params, &["req"])?;
        return refuse(
            codes::STS_KEYS_0117,
            "@status MUST NOT be used in a request message (RFC 9421 \
             section 2.2.9).",
        );
    }
    if !REQUEST_COMPONENTS.contains(&name) {
        return refuse(
            codes::STS_KEYS_0116,
            format!(
                "The derived component \"{name}\" is not one this verifier \
                 understands (RFC 9421 sections 2.2 and 2.5)."
            ),
        );
    }
    let allowed: &[&str] = if name == "@query-param" {
        &["name", "req"]
    } else {
        &["req"]
    };
    check_params(name, params, allowed)?;
    if name == "@method" {
        if request.method.is_empty() {
            return refuse(
                codes::STS_KEYS_0118,
                "The request has no method to derive @method from.",
            );
        }
        return Ok(request.method.to_string());
    }
    let Some(target) = target_of(request.target_uri) else {
        return refuse(
            codes::STS_KEYS_0118,
            format!(
                "The request has no absolute target URI to derive {name} \
                 from (RFC 9421 section 2.2.2); got {}.",
                quoted(request.target_uri)
            ),
        );
    };
    let query = target.query;
    Ok(match name {
        "@target-uri" => target.whole.to_string(),
        "@authority" => target.authority,
        "@scheme" => target.scheme,
        "@request-target" => match query {
            Some(query) => format!("{}?{query}", target.path),
            None => target.path.to_string(),
        },
        "@path" => target.path.to_string(),
        "@query" => format!("?{}", query.unwrap_or("")),
        _ => {
            let Some(Bare::String(wanted)) = sf::param(params, "name") else {
                return refuse(
                    codes::STS_KEYS_0119,
                    "@query-param requires a name parameter (RFC 9421 \
                     section 2.2.8).",
                );
            };
            let found: Vec<String> = query_params(query.unwrap_or(""))
                .into_iter()
                .filter(|pair| pair.0 == *wanted)
                .map(|pair| pair.1)
                .collect();
            match found.as_slice() {
                [one] => one.clone(),
                [] => {
                    return refuse(
                        codes::STS_KEYS_0119,
                        format!(
                            "The query parameter \"{wanted}\" named as a \
                             covered component does not occur in the target \
                             URI (RFC 9421 section 2.2.8)."
                        ),
                    )
                }
                many => {
                    return refuse(
                        codes::STS_KEYS_0120,
                        format!(
                            "The query parameter \"{wanted}\" occurs {} \
                             times; a parameter that occurs more than once \
                             MUST NOT be covered by name (RFC 9421 section \
                             2.2.8).",
                            many.len()
                        ),
                    )
                }
            }
        }
    })
}

static FOLD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new("[ \\t]*\\r?\\n[ \\t]+")
        .map_err(|e| tracing::error!("the folding pattern: {e}"))
        .ok()
});

fn normalized(line: &str) -> String {
    let line = line.trim_matches([' ', '\t', '\r', '\n']);
    match FOLD.as_ref().filter(|_| line.contains('\n')) {
        Some(fold) => fold.replace_all(line, " ").into_owned(),
        None => line.to_string(),
    }
}

fn field_value(
    request: &Request,
    name: &str,
    params: &Params,
) -> Checked<String> {
    check_params(name, params, &["sf", "key", "bs", "req", "tr"])?;
    let has = |flag: &str| sf::param(params, flag).is_some();
    if has("tr") {
        return refuse(
            codes::STS_KEYS_0121,
            format!(
                "The component \"{name}\";tr names a trailer field, and \
                 trailers are not part of the message this verifier is given \
                 (RFC 9421 section 2.1.4)."
            ),
        );
    }
    let key = match sf::param(params, "key") {
        Some(Bare::String(key)) => Some(key),
        _ => None,
    };
    let strict = has("sf");
    if has("bs") && (strict || key.is_some()) {
        return refuse(
            codes::STS_KEYS_0122,
            format!(
                "The component \"{name}\" combines ;bs with {}, which are \
                 mutually incompatible (RFC 9421 sections 2.1 and 2.5 step \
                 2.5).",
                if strict { ";sf" } else { ";key" }
            ),
        );
    }
    let lines = request.lines(name);
    if lines.is_empty() {
        return refuse(
            codes::STS_KEYS_0123,
            format!(
                "The HTTP field \"{name}\" is a covered component and is not \
                 present in the message (RFC 9421 section 2.5)."
            ),
        );
    }
    let lines: Vec<String> = lines.into_iter().map(normalized).collect();
    if has("bs") {
        let items: Vec<Member> = lines
            .iter()
            .map(|line| {
                Member::Item(Item {
                    // Each character is the octet received.
                    value: Bare::Bytes(
                        line.chars().map(|c| c as u32 as u8).collect(),
                    ),
                    params: Vec::new(),
                })
            })
            .collect();
        return Ok(sf::list_text(&items));
    }
    let combined = lines.join(", ");
    if !strict && key.is_none() {
        return Ok(combined);
    }
    let kind = field_type(name);
    let Some(kind) = kind.filter(|k| key.is_none() || *k == "dictionary")
    else {
        return refuse(
            codes::STS_KEYS_0124,
            format!(
                "The component \"{name}\" asks for {}, and \"{name}\" is {} \
                 (RFC 9421 sections 2.1.1 and 2.1.2).",
                if key.is_some() { ";key" } else { ";sf" },
                match kind {
                    Some(kind) =>
                        format!("a Structured Field {kind}, not a Dictionary"),
                    None => "not a Structured Field type this verifier knows"
                        .to_string(),
                }
            ),
        );
    };
    let read = match (key, kind) {
        (Some(key), _) => match sf::parse_dictionary(&combined) {
            Ok(found) => match found.get(key) {
                Some(member) => Ok(sf::member_text(member)),
                None => {
                    return refuse(
                        codes::STS_KEYS_0125,
                        format!(
                            "The Dictionary field \"{name}\" has no member \
                             \"{key}\", which is a covered component (RFC \
                             9421 section 2.1.2)."
                        ),
                    )
                }
            },
            Err(e) => Err(e),
        },
        (None, "dictionary") => {
            sf::parse_dictionary(&combined).map(|d| sf::dictionary_text(&d))
        }
        (None, "list") => sf::parse_list(&combined).map(|l| sf::list_text(&l)),
        (None, _) => sf::parse_item(&combined).map(|i| sf::item_text(&i)),
    };
    read.or_else(|e| {
        refuse(
            codes::STS_KEYS_0126,
            format!(
                "The field \"{name}\" does not parse as a Structured Field \
                 {kind}: {e}"
            ),
        )
    })
}

/// `httpSignatureComponentValue(message, component)`.
#[tracing::instrument(level = "trace", skip_all)]
pub fn component_value(request: &Request, item: &Item) -> Checked<String> {
    let name = check_component(item)?;
    if name == "@signature-params" {
        return refuse(
            codes::STS_KEYS_0127,
            "@signature-params MUST NOT be listed among the covered \
             components; it is always the last line of the signature base \
             (RFC 9421 section 2.3).",
        );
    }
    if sf::param(&item.params, "req").is_some() {
        return refuse(
            codes::STS_KEYS_0115,
            format!(
                "The component \"{name}\";req names a value from the request \
                 a RESPONSE answers, and this message is a request; a \
                 signature targeting a request MUST NOT use ;req (RFC 9421 \
                 section 2.4)."
            ),
        );
    }
    let value = if name.starts_with('@') {
        derived_value(request, name, &item.params)?
    } else {
        field_value(request, name, &item.params)?
    };
    if value
        .chars()
        .any(|c| !(c == '\t' || (' '..='~').contains(&c)))
    {
        return refuse(
            codes::STS_KEYS_0128,
            format!(
                "The value of the component \"{name}\" contains a newline or \
                 a character outside ASCII, which a signature base may not \
                 (RFC 9421 sections 2 and 2.5 step 4); ;bs exists for such a \
                 field."
            ),
        );
    }
    Ok(value)
}

/// A response as it is sent, and the request it answers.
#[derive(Debug, Clone, Copy)]
pub struct Response<'a> {
    pub status: u16,
    pub headers: &'a [(String, String)],
    pub request: &'a Request<'a>,
}

impl Response<'_> {
    fn value(&self, item: &Item) -> Checked<String> {
        let name = check_component(item)?;
        // RFC 9421 section 2.4: a value of the request, by the same rules.
        if sf::param(&item.params, "req").is_some() {
            let mut of_request = item.clone();
            of_request.params.retain(|(key, _)| key != "req");
            return component_value(self.request, &of_request);
        }
        if name == "@status" {
            check_params(name, &item.params, &["req"])?;
            return Ok(self.status.to_string());
        }
        // `component_value()` of a message with nothing but fields refuses
        // the derived components a response does not have.
        let fields = Request {
            method: "",
            target_uri: "",
            headers: self.headers,
        };
        component_value(&fields, item)
    }
}

/// `httpSignatureBase(message, covered)` of a response: the bytes its
/// signature is over.
#[tracing::instrument(level = "debug", skip_all)]
pub fn response_base(
    response: &Response,
    covered: &InnerList,
) -> Checked<String> {
    base_of(covered, |item| response.value(item))
}

/// `contentDigest(body, 'sha-256')`: a Content-Digest field (RFC 9530).
#[tracing::instrument(level = "debug", skip_all)]
pub fn content_digest(body: &[u8]) -> String {
    let digest = Hash::Sha256.digest(body);
    format!("sha-256={}", sf::bare_text(&Bare::Bytes(digest)))
}

/// A signature's two fields, `Signature-Input` and `Signature`, under one
/// label.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signature_fields(
    label: &str,
    covered: &InnerList,
    signature: Vec<u8>,
) -> (String, String) {
    (
        format!("{label}={}", sf::inner_list_text(covered)),
        format!("{label}={}", sf::bare_text(&Bare::Bytes(signature))),
    )
}

fn check_signature_params(params: &Params) -> Checked<()> {
    for (name, value) in params {
        let (want, holds) = match name.as_str() {
            "created" | "expires" => {
                ("an Integer", matches!(value, Bare::Integer(_)))
            }
            "nonce" | "alg" | "keyid" | "tag" => {
                ("a String", matches!(value, Bare::String(_)))
            }
            _ => continue,
        };
        if !holds {
            return refuse(
                codes::STS_KEYS_0129,
                format!(
                    "The signature parameter \"{name}\" must be {want}, not a \
                     {} (RFC 9421 section 2.3).",
                    value.kind()
                ),
            );
        }
        if matches!(value, Bare::Integer(n) if *n < 0) {
            return refuse(
                codes::STS_KEYS_0129,
                format!(
                    "The signature parameter \"{name}\" is a negative UNIX \
                     timestamp (RFC 9421 section 2.3)."
                ),
            );
        }
    }
    Ok(())
}

/// `httpSignatureBase(message, covered)`: the bytes a signature is over,
/// for the components and parameters of one Signature-Input member.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signature_base(
    request: &Request,
    covered: &InnerList,
) -> Checked<String> {
    base_of(covered, |item| component_value(request, item))
}

fn base_of(
    covered: &InnerList,
    value_of: impl Fn(&Item) -> Checked<String>,
) -> Checked<String> {
    check_signature_params(&covered.params)?;
    let mut seen = Vec::new();
    let mut lines = Vec::new();
    for item in &covered.items {
        check_component(item)?;
        let identity = identity_of(item);
        if seen.contains(&identity) {
            return refuse(
                codes::STS_KEYS_0130,
                format!(
                    "The component {} is covered more than once; each \
                     component identifier MUST occur only once (RFC 9421 \
                     sections 2 and 2.5 step 2.1).",
                    sf::item_text(item)
                ),
            );
        }
        seen.push(identity);
        let value = value_of(item)?;
        lines.push(format!("{}: {value}", sf::item_text(item)));
    }
    lines.push(format!(
        "\"@signature-params\": {}",
        sf::inner_list_text(covered)
    ));
    Ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// The algorithms and the keys they take.
// ---------------------------------------------------------------------------

/// Whether this realm signs a message with an algorithm, asked before the
/// key is used (`signHttpMessage()`).
#[tracing::instrument(level = "debug", skip(policy))]
pub fn signable(name: &str, policy: &dyn SignaturePolicy) -> Checked<()> {
    if algorithm(name).is_none() {
        return refuse(
            codes::STS_KEYS_0134,
            format!("The signature algorithm {name} is not supported."),
        );
    }
    match policy.sign_cause(Surface::Httpsig, name) {
        Some(cause) => refuse(cause.code, cause.message),
        None => Ok(()),
    }
}

/// One algorithm: an HTTP Signature Algorithms name, or a JWS one (RFC 9421
/// section 3.3.7).
struct Algorithm {
    jws: &'static JwsAlg,
    /// Where it is defined, for a sentence about its key.
    cite: String,
    /// Ed25519 only, where the JWS name takes either curve.
    ed25519_only: bool,
}

const REGISTERED: [(&str, &str, &str); 6] = [
    ("rsa-pss-sha512", "PS512", "RFC 9421 section 3.3.1"),
    ("rsa-v1_5-sha256", "RS256", "RFC 9421 section 3.3.2"),
    ("hmac-sha256", "HS256", "RFC 9421 section 3.3.3"),
    ("ecdsa-p256-sha256", "ES256", "RFC 9421 section 3.3.4"),
    ("ecdsa-p384-sha384", "ES384", "RFC 9421 section 3.3.5"),
    ("ed25519", "EdDSA", "RFC 9421 section 3.3.6"),
];

fn algorithm(name: &str) -> Option<Algorithm> {
    if let Some((_, jws, cite)) = REGISTERED.iter().find(|r| r.0 == name) {
        return Some(Algorithm {
            jws: JwsAlg::by_name(jws)?,
            cite: (*cite).to_string(),
            ed25519_only: name == "ed25519",
        });
    }
    Some(Algorithm {
        jws: ALGS.iter().find(|row| row.name == name)?,
        cite: format!("RFC 9421 section 3.3.7, {name}"),
        ed25519_only: false,
    })
}

/// Node's name for a public key's type, and its curve.
fn describe_key(key: &JwsKey) -> Option<(String, String, u32)> {
    let public = key.public_key().ok()?;
    let spki = public.public_key_to_der().ok()?;
    let found = public_key_from_spki(&spki);
    Some((found.kind.to_string(), found.curve, public.bits()))
}

fn check_key(
    name: &str,
    entry: &Algorithm,
    key: &JwsKey,
    policy: &dyn SignaturePolicy,
) -> Checked<()> {
    let no = |why: String| refuse(codes::STS_KEYS_0131, why);
    let problem = match entry.jws.family {
        Family::MlDsa { .. } | Family::SlhDsa { .. } | Family::Composite(_) => {
            let holds = matches!(&key.material, Material::Akp { alg, .. }
                if alg.as_deref().is_none_or(|a| a == name));
            if !holds {
                return no(format!(
                    "{name} needs an AKP JWK for {name} or the public key as \
                     bytes, and the key given is not one (RFC 9964)."
                ));
            }
            return Ok(());
        }
        Family::Hmac(hash) => {
            let Material::Secret(secret) = &key.material else {
                return no(format!(
                    "{name} needs a shared secret (a Buffer), and the key \
                     given is not one."
                ));
            };
            if secret.len() < hash.output_len() {
                return no(format!(
                    "{name} needs a secret of at least {} octets, the size \
                     of its hash; this one has {} (RFC 7518 section 3.2).",
                    hash.output_len(),
                    secret.len()
                ));
            }
            return Ok(());
        }
        ref asymmetric => {
            let Some((kind, curve, bits)) = describe_key(key) else {
                return no(format!(
                    "{name} needs a public asymmetric KeyObject, and the key \
                     given is not one."
                ));
            };
            match asymmetric {
                Family::Rsa(_) | Family::RsaPss(_) if kind != "rsa" => {
                    Some(format!("is a {kind} key, not an RSA key"))
                }
                Family::Rsa(_) | Family::RsaPss(_) if bits < 2048 => {
                    Some(format!(
                        "is an RSA key of {bits} bits, under the 2048 RFC \
                         7518 section 3.3 requires"
                    ))
                }
                Family::Rsa(_) | Family::RsaPss(_) => {
                    let keys = policy.key_policy().unwrap_or(KeyPolicy::STRICT);
                    key.public_key()
                        .ok()
                        .and_then(|public| {
                            peer_rsa_key_problem(&public, false, keys, policy)
                        })
                        .map(|weak| format!("is {weak}"))
                }
                Family::Ec { curve: wanted, .. } => {
                    let wanted = wanted.short_name().unwrap_or("");
                    (kind != "ec" || curve != wanted).then(|| {
                        let gap = if curve.is_empty() { "" } else { " " };
                        format!(
                            "is a {kind}{gap}{curve} key, not an EC key on \
                             {wanted}"
                        )
                    })
                }
                _ => {
                    let curves: &[&str] = if entry.ed25519_only {
                        &["ed25519"]
                    } else {
                        &["ed25519", "ed448"]
                    };
                    (!curves.contains(&kind.as_str())).then(|| {
                        format!("is a {kind} key, not {}", curves.join(" or "))
                    })
                }
            }
        }
    };
    match problem {
        Some(problem) => {
            no(format!("The key for {name} {problem} ({}).", entry.cite))
        }
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// The signatures of a message, and their verification.
// ---------------------------------------------------------------------------

/// One signature of a message, read and not verified.
#[derive(Debug, Clone, PartialEq)]
pub struct Signature {
    pub label: String,
    pub covered: InnerList,
    pub value: Vec<u8>,
}

impl Signature {
    /// Its `tag` parameter.
    // A hot path; no span.
    pub fn tag(&self) -> Option<&str> {
        self.text("tag")
    }

    /// Its `keyid` parameter.
    // A hot path; no span.
    pub fn key_id(&self) -> Option<&str> {
        self.text("keyid")
    }

    fn text(&self, name: &str) -> Option<&str> {
        match sf::param(&self.covered.params, name) {
            Some(Bare::String(text) | Bare::Token(text)) => Some(text),
            _ => None,
        }
    }

    fn integer(&self, name: &str) -> Option<i64> {
        match sf::param(&self.covered.params, name) {
            Some(Bare::Integer(n)) => Some(*n),
            _ => None,
        }
    }

    fn component_ids(&self) -> Vec<String> {
        self.covered.items.iter().map(sf::item_text).collect()
    }
}

fn labels_of(request: &Request, name: &str) -> Checked<sf::Dictionary> {
    let Some(text) = request.field(name) else {
        return Ok(sf::Dictionary::default());
    };
    let found = match sf::parse_dictionary(&text) {
        Ok(found) => found,
        Err(e) => {
            return refuse(
                codes::STS_KEYS_0138,
                format!(
                    "The {name} field is not a Structured Field Dictionary \
                     (RFC 9421 section 4): {e}"
                ),
            )
        }
    };
    if let Some(twice) = found.duplicates.first() {
        return refuse(
            codes::STS_KEYS_0139,
            format!(
                "The {name} field uses the label \"{twice}\" more than once; \
                 labels MUST be unique across all field values (RFC 9421 \
                 sections 4.1 and 4.2)."
            ),
        );
    }
    Ok(found)
}

/// `parseHttpSignatures(message)`: every signature a request carries, in
/// Signature-Input's order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse_signatures(request: &Request) -> Checked<Vec<Signature>> {
    let inputs = labels_of(request, "signature-input")?;
    let values = labels_of(request, "signature")?;
    if inputs.members.is_empty() && values.members.is_empty() {
        return refuse(
            codes::STS_KEYS_0140,
            "The message carries no HTTP message signature: it has no \
             Signature-Input and no Signature field (RFC 9421 section 4).",
        );
    }
    let mut labels: Vec<&str> =
        inputs.members.iter().map(|m| m.0.as_str()).collect();
    for (label, _) in &values.members {
        if !labels.contains(&label.as_str()) {
            labels.push(label);
        }
    }
    let mut out = Vec::new();
    for label in labels {
        let (input, value) = match (inputs.get(label), values.get(label)) {
            (Some(input), Some(value)) => (input, value),
            (input, _) => {
                let (held, missing) = if input.is_none() {
                    ("Signature", "Signature-Input")
                } else {
                    ("Signature-Input", "Signature")
                };
                return refuse(
                    codes::STS_KEYS_0141,
                    format!(
                        "The signature label \"{label}\" is present in the \
                         {held} field and not in the {missing} field; the \
                         presence of a label in one field but not the other \
                         is an error (RFC 9421 section 4)."
                    ),
                );
            }
        };
        let covered = match input {
            Member::InnerList(list)
                if list.items.iter().all(|i| name_of(i).is_some()) =>
            {
                list.clone()
            }
            _ => {
                return refuse(
                    codes::STS_KEYS_0142,
                    format!(
                        "The Signature-Input member \"{label}\" is not an \
                         Inner List of String component identifiers (RFC \
                         9421 section 4.1)."
                    ),
                )
            }
        };
        let Member::Item(Item {
            value: Bare::Bytes(value),
            ..
        }) = value
        else {
            return refuse(
                codes::STS_KEYS_0142,
                format!(
                    "The Signature member \"{label}\" is not a Byte Sequence \
                     (RFC 9421 section 4.2)."
                ),
            );
        };
        out.push(Signature {
            label: label.to_string(),
            covered,
            value: value.clone(),
        });
    }
    Ok(out)
}

/// What a signature is held to (RFC 9635 section 7.3.1): a `created` time
/// within `max_age_s` of now either way, no `alg` parameter, and the tag.
pub struct Expectation<'a> {
    pub tag: &'a str,
    /// The `keyid` the key is known by, when it has one.
    pub keyid: Option<&'a str>,
    /// The key, when there is one to verify with.
    pub key: Option<&'a JwsKey>,
    pub algorithm: Option<&'a str>,
    pub now: i64,
    pub max_age_s: i64,
    /// The components it has to cover.
    pub components: &'a [&'a str],
    pub policy: &'a dyn SignaturePolicy,
}

/// A signature that verified.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedSignature {
    pub label: String,
    pub algorithm: String,
    pub components: Vec<Item>,
    pub nonce: Option<String>,
}

/// `verifyHttpMessage(message, { require: 'any', … })`: every signature
/// with the tag that verifies, or why the first of them did not.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify(
    request: &Request,
    expect: &Expectation,
) -> Checked<Vec<VerifiedSignature>> {
    let all = parse_signatures(request)?;
    let tagged: Vec<&Signature> = all
        .iter()
        .filter(|s| s.text("tag") == Some(expect.tag))
        .collect();
    if tagged.is_empty() {
        let present: Vec<String> = all
            .iter()
            .map(|s| s.text("tag").map_or("null".to_string(), quoted))
            .collect();
        return refuse(
            codes::STS_KEYS_0144,
            format!(
                "No signature in the message carries tag=\"{}\"; the tags \
                 present are [{}] (RFC 9421 section 3.2.1).",
                expect.tag,
                present.join(",")
            ),
        );
    }
    let mut verified = Vec::new();
    let mut first = None;
    for one in tagged {
        match verify_one(request, one, expect) {
            Ok(good) => verified.push(good),
            Err(why) => {
                first.get_or_insert(why);
            }
        }
    }
    match first.filter(|_| verified.is_empty()) {
        Some(why) => Err(why),
        None => Ok(verified),
    }
}

fn check_age(one: &Signature, expect: &Expectation) -> Checked<()> {
    let label = &one.label;
    let Some(created) = one.integer("created") else {
        return refuse(
            codes::STS_KEYS_0146,
            format!(
                "The signature \"{label}\" has no created parameter, and its \
                 age must be checked (RFC 9421 section 3.2.1)."
            ),
        );
    };
    let (now, most) = (expect.now, expect.max_age_s);
    if now - created > most {
        return refuse(
            codes::STS_KEYS_0147,
            format!(
                "The signature \"{label}\" was created {} seconds ago, more \
                 than the {most} allowed.",
                now - created
            ),
        );
    }
    if created - now > most {
        return refuse(
            codes::STS_KEYS_0148,
            format!(
                "The signature \"{label}\" claims to be created {} seconds in \
                 the future, more than the {most} of clock skew allowed.",
                created - now
            ),
        );
    }
    match one.integer("expires").filter(|at| now >= *at) {
        Some(expires) => refuse(
            codes::STS_KEYS_0149,
            format!(
                "The signature \"{label}\" expired {} seconds ago (RFC 9421 \
                 section 2.3, expires).",
                now - expires
            ),
        ),
        None => Ok(()),
    }
}

fn verify_one(
    request: &Request,
    one: &Signature,
    expect: &Expectation,
) -> Checked<VerifiedSignature> {
    let label = &one.label;
    check_signature_params(&one.covered.params)?;
    if sf::param(&one.covered.params, "alg").is_some() {
        return refuse(
            codes::STS_KEYS_0145,
            format!(
                "The signature \"{label}\" carries the alg parameter, which \
                 this application forbids (RFC 9635 section 7.3.1: \"The \
                 explicit alg signature parameter MUST NOT be included\")."
            ),
        );
    }
    check_age(one, expect)?;
    let covered: Vec<_> = one.covered.items.iter().map(identity_of).collect();
    for name in expect.components {
        let wanted = Item {
            value: Bare::String((*name).to_string()),
            params: Vec::new(),
        };
        if !covered.contains(&identity_of(&wanted)) {
            return refuse(
                codes::STS_KEYS_0150,
                format!(
                    "The signature \"{label}\" does not cover the required \
                     component {}; it covers ({}) (RFC 9421 section 3.2 step \
                     4).",
                    sf::item_text(&wanted),
                    one.component_ids().join(" ")
                ),
            );
        }
    }
    let keyid = one.text("keyid");
    let named = expect.keyid.is_none_or(|known| keyid == Some(known));
    let Some(key) = expect.key.filter(|_| named) else {
        let said = keyid
            .map(|id| format!(" (keyid=\"{id}\")"))
            .unwrap_or_default();
        return refuse(
            codes::STS_KEYS_0151,
            format!(
                "No verification key is known for the signature \"{label}\"\
                 {said}; an unknown or untrusted key MUST fail (RFC 9421 \
                 section 3.2 step 5)."
            ),
        );
    };
    let known = expect
        .algorithm
        .and_then(|name| algorithm(name).map(|entry| (name, entry)));
    let Some((name, entry)) = known else {
        return refuse(
            codes::STS_KEYS_0134,
            format!(
                "The signature algorithm {} is not supported.",
                expect.algorithm.map_or("null".to_string(), quoted)
            ),
        );
    };
    if let Some(cause) = expect.policy.accept_cause(Surface::Httpsig, name) {
        return refuse(cause.code, cause.message);
    }
    if let Some(misuse) = key.use_problem() {
        return refuse(
            codes::STS_KEYS_0131,
            format!("The key for {name} cannot be read: the JWK is {misuse}."),
        );
    }
    check_key(name, &entry, key, expect.policy)?;
    let base = signature_base(request, &one.covered)?;
    let keys = expect.policy.key_policy().unwrap_or(KeyPolicy::STRICT);
    let good =
        verify_input(entry.jws.name, key, base.as_bytes(), &one.value, keys);
    match good {
        Ok(true) => {}
        Ok(false) => return unverified(label, name),
        // An ECDSA signature of another length is one that does not verify.
        Err(e) if matches!(entry.jws.family, Family::Ec { .. }) => {
            tracing::debug!("verify_one(): {e}");
            return unverified(label, name);
        }
        Err(e) => {
            return refuse(
                codes::STS_KEYS_0136,
                format!(
                    "Verifying with {name} failed inside the cryptographic \
                     library: {e}"
                ),
            )
        }
    }
    Ok(VerifiedSignature {
        label: label.clone(),
        algorithm: name.to_string(),
        components: one.covered.items.clone(),
        nonce: one
            .text("nonce")
            .filter(|n| !n.is_empty())
            .map(str::to_string),
    })
}

fn unverified<T>(label: &str, name: &str) -> Checked<T> {
    refuse(
        codes::STS_KEYS_0153,
        format!(
            "The signature \"{label}\" does not verify with {name} over the \
             signature base rebuilt from the message: the message was \
             changed, or it was signed with a different key (RFC 9421 \
             section 3.2 step 8)."
        ),
    )
}
