// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AUTHORIZATION CAPABILITY ACCESS TOKENS (`gnap/token_zcap.ts`): a token
//! model as a capability this service's controller delegates once from a
//! root it controls, and the model read back from it.
//!
//! The delegation proof — the Data Integrity cryptosuites, the Ed25519-2020
//! suite and the capability chain rules — is a trait: nothing in the
//! workspace is one yet. Signing is an awaited step of its own and CPU work
//! (rust/DESIGN.md D22).

use std::future::Future;
use std::sync::LazyLock;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_pki::foreign::iso_ms;
use url::Url;

use crate::access::{
    check_presentation, validate_model, Confirmation, Narrowed, Presentation,
};
use crate::js;
use crate::limits;
use crate::refusal::Refusal;
use crate::tokens::{Minted, Verified};

/// The suite kept for compatibility, over JSON-LD.
pub const LEGACY_SUITE: &str = "Ed25519Signature2020";
/// The default suite.
pub const DEFAULT_CRYPTOSUITE: &str = "eddsa-jcs-2022";
/// Every suite a zcap token may be signed with.
pub const CRYPTOSUITES: [&str; 4] = [
    DEFAULT_CRYPTOSUITE,
    "mldsa44-jcs-2024",
    "slhdsa128-jcs-2024",
    LEGACY_SUITE,
];

const ZCAP_CONTEXT_URL: &str = "https://w3id.org/zcap/v1";
const SUITE_CONTEXT_URL: &str =
    "https://w3id.org/security/suites/ed25519-2020/v1";
const DATA_INTEGRITY_V2_URL: &str =
    "https://w3id.org/security/data-integrity/v2";
const SECURITY_V2_URL: &str = "https://w3id.org/security/v2";
const CID_V1_URL: &str = "https://www.w3.org/ns/cid/v1";
const ID_PREFIX: &str = "urn:gnap:token:";

/// Every member this format writes.
const MEMBERS: [&str; 20] = [
    "@context",
    "id",
    "parentCapability",
    "invocationTarget",
    "controller",
    "expires",
    "allowedAction",
    "gnapIssuer",
    "gnapSubject",
    "gnapAudience",
    "gnapClient",
    "gnapAccess",
    "gnapFlags",
    "gnapCnf",
    "gnapLabel",
    "gnapIssuedAt",
    "gnapNotBefore",
    "gnapActor",
    "gnapGrant",
    "proof",
];

static GNAP_CONTEXT: LazyLock<Json> = LazyLock::new(|| {
    let typed = |name: &str| json!({ "@id": name, "@type": "@json" });
    json!({
        "@version": 1.1,
        "gnap": "urn:ietf:params:gnap#",
        "gnapIssuer": "gnap:iss",
        "gnapSubject": "gnap:sub",
        "gnapAudience": typed("gnap:aud"),
        "gnapClient": "gnap:client",
        "gnapAccess": typed("gnap:access"),
        "gnapFlags": typed("gnap:flags"),
        "gnapCnf": "gnap:cnf",
        "gnapLabel": "gnap:label",
        "gnapIssuedAt": typed("gnap:iat"),
        "gnapNotBefore": typed("gnap:nbf"),
        "gnapActor": typed("gnap:act"),
        "gnapGrant": "gnap:grant",
    })
});

/// `contextFor(suite)`: the exact `@context` of a capability.
#[tracing::instrument(level = "trace")]
pub fn context_for(suite: &str) -> Json {
    let security = if suite == LEGACY_SUITE {
        SUITE_CONTEXT_URL
    } else {
        DATA_INTEGRITY_V2_URL
    };
    json!([ZCAP_CONTEXT_URL, security, *GNAP_CONTEXT])
}

/// A key a capability is delegated with, by its public half.
#[derive(Debug, Clone, PartialEq)]
pub struct ZcapKey {
    pub cryptosuite: String,
    /// The absolute URL of the controller document.
    pub controller: String,
    /// `<controller>#<fragment>`.
    pub key_id: String,
    pub public_jwk: Json,
}

/// The delegation proof of a capability.
pub trait ZcapEngine: Send + Sync {
    /// `zcapDelegate(capability, options)`: the capability with its proof,
    /// made by the private half of `key`, `created` at the time given.
    fn delegate(
        &self,
        capability: &Json,
        key: &ZcapKey,
        created: &str,
    ) -> impl Future<Output = Result<Json, String>> + Send;

    /// `zcapVerifyDelegation(doc, options)`: one link from
    /// `expected_root`, whose controller is `key`'s, proved by `key` and
    /// not expired at `now`.
    fn verify(
        &self,
        capability: &Json,
        key: &ZcapKey,
        expected_root: &str,
        now: i64,
    ) -> impl Future<Output = Result<(), String>> + Send;

    /// The verification method of a key as its suite writes one.
    fn method(&self, key: &ZcapKey) -> Result<Json, String>;
}

fn refuse<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::new(code, why))
}

/// Whether a public key is of the kind a suite signs with.
fn fits(suite: &str, jwk: &Json) -> bool {
    let is = |name: &str, value: &str| jwk[name] == value;
    let has = |name: &str| jwk[name].as_str().is_some_and(|v| !v.is_empty());
    match suite {
        LEGACY_SUITE | DEFAULT_CRYPTOSUITE => {
            is("kty", "OKP") && is("crv", "Ed25519") && has("x")
        }
        "mldsa44-jcs-2024" => {
            is("kty", "AKP") && is("alg", "ML-DSA-44") && has("pub")
        }
        "slhdsa128-jcs-2024" => {
            is("kty", "AKP") && is("alg", "SLH-DSA-SHA2-128s") && has("pub")
        }
        _ => false,
    }
}

fn check_suite(suite: &str) -> Result<(), Refusal> {
    if !CRYPTOSUITES.contains(&suite) {
        return refuse(
            codes::STS_GNAP_0330,
            format!(
                "a zcap token is signed with {}; \"{suite}\" is none of them.",
                CRYPTOSUITES.join(", ")
            ),
        );
    }
    Ok(())
}

fn check_key(key: &ZcapKey) -> Result<(), Refusal> {
    let suite = key.cryptosuite.as_str();
    check_suite(suite)?;
    let absolute = Url::parse(&key.controller)
        .is_ok_and(|u| u.fragment().is_none_or(str::is_empty));
    let named = key
        .key_id
        .strip_prefix(&key.controller)
        .and_then(|rest| rest.strip_prefix('#'))
        .is_some_and(|fragment| !fragment.is_empty());
    if !absolute || !named {
        return refuse(
            codes::STS_GNAP_0330,
            "ZCAP keys need an absolute controller URL and a keyId of \
             <controller>#<fragment>.",
        );
    }
    if !fits(suite, &key.public_jwk) {
        return refuse(
            codes::STS_GNAP_0330,
            format!(
                "a zcap token signed with {suite} needs a key of the kind \
                 that suite signs with, and this realm's is not one."
            ),
        );
    }
    Ok(())
}

/// `controllerDocument(keys)`: the document at the controller's URL, the
/// signing key first and then the others that still verify.
#[tracing::instrument(level = "debug", skip_all)]
pub fn controller_document(
    keys: &[ZcapKey],
    engine: &impl ZcapEngine,
) -> Result<Json, Refusal> {
    let Some((current, others)) = keys.split_first() else {
        return refuse(codes::STS_GNAP_0330, "there is no zcap key.");
    };
    check_key(current)?;
    let written = |key: &ZcapKey| {
        engine
            .method(key)
            .or_else(|why| refuse(codes::STS_GNAP_0331, why))
    };
    let mut methods = vec![written(current)?];
    let mut ids = vec![current.key_id.clone()];
    for key in others.iter().filter(|key| {
        key.controller == current.controller && check_key(key).is_ok()
    }) {
        methods.push(written(key)?);
        ids.push(key.key_id.clone());
    }
    let context = if current.cryptosuite == LEGACY_SUITE {
        json!([SECURITY_V2_URL, SUITE_CONTEXT_URL])
    } else {
        json!([CID_V1_URL])
    };
    Ok(json!({
        "@context": context,
        "id": current.controller,
        "verificationMethod": methods,
        "assertionMethod": ids,
        "capabilityDelegation": ids,
    }))
}

/// `encodeURIComponent(text)`.
// A hot path, asked for every name written: no span.
pub fn encode_component(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// `decodeURIComponent(text)`, `None` where it throws.
fn decode_component(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((first, after)) = rest.split_first() {
        if *first != b'%' {
            out.push(*first);
            rest = after;
            continue;
        }
        let digit =
            |i: usize| after.get(i).and_then(|b| char::from(*b).to_digit(16));
        out.push((digit(0)? << 4 | digit(1)?) as u8);
        rest = &after[2..];
    }
    String::from_utf8(out).ok()
}

/// `controllerFor(cnf)`: who may invoke the capability.
#[tracing::instrument(level = "trace", skip_all)]
pub fn controller_for(cnf: Option<&Confirmation>) -> String {
    match cnf {
        None => "urn:gnap:bearer".to_string(),
        Some(Confirmation::Jkt(v)) => {
            format!("urn:ietf:params:oauth:jwk-thumbprint:sha-256:{v}")
        }
        Some(Confirmation::X5t(v)) => format!("urn:gnap:x5t-s256:{v}"),
        Some(Confirmation::Kid(v)) => {
            format!("urn:gnap:key-reference:{}", encode_component(v))
        }
    }
}

fn is_absolute_uri(text: &str) -> bool {
    text.split_once(':').is_some_and(|(scheme, _)| {
        let mut letters = scheme.bytes();
        letters.next().is_some_and(|b| b.is_ascii_alphabetic())
            && letters.all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
    })
}

fn target_for(model: &Json) -> String {
    match js::string_list(&model["aud"]).unwrap_or_default().first() {
        None => format!("urn:gnap:as:{}", js::string_of(model.get("iss"))),
        Some(first) if is_absolute_uri(first) => (*first).to_string(),
        Some(first) => format!("urn:gnap:rs:{}", encode_component(first)),
    }
}

fn root_id_for(target: &str) -> String {
    format!("urn:zcap:root:{}", encode_component(target))
}

fn iso_seconds(at: i64) -> String {
    iso_ms(at * 1000).replace(".000Z", "Z")
}

/// `capabilityFor(model, suite)`: a valid model as a capability.
#[tracing::instrument(level = "debug", skip_all)]
pub fn capability_for(model: &Json, suite: &str) -> Json {
    let target = target_for(model);
    let cnf = Confirmation::from_json(&model["cnf"]).ok();
    let mut actions: Vec<&str> = Vec::new();
    for right in model["access"].as_array().into_iter().flatten() {
        for action in js::string_list(&right["actions"]).unwrap_or_default() {
            if !actions.contains(&action) {
                actions.push(action);
            }
        }
    }
    let jti = js::string_of(model.get("jti"));
    let mut cap = Map::new();
    let mut put = |name: &str, value: Json| {
        cap.insert(name.to_string(), value);
    };
    put("@context", context_for(suite));
    put(
        "id",
        json!(format!("{ID_PREFIX}{}", encode_component(&jti))),
    );
    put("parentCapability", json!(root_id_for(&target)));
    put("invocationTarget", json!(target));
    put("controller", json!(controller_for(cnf.as_ref())));
    put(
        "expires",
        json!(iso_seconds(js::number_or_zero(model.get("exp")) as i64)),
    );
    if !actions.is_empty() {
        put("allowedAction", json!(actions));
    }
    let bound = cnf.map_or("bearer".to_string(), |cnf| cnf.to_text());
    for (name, value) in [
        ("gnapIssuer", model["iss"].clone()),
        ("gnapSubject", model["sub"].clone()),
        ("gnapAudience", model["aud"].clone()),
        ("gnapClient", model["instanceId"].clone()),
        ("gnapAccess", model["access"].clone()),
        ("gnapFlags", model["flags"].clone()),
        ("gnapCnf", json!(bound)),
        ("gnapLabel", model["label"].clone()),
        ("gnapIssuedAt", model["iat"].clone()),
        ("gnapNotBefore", model["nbf"].clone()),
        ("gnapActor", model["act"].clone()),
        ("gnapGrant", model["grant"].clone()),
    ] {
        if !value.is_null() {
            put(name, value);
        }
    }
    Json::Object(cap)
}

/// `mint(model, keys)`.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn mint(
    model: &Json,
    key: &ZcapKey,
    engine: &impl ZcapEngine,
) -> Result<Minted, Refusal> {
    let model = validate_model(model)?;
    check_key(key)?;
    let capability = capability_for(&model, &key.cryptosuite);
    let created = iso_seconds(js::number_or_zero(model.get("iat")) as i64);
    match engine.delegate(&capability, key, &created).await {
        Ok(signed) => Ok(Minted::new(
            URL_SAFE_NO_PAD.encode(js::stringify(&signed)),
            "zcap",
            js::string_of(model.get("jti")),
        )),
        Err(why) => {
            tracing::warn!(
                "{}ZCAP signing failed: {why}",
                tag(codes::STS_GNAP_0335)
            );
            refuse(
                codes::STS_GNAP_0335,
                format!(
                    "the ZCAP libraries refused to sign the capability: {why}"
                ),
            )
        }
    }
}

/// `decodeValue(value, suite)`: the capability, before its proof is checked.
fn decode_value(value: &str, suite: &str) -> Result<Json, Refusal> {
    let no = |why: String| refuse(codes::STS_GNAP_0332, why);
    let shaped = !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !shaped {
        return no("the token value is not unpadded base64url.".into());
    }
    let text = sts_pki::foreign::node_base64(value);
    let doc: Json = match serde_json::from_str(&String::from_utf8_lossy(&text))
    {
        Ok(doc) => doc,
        Err(e) => {
            tracing::debug!("decode_value(): {e}");
            return no("the token value is not base64url JSON.".into());
        }
    };
    let Some(object) = doc.as_object() else {
        return no("the token value is not a JSON object.".into());
    };
    let extra: Vec<&str> = js::keys(object)
        .into_iter()
        .filter(|name| !MEMBERS.contains(name))
        .collect();
    if !extra.is_empty() {
        return no(format!(
            "the capability carries members this format does not write: {}.",
            extra.join(", ")
        ));
    }
    let proof = &doc["proof"];
    let named = if proof["type"] == "DataIntegrityProof" {
        proof["cryptosuite"].as_str()
    } else {
        proof["type"].as_str()
    };
    if named != Some(suite) {
        return refuse(
            codes::STS_GNAP_0336,
            format!(
                "the capability's proof is {}; this realm signs and accepts \
                 zcap tokens with {suite} only (gnap.zcapCryptosuite).",
                match named {
                    Some(named) => format!("\"{named}\""),
                    None => "not one proof of a known kind".to_string(),
                }
            ),
        );
    }
    if js::canonical(&doc["@context"]) != js::canonical(&context_for(suite)) {
        return no(format!(
            "the capability's @context is not exactly the GNAP ZCAP context \
             for {suite}, so what was signed and what would be read could \
             differ."
        ));
    }
    Ok(doc)
}

/// `readModel(doc, suite)`: the model the GNAP terms say, which the
/// capability's own members must be derived from.
fn read_model(doc: &Json, suite: &str) -> Result<Json, Refusal> {
    let bad = |why: String| {
        refuse(
            codes::STS_GNAP_0334,
            format!("the capability's GNAP terms are inconsistent: {why}."),
        )
    };
    let id = doc["id"].as_str().and_then(|id| id.strip_prefix(ID_PREFIX));
    let Some(id) = id else {
        return bad(format!("its id is not {ID_PREFIX}<jti>"));
    };
    let Some(jti) = decode_component(id) else {
        return bad("its id is not percent-encoded".into());
    };
    let cnf = if doc["gnapCnf"] == "bearer" {
        None
    } else {
        match doc["gnapCnf"].as_str().and_then(Confirmation::from_text) {
            Some(cnf) => Some(cnf.to_json()),
            None => {
                return bad(
                    "gnapCnf is neither \"bearer\" nor a confirmation".into()
                )
            }
        }
    };
    let of = |name: &str| doc.get(name).cloned().unwrap_or(Json::Null);
    let model = json!({
        "jti": jti, "iss": of("gnapIssuer"), "sub": of("gnapSubject"),
        "aud": of("gnapAudience"), "instanceId": of("gnapClient"),
        "access": of("gnapAccess"), "flags": of("gnapFlags"), "cnf": cnf,
        "iat": of("gnapIssuedAt"), "nbf": of("gnapNotBefore"),
        "exp": doc["expires"].as_str().and_then(limits::time_of),
        "label": of("gnapLabel"), "act": of("gnapActor"),
        "grant": of("gnapGrant"),
    });
    let model = match validate_model(&model) {
        Ok(model) => model,
        Err(e) => {
            return bad(format!("they are not a valid token model ({})", e.why))
        }
    };
    let expected = capability_for(&model, suite);
    let text = |of: &Json, name: &str| of.get(name).map(js::canonical);
    for name in [
        "id",
        "parentCapability",
        "invocationTarget",
        "controller",
        "expires",
        "allowedAction",
        "gnapActor",
    ] {
        if text(doc, name) != text(&expected, name) {
            return bad(format!(
                "\"{name}\" is not the value the GNAP terms derive"
            ));
        }
    }
    Ok(model)
}

/// `verify(value, keys, context)`: the delegation proof, then the model it
/// signs, held to the presentation.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn verify(
    value: &str,
    key: &ZcapKey,
    with: &Presentation,
    engine: &impl ZcapEngine,
) -> Result<Verified, Refusal> {
    let suite = key.cryptosuite.as_str();
    check_suite(suite)?;
    let doc = decode_value(value, suite)?;
    let target = doc["invocationTarget"].as_str().unwrap_or("");
    if target.is_empty() {
        return refuse(
            codes::STS_GNAP_0334,
            "the capability names no invocationTarget.",
        );
    }
    check_key(key)?;
    let root = root_id_for(target);
    if let Err(why) = engine.verify(&doc, key, &root, with.now).await {
        return refuse(
            codes::STS_GNAP_0333,
            format!(
                "the capability's delegation proof does not verify under this \
                 authorization server's key{}.",
                if why.is_empty() {
                    String::new()
                } else {
                    format!(": {why}")
                }
            ),
        );
    }
    let model = read_model(&doc, suite)?;
    check_presentation(&model, with, &Narrowed::default())?;
    Ok(Verified {
        model,
        attenuated: false,
    })
}
