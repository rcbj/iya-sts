// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SECURITY EVENT TOKEN (RFC 8417): its claims, its signature and
//! reading one (`ssf_events.js`'s `buildSet()`, `signSet()`, `readSet()` and
//! `verifySet()`).
//!
//! **Building and signing are two steps.** [`build_set`] is claims and
//! touches no key; [`sign_set`] waits for [`SetSigner`], whose work belongs
//! on the crypto threads (D22) or in a hardware module. A SET that cannot
//! be signed is an error, and no value here holds an unsigned one a caller
//! could deliver.

use std::future::Future;
use std::pin::Pin;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_credentials::js::{self, Object};
use sts_crypto::keys::{JwsKey, KeyPolicy};

use crate::events;
use crate::model::{self, Holding};
use crate::ports::World;
use crate::subjects;

/// The `typ` of a SET's header (RFC 8417 section 2.3).
pub const SET_TYPE: &str = "secevent+jwt";

/// What a SET says, before its `jti` and `iat` are given to it.
#[derive(Clone, Debug, Default)]
pub struct Statement {
    pub issuer: String,
    /// A string or a list of strings.
    pub audience: Json,
    pub uri: String,
    pub payload: Object,
    pub subject: Option<Json>,
    pub txn: String,
    pub toe: Option<f64>,
}

/// `buildSet(options)`: the claims.
#[tracing::instrument(level = "debug", skip_all, fields(uri = %said.uri))]
pub fn build_set(world: World<'_>, said: &Statement) -> Object {
    let mut happened = Object::new();
    happened.insert(said.uri.clone(), Json::Object(said.payload.clone()));
    let mut claims = crate::text::as_object(json!({
        "iss": said.issuer,
        "jti": world.random.id(16),
        "iat": world.now_s(),
        "aud": said.audience,
        "events": happened,
    }));
    let subject = said.subject.as_ref().filter(|s| js::truthy(s));
    if let Some(subject) = subject {
        claims.insert("sub_id".into(), subject.clone());
    }
    if !said.txn.is_empty() {
        claims.insert("txn".into(), said.txn.as_str().into());
    }
    if let Some(toe) = said.toe {
        claims.insert("toe".into(), js::num(toe));
    }
    if js::truthy(&world.settings.in_force("ssf.legacySubClaim")) {
        if let Some(sub) = subject.and_then(|s| s["sub"].as_str()) {
            claims.insert("sub".into(), sub.into());
        }
    }
    let whole = Json::Object(claims);
    let problems = model::undeclared("set-claims", &whole, Holding::default());
    if !problems.is_empty() {
        tracing::error!(
            "{}a SET's claims are not the model's (models/ssf/ssf.tsp): {}.",
            tag(codes::STS_SSF_0161),
            problems.join("; ")
        );
    }
    crate::text::as_object(whole)
}

/// A signature being made.
pub type Signing<'a> =
    Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>>;

/// The realm's JOSE signer. **CPU WORK, or a wait for a hardware module**:
/// the runtime puts it on the crypto threads (D22).
pub trait SetSigner: Send + Sync {
    /// `helpers.usableSigningAlg(alg)`: the algorithm asked for, or the
    /// realm's default where its signature policy refuses that one.
    fn usable_algorithm(&self, asked: &str) -> String;
    /// Signs the claims as they are — nothing added — under the realm's
    /// key for `alg`, with `typ` [`SET_TYPE`] and the certificate header the
    /// realm configured for a SET (`ssf-set`). The error is a sentence for
    /// the log, and nothing was signed.
    fn sign<'a>(&'a self, claims: &'a Object, alg: &'a str) -> Signing<'a>;
}

/// `signSet(claims, options)`: a compact JWS, under the algorithm a
/// receiver's application names or `ssf.signingAlgorithm`.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn sign_set(
    world: World<'_>,
    signer: &dyn SetSigner,
    claims: &Object,
    algorithm: Option<&str>,
) -> Result<String, String> {
    let alg = match algorithm.filter(|a| !a.is_empty()) {
        Some(alg) => alg.to_string(),
        None => signer
            .usable_algorithm(&world.text("ssf.signingAlgorithm", "RS256")),
    };
    let token = signer.sign(claims, &alg).await?;
    // A test control, in force only where the mode allows it: a receiver
    // that never verifies cannot be told from one that does without it.
    if js::truthy(&world.settings.in_force("ssf.breakSetSignature")) {
        return Ok(break_signature(&token));
    }
    Ok(token)
}

/// `breakSignature(token)`: the first character changed, since the last
/// may carry bits that decode to nothing.
fn break_signature(token: &str) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    let [header, body, signature] = parts.as_slice() else {
        return token.to_string();
    };
    let mut rest = signature.chars();
    match rest.next() {
        None => token.to_string(),
        Some(first) => format!(
            "{header}.{body}.{}{}",
            if first == 'A' { 'B' } else { 'A' },
            rest.as_str()
        ),
    }
}

/// `describeSet(claims)`: what a page and a log line say of a SET.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe_set(claims: &Json) -> Json {
    let types: Vec<&str> = claims["events"]
        .as_object()
        .map(|all| all.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let name = match types.first() {
        None => "(no event)",
        Some(uri) => events::by_uri(uri).map_or(*uri, |row| row.name),
    };
    let audience = Some(&claims["aud"])
        .filter(|aud| js::truthy(aud))
        .cloned()
        .unwrap_or_else(|| "".into());
    let subject = Some(&claims["sub_id"])
        .filter(|s| js::truthy(s))
        .map(subjects::describe_subject)
        .unwrap_or_default();
    json!({
        "jti": js::string_or(claims.get("jti"), ""),
        "iat": js::num(js::number_or_fallback(claims.get("iat"), 0.0)),
        "issuer": js::string_or(claims.get("iss"), ""),
        "audience": audience,
        "types": types,
        "name": name,
        "subject": subject,
    })
}

/// A SET read and NOT verified: nothing in it is evidence of anything.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReadSet {
    pub header: Option<Json>,
    pub claims: Option<Json>,
    /// Why it could not be read, '' where it was.
    pub problem: String,
}

/// `readSet(token)`: the header and the claims, unverified.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_set(token: &str) -> ReadSet {
    let mut out = ReadSet::default();
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        out.problem = format!(
            "This is not a compact JWS — a Security Event Token has three \
             dot-separated parts and this has {}.",
            parts.len()
        );
        return out;
    }
    let part = |text: &str| -> Result<Json, String> {
        let bytes = sts_crypto::b64::decode_loose(text)
            .map_err(|why| why.to_string())?;
        serde_json::from_slice(&bytes).map_err(|why| why.to_string())
    };
    let read = part(parts[0]).and_then(|header| {
        out.header = Some(header);
        part(parts[1])
    });
    match read {
        Ok(claims) => out.claims = Some(claims),
        Err(why) => {
            out.problem = format!(
                "The header or the payload would not decode as base64url \
                 JSON: {why}"
            );
        }
    }
    out
}

/// This realm's own verification keys.
pub trait OwnKeys: Send + Sync {
    /// `publicKeyForHeader(header)`: the key a `kid` names, or with none
    /// the current one of the algorithm.
    fn key_for(&self, kid: &str, alg: &str) -> Option<JwsKey>;
}

/// `verifySet(token, header)`: whether THIS realm signed it, and the
/// sentence a page draws. It is not how a received SET is checked
/// ([`crate::receivers`]): a SET somebody else signed is unverifiable here.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_own_set(
    keys: &dyn OwnKeys,
    token: &str,
    header: Option<&Json>,
) -> (bool, String) {
    let Some(header) = header.filter(|h| js::truthy(h)) else {
        return (
            false,
            "there is no readable protected header, so there is nothing to \
             look a key up by"
                .to_string(),
        );
    };
    let kid = js::string_or(header.get("kid"), "");
    let alg = js::string_or(header.get("alg"), "");
    let Some(key) = keys.key_for(&kid, &alg) else {
        let none = |text: &str| {
            if text.is_empty() {
                "(none)".to_string()
            } else {
                text.to_string()
            }
        };
        return (
            false,
            format!(
                "not verifiable here: this service holds no key matching kid \
                 \"{}\" / alg \"{}\". It follows no jwks_uri — fetching a URL \
                 a caller supplied in order to verify a credential is the \
                 request forgery this repository refuses everywhere — so a \
                 SET signed by anybody else is UNVERIFIABLE here rather than \
                 invalid. Those are different sentences.",
                none(&kid),
                none(&alg)
            ),
        );
    };
    // This service's own key: RFC 7518's floor, as every own verification.
    match verify_signature(token, &key.held_to_rfc_floor()) {
        Ok(_) => (
            true,
            format!("verified against this service's own {alg} key"),
        ),
        Err(why) => (
            false,
            format!(
                "the signature did not verify against this service's own key: \
                 {why}"
            ),
        ),
    }
}

/// A SET's signature under one key, any asymmetric algorithm, no claim
/// checked.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn verify_signature(
    token: &str,
    key: &JwsKey,
) -> Result<Json, String> {
    let algorithms = sts_crypto::jws_alg::asymmetric_algs();
    let options = sts_crypto::jws::VerifyOptions {
        algorithms: &algorithms,
        empty_payload: false,
        policy: KeyPolicy::STRICT,
    };
    sts_crypto::jws::verify_compact(token, key, &options)
        .map_err(|why| why.to_string())
        .and_then(|held| held.claims.ok_or_else(|| "no claims".to_string()))
}
