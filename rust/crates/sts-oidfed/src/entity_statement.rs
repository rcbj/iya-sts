// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oidfed/entity_statement.ts`: the typed JWTs of OpenID Federation 1.1,
//! made and read — the `typ` exact, the algorithm asymmetric, the `kid`
//! naming exactly one key of the JWK Set it is checked against, and the
//! signature `sts-crypto`'s. WHICH JWK SET TO TRUST IS ALWAYS THE CALLER'S.
//!
//! Beside Node: a document nested deeper than `serde_json` reads (128) or
//! holding half a surrogate pair is unreadable here, and a JWK Set of more
//! than [`MAX_JWKS_KEYS`] keys is refused.

use std::collections::HashSet;

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_credentials::js::{self, Object};
use sts_crypto::b64;
use sts_crypto::jws::{
    sign_jws_by, verify_compact, SignOptions, VerifyOptions,
};
use sts_crypto::jws_alg::asymmetric_algs;
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_crypto::signer::SigningKey;
use url::Url;

use crate::metadata_policy::{self, OPERATORS};
use crate::properties::{MAX_DATE_MS, MAX_JWKS_KEYS};
use crate::refused::Refused;
use crate::text::{iso, said, strings_of};

/// The `typ` of each federation JWT this service makes or reads.
pub mod typ {
    pub const ENTITY_STATEMENT: &str = "entity-statement+jwt";
    pub const TRUST_MARK: &str = "trust-mark+jwt";
    pub const TRUST_MARK_DELEGATION: &str = "trust-mark-delegation+jwt";
    pub const RESOLVE_RESPONSE: &str = "resolve-response+jwt";
    pub const TRUST_MARK_STATUS: &str = "trust-mark-status-response+jwt";
    pub const JWK_SET: &str = "jwk-set+jwt";
    pub const EXPLICIT_REGISTRATION_RESPONSE: &str =
        "explicit-registration-response+jwt";
    pub const ENTITY_EVENTS_STATEMENT: &str = "entity-events-statement+jwt";
}

/// The claims section 3.1 defines, which a `crit` may not name.
pub const DEFINED_CLAIMS: [&str; 16] = [
    "iss",
    "sub",
    "iat",
    "exp",
    "jwks",
    "metadata",
    "crit",
    "authority_hints",
    "trust_anchor_hints",
    "trust_marks",
    "trust_mark_issuers",
    "trust_mark_owners",
    "constraints",
    "metadata_policy",
    "metadata_policy_crit",
    "source_endpoint",
];

const CONFIGURATION_ONLY: [&str; 5] = [
    "authority_hints",
    "trust_anchor_hints",
    "trust_marks",
    "trust_mark_issuers",
    "trust_mark_owners",
];

const SUBORDINATE_ONLY: [&str; 4] = [
    "constraints",
    "metadata_policy",
    "metadata_policy_crit",
    "source_endpoint",
];

/// A federation JWT as it was read, verified or not: its caller knows.
#[derive(Clone, Debug, PartialEq)]
pub struct Read {
    pub header: Object,
    pub claims: Json,
}

/// The private key a statement is signed with, wherever it is.
#[derive(Clone, Debug)]
pub struct Signer {
    pub key: std::sync::Arc<dyn SigningKey>,
    pub alg: String,
    pub kid: String,
}

/// An Entity Identifier (1.2): an https URL with a host, and no query, no
/// fragment and no user information.
// A hot path, asked per hint of a document; no span.
pub fn is_entity_id(value: &str) -> bool {
    Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some_and(|host| !host.is_empty())
            && !value.contains(['?', '#'])
            && url.username().is_empty()
            && url.password().is_none_or(str::is_empty)
    })
}

fn names_entity(value: Option<&Json>) -> bool {
    value.and_then(Json::as_str).is_some_and(is_entity_id)
}

/// A federation endpoint's URL (5.1.1): https, with no fragment.
// A hot path, asked per member of a document; no span.
pub fn is_endpoint_url(value: Option<&Json>) -> bool {
    value.and_then(Json::as_str).is_some_and(|text| {
        !text.contains('#')
            && Url::parse(text).is_ok_and(|url| {
                url.scheme() == "https"
                    && url.host_str().is_some_and(|host| !host.is_empty())
            })
    })
}

/// Where an entity publishes its configuration (9).
#[tracing::instrument(level = "trace")]
pub fn configuration_url_of(entity_id: &str) -> String {
    format!(
        "{}/.well-known/openid-federation",
        entity_id.strip_suffix('/').unwrap_or(entity_id)
    )
}

/// A compact JWS read without being verified.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decode(jwt: &str) -> Result<Read, Refused> {
    let refused = |why: &str| Refused::new(codes::STS_OIDFED_0010, why);
    let parts: Vec<&str> = jwt.split('.').take(4).collect();
    let [header, claims, signature] = parts.as_slice() else {
        return Err(refused(
            "this is not a signed JWT (three dot-separated parts).",
        ));
    };
    if header.is_empty() || claims.is_empty() || signature.is_empty() {
        return Err(refused(
            "this is not a signed JWT (three dot-separated parts).",
        ));
    }
    let read = |segment: &str| -> Option<Json> {
        let bytes = b64::decode_as_node(segment);
        serde_json::from_str(&String::from_utf8_lossy(&bytes)).ok()
    };
    let (Some(header), Some(claims)) = (read(header), read(claims)) else {
        return Err(refused(
            "the JWT header or claims are not base64url JSON.",
        ));
    };
    match (header, claims) {
        (Json::Object(header), claims @ Json::Object(_)) => {
            Ok(Read { header, claims })
        }
        _ => Err(refused("the JWT header and claims must be JSON objects.")),
    }
}

/// A JWK Set with a unique, non-empty `kid` on every key and nothing
/// private (3.1.1): the problem, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn jwks_problem(jwks: Option<&Json>) -> String {
    let keys = jwks
        .and_then(|set| set.get("keys"))
        .and_then(Json::as_array)
        .filter(|keys| !keys.is_empty());
    let Some(keys) = keys else {
        return "is not a JWK Set with at least one key".to_string();
    };
    if keys.len() > MAX_JWKS_KEYS {
        return format!("holds more than {MAX_JWKS_KEYS} keys");
    }
    let mut kids = HashSet::new();
    for key in keys {
        if !key.get("kty").is_some_and(Json::is_string) {
            return "holds a member that is not a JWK".to_string();
        }
        let kid = key.get("kid").and_then(Json::as_str).unwrap_or("");
        if kid.is_empty() {
            return "holds a key without a kid".to_string();
        }
        if !kids.insert(kid) {
            return format!("holds two keys with the kid \"{kid}\"");
        }
        if ["d", "p", "priv", "k"].iter().any(|m| key.get(m).is_some()) {
            return "holds private or symmetric key material".to_string();
        }
    }
    String::new()
}

/// A typed JWT verified against the JWK Set the caller trusts for it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify(
    jwt: &str,
    jwks: Option<&Json>,
    typ: &str,
) -> Result<Read, Refused> {
    let read = decode(jwt)?;
    let member = |name: &str| read.header.get(name);
    if member("typ").and_then(Json::as_str) != Some(typ) {
        return Err(Refused::new(
            codes::STS_OIDFED_0011,
            format!(
                "the JWT is typed \"{}\" and must be \"{typ}\".",
                member("typ").map_or_else(|| "(none)".to_string(), js::string)
            ),
        ));
    }
    let alg = member("alg").and_then(Json::as_str).unwrap_or("");
    if !asymmetric_algs().contains(&alg) {
        return Err(Refused::new(
            codes::STS_OIDFED_0012,
            format!(
                "the JWT is signed with \"{}\", which is not an asymmetric \
                 algorithm this service verifies.",
                said(member("alg"))
            ),
        ));
    }
    let kid = member("kid").and_then(Json::as_str).unwrap_or("");
    if kid.is_empty() {
        return Err(Refused::new(
            codes::STS_OIDFED_0013,
            "the JWT names no kid, which a federation JWT must.",
        ));
    }
    let named: Vec<&Json> = jwks
        .and_then(|set| set.get("keys"))
        .and_then(Json::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter(|one| one.get("kid").and_then(Json::as_str) == Some(kid))
        .collect();
    let [key] = named.as_slice() else {
        return Err(Refused::new(
            codes::STS_OIDFED_0013,
            format!(
                "the kid \"{kid}\" names {} of the issuer's JWK Set.",
                if named.is_empty() {
                    "no key"
                } else {
                    "more than one key"
                }
            ),
        ));
    };
    JwsKey::from_jwk(key)
        .and_then(|key| {
            verify_compact(
                jwt,
                &key,
                &VerifyOptions {
                    algorithms: &[alg],
                    empty_payload: false,
                    policy: KeyPolicy::STRICT,
                },
            )
        })
        .map_err(|e| {
            Refused::new(
                codes::STS_OIDFED_0014,
                format!(
                    "the signature does not verify with the key \"{kid}\": {e}"
                ),
            )
        })?;
    Ok(read)
}

/// `iat` not in the future and `exp` not in the past, each with leeway
/// (3.2). `exp_optional` is for a Trust Mark. The problem, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn time_problem(
    claims: &Json,
    now_s: f64,
    skew_s: f64,
    exp_optional: bool,
) -> String {
    let at = |name: &str| {
        claims
            .get(name)
            .and_then(Json::as_f64)
            .filter(|n| n.is_finite())
    };
    let Some(iat) = at("iat") else {
        return "iat is missing or not a number".to_string();
    };
    if iat > now_s + skew_s {
        return "iat is in the future".to_string();
    }
    if exp_optional && claims.get("exp").is_none() {
        return String::new();
    }
    match at("exp") {
        None => "exp is missing or not a number".to_string(),
        Some(exp) if (exp * 1000.0).abs() > MAX_DATE_MS => {
            "exp is outside the range of a time".to_string()
        }
        Some(exp) if exp <= now_s - skew_s => {
            format!("it expired at {}", iso(exp * 1000.0))
        }
        Some(_) => String::new(),
    }
}

/// A time somebody else wrote, in milliseconds, as ISO 8601; `None` where
/// it is not after the epoch or no `Date` holds it.
#[tracing::instrument(level = "trace")]
pub fn iso_of(ms: f64) -> Option<String> {
    (ms > 0.0 && ms <= MAX_DATE_MS).then(|| iso(ms))
}

/// The syntax of a `metadata` claim (5, 3.2): the problem, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn metadata_problem(metadata: &Json) -> String {
    let Json::Object(types) = metadata else {
        return "metadata is not a JSON object".to_string();
    };
    for (kind, value) in types {
        let Json::Object(held) = value else {
            return format!("metadata.{kind} is not a JSON object");
        };
        if let Some((name, _)) = held.iter().find(|(_, v)| v.is_null()) {
            return format!("metadata.{kind}.{name} is null (5)");
        }
        if kind != "federation_entity" {
            continue;
        }
        let keys = ["jwks", "jwks_uri", "signed_jwks_uri"];
        if let Some(name) = keys.iter().find(|n| held.contains_key(**n)) {
            return format!(
                "federation_entity metadata may not carry {name} (5.2.1)"
            );
        }
        let bad = held.iter().find(|(name, value)| {
            is_endpoint_name(name) && !is_endpoint_url(Some(value))
        });
        if let Some((name, _)) = bad {
            return format!(
                "federation_entity.{name} is not an https URL without a \
                 fragment (5.1.1)"
            );
        }
    }
    String::new()
}

/// `/^federation_.*_endpoint$/`, whose `.` is no line terminator.
fn is_endpoint_name(name: &str) -> bool {
    name.strip_prefix("federation_")
        .and_then(|rest| rest.strip_suffix("_endpoint"))
        .is_some_and(|between| {
            !between.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
        })
}

/// The syntax of `trust_marks` (3.1.2, 3.2): each names the type its Trust
/// Mark carries. Whether a mark is trusted is decided elsewhere. The
/// problem, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn trust_marks_problem(marks: &Json) -> String {
    let Json::Array(marks) = marks else {
        return "trust_marks is not an array".to_string();
    };
    for (at, one) in marks.iter().enumerate() {
        let text = |name: &str| one.get(name).and_then(Json::as_str);
        let (Some(kind), Some(jwt)) = (
            text("trust_mark_type").filter(|kind| !kind.is_empty()),
            text("trust_mark"),
        ) else {
            return format!(
                "trust_marks[{at}] needs a trust_mark_type and a trust_mark"
            );
        };
        let carried = decode(jwt).ok().and_then(|read| {
            read.claims
                .get("trust_mark_type")
                .and_then(Json::as_str)
                .map(str::to_string)
        });
        if carried.as_deref() != Some(kind) {
            return format!(
                "trust_marks[{at}]'s trust_mark_type is not the one its \
                 Trust Mark carries"
            );
        }
    }
    String::new()
}

/// What an Entity Statement's claims are held to beside themselves.
#[derive(Clone, Copy, Debug, Default)]
pub struct Checks<'a> {
    pub now_s: f64,
    pub skew_s: f64,
    /// Claims a `crit` may name.
    pub understood: &'a [&'a str],
    /// Whom an Explicit Registration request must be for; an `aud` is
    /// refused in every other statement.
    pub audience: Option<&'a str>,
}

/// An Entity Statement's claims on their own (3.1, 3.2). The kind follows
/// from them: `iss == sub` is an Entity Configuration.
#[tracing::instrument(level = "debug", skip_all)]
pub fn validate_claims(
    claims: &Json,
    checks: &Checks<'_>,
) -> Result<(), Refused> {
    let malformed =
        |why: String| Err(Refused::new(codes::STS_OIDFED_0015, why));
    let member = |name: &str| claims.get(name);
    if !names_entity(member("iss")) {
        return malformed(
            "iss is not an Entity Identifier (an https URL with no query or \
             fragment)."
                .to_string(),
        );
    }
    if !names_entity(member("sub")) {
        return malformed("sub is not an Entity Identifier.".to_string());
    }
    audience_problem(claims, checks.audience)?;
    let time = time_problem(claims, checks.now_s, checks.skew_s, false);
    if !time.is_empty() {
        return Err(Refused::new(
            codes::STS_OIDFED_0016,
            format!(
                "the statement {} made about {}: {time} (3.2).",
                said(member("iss")),
                said(member("sub"))
            ),
        ));
    }
    let problem = jwks_problem(member("jwks"));
    if !problem.is_empty() {
        return malformed(format!("jwks {problem} (3.1.1)."));
    }
    critical_problem(claims, checks.understood)?;
    placement_problem(claims)?;
    for name in ["authority_hints", "trust_anchor_hints"] {
        let good = member(name).is_none_or(|value| {
            value.as_array().is_some_and(|list| {
                !list.is_empty()
                    && list.iter().all(|one| names_entity(Some(one)))
            })
        });
        if !good {
            return malformed(format!(
                "{name} must be a non-empty array of Entity Identifiers \
                 (3.1.2)."
            ));
        }
    }
    if let Some(metadata) = member("metadata") {
        let problem = metadata_problem(metadata);
        if !problem.is_empty() {
            return Err(Refused::new(
                codes::STS_OIDFED_0019,
                format!("{problem}."),
            ));
        }
    }
    if let Some(marks) = member("trust_marks") {
        let problem = trust_marks_problem(marks);
        if !problem.is_empty() {
            return malformed(format!("{problem} (3.2)."));
        }
    }
    if let Some(issuers) = member("trust_mark_issuers") {
        let good = issuers.as_object().is_some_and(|map| {
            map.values().all(|list| {
                list.as_array().is_some_and(|list| {
                    list.iter().all(|one| names_entity(Some(one)))
                })
            })
        });
        if !good {
            return malformed(
                "trust_mark_issuers must map Trust Mark types to arrays of \
                 Entity Identifiers (3.2)."
                    .to_string(),
            );
        }
    }
    if let Some(owners) = member("trust_mark_owners") {
        let good = owners.as_object().is_some_and(|map| {
            map.values().all(|one| {
                names_entity(one.get("sub"))
                    && jwks_problem(one.get("jwks")).is_empty()
            })
        });
        if !good {
            return malformed(
                "trust_mark_owners must map Trust Mark types to objects with \
                 a sub and a jwks (3.2)."
                    .to_string(),
            );
        }
    }
    if let Some(constraints) = member("constraints") {
        let problem = metadata_policy::constraints_problem(constraints);
        if !problem.is_empty() {
            return malformed(format!("{problem} (6.2)."));
        }
    }
    let critical = member("metadata_policy_crit");
    if let Some(policy) = member("metadata_policy") {
        let critical: Vec<String> = critical
            .and_then(Json::as_array)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(Json::as_str)
            .map(str::to_string)
            .collect();
        metadata_policy::validate(policy, &critical)?;
    }
    if let Some(critical) = critical {
        let good = critical.as_array().is_some_and(|list| {
            !list.is_empty()
                && list.iter().all(|one| {
                    one.as_str().is_some_and(|op| !OPERATORS.contains(&op))
                })
        });
        if !good {
            return malformed(
                "metadata_policy_crit must be a non-empty array of operators \
                 other than the standard ones (3.1.3)."
                    .to_string(),
            );
        }
    }
    let endpoint = member("source_endpoint");
    if endpoint.is_some() && !is_endpoint_url(endpoint) {
        return malformed(
            "source_endpoint is not an https URL (3.2).".to_string(),
        );
    }
    Ok(())
}

/// `aud` and `trust_anchor`, which belong to Explicit Registration alone.
fn audience_problem(
    claims: &Json,
    audience: Option<&str>,
) -> Result<(), Refused> {
    let refused = |why: String| Err(Refused::new(codes::STS_OIDFED_0051, why));
    let given = claims.get("aud");
    match (given, audience) {
        (None, None) => {}
        (Some(_), None) => {
            return refused(
                "aud appears only in an Explicit Registration request or \
                 response (Connect 1.1, 3.2)."
                    .to_string(),
            )
        }
        (given, Some(audience)) => {
            let one = match given {
                Some(Json::Array(list)) if list.len() == 1 => list.first(),
                other => other,
            };
            if one.and_then(Json::as_str) != Some(audience) {
                return refused(format!(
                    "aud must be {audience} and nothing else (Connect 1.1, \
                     3.1.1)."
                ));
            }
        }
    }
    if claims.get("trust_anchor").is_some() {
        return refused(
            "trust_anchor appears only in an Explicit Registration response \
             (Connect 1.1, 3.2)."
                .to_string(),
        );
    }
    Ok(())
}

fn critical_problem(claims: &Json, understood: &[&str]) -> Result<(), Refused> {
    let refused = |why: String| Err(Refused::new(codes::STS_OIDFED_0017, why));
    let Some(critical) = claims.get("crit") else {
        return Ok(());
    };
    let Some(names) = critical.as_array().filter(|list| !list.is_empty())
    else {
        return refused("crit must be a non-empty array (13.4).".to_string());
    };
    for name in names {
        let text = name.as_str();
        let defined = text.is_some_and(|n| DEFINED_CLAIMS.contains(&n));
        let present = claims.get(js::string(name)).is_some();
        if defined || !present || !text.is_some_and(|n| understood.contains(&n))
        {
            return refused(format!(
                "crit names \"{}\", which is {} (3.2, 13.4).",
                js::string(name),
                if defined {
                    "a claim this specification defines"
                } else if present {
                    "a claim this service does not understand"
                } else {
                    "not a claim of the statement"
                }
            ));
        }
    }
    Ok(())
}

fn placement_problem(claims: &Json) -> Result<(), Refused> {
    let configuration = claims.get("iss") == claims.get("sub");
    let (names, place): (&[&str], &str) = if configuration {
        (&SUBORDINATE_ONLY, "a Subordinate Statement")
    } else {
        (&CONFIGURATION_ONLY, "an Entity Configuration")
    };
    let misplaced: Vec<&str> = names
        .iter()
        .filter(|name| claims.get(**name).is_some())
        .copied()
        .collect();
    if misplaced.is_empty() {
        return Ok(());
    }
    Err(Refused::new(
        codes::STS_OIDFED_0018,
        format!(
            "{} may appear only in {place} (3.1.2, 3.1.3).",
            misplaced.join(", ")
        ),
    ))
}

/// A typed federation JWT, signed: the header is `typ`, the signer's
/// algorithm and its `kid`, never an `x5c`.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn sign(
    payload: &Object,
    typ: &str,
    signer: &Signer,
) -> Result<String, sts_crypto::error::CryptoError> {
    let mut header = Object::new();
    header.insert("typ".to_string(), Json::from(typ));
    sign_jws_by(
        payload,
        &*signer.key,
        &SignOptions {
            algorithm: Some(signer.alg.clone()),
            header,
            keyid: Some(signer.kid.clone()),
            ..SignOptions::default()
        },
    )
    .await
}

/// The hints a verified configuration names.
// A hot path, read once per step of a walk; no span.
pub fn hints_of(claims: &Json) -> Vec<String> {
    strings_of(claims.get("authority_hints"))
}
