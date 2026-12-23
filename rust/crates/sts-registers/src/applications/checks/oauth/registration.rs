// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A WHOLE REGISTRATION MAY SAY (RFC 7591 section 2, OpenID Connect
//! Registration section 2 and the extensions' members): the questions
//! `registrationUriProblem()`, the `…MetadataProblem()` functions and
//! `oidcRegistrationProblem()` ask of a document before any of it is
//! written. The parent module's checks are asked about the document whole.

use serde_json::{Map, Value};
use sts_core::errors::{codes, ErrorCode};

use super::super::uris;
use super::super::validation::js_url;
use super::super::values::canonical_response_type;
use super::*;

/// A refusal in RFC 7591 section 3.2.2's vocabulary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unregistrable {
    pub code: ErrorCode,
    pub error: &'static str,
    pub description: String,
}

type Document = Map<String, Value>;

const METADATA: &str = "invalid_client_metadata";
const REDIRECT: &str = "invalid_redirect_uri";
/// `CIBA_ATTRIBUTES`.
pub const CIBA_ATTRIBUTES: &[(&str, &str)] = &[
    (
        "backchannel_token_delivery_mode",
        "oauthBackchannelTokenDeliveryMode",
    ),
    (
        "backchannel_client_notification_endpoint",
        "oauthBackchannelClientNotificationEndpoint",
    ),
    (
        "backchannel_authentication_request_signing_alg",
        "oauthBackchannelAuthenticationRequestSigningAlg",
    ),
];
/// `CLIENT_DISPLAY_MEMBERS`.
pub const CLIENT_DISPLAY_MEMBERS: &[(&str, &str)] = &[
    ("logo_uri", "oauthLogoUri"),
    ("policy_uri", "oauthPolicyUri"),
    ("tos_uri", "oauthTosUri"),
];

// A HOT PATH, a constructor: no span.
fn no(code: ErrorCode, description: impl Into<String>) -> Unregistrable {
    Unregistrable {
        code,
        error: METADATA,
        description: description.into(),
    }
}

fn of(code: ErrorCode) -> impl Fn(Refusal) -> Unregistrable {
    move |refusal| no(code, refusal.description)
}

fn given<'a>(meta: &'a Document, name: &str) -> Option<&'a Value> {
    meta.get(name).filter(|value| !value.is_null())
}

/// Members that name one thing each, and one that does not.
fn not_a_string(
    meta: &Document,
    names: &[&str],
    code: ErrorCode,
    said: &str,
) -> Option<Unregistrable> {
    let wrong = names
        .iter()
        .find(|name| given(meta, name).is_some_and(|v| !v.is_string()))?;
    Some(no(code, format!("{wrong}: {said}")))
}

const ONE_ALGORITHM: &str = "must be a string naming one algorithm.";

/// `registrationUriProblem()`.
fn addresses(
    reg: &ApplicationRegistry,
    meta: &Document,
) -> Option<Unregistrable> {
    const MEMBERS: [(&str, &str, &str); 4] = [
        ("redirect_uris", "oauthRedirectUri", REDIRECT),
        (
            "post_logout_redirect_uris",
            "oauthPostLogoutRedirectUri",
            METADATA,
        ),
        (
            "frontchannel_logout_uri",
            "oauthFrontchannelLogoutUri",
            METADATA,
        ),
        (
            "backchannel_logout_uri",
            "oauthBackchannelLogoutUri",
            METADATA,
        ),
    ];
    for (member, attribute, error) in MEMBERS {
        let problem = |description: String| Unregistrable {
            code: codes::STS_REG_0070,
            error,
            description: format!("{member}: {description}"),
        };
        let held = meta.get(member);
        let blank = held.and_then(Value::as_array).is_some_and(|all| {
            all.iter().any(|one| {
                one.is_null() || trimmed(&js::string(one)).is_empty()
            })
        });
        if blank {
            return Some(problem("an empty string is not a URI.".to_string()));
        }
        for one in values_of(held) {
            if let Some(why) = uris::address_problem(attribute, &one) {
                return Some(problem(why));
            }
        }
    }
    let first = |name: &str| values_of(meta.get(name)).into_iter().next();
    if let Some(uri) = first("backchannel_logout_uri") {
        let public = str_member(meta, "token_endpoint_auth_method") == "none";
        let dial = |uri: &str| reg.effects.dial_problem(uri);
        let why = uris::backchannel_scheme_problem(&uri, public, &dial);
        if let Some(why) = why {
            return Some(no(why.code, why.message));
        }
    }
    let uri = first("frontchannel_logout_uri")?;
    uris::frontchannel_origin_problem(&uri, meta.get("redirect_uris")).map(
        |why| {
            no(
                codes::STS_REG_0170,
                format!("frontchannel_logout_uri: {why}"),
            )
        },
    )
}

fn pair(
    reg: &ApplicationRegistry,
    meta: &Document,
    pair: &EncryptionPair,
    code: ErrorCode,
) -> Option<Unregistrable> {
    not_a_string(meta, &[pair.alg, pair.enc], code, ONE_ALGORITHM)
        .or_else(|| encryption_pair_problem(reg, meta, pair).map(of(code)))
}

/// `requestObjectMetadataProblem()`, the addresses with it.
fn request_objects(
    reg: &ApplicationRegistry,
    meta: &Document,
) -> Option<Unregistrable> {
    const CODE: ErrorCode = codes::STS_REG_0100;
    const URIS: &str = "request_uris";
    let uris = match given(meta, URIS) {
        None => &[][..],
        Some(Value::Array(all)) => all,
        Some(_) => {
            return Some(of(CODE)(refusal(URIS, "must be an array of URLs.")));
        }
    };
    for one in uris {
        let Some(one) = one.as_str() else {
            let why = "every member must be a string.";
            return Some(of(CODE)(refusal(URIS, why)));
        };
        if let Some(why) = request_uri_problem(reg, one) {
            return Some(of(CODE)(refusal(URIS, format!("{why}."))));
        }
    }
    let names = [
        "request_object_signing_alg",
        "request_object_encryption_alg",
        "request_object_encryption_enc",
    ];
    not_a_string(meta, &names, CODE, ONE_ALGORITHM)
        .or_else(|| {
            let flag = given(meta, "require_signed_request_object")?;
            (!flag.is_boolean()).then(|| {
                no(
                    CODE,
                    "require_signed_request_object: must be true or false.",
                )
            })
        })
        .or_else(|| request_object_metadata_problem(reg, meta).map(of(CODE)))
}

/// `cibaMetadataProblem()`.
fn ciba(reg: &ApplicationRegistry, meta: &Document) -> Option<Unregistrable> {
    let no = |member: &str, why: &str| {
        Some(of(codes::STS_REG_0197)(refusal(member, why)))
    };
    let text = |name: &str| meta.get(name).map(js::string);
    let mode = text("backchannel_token_delivery_mode");
    let known = ["poll", "ping", "push"];
    if mode.as_ref().is_some_and(|m| !known.contains(&m.as_str())) {
        return no(
            "backchannel_token_delivery_mode",
            "must be poll, ping or push (CIBA Core section 4).",
        );
    }
    const ENDPOINT: &str = "backchannel_client_notification_endpoint";
    let told = matches!(mode.as_deref(), Some("ping" | "push"));
    if told && !js::truthy(meta.get(ENDPOINT).unwrap_or(&Value::Null)) {
        let mode = mode.unwrap_or_default();
        return no(
            ENDPOINT,
            &format!("is required for the {mode} mode (CIBA Core section 4)."),
        );
    }
    if text(ENDPOINT).is_some_and(|uri| !is_https(&uri, false)) {
        return no(
            ENDPOINT,
            "must be an https URL with no fragment (CIBA Core section 4).",
        );
    }
    const ALG: &str = "backchannel_authentication_request_signing_alg";
    if let Some(alg) = text(ALG) {
        let mut verified = offered_jws_algs(reg, jws_signing_algs());
        verified.retain(|one| !one.starts_with("HS"));
        if !verified.contains(&alg) {
            return no(
                ALG,
                &format!(
                    "\"{alg}\" is not an asymmetric JWS algorithm this \
                     service verifies (CIBA Core section 4 forbids none)."
                ),
            );
        }
    }
    const CODE: &str = "backchannel_user_code_parameter";
    let flag = meta.get(CODE);
    if flag.is_some_and(|flag| !flag.is_boolean()) {
        return no(CODE, "must be a boolean.");
    }
    None
}

/// `/^https:\/\/[^\s]+$/i`, and with no `#` where there may be none.
fn is_https(uri: &str, fragment: bool) -> bool {
    let scheme = uri.get(..8).unwrap_or("");
    let rest = uri.get(8..).unwrap_or("");
    scheme.eq_ignore_ascii_case("https://")
        && !rest.is_empty()
        && !rest.chars().any(js::is_space)
        && (fragment || !rest.contains('#'))
}

/// `grantsAndResponseTypesOf()`: with RFC 7591 section 2's defaults.
#[tracing::instrument(level = "debug", skip_all)]
pub fn grants_and_response_types_of(
    meta: &Map<String, Value>,
) -> (Vec<String>, Vec<String>) {
    let list = |name: &str| -> Option<Vec<String>> {
        let all = meta.get(name)?.as_array()?;
        Some(all.iter().map(js::string).collect())
    };
    let grants = list("grant_types")
        .filter(|all| !all.is_empty())
        .unwrap_or_else(|| vec!["authorization_code".to_string()]);
    let redirects = grants
        .iter()
        .any(|one| one == "authorization_code" || one == "implicit");
    let types = list("response_types").unwrap_or_else(|| {
        redirects.then(|| "code".to_string()).into_iter().collect()
    });
    let types = types.iter().map(|one| canonical_response_type(one));
    (grants, types.collect())
}

/// `oidcRegistrationProblem()`: the members against each other.
fn consistent(
    reg: &ApplicationRegistry,
    meta: &Document,
) -> Option<Unregistrable> {
    let quoted = |value: &Value| value.to_string();
    let redirect = |code: ErrorCode, why: String| {
        Some(Unregistrable {
            code,
            error: REDIRECT,
            description: format!("redirect_uris: {why}"),
        })
    };
    let web = Value::String("web".to_string());
    let kind = meta.get("application_type").unwrap_or(&web);
    if !matches!(kind.as_str(), Some("web" | "native")) {
        return Some(no(
            codes::STS_REG_0181,
            format!(
                "application_type: {} is not web or native (OpenID Connect \
                 Registration section 2).",
                quoted(kind)
            ),
        ));
    }
    let native = kind == "native";
    let (grants, types) = grants_and_response_types_of(meta);
    let has = |grant: &str| grants.iter().any(|one| one == grant);
    let uris = meta.get("redirect_uris").and_then(Value::as_array);
    let uris = uris.map_or(&[][..], Vec::as_slice);
    for one in uris {
        let one = js::string(one);
        // One that is no URL was refused for its shape.
        let Some(url) = js_url(&one) else {
            continue;
        };
        let (scheme, host) = (url.protocol.as_str(), url.hostname.as_str());
        let loopback = ["localhost", "127.0.0.1", "[::1]"].contains(&host);
        if native && (scheme == "https:" || (scheme == "http:" && !loopback)) {
            return redirect(
                codes::STS_REG_0182,
                format!(
                    "\"{one}\" is not a private-use scheme or an http \
                     loopback address, which is what a native client \
                     registers (OpenID Connect Registration section 2)."
                ),
            );
        }
        if !native
            && has("implicit")
            && (scheme != "https:" || host == "localhost")
        {
            return redirect(
                codes::STS_REG_0182,
                format!(
                    "\"{one}\" is not an https URL off localhost, which a \
                     web client using the implicit grant must register \
                     (OpenID Connect Registration section 2)."
                ),
            );
        }
    }
    let uses =
        |word: &str| types.iter().any(|one| one.split(' ').any(|w| w == word));
    let only_none = !types.is_empty() && types.iter().all(|t| t == "none");
    let clash = if uses("code") && !has("authorization_code") {
        "a response type with code needs the authorization_code grant"
    } else if uses("token") && !has("implicit") {
        "a response type with token needs the implicit grant"
    } else if has("authorization_code") && !uses("code") && !only_none {
        "the authorization_code grant needs a response type with code"
    } else if has("implicit") && !uses("token") && !uses("id_token") {
        "the implicit grant needs a response type with token or id_token"
    } else {
        ""
    };
    if !clash.is_empty() {
        return Some(no(
            codes::STS_REG_0183,
            format!(
                "grant_types: {clash} (RFC 7591 section 2.1); this \
                 registration says grant_types {} and response_types {}.",
                quoted(&serde_json::json!(grants)),
                quoted(&serde_json::json!(types))
            ),
        ));
    }
    if (has("authorization_code") || has("implicit")) && uris.is_empty() {
        return redirect(
            codes::STS_REG_0184,
            "a client using the authorization_code or implicit grant must \
             register at least one (RFC 7591 section 2)."
                .to_string(),
        );
    }
    signed_response_alg_problem(reg, meta)
        .map(of(codes::STS_REG_0185))
        .or_else(|| keys_and_addresses(meta))
}

/// The rest of `oidcRegistrationProblem()`.
fn keys_and_addresses(meta: &Document) -> Option<Unregistrable> {
    let uri = |name: &str| meta.get(name).map(js::string);
    if meta.contains_key("jwks") && meta.contains_key("jwks_uri") {
        return Some(no(
            codes::STS_REG_0186,
            "jwks_uri: a registration carries jwks or jwks_uri, never both \
             (RFC 7591 section 2).",
        ));
    }
    if uri("jwks_uri").is_some_and(|uri| !is_https(&uri, true)) {
        return Some(no(
            codes::STS_REG_0186,
            "jwks_uri: must be an https URL.",
        ));
    }
    if let Some(why) = request_defaults_problem(meta) {
        return Some(of(codes::STS_REG_0187)(why));
    }
    if uri("initiate_login_uri").is_some_and(|uri| !is_https(&uri, true)) {
        return Some(no(
            codes::STS_REG_0188,
            "initiate_login_uri: must be an https URL (OpenID Connect \
             Registration section 2).",
        ));
    }
    for (member, _) in CLIENT_DISPLAY_MEMBERS {
        let Some(value) = meta.get(*member) else {
            continue;
        };
        let text = value.as_str().unwrap_or("");
        if let Some(why) = uris::client_display_uri_problem(member, text) {
            return Some(no(codes::STS_REG_0365, why));
        }
    }
    None
}

/// `mtlsMetadataProblem()`.
fn mutual_tls(meta: &Document) -> Option<Unregistrable> {
    let mut present = Vec::new();
    for (member, _, _) in TLS_SUBJECT_MEMBERS {
        if let Some(value) = given(meta, member) {
            present.push((*member, value));
        }
    }
    for (member, value) in &present {
        let why = match value.as_str() {
            Some(value) => certificate_value_problem(member, value),
            None => Some(format!("{member} must be a string.")),
        };
        if let Some(why) = why {
            return Some(no(
                codes::STS_REG_0130,
                format!("RFC 8705 section 2.1.2: {why}"),
            ));
        }
    }
    if present.len() > 1 {
        let names: Vec<&str> = present.iter().map(|(one, _)| *one).collect();
        return Some(no(
            codes::STS_REG_0131,
            format!(
                "RFC 8705 section 2.1.2: a client uses exactly one \
                 certificate subject parameter, and this registration gives \
                 {} ({}). Register the one subject the certificate will \
                 carry.",
                names.len(),
                names.join(", ")
            ),
        ));
    }
    let flag = given(meta, "tls_client_certificate_bound_access_tokens")?;
    (!flag.is_boolean()).then(|| {
        no(
            codes::STS_REG_0132,
            format!(
                "tls_client_certificate_bound_access_tokens must be true or \
                 false (RFC 8705 section 3.4), and this registration gives \
                 {flag}."
            ),
        )
    })
}

/// `authorizationDetailsMetadataProblem()`.
fn authorization_details(meta: &Document) -> Option<Unregistrable> {
    const MEMBER: &str = "authorization_details_types";
    let types = given(meta, MEMBER)?;
    let why = match types.as_array() {
        None => {
            "must be an array of type names (RFC 9396 section 10).".to_string()
        }
        Some(all) => {
            let mut wrong = all.iter().map(type_name_problem);
            format!("{}.", wrong.find(|why| !why.is_empty())?)
        }
    };
    Some(of(codes::STS_REG_0110)(refusal(MEMBER, why)))
}

/// Everything asked of the document before its keys: the addresses, RFC
/// 9701's members and the ID Token's encryption.
#[tracing::instrument(level = "debug", skip_all)]
pub fn addresses_problem(
    reg: &ApplicationRegistry,
    meta: &Map<String, Value>,
) -> Option<Unregistrable> {
    let introspection: Vec<&str> = INTROSPECTION_ATTRIBUTES
        .iter()
        .map(|(name, _)| *name)
        .collect();
    addresses(reg, meta)
        .or_else(|| {
            const CODE: ErrorCode = codes::STS_REG_0072;
            not_a_string(meta, &introspection, CODE, ONE_ALGORITHM).or_else(
                || introspection_response_problem(reg, meta).map(of(CODE)),
            )
        })
        .or_else(|| pair(reg, meta, &ID_TOKEN_PAIR, codes::STS_REG_0164))
}

/// `userinfoEncryptionMetadataProblem()` and `jarmMetadataProblem()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn responses_problem(
    reg: &ApplicationRegistry,
    meta: &Map<String, Value>,
) -> Option<Unregistrable> {
    const JARM: ErrorCode = codes::STS_REG_0179;
    let names = [
        "authorization_signed_response_alg",
        JARM_PAIR.alg,
        JARM_PAIR.enc,
    ];
    pair(reg, meta, &USERINFO_PAIR, codes::STS_REG_0339)
        .or_else(|| not_a_string(meta, &names, JARM, ONE_ALGORITHM))
        .or_else(|| jarm_problem(reg, meta).map(of(JARM)))
}

/// The members of the other specifications, and what they say together.
#[tracing::instrument(level = "debug", skip_all)]
pub fn members_problem(
    reg: &ApplicationRegistry,
    meta: &Map<String, Value>,
) -> Option<Unregistrable> {
    const PUSHED: &str = "require_pushed_authorization_requests";
    let subject: Vec<&str> = OIDC_SUBJECT_ATTRIBUTES
        .iter()
        .map(|(name, _)| *name)
        .collect();
    request_objects(reg, meta)
        .or_else(|| {
            let flag = given(meta, PUSHED).filter(|flag| !flag.is_boolean())?;
            Some(no(
                codes::STS_REG_0120,
                format!(
                    "{PUSHED} must be true or false (RFC 9126 section 6), \
                     and this registration gives {flag}."
                ),
            ))
        })
        .or_else(|| {
            const CODE: ErrorCode = codes::STS_REG_0167;
            not_a_string(meta, &subject, CODE, "must be a string.").or_else(
                || oidc_subject_metadata_problem(reg, meta).map(of(CODE)),
            )
        })
        .or_else(|| ciba(reg, meta))
        .or_else(|| {
            let uri = js::or_empty(meta.get("command_endpoint"));
            (!uri.is_empty() && !is_https(&uri, false)).then(|| {
                no(
                    codes::STS_REG_0199,
                    "command_endpoint: must be an https URL with no \
                     fragment (OpenID Provider Commands 1.0).",
                )
            })
        })
        .or_else(|| consistent(reg, meta))
        .or_else(|| mutual_tls(meta))
}

/// `authorizationDetailsMetadataProblem()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authorization_details_problem(
    meta: &Map<String, Value>,
) -> Option<Unregistrable> {
    authorization_details(meta)
}

/// The certificate subject parameters and the attribute each is kept in.
// A hot path, a constant; no span.
pub fn tls_subject_attributes(
) -> impl Iterator<Item = (&'static str, &'static str)> {
    TLS_SUBJECT_MEMBERS.iter().map(|(m, a, _)| (*m, *a))
}
