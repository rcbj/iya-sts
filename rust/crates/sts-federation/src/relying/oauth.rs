// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ANSWER TO AN AUTHORIZATION REQUEST (`consumeOauthResponse()`,
//! `redeemCode()`, `finishOauth2()`): what it must carry, what is sent for
//! its code, and who a plain OAuth 2.0 partner names.

use serde_json::{Map, Value as Json};
use sts_core::errors::codes;
use sts_registers::js;

use super::asks::{self, Parameters};
use super::fapi;
use super::flow::Flow;
use super::sign_in::federated_amr;
use super::{bag_rows, Refused, Row};
use crate::providers::{self, Issuers};
use crate::record::Record;

/// What of an ID Token is about the token and not about the person.
const TOKEN_CLAIMS: [&str; 16] = [
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "nonce",
    "at_hash",
    "c_hash",
    "s_hash",
    "azp",
    "auth_time",
    "sid",
    "sub",
    "acr",
    "amr",
];
/// The same of an access token.
const ACCESS_CLAIMS: [&str; 11] = [
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "client_id",
    "scope",
    "sub",
    "token_type",
    "cnf",
];

/// The parameters of an answer, one value each.
pub type Sent = Map<String, Json>;

/// One of them; '' where it is absent.
// A hot path: no span.
pub fn sent<'a>(params: &'a Sent, name: &str) -> &'a str {
    params.get(name).and_then(Json::as_str).unwrap_or("")
}

/// What the browser brought.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Front {
    pub code: String,
    pub id_token: String,
    pub access_token: String,
}

/// The partner's own refusal, where the answer is one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn partner_refusal(params: &Sent, acs: &str) -> Option<Box<Refused>> {
    let error = sent(params, "error");
    if error.is_empty() {
        return None;
    }
    let said = sent(params, "error_description");
    let mut out = Refused::new(
        400,
        codes::STS_FED_0025,
        "The partner refused",
        format!(
            "It answered {error}{}. That is the partner's answer about this \
             service as a CLIENT of it: the usual causes are a redirect_uri \
             it does not have registered (this one is {acs}) or a client_id \
             it does not know.",
            if said.is_empty() {
                String::new()
            } else {
                format!(" — \"{said}\"")
            }
        ),
    );
    out.error = error.to_string();
    out.rows = vec![Row::keyed("errorPages.errorDescription", said)];
    Some(out)
}

/// No sign-in of ours is under this `state`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn unknown_state(state: &str, ttl_minutes: i64) -> Box<Refused> {
    let what = "This service did not start that sign-in";
    if state.is_empty() {
        return Refused::new(
            401,
            codes::STS_FED_0021,
            what,
            "No state came back at all. This service always sends one, so a \
             response without one did not come from a flow it started.",
        );
    }
    Refused::new(
        401,
        codes::STS_FED_0022,
        what,
        format!(
            "The state \"{state}\" is not one this service minted, or the \
             sign-in it belonged to expired (federation.requestTtlMin is \
             {ttl_minutes} minutes). A state that does not match is what a \
             cross-site request forgery on this callback looks like, so it \
             is refused rather than accepted with a warning."
        ),
    )
}

/// The answer came to another browser than the one that asked.
#[tracing::instrument(level = "debug")]
pub fn other_browser() -> Box<Refused> {
    Refused::new(
        401,
        codes::STS_FED_0237,
        "This sign-in was started in another browser",
        "Start the sign-in again here.",
    )
}

/// The sign-in it answers was sent to somebody else.
#[tracing::instrument(level = "debug", skip_all)]
pub fn belongs(record: &Record, flow: &Flow) -> Result<(), Box<Refused>> {
    if flow.kind.is_empty() && flow.id == record.id() {
        return Ok(());
    }
    Err(Refused::new(
        401,
        codes::STS_FED_0238,
        "The sign-in was refused",
        "This answer belongs to another partner's sign-in.",
    ))
}

/// RFC 9207's `iss`. A multi-tenant partner's is the tenant's, which only
/// the token names.
#[tracing::instrument(level = "debug", skip_all)]
pub fn issuer_parameter(
    record: &Record,
    params: &Sent,
) -> Result<(), Box<Refused>> {
    if !params.contains_key("iss")
        || record.text("fedPeer").contains("{tenantid}")
    {
        return Ok(());
    }
    let named = sent(params, "iss");
    match providers::issuers_for(record, "") {
        Issuers::Of(all) if all.iter().any(|one| one == named) => Ok(()),
        _ => Err(Refused::new(
            401,
            codes::STS_FED_0238,
            "The sign-in was refused",
            "The answer names an issuer this partner is not.",
        )),
    }
}

/// What the browser was to bring for this relationship's `response_type`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn front(record: &Record, params: &Sent) -> Result<Front, Box<Refused>> {
    let parts = record.parts();
    let of = |name| sent(params, name).to_string();
    let through =
        record.protocol() == "oidc" && (parts.id_token || parts.token);
    if !through {
        let code = of("code");
        if code.is_empty() {
            return Err(Refused::new(
                400,
                codes::STS_FED_0027,
                "No authorization code arrived",
                "The partner redirected here with neither a code nor an \
                 error, which is not a response RFC 6749 section 4.1.2 \
                 describes.",
            ));
        }
        return Ok(Front {
            code,
            ..Front::default()
        });
    }
    let got = Front {
        code: of("code"),
        id_token: of("id_token"),
        access_token: of("access_token"),
    };
    for (wanted, value, what, code) in [
        (
            parts.id_token,
            &got.id_token,
            ("No ID Token arrived", "an id_token"),
            codes::STS_FED_0026,
        ),
        (
            parts.token,
            &got.access_token,
            ("No access token arrived", "an access_token"),
            codes::STS_FED_0207,
        ),
        (
            parts.code,
            &got.code,
            ("No authorization code arrived", "a code"),
            codes::STS_FED_0027,
        ),
    ] {
        if wanted && value.is_empty() {
            return Err(Refused::new(
                400,
                code,
                what.0,
                format!(
                    "This relationship asks for response_type={}, so the \
                     answer should have carried {} here.",
                    record.response_type(),
                    what.1
                ),
            ));
        }
    }
    // What was not asked for is not looked at.
    Ok(Front {
        code: if parts.code { got.code } else { String::new() },
        id_token: if parts.id_token {
            got.id_token
        } else {
            String::new()
        },
        access_token: if parts.token {
            got.access_token
        } else {
            String::new()
        },
    })
}

/// A token request: its form, and HTTP Basic where that is how this
/// relationship authenticates.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenRequest {
    pub form: Parameters,
    pub basic: Option<(String, String)>,
}

/// `redeemCode()`'s request, for a relationship that authenticates with a
/// shared secret or not at all. The secret is opened by the caller.
#[tracing::instrument(level = "debug", skip_all)]
pub fn token_request(
    base: &str,
    record: &Record,
    flow: &Flow,
    code: &str,
    secret: &str,
) -> TokenRequest {
    let mut form = Parameters::default();
    form.set("grant_type", "authorization_code");
    form.set("code", code);
    form.set("redirect_uri", asks::acs_url(base, record));
    form.set("code_verifier", flow.pkce_verifier.clone());
    let resource = asks::resource_indicator(record);
    if !resource.is_empty() {
        form.set("resource", resource);
    }
    authenticated(record, form, secret)
}

/// What this realm signs an assertion with where no profile says.
pub const KEY_ALG: &str = "ES256";
// How long one is good for, in seconds.
const ASSERTION_S: i64 = 300;

/// Whether a relationship that has no FAPI profile authenticates with a key
/// of this realm's (`private_key_jwt`).
// A hot path: no span.
pub fn is_key_client(record: &Record) -> bool {
    fapi::Profile::of(record).is_none()
        && record.text("fedTokenAuth") == "private_key_jwt"
}

/// Who asks, as an assertion's claims (RFC 7523 section 3): for the token
/// endpoint, and once.
#[tracing::instrument(level = "debug", skip_all)]
pub fn client_assertion(
    record: &Record,
    now: i64,
) -> sts_crypto::CryptoResult<Map<String, Json>> {
    let mut claims = fapi::client_assertion(record, now)?;
    claims.insert("aud".into(), record.text("fedTokenUrl").into());
    claims.insert("exp".into(), (now + ASSERTION_S).into());
    Ok(claims)
}

/// The request with that assertion, and with no secret whatever is held.
#[tracing::instrument(level = "debug", skip_all)]
pub fn asserted(
    record: &Record,
    mut asked: TokenRequest,
    assertion: String,
) -> TokenRequest {
    asked.basic = None;
    asked.form.set("client_id", record.text("fedClientId"));
    asked
        .form
        .set("client_assertion_type", fapi::CLIENT_ASSERTION_TYPE);
    asked.form.set("client_assertion", assertion);
    asked
}

/// A token request, with who asks: a shared secret where there is one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authenticated(
    record: &Record,
    mut form: Parameters,
    secret: &str,
) -> TokenRequest {
    let client = record.text("fedClientId");
    let mut basic = None;
    if providers::adapts(record, "tiktok-client-key") {
        form.set("client_key", client);
        form.set("client_secret", secret);
    } else if secret.is_empty() || is_key_client(record) {
        form.set("client_id", client);
    } else if record.text("fedTokenAuth") == "client_secret_post"
        || providers::adapts(record, "apple-client-secret")
    {
        form.set("client_id", client);
        form.set("client_secret", secret);
    } else {
        basic = Some((client.to_string(), secret.to_string()));
    }
    TokenRequest { form, basic }
}

/// `application/x-www-form-urlencoded` of one value, as RFC 6749 section
/// 2.3.1 has the halves of HTTP Basic encoded.
// A hot path: no span.
pub fn form_encoded(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// A token response with no ID Token, where one is what was asked for.
#[tracing::instrument(level = "debug", skip_all)]
pub fn no_id_token(record: &Record, tokens: &Sent) -> Box<Refused> {
    Refused::new(
        502,
        codes::STS_FED_0028,
        "The partner returned no ID Token",
        format!(
            "The code was redeemed and the response carried {} but no \
             id_token. That is an OAuth 2.0 token response rather than an \
             OpenID Connect one — either the `openid` scope was not asked \
             for (this relationship asks for \"{}\") or the partner is not \
             an OpenID Provider, in which case this relationship should be \
             protocol oauth2.",
            names(tokens),
            record.text("fedScope")
        ),
    )
}

fn names(of: &Sent) -> String {
    let all: Vec<&str> = of.keys().map(String::as_str).collect();
    all.join(", ")
}

/// A plain OAuth 2.0 token response's access token, and how it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    /// A JWT this relationship has keys to verify.
    Signed(String),
    /// It names nobody by itself: the profile endpoint is asked.
    Ask(String),
}

/// `finishOauth2()`, as far as it asks nobody.
#[tracing::instrument(level = "debug", skip_all)]
pub fn access(record: &Record, tokens: &Sent) -> Result<Access, Box<Refused>> {
    let token = js::or_empty(tokens.get("access_token"));
    if token.is_empty() {
        return Err(Refused::new(
            502,
            codes::STS_FED_0029,
            "The partner returned no access token",
            format!("The token response carried {}.", names(tokens)),
        ));
    }
    let parts = token.split('.').count();
    if parts == 5 {
        return Err(Refused::new(
            401,
            codes::STS_FED_0141,
            "The access token is encrypted",
            "The partner returned a JWE where a plain OAuth 2.0 relationship \
             reads a signed JWT or an opaque token. This relationship holds \
             no decryption key — an OpenID Connect relationship does, for \
             its ID Token.",
        ));
    }
    let keyed = record.has("fedJwks") || record.has("fedJwksUri");
    if parts == 3 && keyed {
        return Ok(Access::Signed(token));
    }
    if record.trimmed("fedUserinfoUrl").is_empty() {
        let which = if parts == 3 {
            "access token this relationship has no keys to verify"
        } else {
            "OPAQUE access token"
        };
        return Err(Refused::new(
            500,
            codes::STS_FED_0041,
            "There is no way to learn who this is",
            format!(
                "The partner returned an {which}, and no fedUserinfoUrl is \
                 configured. A plain OAuth 2.0 relationship needs one or the \
                 other: an access token that cannot be read and cannot be \
                 exchanged for a profile names nobody."
            ),
        ));
    }
    Ok(Access::Ask(token))
}

/// `accessTokenRefusal()`: RFC 9068 section 4, steps 1 and 4, of a token
/// whose signature and issuer have verified.
#[tracing::instrument(level = "debug", skip_all)]
pub fn access_token(
    record: &Record,
    token: &str,
    claims: &Json,
) -> Result<(), Box<Refused>> {
    let header = super::jwt::header_of(token).unwrap_or(Json::Null);
    let typ = header["typ"].as_str().unwrap_or("");
    let lower = typ.trim().to_lowercase();
    if lower != "at+jwt" && lower != "application/at+jwt" {
        let said = match typ {
            "" => "nothing".to_string(),
            typ => format!("\"{typ}\""),
        };
        return Err(Refused::new(
            401,
            codes::STS_FED_0272,
            "The access token is not a JWT access token",
            format!(
                "Its header says typ {said}, and RFC 9068 section 4 step 1 \
                 requires at+jwt (or application/at+jwt). A JWT of any other \
                 type — an ID Token signed by the same key among them — is \
                 not an access token and is refused."
            ),
        ));
    }
    let expected = record.trimmed("fedAccessTokenAudience");
    if expected.is_empty() {
        return Err(Refused::new(
            401,
            codes::STS_FED_0274,
            "This relationship names no audience for its access tokens",
            "fedAccessTokenAudience is empty, and RFC 9068 section 4 step 4 \
             refuses a JWT access token whose aud does not contain the \
             identifier this relationship expects for itself. Set it to the \
             audience the partner addresses tokens for this relationship to.",
        ));
    }
    let aud = match claims.get("aud") {
        None => Vec::new(),
        Some(Json::Array(all)) => all.iter().map(js::string).collect(),
        Some(one) => vec![js::string(one)],
    };
    if aud.iter().any(|one| one == expected) {
        return Ok(());
    }
    let said = if aud.is_empty() {
        "absent".to_string()
    } else {
        Json::from(aud).to_string()
    };
    Err(Refused::new(
        401,
        codes::STS_FED_0273,
        "The access token is for another audience",
        format!(
            "Its aud is {said}, and this relationship expects \
             \"{expected}\" (fedAccessTokenAudience). RFC 9068 section 4 \
             step 4: a token the partner minted for any other resource is \
             refused."
        ),
    ))
}

fn without(claims: &Json, dropped: &[&str]) -> Sent {
    let all = claims.as_object().into_iter().flatten();
    all.filter(|(name, _)| !dropped.contains(&name.as_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// An ID Token's claims about the person.
#[tracing::instrument(level = "debug", skip_all)]
pub fn id_token_bag(claims: &Json) -> Sent {
    without(claims, &TOKEN_CLAIMS)
}

/// An access token's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn access_token_bag(claims: &Json) -> Sent {
    without(claims, &ACCESS_CLAIMS)
}

/// A profile's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn profile_bag(profile: &Json) -> Sent {
    without(profile, &["sub"])
}

/// UserInfo is about the ID Token's subject (Core section 5.3.2).
#[tracing::instrument(level = "debug", skip_all)]
pub fn userinfo_is_theirs(
    claims: &Json,
    userinfo: &Json,
) -> Result<(), Box<Refused>> {
    let (of, answered) = (
        js::or_empty(claims.get("sub")),
        js::or_empty(userinfo.get("sub")),
    );
    if of == answered {
        return Ok(());
    }
    Err(Refused::new(
        401,
        codes::STS_FED_0202,
        "UserInfo answered for somebody else",
        format!(
            "The ID Token names sub \"{of}\" and the partner's UserInfo \
             endpoint answered for sub \"{answered}\". OpenID Connect Core \
             1.0 section 5.3.2 requires them to be identical."
        ),
    ))
}

/// Who a partner says somebody is.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Reading {
    pub subject: String,
    pub bag: Sent,
    pub amr: Vec<String>,
    pub acr: String,
}

/// `consumerReading()`: the same, through the consumer provider's profile
/// where the relationship names one. What a consumer provider says of how
/// it authenticated somebody is a claim of the bag and no factor here: no
/// profile reads one as a second factor.
#[tracing::instrument(level = "debug", skip_all)]
pub fn reading(record: &Record, sources: &Sent, plain: Reading) -> Reading {
    let Some(profile) = providers::profile(record.text("fedProvider")) else {
        return plain;
    };
    let read = providers::extract(profile, sources, &plain.bag);
    let mut bag = read.bag;
    let claimed: Vec<&str> = plain
        .amr
        .iter()
        .map(String::as_str)
        .filter(|one| *one != "federated")
        .collect();
    if !claimed.is_empty() {
        bag.insert("provider_amr".to_string(), claimed.join(" ").into());
    }
    if !plain.acr.is_empty() {
        bag.insert("provider_acr".to_string(), plain.acr.into());
    }
    let subject = if record.protocol() == "oidc" {
        plain.subject
    } else if !read.subject.is_empty() {
        read.subject
    } else if !profile.subject.is_empty() {
        String::new()
    } else {
        plain.subject
    };
    Reading {
        subject,
        bag,
        acr: String::new(),
        amr: federated_amr(&[]),
    }
}

/// A profile's subject, where the relationship names no provider: the claim
/// it names, or `sub`, `id` or `user_id`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn profile_subject(record: &Record, profile: &Json) -> String {
    let claim = record.trimmed("fedSubjectClaim");
    if claim.is_empty() {
        let of = ["sub", "id", "user_id"].map(|n| profile.get(n));
        let found = of.into_iter().flatten().find(|v| js::truthy(v));
        return js::or_empty(found);
    }
    match providers::read_path(profile, claim) {
        Some(v @ (Json::String(_) | Json::Number(_))) => js::string(v),
        _ => String::new(),
    }
}

/// The answer was read, and nobody is named in it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn names_nobody(record: &Record, asked: Option<&Sent>) -> Box<Refused> {
    let what = "The partner named nobody";
    let Some(bag) = asked else {
        return Refused::new(
            502,
            codes::STS_FED_0177,
            what,
            "The access token verified, and the rule that names the person \
             in it found nothing.",
        );
    };
    let claim = record.trimmed("fedSubjectClaim");
    let which = if !claim.is_empty() {
        format!("fedSubjectClaim ({claim})")
    } else if record.has("fedProvider") {
        format!("the {} profile's subject rule", record.text("fedProvider"))
    } else {
        "none of sub, id and user_id".to_string()
    };
    let mut out = Refused::new(
        502,
        codes::STS_FED_0177,
        what,
        format!(
            "The profile endpoint answered, and {which} found a value in it. \
             A sign-in with no stable subject could not be linked to anybody."
        ),
    );
    out.rows = bag_rows(bag);
    out
}
