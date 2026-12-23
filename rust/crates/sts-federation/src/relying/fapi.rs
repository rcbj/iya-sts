// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THIS SERVICE AS A FAPI CLIENT (`fapi_client.ts`): what a relationship's
//! `fedFapi` makes of its request, the DPoP proofs of one sign-in, and what
//! an answer has to carry. Also the claims of a request object, which a
//! relationship held to no profile may ask for by itself.
//!
//! The realm signs the assertions; only a sign-in's own DPoP key is here.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_crypto::algorithms::{Registry, Surface};
use sts_crypto::jws::{generate_key, sign_jws, SignOptions};
use sts_crypto::keys::{JwsKey, Material};
use sts_crypto::{b64, random, secrets, signature_policy};
use sts_crypto::{CryptoError, CryptoResult};
use sts_registers::js;

use super::asks::Parameters;
use super::oauth::Sent;
use super::Refused;
use crate::record::Record;
use crate::surface;

pub const CLIENT_ASSERTION_TYPE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The `typ` of a request object (RFC 9101 section 10.8).
pub const REQUEST_TYPE: &str = "oauth-authz-req+jwt";

/// The seconds a client assertion and a FAPI request object live.
const LIFETIME_S: i64 = 60;
/// The seconds a plain request object does.
const REQUEST_LIFETIME_S: i64 = 300;

/// The profile a relationship is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// FAPI 1.0 Advanced.
    Advanced,
    /// The FAPI 2.0 Security Profile.
    Security,
    /// The same with FAPI 2.0 Message Signing.
    MessageSigning,
}

impl Profile {
    /// `profileOf(record)`. An unknown value, another protocol and a
    /// partner under a trust anchor have none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(record: &Record) -> Option<Profile> {
        if record.protocol() != "oidc" || record.is_anchored() {
            return None;
        }
        match record.trimmed("fedFapi") {
            "1-advanced" => Some(Profile::Advanced),
            "2-security" => Some(Profile::Security),
            "2-message-signing" => Some(Profile::MessageSigning),
            _ => None,
        }
    }

    // A hot path: no span.
    pub fn id(self) -> &'static str {
        match self {
            Profile::Advanced => "1-advanced",
            Profile::Security => "2-security",
            Profile::MessageSigning => "2-message-signing",
        }
    }

    /// FAPI 2.0: the request is pushed, the token is bound with DPoP, and
    /// the answer names its issuer. The endpoint it is pushed to is read
    /// from the partner's discovery document.
    // A hot path: no span.
    pub fn is_two(self) -> bool {
        self != Profile::Advanced
    }

    /// The token is bound to a TLS client certificate.
    // A hot path: no span.
    pub fn uses_mutual_tls(self) -> bool {
        self == Profile::Advanced
    }

    /// The answer is a signed JWT (JARM).
    // A hot path: no span.
    pub fn signs_answers(self) -> bool {
        self == Profile::MessageSigning
    }
}

/// `usesTlsClientAuth(record)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_tls_client(record: &Record) -> bool {
    Profile::of(record) == Some(Profile::Advanced)
        && record.text("fedTokenAuth") == "tls_client_auth"
}

/// `shapedRecord(record)`: the relationship with what its profile says of
/// the response type, the response mode and the scope.
#[tracing::instrument(level = "debug", skip_all)]
pub fn shaped(record: &Record) -> Record {
    let mut out = record.clone();
    let Some(profile) = Profile::of(record) else {
        return out;
    };
    let mut words: Vec<&str> =
        record.text("fedScope").split_whitespace().collect();
    if !words.contains(&"openid") {
        words.insert(0, "openid");
    }
    out.set("fedScope", words.join(" "));
    let mode = record.text("fedResponseMode");
    match profile {
        Profile::Advanced => {
            out.set("fedResponseType", "code id_token");
            if mode == "query" {
                out.set("fedResponseMode", "");
            }
        }
        Profile::MessageSigning => {
            out.set("fedResponseType", "code");
            out.set("fedResponseMode", "jwt");
        }
        Profile::Security => {
            out.set("fedResponseType", "code");
            if mode == "form_post" {
                out.set("fedResponseMode", "");
            }
        }
    }
    out
}

// `chosen()`: a choice this realm may not sign with is not one.
fn chosen(record: &Record, field: &str, own: &[&str], or: &str) -> String {
    let asked = record.trimmed(field);
    if own.contains(&asked) {
        return asked.to_string();
    }
    let known = surface::attribute(field)
        .and_then(|a| a.values.as_ref())
        .is_some_and(|all| all.iter().any(|one| one == asked));
    let later = Registry::get()
        .post_quantum_jose_names()
        .iter()
        .any(|one| one == asked);
    let may = || {
        let policy = signature_policy::installed();
        policy.sign_cause(Surface::Jose, asked).is_none()
    };
    if known && later && may() {
        asked.to_string()
    } else {
        or.to_string()
    }
}

/// `signingAlgOf(record)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signing_algorithm(record: &Record) -> String {
    chosen(record, "fedFapiSigningAlg", &["PS256", "ES256"], "PS256")
}

/// `dpopAlgOf(record)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn proof_algorithm(record: &Record) -> String {
    let own = ["ES256", "ES384", "EdDSA"];
    chosen(record, "fedDpopAlg", &own, "ES256")
}

/// The key one sign-in's proofs are signed with, as the row of the sign-in
/// keeps it: a PEM, or the private bytes of a post-quantum key.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProofKey {
    pub alg: String,
    pub pem: String,
    #[serde(rename = "priv")]
    pub private: String,
    /// The public half alone.
    pub jwk: Json,
}

// The private half is not for a log.
impl std::fmt::Debug for ProofKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProofKey({})", self.alg)
    }
}

impl ProofKey {
    /// `newKey(alg)`.
    #[tracing::instrument(level = "debug")]
    pub fn make(alg: &str) -> CryptoResult<ProofKey> {
        let key = generate_key(alg)?;
        let whole = key.public_jwk()?.unwrap_or(Json::Null);
        let mut jwk = Map::new();
        for name in ["kty", "crv", "x", "y", "pub"] {
            if let Some(value) = whole.get(name) {
                jwk.insert(name.to_string(), value.clone());
            }
        }
        let mut out = ProofKey {
            alg: alg.to_string(),
            ..ProofKey::default()
        };
        match &key.material {
            Material::Private(own) => {
                let pem = own.private_key_to_pem_pkcs8()?;
                out.pem = String::from_utf8_lossy(&pem).into_owned();
            }
            Material::Akp {
                private: Some(own), ..
            } => {
                jwk.insert("alg".to_string(), alg.into());
                out.private = b64::encode(own);
            }
            _ => return Err(CryptoError::new("no key of that algorithm")),
        }
        out.jwk = jwk.into();
        Ok(out)
    }

    fn key(&self) -> CryptoResult<JwsKey> {
        if self.private.is_empty() {
            return JwsKey::from_pem(&self.pem);
        }
        let mut jwk = self.jwk.clone();
        jwk["priv"] = json!(self.private);
        JwsKey::from_jwk(&jwk)
    }

    /// `proof()`: a DPoP proof (RFC 9449 section 4.2) for one request, at
    /// `now` in seconds.
    #[tracing::instrument(level = "debug", skip(self, nonce, token))]
    pub fn proof(
        &self,
        method: &str,
        address: &str,
        nonce: &str,
        token: &str,
        now: i64,
    ) -> CryptoResult<String> {
        let to = url::Url::parse(address)
            .map_err(|e| CryptoError::new(e.to_string()))?;
        let mut claims = Map::new();
        let id = b64::encode(&random::random_bytes(16)?);
        claims.insert("jti".into(), id.into());
        claims.insert("htm".into(), method.into());
        let origin = to.origin().ascii_serialization();
        claims.insert("htu".into(), format!("{origin}{}", to.path()).into());
        claims.insert("iat".into(), now.into());
        if !nonce.is_empty() {
            claims.insert("nonce".into(), nonce.into());
        }
        if !token.is_empty() {
            let hash = secrets::credential_digest(token)?;
            claims.insert("ath".into(), hash.into());
        }
        let mut header = Map::new();
        header.insert("typ".into(), "dpop+jwt".into());
        header.insert("jwk".into(), self.jwk.clone());
        let options = SignOptions {
            algorithm: Some(self.alg.clone()),
            header,
            ..SignOptions::default()
        };
        sign_jws(&claims, &self.key()?, &options)
    }
}

/// `clientAssertion()`'s claims: for the partner's issuer, for a minute.
#[tracing::instrument(level = "debug", skip_all)]
pub fn client_assertion(
    record: &Record,
    now: i64,
) -> CryptoResult<Map<String, Json>> {
    let client = record.text("fedClientId");
    let mut claims = Map::new();
    claims.insert("iss".into(), client.into());
    claims.insert("sub".into(), client.into());
    claims.insert("aud".into(), record.trimmed("fedPeer").into());
    claims.insert("jti".into(), random::random_uuid()?.into());
    claims.insert("iat".into(), now.into());
    claims.insert("exp".into(), (now + LIFETIME_S).into());
    Ok(claims)
}

/// The claims of a request object: the parameters, and who it is from and
/// to. One of a FAPI profile lives as long as an assertion does.
#[tracing::instrument(level = "debug", skip_all)]
pub fn request_object(
    record: &Record,
    asked: &Parameters,
    now: i64,
) -> CryptoResult<Map<String, Json>> {
    let lives = match Profile::of(record) {
        Some(_) => LIFETIME_S,
        None => REQUEST_LIFETIME_S,
    };
    let mut claims: Map<String, Json> = asked
        .pairs()
        .iter()
        .map(|(name, value)| (name.clone(), value.as_str().into()))
        .collect();
    let mut own = |name: &str, value: Json| {
        claims.insert(name.to_string(), value);
    };
    own("iss", record.text("fedClientId").into());
    own("aud", record.trimmed("fedPeer").into());
    own("iat", now.into());
    own("nbf", now.into());
    own("exp", (now + lives).into());
    own("jti", random::random_uuid()?.into());
    Ok(claims)
}

/// How a relationship held to no profile sends its request: '' where it
/// sends no request object.
#[tracing::instrument(level = "debug", skip_all)]
pub fn request_by(record: &Record) -> &str {
    let by = record.text("fedRequestObject");
    let own = record.protocol() == "oidc"
        && !record.is_anchored()
        && Profile::of(record).is_none();
    match by {
        "request" | "request_uri" if own => by,
        _ => "",
    }
}

/// `requestObjectJwt()`'s algorithm; `none` is one of the choices.
#[tracing::instrument(level = "debug", skip_all)]
pub fn request_algorithm(record: &Record) -> &str {
    match record.text("fedRequestObjectSigningAlg") {
        "" => "RS256",
        alg => alg,
    }
}

/// A request object nobody signed, which is what `none` asks for (OpenID
/// Connect Core section 6.1).
#[tracing::instrument(level = "debug", skip_all)]
pub fn unsigned(claims: &Map<String, Json>) -> String {
    let header = json!({ "alg": "none", "typ": REQUEST_TYPE }).to_string();
    let claims = Json::Object(claims.clone()).to_string();
    format!(
        "{}.{}.",
        b64::encode(header.as_bytes()),
        b64::encode(claims.as_bytes())
    )
}

/// `jarmState(token)`: which sign-in a signed answer SAYS it is of, read
/// before the signature is checked and used for nothing but to find the
/// endpoints the partner's document named.
#[tracing::instrument(level = "debug", skip_all)]
pub fn answer_state(token: &str) -> String {
    let part = token.split('.').nth(1).unwrap_or("");
    let bytes = b64::decode_as_node(part);
    let claims: Json = serde_json::from_slice(&bytes).unwrap_or(Json::Null);
    js::or_empty(claims.get("state"))
}

/// What a signed answer that verified adds to the parameters, which no
/// longer carry it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn opened_answer(
    params: &Sent,
    claims: &Json,
) -> Result<Sent, Box<Refused>> {
    let said = |name: &str| js::or_empty(claims.get(name));
    let what = "The signed response cannot be used";
    let no = |code, why: &str| Err(Refused::new(401, code, what, why));
    if said("state").is_empty() {
        return no(codes::STS_FED_0246, "it carries no state");
    }
    if said("code").is_empty() && said("error").is_empty() {
        let why = "it carries neither a code nor an error";
        return no(codes::STS_FED_0246, why);
    }
    // `exp` was checked where it is there. JARM section 4.4 has a client
    // check it, so one that is not there is an answer good for ever.
    if !claims["exp"].is_number() {
        return no(codes::STS_FED_0250, "it carries no exp (as a number)");
    }
    let mut out = params.clone();
    out.shift_remove("response");
    for name in ["code", "state", "error", "error_description", "iss"] {
        // What is beside the signed answer is nobody's word.
        out.shift_remove(name);
        let value = said(name);
        if !value.is_empty() {
            out.insert(name.to_string(), value.into());
        }
    }
    Ok(out)
}

/// `requiresIssuerParameter()`'s refusal (FAPI 2.0 Security Profile section
/// 5.3.2.2, RFC 9207).
#[tracing::instrument(level = "debug", skip_all)]
pub fn names_its_issuer(
    record: &Record,
    params: &Sent,
) -> Result<(), Box<Refused>> {
    let two = Profile::of(record).is_some_and(Profile::is_two);
    if !two || !super::oauth::sent(params, "iss").is_empty() {
        return Ok(());
    }
    Err(Refused::new(
        401,
        codes::STS_FED_0249,
        "The sign-in was refused",
        "The answer names no issuer, and this relationship's FAPI 2 profile \
         requires it to (RFC 9207).",
    ))
}

/// `tokenTypeProblem()`'s refusal: a token the partner did not bind to the
/// proof key is presented nowhere (RFC 9449 section 5).
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_bound(record: &Record, tokens: &Sent) -> Result<(), Box<Refused>> {
    let two = Profile::of(record).is_some_and(Profile::is_two);
    let said = js::or_empty(tokens.get("token_type"));
    if !two || said.eq_ignore_ascii_case("dpop") {
        return Ok(());
    }
    let said: String = said.chars().take(40).collect();
    Err(Refused::new(
        502,
        codes::STS_FED_0251,
        "The code could not be redeemed",
        format!(
            "The partner's token response cannot be used: its token_type is \
             \"{said}\", not DPoP, and this relationship's FAPI 2 profile \
             asks for a DPoP-bound access token (RFC 9449 section 5)."
        ),
    ))
}

/// `asksForNonce()`: an authorization server says so in its document (RFC
/// 9449 section 8), a resource server in its challenge (section 9).
#[tracing::instrument(level = "debug", skip_all)]
pub fn asks_for_nonce(document: &Json, challenge: &str) -> bool {
    if document["error"] == "use_dpop_nonce" {
        return true;
    }
    let lower = challenge.to_ascii_lowercase();
    let starts = lower.match_indices("dpop").any(|(at, word)| {
        let before = lower[..at].trim_end();
        (before.is_empty() || before.ends_with(','))
            && lower[at + word.len()..].starts_with(char::is_whitespace)
    });
    let names = lower.match_indices("error").any(|(at, word)| {
        let rest = lower[at + word.len()..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            return false;
        };
        let rest = rest.trim_start();
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        rest.starts_with("use_dpop_nonce")
    });
    starts && names
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn of(more: Json) -> Record {
        let mut all = json!({
            "fedId": "p", "fedProtocol": "oidc", "fedClientId": "us",
            "fedRole": "service-provider", "fedPeer": "https://op.example ",
        });
        for (name, value) in more.as_object().unwrap() {
            all[name] = value.clone();
        }
        Record::from_json(&all)
    }

    #[test]
    fn a_profile_is_one_of_three_and_shapes_the_request() {
        let none = [
            json!({}),
            json!({ "fedFapi": "3" }),
            json!({ "fedFapi": "2-security", "fedProtocol": "oauth2" }),
            json!({ "fedFapi": "2-security", "fedTrustAnchor": "https://t" }),
        ];
        for more in none {
            assert_eq!(Profile::of(&of(more.clone())), None, "{more}");
        }
        for (id, mode, kind, answered, scope) in [
            ("1-advanced", "query", "code id_token", "", "openid a"),
            ("2-security", "form_post", "code", "", "openid a"),
            ("2-message-signing", "query", "code", "jwt", "openid a"),
        ] {
            let one = shaped(&of(json!({
                "fedFapi": id, "fedResponseMode": mode, "fedScope": "a",
                "fedResponseType": "id_token",
            })));
            assert_eq!(Profile::of(&one).unwrap().id(), id);
            assert_eq!(one.response_type(), kind);
            assert_eq!(one.text("fedResponseMode"), answered);
            assert_eq!(one.text("fedScope"), scope);
        }
    }

    #[test]
    fn a_proof_verifies_under_the_key_it_carries() {
        for alg in ["ES256", "ES384", "EdDSA", "ML-DSA-44"] {
            let key = ProofKey::make(alg).unwrap();
            // As the row of the sign-in keeps it.
            let row = serde_json::to_value(&key).unwrap();
            let key: ProofKey = serde_json::from_value(row).unwrap();
            assert!(key.jwk.get("d").is_none() && key.jwk["priv"].is_null());
            let to = "https://op.example:8443/t?x=1#f";
            let made = key.proof("POST", to, "n", "tok", 1000).unwrap();
            let header = super::super::jwt::header_of(&made).unwrap();
            assert_eq!(header["typ"], "dpop+jwt");
            let public = JwsKey::from_jwk(&header["jwk"]).unwrap();
            let claims = sts_crypto::jws::verify_jws(
                &made,
                &public,
                Some(&[alg]),
                &Default::default(),
                sts_crypto::keys::KeyPolicy::STRICT,
            )
            .unwrap();
            assert_eq!(claims["htu"], "https://op.example:8443/t", "{alg}");
            assert_eq!(claims["htm"], "POST");
            assert_eq!(claims["nonce"], "n");
            assert_eq!(claims["iat"], 1000);
            let hash = secrets::credential_digest("tok").unwrap();
            assert_eq!(claims["ath"], hash);
        }
    }

    #[test]
    fn a_request_object_says_who_it_is_from_over_what_it_carries() {
        let mut asked = Parameters::default();
        asked.set("iss", "somebody");
        asked.set("state", "s");
        let record = of(json!({}));
        let claims = request_object(&record, &asked, 100).unwrap();
        assert_eq!(claims["iss"], "us");
        assert_eq!(claims["aud"], "https://op.example");
        assert_eq!(
            (&claims["nbf"], &claims["exp"]),
            (&json!(100), &json!(400))
        );
        assert_eq!(claims["state"], "s");
        assert!(unsigned(&claims).ends_with('.'));
        let record = of(json!({ "fedFapi": "2-message-signing" }));
        let claims = request_object(&record, &asked, 100).unwrap();
        assert_eq!(claims["exp"], 160);
    }

    #[test]
    fn a_signed_answer_is_the_only_word_there_is() {
        let beside = json!({ "response": "x", "code": "evil", "error": "e" });
        let Json::Object(beside) = beside else {
            return;
        };
        let good = json!({ "code": "c", "state": "s", "exp": 9, "iss": "i" });
        let out = opened_answer(&beside, &good).unwrap();
        assert_eq!(
            Json::Object(out),
            json!({ "code": "c", "state": "s", "iss": "i" })
        );
        for (claims, code) in [
            (json!({ "code": "c", "exp": 9 }), codes::STS_FED_0246),
            (json!({ "state": "s", "exp": 9 }), codes::STS_FED_0246),
            (json!({ "state": "s", "code": "c" }), codes::STS_FED_0250),
            (
                json!({ "state": "s", "code": "c", "exp": "9" }),
                codes::STS_FED_0250,
            ),
        ] {
            let no = opened_answer(&beside, &claims).unwrap_err();
            assert_eq!(no.code, code, "{claims}");
        }
    }

    #[test]
    fn a_nonce_is_asked_for_in_two_ways() {
        let none = Json::Null;
        assert!(asks_for_nonce(&json!({ "error": "use_dpop_nonce" }), ""));
        for yes in [
            "DPoP error=\"use_dpop_nonce\"",
            "Bearer, dPoP algs=\"ES256\", error = use_dpop_nonce",
        ] {
            assert!(asks_for_nonce(&none, yes), "{yes}");
        }
        for no in [
            "",
            "Bearer error=\"use_dpop_nonce\"",
            "DPoP error=\"invalid_token\"",
            "XDPoP error=\"use_dpop_nonce\"",
        ] {
            assert!(!asks_for_nonce(&none, no), "{no}");
        }
    }
}
