// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! HOW THIS SERVICE FINDS A PROVIDER AND BECOMES ITS CLIENT: WebFinger
//! (OpenID Connect Discovery 1.0 section 2), dynamic registration (RFC
//! 7591), and the refresh token of a partner's that a session holds.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sts_crypto::{secrets, CryptoResult};
use sts_registers::js;
use sts_registers::people::encode_uri_component;
use url::Url;

use crate::record::Record;
use crate::relying::asks;
use crate::relying::fapi::{self, Profile, ProofKey};
use crate::surface;

/// `ISSUER_REL`: the link that names an issuer.
pub const ISSUER_REL: &str = "http://openid.net/specs/connect/1.0/issuer";

/// Where WebFinger asks about an identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub resource: String,
    pub host: String,
    pub url: String,
}

fn has_scheme(text: &str) -> bool {
    text.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
    })
}

fn is_host(text: &str) -> bool {
    let (name, port) = match text.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (text, None),
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.is_none_or(|port| {
            (1..=5).contains(&port.len())
                && port.bytes().all(|b| b.is_ascii_digit())
        })
}

fn starts(text: &str, with: &str) -> bool {
    text.get(..with.len())
        .is_some_and(|own| own.eq_ignore_ascii_case(with))
}

/// `webfingerTarget(typed)`: `acct:` for an address with an `@` and no
/// scheme, `https://` for a host with neither. `None` for no identifier.
#[tracing::instrument(level = "debug", skip_all)]
pub fn webfinger_target(typed: &str) -> Option<Target> {
    let typed = js::trim(typed);
    let mut resource = match typed.find('@') {
        _ if has_scheme(typed) => typed.to_string(),
        Some(at) if at > 0 => format!("acct:{typed}"),
        _ => format!("https://{typed}"),
    };
    let host = if starts(&resource, "acct:") {
        let at = resource.rfind('@').map_or(0, |at| at + 1);
        resource[at..].to_string()
    } else if starts(&resource, "https://") || starts(&resource, "http://") {
        let url = Url::parse(&resource).ok()?;
        if let Some(at) = resource.find('#') {
            resource.truncate(at);
        }
        let name = url.host_str()?;
        match url.port() {
            Some(port) => format!("{name}:{port}"),
            None => name.to_string(),
        }
    } else {
        return None;
    };
    is_host(&host).then(|| Target {
        url: format!(
            "https://{host}/.well-known/webfinger?resource={}&rel={}",
            encode_uri_component(&resource),
            encode_uri_component(ISSUER_REL)
        ),
        resource,
        host,
    })
}

/// The issuer a WebFinger answer names, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn named_issuer(document: &Json) -> &str {
    document["links"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|link| link["rel"] == ISSUER_REL)
        .find_map(|link| link["href"].as_str())
        .unwrap_or("")
}

/// `issuerWithin(issuer, peer)`: whether an issuer that was found lies in
/// the one configured. Both are parsed: a prefix of the text would admit
/// another host.
#[tracing::instrument(level = "debug")]
pub fn issuer_within(issuer: &str, peer: &str) -> bool {
    let (Ok(found), Ok(bound)) = (Url::parse(issuer), Url::parse(peer)) else {
        return false;
    };
    let nobody = |url: &Url| {
        url.username().is_empty() && url.password().unwrap_or("").is_empty()
    };
    let trim = |url: &Url| {
        let path = url.path();
        path.strip_suffix('/').unwrap_or(path).to_string()
    };
    let (path, whole) = (trim(&found), trim(&bound));
    matches!(bound.scheme(), "https" | "http")
        && found.scheme() == bound.scheme()
        && nobody(&found)
        && nobody(&bound)
        && !issuer.contains(['?', '#'])
        && found.host_str() == bound.host_str()
        && found.port_or_known_default() == bound.port_or_known_default()
        && (path == whole || path.starts_with(&format!("{whole}/")))
}

/// Where a sign-in the partner starts is to end: an address of this
/// service's, as its path, or what is no address at all. '' for any other.
#[tracing::instrument(level = "debug", skip_all)]
pub fn kept_target(target: &str, base: &str) -> String {
    if !has_scheme(target) {
        return target.to_string();
    }
    let (Ok(asked), Ok(here)) = (Url::parse(target), Url::parse(base)) else {
        return String::new();
    };
    if asked.origin() != here.origin() {
        return String::new();
    }
    match asked.query() {
        Some(query) => format!("{}?{query}", asked.path()),
        None => asked.path().to_string(),
    }
}

/// The algorithm of the key a registration publishes, or '' where it
/// publishes none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn registered_algorithm(record: &Record) -> String {
    if Profile::of(record).is_some() {
        return fapi::signing_algorithm(record);
    }
    match fapi::request_by(record) {
        "" => String::new(),
        _ => match fapi::request_algorithm(record) {
            "none" => String::new(),
            alg => alg.to_string(),
        },
    }
}

/// `requestObjectJwk(alg)`: a published key of this realm's, as it is
/// registered for one algorithm.
#[tracing::instrument(level = "debug", skip(published))]
pub fn registered_key(published: &Json, alg: &str) -> Json {
    let mut out = published.clone();
    if out["kty"] == "RSA" {
        out = json!({ "kty": "RSA", "n": published["n"],
                      "e": published["e"] });
    }
    out["kid"] = published["kid"].clone();
    out["alg"] = alg.into();
    out["use"] = "sig".into();
    out
}

/// `registrationMetadata()`: what this service registers of itself (RFC
/// 7591 section 2). `key` is the public key it signs with, and `subject`
/// that of the certificate it presents, where it does either.
#[tracing::instrument(level = "debug", skip_all)]
pub fn registration(
    base: &str,
    record: &Record,
    key: Option<Json>,
    subject: &str,
) -> Json {
    let profile = Profile::of(record);
    let shaped = fapi::shaped(record);
    let parts = shaped.parts();
    let mut grants = Vec::new();
    if parts.code {
        grants.push("authorization_code");
    }
    if parts.id_token || parts.token {
        grants.push("implicit");
    }
    if record.refreshes_tokens() {
        grants.push("refresh_token");
    }
    let id = encode_uri_component(record.id());
    let at = |name: &str| format!("{base}{}/{id}", surface::path(name));
    let method = match (profile, record.text("fedTokenAuth")) {
        (Some(_), _) => "private_key_jwt",
        (None, "") => "client_secret_basic",
        (None, method) => method,
    };
    let mut out = json!({
        "application_type": "web",
        "client_name": format!("iya-sts {}", record.label()),
        "redirect_uris": [asks::acs_url(base, record)],
        "response_types": [shaped.response_type()],
        "grant_types": grants,
        "token_endpoint_auth_method": method,
        "post_logout_redirect_uris": [asks::slo_url(base, record)],
        "backchannel_logout_uri": at("backchannelLogout"),
        "backchannel_logout_session_required": true,
        "frontchannel_logout_uri": at("frontchannelLogout"),
        "frontchannel_logout_session_required": true,
    });
    let scope = shaped.trimmed("fedScope");
    if !scope.is_empty() {
        out["scope"] = scope.into();
    }
    for (field, name) in [
        (
            "fedIdTokenSignedResponseAlg",
            "id_token_signed_response_alg",
        ),
        (
            "fedUserinfoSignedResponseAlg",
            "userinfo_signed_response_alg",
        ),
    ] {
        if !record.text(field).is_empty() {
            out[name] = record.text(field).into();
        }
    }
    if record.on("fedInitiateLogin", false) {
        out["initiate_login_uri"] = at("initiateLogin").into();
    }
    let Some(profile) = profile else {
        if !fapi::request_by(record).is_empty() {
            out["request_object_signing_alg"] =
                fapi::request_algorithm(record).into();
        }
        if let Some(key) = key {
            out["jwks"] = json!({ "keys": [key] });
        }
        return out;
    };
    let alg = fapi::signing_algorithm(record);
    out["token_endpoint_auth_signing_alg"] = alg.as_str().into();
    if let Some(key) = key {
        out["jwks"] = json!({ "keys": [key] });
    }
    if profile == Profile::Advanced || profile.signs_answers() {
        out["request_object_signing_alg"] = alg.into();
    }
    if profile.is_two() {
        out["dpop_bound_access_tokens"] = true.into();
    }
    if profile.uses_mutual_tls() {
        out["tls_client_certificate_bound_access_tokens"] = true.into();
        if fapi::is_tls_client(record) {
            out["token_endpoint_auth_method"] = "tls_client_auth".into();
            out["tls_client_auth_subject_dn"] = subject.into();
            if let Some(all) = out.as_object_mut() {
                all.shift_remove("token_endpoint_auth_signing_alg");
            }
        }
    }
    if profile.signs_answers() {
        out["authorization_signed_response_alg"] = "PS256".into();
    }
    if profile.is_two() {
        out["require_pushed_authorization_requests"] = true.into();
    }
    out
}

/// `registeredSigning(metadata)`: what a registration's signing depends on.
/// It is compared as text, with what a node of the other runtime wrote.
#[tracing::instrument(level = "debug", skip_all)]
pub fn registered_signing(metadata: &Json) -> CryptoResult<String> {
    let said = |name: &str| js::or_empty(metadata.get(name));
    let keys = metadata["jwks"]["keys"].as_array().into_iter().flatten();
    let keys: Vec<String> = keys
        .map(|key| {
            let part = |name: &str| js::or_empty(key.get(name));
            let hash = secrets::credential_digest(&key.to_string())?;
            Ok(format!("{}:{}:{hash}", part("kid"), part("alg")))
        })
        .collect::<CryptoResult<_>>()?;
    Ok(json!({
        "method": said("token_endpoint_auth_method"),
        "authAlg": said("token_endpoint_auth_signing_alg"),
        "requestAlg": said("request_object_signing_alg"),
        "subjectDn": said("tls_client_auth_subject_dn"),
        "keys": keys,
    })
    .to_string())
}

/// What is remembered of a registration (`federation registrations`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Registered {
    pub client_id: String,
    pub issuer: String,
    pub signing: String,
    pub at: String,
    /// The client was there before what it was registered with was kept.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub adopted: bool,
}

impl Registered {
    /// Whether this is about the client a relationship holds.
    // A hot path: no span.
    pub fn is_of(&self, record: &Record, issuer: &str) -> bool {
        self.issuer == issuer
            && !self.client_id.is_empty()
            && self.client_id == record.trimmed("fedClientId")
            && record.text("fedRegisteredIssuer") == issuer
    }
}

/// A partner's refresh token, as the session it vouches for holds it. The
/// token and the key of its proofs are sealed.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Held {
    pub fed_id: String,
    pub session_id: String,
    pub token: String,
    pub iss: String,
    pub sub: String,
    pub endpoints: Json,
    pub refreshes: u64,
    pub dpop_key: String,
    pub dpop_nonce: String,
    pub dpop_resource_nonce: String,
    pub due: f64,
}

// A credential is not for a log.
impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Held({}, due {})", self.fed_id, self.due)
    }
}

/// What a token response leaves to be held, once there is a session. The
/// token and the key of its proofs are sealed.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Refresh {
    pub token: String,
    pub expires_in: f64,
    pub iss: String,
    pub sub: String,
    pub endpoints: Json,
    pub dpop_key: String,
    pub dpop_nonce: String,
    pub dpop_resource_nonce: String,
}

impl std::fmt::Debug for Refresh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Refresh(for {} s)", self.expires_in)
    }
}

impl Held {
    /// `holdPartnerRefresh()`'s row, at a time in milliseconds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(
        record: &Record,
        session: &str,
        one: &Refresh,
        now_ms: f64,
    ) -> Held {
        let after = record.refresh_after_seconds(Some(one.expires_in));
        Held {
            fed_id: record.id().to_string(),
            session_id: session.to_string(),
            token: one.token.clone(),
            iss: one.iss.clone(),
            sub: one.sub.clone(),
            endpoints: one.endpoints.clone(),
            refreshes: 0,
            dpop_key: one.dpop_key.clone(),
            dpop_nonce: one.dpop_nonce.clone(),
            dpop_resource_nonce: one.dpop_resource_nonce.clone(),
            due: now_ms + after * 1000.0,
        }
    }

    /// What one refresh of it is claimed as.
    // A hot path: no span.
    pub fn once(&self) -> String {
        let due = js::string(&json!(self.due));
        format!("{}\n{}\n{due}", self.session_id, self.token)
    }

    /// The relationship, with the endpoints its sign-in was made with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn over(&self, record: &Record) -> Record {
        let mut out = record.clone();
        for (name, value) in self.endpoints.as_object().into_iter().flatten() {
            out.set(name, value.as_str().unwrap_or(""));
        }
        out
    }
}

/// The key of a held token's proofs, as it was sealed; `None` for no key.
#[tracing::instrument(level = "debug", skip_all)]
pub fn proof_key(opened: &str) -> Option<ProofKey> {
    let key: ProofKey = serde_json::from_str(opened).ok()?;
    (!key.pem.is_empty() || !key.private.is_empty()).then_some(key)
}

/// The members of a refresh request that say which client asks, and the
/// form's own (`refreshOne()`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn refresh_form(token: &str) -> asks::Parameters {
    let mut form = asks::Parameters::default();
    form.set("grant_type", "refresh_token");
    form.set("refresh_token", token);
    form
}

/// The text members of a registration's answer.
#[tracing::instrument(level = "debug", skip_all)]
pub fn made(answer: &Json) -> Option<(String, String)> {
    let said = |name: &str| js::or_empty(answer.get(name));
    let client = said("client_id");
    (!client.is_empty()).then(|| (client, said("client_secret")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_identifier_is_asked_about_at_its_host() {
        let of =
            |typed: &str| webfinger_target(typed).map(|t| (t.resource, t.host));
        let is = |a: &str, b: &str| Some((a.to_string(), b.to_string()));
        assert_eq!(of("joe@op.test"), is("acct:joe@op.test", "op.test"));
        assert_eq!(of(" op.test "), is("https://op.test", "op.test"));
        assert_eq!(
            of("https://OP.test:8443/a?b#c"),
            is("https://OP.test:8443/a?b", "op.test:8443")
        );
        assert_eq!(of("https://a@op.test"), is("https://a@op.test", "op.test"));
        for bad in [
            "",
            "mailto:a@op.test",
            "acct:a@op.test/x",
            "a@op.test?x=",
            "a@[::1]",
            "https://[::1]/",
            "a@op.test:123456",
            "a b",
        ] {
            assert_eq!(of(bad), None, "{bad}");
        }
        let url = webfinger_target("joe@op.test").unwrap_or_else(|| {
            panic!("no target");
        });
        assert_eq!(
            url.url,
            "https://op.test/.well-known/webfinger?resource=acct%3Ajoe%40\
             op.test&rel=http%3A%2F%2Fopenid.net%2Fspecs%2Fconnect%2F1.0%2F\
             issuer"
        );
    }

    #[test]
    fn an_issuer_lies_in_another_by_its_parts() {
        let op = "https://op.example/tenant";
        for good in [
            "https://op.example/tenant",
            "https://OP.example:443/tenant/",
            "https://op.example/tenant/a",
        ] {
            assert!(issuer_within(good, op), "{good}");
        }
        for bad in [
            "https://op.example.evil.example/tenant",
            "https://op.example:8443/tenant",
            "https://op.example@evil.example/tenant",
            "https://a:b@op.example/tenant",
            "http://op.example/tenant",
            "https://op.example/tenant2",
            "https://op.example/tenant/../other",
            "https://op.example/tenant?",
            "https://op.example/tenant#",
            "https://op.example/",
            "op.example/tenant",
            "",
        ] {
            assert!(!issuer_within(bad, op), "{bad}");
        }
        assert!(!issuer_within("ftp://a/", "ftp://a/"));
    }

    #[test]
    fn a_target_is_this_services_or_none() {
        let base = "https://sts.example/realm/a";
        let of = |target: &str| kept_target(target, base);
        assert_eq!(of("https://sts.example/portal?a=b#c"), "/portal?a=b");
        assert_eq!(of("/portal"), "/portal");
        for bad in [
            "https://evil.example/portal",
            "https://sts.example:8443/portal",
            "http://sts.example/portal",
            "javascript:alert(1)",
            "https://sts.example@evil.example/",
        ] {
            assert_eq!(of(bad), "", "{bad}");
        }
    }

    #[test]
    fn a_registration_says_what_the_relationship_does() {
        let of = |more: Json| {
            let mut all = json!({ "fedId": "p q", "fedProtocol": "oidc",
                                  "fedRole": "service-provider" });
            for (name, value) in more.as_object().into_iter().flatten() {
                all[name] = value.clone();
            }
            Record::from_json(&all)
        };
        let base = "https://sts.example";
        let plain = registration(base, &of(json!({})), None, "");
        assert_eq!(plain["token_endpoint_auth_method"], "client_secret_basic");
        assert_eq!(
            plain["redirect_uris"][0],
            "https://sts.example/federation/acs/p%20q"
        );
        assert!(plain.get("jwks").is_none());

        let one = of(json!({ "fedFapi": "1-advanced",
                             "fedTokenAuth": "tls_client_auth" }));
        let key = registered_key(
            &json!({ "kty": "RSA", "use": "sig", "kid": "k", "n": "n",
                     "e": "AQAB", "x5c": ["c"] }),
            "PS256",
        );
        assert_eq!(
            key.to_string(),
            "{\"kty\":\"RSA\",\"n\":\"n\",\"e\":\"AQAB\",\"kid\":\"k\",\
             \"alg\":\"PS256\",\"use\":\"sig\"}"
        );
        let said = registration(base, &one, Some(key), "CN=us");
        assert_eq!(said["token_endpoint_auth_method"], "tls_client_auth");
        assert_eq!(said["tls_client_auth_subject_dn"], "CN=us");
        assert!(said.get("token_endpoint_auth_signing_alg").is_none());
        assert_eq!(said["response_types"], json!(["code id_token"]));
        assert_eq!(
            said["grant_types"],
            json!(["authorization_code", "implicit"])
        );
        let signing = registered_signing(&said).unwrap_or_default();
        assert!(signing.starts_with(
            "{\"method\":\"tls_client_auth\",\"authAlg\":\"\",\"requestAlg\":\
             \"PS256\",\"subjectDn\":\"CN=us\",\"keys\":[\"k:PS256:"
        ));
        let two = of(json!({ "fedFapi": "2-security" }));
        let said = registration(base, &two, None, "");
        assert_eq!(said["dpop_bound_access_tokens"], true);
        assert!(said.get("request_object_signing_alg").is_none());
    }
}
