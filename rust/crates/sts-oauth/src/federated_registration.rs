// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CLIENT REGISTERING ITSELF THROUGH AN OPENID FEDERATION (OpenID
//! Federation for OpenID Connect 1.1, section 12;
//! `oauth2.registerFederatedClient()`): what its resolved metadata is held
//! to, which is all an RFC 7591 registration is held to, the client record
//! that is stored and told, and the door the endpoints register through.
//!
//! The checks are [`crate::registration`]'s own, in the same order.
//! Nothing here fetches. [`keys_wanted`] and [`sector_uri`] say what to
//! fetch and the caller hands back what it got.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_registers::applications::{
    grants_and_response_types_of, ApplicationRegistry, MetadataRefusal,
};

use crate::js::string_of;
use crate::registration_rules::type_problem;
use crate::reports::Reports;

const METADATA: &str = "invalid_client_metadata";
const REDIRECT: &str = "invalid_redirect_uri";
/// `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
const JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// What proves an automatic registration is the relying party's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof<'a> {
    Request(&'a str),
    Assertion(&'a str),
}

/// Why a client did not register, as the endpoint it came to answers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declined {
    pub code: ErrorCode,
    pub status: u16,
    pub error: String,
    pub description: String,
}

/// What an automatic registration comes to.
pub type Registering<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<(), Declined>> + Send + 'a>,
>;

/// The door an unregistered client registers through before its request is
/// read. A service with no federation has none.
pub trait FederatedRegistration: Send + Sync {
    /// Whether this client may register automatically and has not.
    fn wants(&self, client_id: &str) -> bool;
    /// `root` is the service's base URL, with no realm's segment, and
    /// `address` who asks.
    fn automatic<'a>(
        &'a self,
        client_id: &'a str,
        root: &'a str,
        address: &'a str,
        proof: Option<Proof<'a>>,
    ) -> Registering<'a>;
}

/// The door, once a federation is here.
#[derive(Clone, Default)]
pub struct Door(
    std::sync::Arc<
        std::sync::OnceLock<std::sync::Arc<dyn FederatedRegistration>>,
    >,
);

impl std::fmt::Debug for Door {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Door({})", self.0.get().is_some())
    }
}

impl Door {
    /// Opens it, once.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn open(&self, to: std::sync::Arc<dyn FederatedRegistration>) {
        if self.0.set(to).is_err() {
            tracing::debug!("the registration door was open already.");
        }
    }

    /// Registers the client a request names, where it is one that may.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn register(
        &self,
        ask: &crate::authorize::AuthorizeAsk,
        client_id: &str,
        asked: &Map<String, Json>,
        pushed: bool,
    ) -> Result<(), Declined> {
        let Some(door) = self.0.get().filter(|door| door.wants(client_id))
        else {
            return Ok(());
        };
        let text = |name: &str| {
            let held = asked.get(name).and_then(Json::as_str);
            held.map(str::trim).filter(|text| !text.is_empty())
        };
        let assertion = || {
            let kind = text("client_assertion_type");
            let ours = pushed && kind == Some(JWT_BEARER);
            text("client_assertion")
                .filter(|_| ours)
                .map(Proof::Assertion)
        };
        let proof = text("request").map(Proof::Request).or_else(assertion);
        use crate::authorization_servers as named;
        // The realm registers it, whichever of its servers was asked.
        let server =
            format!("{}{}", ask.prefix, named::path_of(&named::current()));
        let base = ask.base.as_str();
        let root = base.strip_suffix(server.as_str()).unwrap_or(base);
        door.automatic(client_id, root, &ask.request.address, proof)
            .await
    }
}

fn no(
    code: ErrorCode,
    error: &'static str,
    description: impl Into<String>,
) -> MetadataRefusal {
    MetadataRefusal {
        code,
        error,
        description: description.into(),
    }
}

/// The addresses of a document, `None` where it names none.
fn redirects(meta: &Map<String, Json>) -> Option<Vec<String>> {
    let all = meta.get("redirect_uris")?.as_array()?;
    let all: Vec<_> = all.iter().map(|one| string_of(Some(one))).collect();
    (!all.is_empty()).then_some(all)
}

/// `prefetchRegisteredKeys()`: the `jwks_uri` whose keys the checks need.
#[tracing::instrument(level = "debug", skip_all)]
pub fn keys_wanted(meta: &Map<String, Json>) -> Option<&str> {
    let encrypted = [
        "id_token_encrypted_response_alg",
        "userinfo_encrypted_response_alg",
        "introspection_encrypted_response_alg",
        "authorization_encrypted_response_alg",
    ];
    let wanted = encrypted
        .iter()
        .any(|name| !string_of(meta.get(*name)).is_empty());
    let uri = meta.get("jwks_uri")?.as_str()?;
    let https = uri.get(..8)?.eq_ignore_ascii_case("https://");
    (wanted && https && !meta.contains_key("jwks")).then_some(uri)
}

/// The `sector_identifier_uri` to fetch.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sector_uri(meta: &Map<String, Json>) -> Option<&str> {
    let uri = meta.get("sector_identifier_uri")?.as_str()?.trim();
    (!uri.is_empty()).then_some(uri)
}

/// `sectorIdentifierProblem()` of what the URI answered.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sector_problem(
    meta: &Map<String, Json>,
    uri: &str,
    fetched: Result<&str, &str>,
) -> Option<MetadataRefusal> {
    let why = match fetched.map(serde_json::from_str::<Json>) {
        Err(why) => format!("\"{uri}\" could not be fetched: {why}"),
        Ok(Err(_)) => format!("\"{uri}\" did not answer with JSON."),
        Ok(Ok(listed)) => {
            let listed: Option<Vec<&str>> = listed
                .as_array()
                .and_then(|all| all.iter().map(Json::as_str).collect());
            match listed {
                None => format!(
                    "\"{uri}\" answered with something other than a JSON \
                     array of URI strings."
                ),
                Some(listed) => {
                    let listed: std::collections::HashSet<&str> =
                        listed.into_iter().collect();
                    let mut missing = redirects(meta).unwrap_or_default();
                    missing.retain(|one| !listed.contains(one.as_str()));
                    if missing.is_empty() {
                        return None;
                    }
                    format!(
                        "the array \"{uri}\" serves does not list \"{}\", \
                         and it must list every redirect_uri this client \
                         registers.",
                        missing.join("\", \"")
                    )
                }
            }
        }
    };
    let why = format!("sector_identifier_uri: {why} (OIDC Core section 8.1).");
    Some(no(codes::STS_REG_0169, METADATA, why))
}

/// What a registration is held to in the ambient realm.
pub struct RegistrationRules<'a> {
    pub registry: &'a ApplicationRegistry,
    pub settings: &'a Settings,
    pub mode: &'a Mode,
}

impl RegistrationRules<'_> {
    /// An encrypted response needs a key to be encrypted to.
    fn recipient_problem(
        meta: &Map<String, Json>,
        keys: Option<&Json>,
        member: &str,
        code: ErrorCode,
        consequence: &str,
    ) -> Option<MetadataRefusal> {
        let alg = string_of(meta.get(member));
        if alg.is_empty() {
            return None;
        }
        let registered = json!({
            "jwks": meta.get("jwks").or(keys),
            "jwks_uri": meta.get("jwks_uri"),
        });
        let found = crate::jarm::recipient_key(&registered, &alg, member);
        let why = found.err()?;
        Some(no(code, METADATA, format!("{member}: {why} {consequence}")))
    }

    fn scope_problem(
        &self,
        meta: &Map<String, Json>,
    ) -> Option<MetadataRefusal> {
        let raw = meta.get("scope").filter(|scope| !scope.is_null())?;
        let Some(raw) = raw.as_str() else {
            return Some(no(
                codes::STS_REG_0173,
                METADATA,
                "scope must be a string of space-separated scope values \
                 (RFC 7591 section 2).",
            ));
        };
        let protected = crate::scopes::protected_scopes(self.settings);
        let mut refused = crate::scopes::split(raw);
        refused.retain(|one| protected.contains(one));
        if refused.is_empty() {
            return None;
        }
        let (are, scopes) = match refused.len() {
            1 => ("that is", "scope"),
            _ => ("those are", "scopes"),
        };
        Some(no(
            codes::STS_REG_0173,
            METADATA,
            format!(
                "scope names \"{}\", and {are} this service's own protected \
                 {scopes}: a client is issued one only when an administrator \
                 declares it in the client's oauthAllowedScope, on the \
                 console or through POST /admin-api/applications/add. \
                 Register without it.",
                refused.join("\", \"")
            ),
        ))
    }

    /// Every check that needs nothing but the document, and the keys at its
    /// `jwks_uri` where [`keys_wanted`] asked for them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn problem(
        &self,
        meta: &Map<String, Json>,
        keys: Option<&Json>,
    ) -> Option<MetadataRefusal> {
        const BOUND: &str = "tls_client_certificate_bound_access_tokens";
        if redirects(meta).is_none() {
            return Some(no(
                codes::STS_OIDFED_0052,
                REDIRECT,
                "the relying party's resolved metadata registers no \
                 redirect_uris.",
            ));
        }
        let apps = self.registry;
        apps.registration_uri_problem(meta)
            .or_else(|| apps.introspection_registration_problem(meta))
            .or_else(|| apps.id_token_encryption_registration_problem(meta))
            .or_else(|| {
                Self::recipient_problem(
                    meta,
                    keys,
                    "id_token_encrypted_response_alg",
                    codes::STS_REG_0165,
                    "An ID Token (and a back-channel Logout Token) would be \
                     encrypted to that key, so the registration is refused \
                     rather than accepted and failed at every authorization \
                     response.",
                )
            })
            .or_else(|| apps.userinfo_encryption_registration_problem(meta))
            .or_else(|| apps.jarm_registration_problem(meta))
            .or_else(|| {
                Self::recipient_problem(
                    meta,
                    keys,
                    "authorization_encrypted_response_alg",
                    codes::STS_REG_0180,
                    "Every JWT-secured authorization response would be \
                     encrypted to that key, so the registration is refused.",
                )
            })
            .or_else(|| apps.request_object_registration_problem(meta))
            .or_else(|| apps.pushed_authorization_registration_problem(meta))
            .or_else(|| apps.oidc_subject_registration_problem(meta))
            .or_else(|| apps.ciba_registration_problem(meta))
            .or_else(|| apps.command_registration_problem(meta))
            .or_else(|| apps.oidc_registration_problem(meta))
            .or_else(|| apps.mtls_registration_problem(meta))
            .or_else(|| {
                let bound = meta.get(BOUND) == Some(&json!(true));
                let https = self.settings.value_of("global.https").as_bool();
                (bound && !https).then(|| {
                    no(
                        codes::STS_REG_0133,
                        METADATA,
                        format!(
                            "{BOUND} is true, and this authorization \
                             server's token endpoint is not on a TLS \
                             listener (global.https is off), so there is no \
                             client certificate to bind a token to. Its \
                             metadata advertises {BOUND}: false."
                        ),
                    )
                })
            })
            .or_else(|| apps.authorization_details_registration_problem(meta))
            .or_else(|| self.scope_problem(meta))
            .or_else(|| type_problem(meta))
    }

    /// `bcp.checkClientRegistration()`: what the profile in force refuses.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn security_problem(
        &self,
        meta: &Map<String, Json>,
    ) -> Option<MetadataRefusal> {
        let reports = Reports {
            settings: self.settings,
            mode: self.mode,
        };
        reports.registration_refusal(meta)
    }
}

/// `clientRecord()` as a federated client is told it: the metadata with RFC
/// 7591's defaults, and a secret that ends with the registration.
#[tracing::instrument(level = "debug", skip(meta, secret))]
pub fn client_record(
    meta: &Map<String, Json>,
    client_id: &str,
    now_s: i64,
    secret: Option<(String, i64)>,
) -> Map<String, Json> {
    let or = |name: &str, default: &str| match string_of(meta.get(name)) {
        none if none.is_empty() => default.to_string(),
        stated => stated,
    };
    let method = or("token_endpoint_auth_method", "client_secret_basic");
    let (grants, types) = grants_and_response_types_of(meta);
    let mut out = meta.clone();
    // Only this service says what its secret and its answers are.
    for name in [
        "client_secret",
        "client_secret_expires_at",
        "registration_access_token",
        "registration_client_uri",
    ] {
        out.shift_remove(name);
    }
    let kind = or("application_type", "web");
    let public = method == "none";
    for (name, value) in [
        ("token_endpoint_auth_method", json!(method)),
        ("grant_types", json!(grants)),
        ("response_types", json!(types)),
        ("application_type", json!(kind)),
        ("client_id", json!(client_id)),
        ("client_id_issued_at", json!(now_s)),
    ] {
        out.insert(name.to_string(), value);
    }
    if let Some((secret, ends)) = secret.filter(|_| !public) {
        out.insert("client_secret".to_string(), json!(secret));
        out.insert("client_secret_expires_at".to_string(), json!(ends));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(value: Json) -> Map<String, Json> {
        value.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn a_record_has_the_defaults_and_only_a_secret_made_here() {
        let given = meta(json!({
            "redirect_uris": ["https://rp.example/cb"],
            "client_secret": "theirs", "client_secret_expires_at": 0,
            "client_id": "somebody-else",
        }));
        let told = client_record(&given, "https://rp.example", 5, None);
        assert_eq!(told["client_id"], "https://rp.example");
        assert_eq!(told["token_endpoint_auth_method"], "client_secret_basic");
        assert_eq!(told["grant_types"], json!(["authorization_code"]));
        assert_eq!(told["response_types"], json!(["code"]));
        assert!(!told.contains_key("client_secret"));
        let made = Some(("ours".to_string(), 9));
        let told = client_record(&given, "https://rp.example", 5, made);
        assert_eq!(told["client_secret"], "ours");
        assert_eq!(told["client_secret_expires_at"], 9);
    }

    #[test]
    fn a_sector_lists_every_address() {
        let given =
            meta(json!({ "redirect_uris": ["https://a/", "https://b/"] }));
        let ask = |got| sector_problem(&given, "https://s/", got).is_none();
        assert!(ask(Ok(r#"["https://b/","https://a/"]"#)));
        assert!(!ask(Ok(r#"["https://a/"]"#)));
        assert!(!ask(Ok(r#"["https://a/","https://b/",1]"#)));
        assert!(!ask(Ok("nonsense")));
        assert!(!ask(Err("it answered 500")));
    }
}
