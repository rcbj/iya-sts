// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CLIENT REGISTERING ITSELF THROUGH AN OPENID FEDERATION (OpenID
//! Federation for OpenID Connect 1.1, section 12;
//! `oauth2.registerFederatedClient()`): what its resolved metadata is held
//! to, which is all an RFC 7591 registration is held to, the client record
//! that is stored and told, and the door the endpoints register through.
//!
//! Nothing here fetches. [`keys_wanted`] and [`sector_uri`] say what to
//! fetch and the caller hands back what it got.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_registers::applications::checks::oauth::registration::{
    addresses_problem, authorization_details_problem,
    grants_and_response_types_of, members_problem, responses_problem,
};
use sts_registers::applications::checks::validation::js_url;
use sts_registers::applications::ApplicationRegistry;

pub use sts_registers::applications::checks::oauth::registration::Unregistrable;

use crate::js::string_of;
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
) -> Unregistrable {
    Unregistrable {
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

fn words(meta: &Map<String, Json>, name: &str) -> Vec<String> {
    let all = meta.get(name).and_then(Json::as_array);
    let all = all.map_or(&[][..], Vec::as_slice);
    all.iter().map(|one| string_of(Some(one))).collect()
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
) -> Option<Unregistrable> {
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

/// Whether a value is of one of a model's JSON types.
fn fits(value: &Json, types: &Json) -> bool {
    let types = types.as_array().map_or(&[][..], Vec::as_slice);
    types.iter().any(|kind| match kind.as_str().unwrap_or("") {
        "any" => true,
        "array" => value.is_array(),
        "object" => value.is_object(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "number" => value.is_number(),
        "integer" => value.as_f64().is_some_and(|n| n.fract() == 0.0),
        _ => false,
    })
}

fn type_words(types: &Json) -> String {
    let types = types.as_array().map_or(&[][..], Vec::as_slice);
    let said = types.iter().map(|kind| match kind.as_str().unwrap_or("") {
        "any" => "any value".to_string(),
        kind if kind.starts_with(['a', 'e', 'i', 'o', 'u']) => {
            format!("an {kind}")
        }
        kind => format!("a {kind}"),
    });
    said.collect::<Vec<_>>().join(" or ")
}

/// `registrationTypeProblem()`.
fn type_problem(meta: &Map<String, Json>) -> Option<Unregistrable> {
    let sets = crate::model::model()["members"].as_array();
    let set = sets
        .into_iter()
        .flatten()
        .find(|set| set["id"] == "registration-request");
    let Some(members) = set.and_then(|set| set["list"].as_array()) else {
        // The model is this binary's own; without it nothing is let in.
        return Some(no(
            codes::STS_OAUTH_1007,
            METADATA,
            "RFC 7591 section 2: the members cannot be checked.",
        ));
    };
    let mut problems = Vec::new();
    for member in members {
        let name = member["name"].as_str().unwrap_or("");
        let Some(value) = meta.get(name) else {
            continue;
        };
        if !fits(value, &member["types"]) {
            let kind = type_words(&member["types"]);
            problems.push(format!("{name} must be {kind}"));
        } else if let (Some(all), true) =
            (value.as_array(), member["items"].is_array())
        {
            if !all.iter().all(|one| fits(one, &member["items"])) {
                let kind = type_words(&member["items"]);
                problems.push(format!("every member of {name} must be {kind}"));
            }
        }
    }
    (!problems.is_empty()).then(|| {
        let all = problems.join("; ");
        let why = format!("RFC 7591 section 2: {all}.");
        no(codes::STS_OAUTH_1007, METADATA, why)
    })
}

/// What a registration is held to in the ambient realm.
pub struct RegistrationRules<'a> {
    pub registry: &'a ApplicationRegistry,
    pub settings: &'a Settings,
    pub mode: &'a Mode,
}

impl RegistrationRules<'_> {
    fn reports(&self) -> Reports<'_> {
        Reports {
            settings: self.settings,
            mode: self.mode,
        }
    }

    /// An encrypted response needs a key to be encrypted to.
    fn recipient_problem(
        meta: &Map<String, Json>,
        keys: Option<&Json>,
        member: &str,
        code: ErrorCode,
        consequence: &str,
    ) -> Option<Unregistrable> {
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

    fn scope_problem(&self, meta: &Map<String, Json>) -> Option<Unregistrable> {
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
    ) -> Option<Unregistrable> {
        const BOUND: &str = "tls_client_certificate_bound_access_tokens";
        if redirects(meta).is_none() {
            return Some(no(
                codes::STS_OIDFED_0052,
                REDIRECT,
                "the relying party's resolved metadata registers no \
                 redirect_uris.",
            ));
        }
        addresses_problem(self.registry, meta)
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
            .or_else(|| responses_problem(self.registry, meta))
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
            .or_else(|| members_problem(self.registry, meta))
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
            .or_else(|| authorization_details_problem(meta))
            .or_else(|| self.scope_problem(meta))
            .or_else(|| type_problem(meta))
    }

    /// `bcp.checkClientRegistration()`: RFC 9700 mode's rules, and OAuth
    /// 2.1's and FAPI's where they are in force.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn security_problem(
        &self,
        meta: &Map<String, Json>,
    ) -> Option<Unregistrable> {
        let reports = self.reports();
        if !reports.bcp_enabled() {
            return None;
        }
        let grants = words(meta, "grant_types");
        let asks = |grant: &str| grants.iter().any(|one| one == grant);
        if asks("password") {
            return Some(no(
                codes::STS_OAUTH_0132,
                METADATA,
                "RFC 9700 section 2.4: the resource owner password \
                 credentials grant MUST NOT be used, so this server will not \
                 register a client for it. It hands the End-User's password \
                 to the client, it cannot carry a second factor — no \
                 WebAuthn, no step-up, nothing a browser does — and there is \
                 no way to make it safe. Register for authorization_code and \
                 use PKCE.",
            ));
        }
        self.token_response_problem(meta, &reports, asks("implicit"))
            .or_else(|| {
                let method = string_of(meta.get("token_endpoint_auth_method"));
                let public = method.trim() == "none";
                let confidential =
                    self.mode.requires_confidential_client_authentication();
                (confidential && public && asks("client_credentials")).then(
                    || {
                        no(
                            codes::STS_OAUTH_0552,
                            METADATA,
                            "RFC 6749 section 4.4: the client credentials \
                             grant is for a client that HAS credentials, and \
                             this registration asks for it with \
                             token_endpoint_auth_method=\"none\". In product \
                             mode a public client may register for the \
                             authorization code and refresh grants; declare \
                             a confidential token_endpoint_auth_method to \
                             use the client credentials grant.",
                        )
                    },
                )
            })
            .or_else(|| {
                let on = self.settings.value_of("oauth2.oauth21").as_bool();
                on.then(|| crate::oauth21::registration_refusal(meta))
                    .flatten()
                    .map(|(code, why)| no(code, METADATA, why))
            })
            .or_else(|| crate::fapi::registration_refusal(self.settings, meta))
            .or_else(|| Self::redirect_problem(meta))
    }

    /// The response types that issue an access token from the browser.
    fn token_response_problem(
        &self,
        meta: &Map<String, Json>,
        reports: &Reports<'_>,
        implicit: bool,
    ) -> Option<Unregistrable> {
        let types = words(meta, "response_types");
        let has = |one: &str, word: &str| {
            one.split_whitespace().any(|part| part == word)
        };
        let with_token: Vec<&str> = types
            .iter()
            .map(String::as_str)
            .filter(|one| has(one, "token"))
            .collect();
        let token_free = types
            .iter()
            .any(|one| has(one, "id_token") && !has(one, "token"));
        let waived = reports.implicit_waived();
        if implicit && !waived && (!token_free || !with_token.is_empty()) {
            return Some(no(
                codes::STS_OAUTH_0133,
                METADATA,
                "RFC 9700 section 2.1.2: the implicit grant issues an access \
                 token from the authorization endpoint, where it travels \
                 through the browser and lands in history, logs and \
                 referrers. This server refuses those response types, so it \
                 registers the implicit grant only beside `id_token` or \
                 `code id_token`, which issue no access token there and are \
                 what RFC 7591 section 2.1 pairs it with. Register for \
                 authorization_code, or for one of those response types.",
            ));
        }
        if with_token.is_empty() {
            return None;
        }
        if !waived {
            return Some(no(
                codes::STS_OAUTH_0134,
                METADATA,
                format!(
                    "RFC 9700 section 2.1.2: a response type that issues an \
                     access token from the authorization endpoint is refused \
                     there, so it is refused here — registering for \"{}\" \
                     would record a permission this server will never \
                     honour. `code` and `code id_token` issue no access \
                     token from that endpoint and are registrable.",
                    with_token.join("\", \"")
                ),
            ));
        }
        let allowed = reports.dynamic_types();
        let mut outside: Vec<String> = Vec::new();
        for one in with_token {
            let mut parts: Vec<&str> = one.split_whitespace().collect();
            parts.sort_unstable();
            let one = parts.join(" ");
            if !allowed.contains(&one) && !outside.contains(&one) {
                outside.push(one);
            }
        }
        if outside.is_empty() {
            return None;
        }
        let may = match allowed.is_empty() {
            true => "none of them".to_string(),
            false => format!("\"{}\"", allowed.join("\", \"")),
        };
        Some(no(
            codes::STS_OAUTH_0999,
            METADATA,
            format!(
                "RFC 9700 section 2.1.2: this realm allows the response \
                 types that issue an access token from the authorization \
                 endpoint only to applications that have them enabled, and a \
                 client registering itself may enable only {may} \
                 (oauth2.dynamicRegistrationTokenResponseTypes). \"{}\" is \
                 not on that list; ask an administrator to enable it on the \
                 application, or register for `code`.",
                outside.join("\", \"")
            ),
        ))
    }

    fn redirect_problem(meta: &Map<String, Json>) -> Option<Unregistrable> {
        let loopback = ["127.0.0.1", "[::1]", "localhost"];
        redirects(meta)?.iter().find_map(|uri| match js_url(uri) {
            None => Some(no(
                codes::STS_OAUTH_0135,
                REDIRECT,
                format!(
                    "RFC 9700 section 2.1: a redirect URI must be an \
                     absolute URI. \"{uri}\" is not one."
                ),
            )),
            Some(url)
                if url.protocol == "http:"
                    && !loopback.contains(&url.hostname.as_str()) =>
            {
                Some(no(
                    codes::STS_OAUTH_0136,
                    REDIRECT,
                    format!(
                        "RFC 9700 section 2.6: an authorization server must \
                         not allow a redirect URI using the http scheme, \
                         except for a native application redirecting to a \
                         loopback address. \"{uri}\" is neither, and \
                         registering it would record a URI the authorization \
                         endpoint would then refuse."
                    ),
                ))
            }
            Some(_) => None,
        })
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
    fn a_member_of_the_wrong_type_is_named() {
        let given = meta(json!({ "client_name": 5, "contacts": [1],
                                 "somebody_elses": 7 }));
        let why = type_problem(&given).map(|p| p.description);
        assert_eq!(
            why.as_deref(),
            Some(
                "RFC 7591 section 2: client_name must be a string; every \
                 member of contacts must be a string."
            )
        );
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
