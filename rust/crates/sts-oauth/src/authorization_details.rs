// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RICH AUTHORIZATION REQUESTS (RFC 9396, `authorization_details.ts`): the
//! `authorization_details` of a request read, judged against the types this
//! realm's applications declare and the one this service understands itself
//! (OpenID4VCI's `openid_credential`), and what a granted detail does to the
//! token that carries it.
//!
//! A type nobody declares is refused (section 5), and so is a detail that is
//! not as its resource server defined it. The types a client registered are
//! the only ones it may ask for (section 10): the default policy's rule,
//! applied here as [`crate::scopes`] applies the scopes'.
//!
//! WHAT IS REFUSED BECAUSE IT IS NOT HERE. A detail that carries `limits`:
//! they are counted per grant by the resource server, and this runtime names
//! no such grant yet. A type whose application enforces fine-grained
//! authorization is that application's to decide
//! ([`crate::fine_grained`]).
//!
//! CONSENT. A detail of a declared type is asked of the person EVERY time:
//! an Allow answers one request, found again by the digest of its details,
//! and is never written on the person's entry.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::Settings;
use sts_registers::applications::checks::oauth::{
    location_problem, AUTHORIZATION_DETAILS_BUILT_IN,
};

use crate::authorization_servers::{self, AuthorizationServers};
use crate::clients::Clients;
use crate::jwt_access_token::DetailAudience;
use crate::token_endpoint::pre_authorized::OffersSlot;

/// The members section 2.2 makes arrays of strings.
const COMMON_ARRAYS: [&str; 4] =
    ["locations", "actions", "datatypes", "privileges"];

/// Why a request's details are not granted.
pub type Refused = (ErrorCode, String);

pub struct RichAuthorization {
    pub settings: Arc<Settings>,
    pub clients: Arc<dyn Clients>,
    /// Who reads an `openid_credential` detail.
    pub offers: Arc<OffersSlot>,
    /// Whose metadata may name fewer types than the realm declares.
    pub servers: Option<Arc<AuthorizationServers>>,
    /// Who decides a detail of an application that enforces fine-grained
    /// authorization.
    pub fine: Arc<crate::fine_grained::FineGrainedSlot>,
}

fn list(value: &Json) -> Vec<&str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .collect()
}

fn text(value: &Json) -> &str {
    value.as_str().unwrap_or_default()
}

fn is_built_in(name: &str) -> bool {
    AUTHORIZATION_DETAILS_BUILT_IN.contains(&name)
}

/// `commonFieldProblem()`: section 2.2's own members.
fn common_problem(detail: &Map<String, Json>, at: &str) -> Option<String> {
    for name in COMMON_ARRAYS {
        let Some(value) = detail.get(name) else {
            continue;
        };
        let good = value.as_array().is_some_and(|all| {
            !all.is_empty()
                && all
                    .iter()
                    .all(|one| one.as_str().is_some_and(|s| !s.is_empty()))
        });
        if !good {
            return Some(format!(
                "{at}.{name} must be a non-empty array of non-empty strings \
                 (RFC 9396 section 2.2)."
            ));
        }
        if name != "locations" {
            continue;
        }
        for one in value.as_array().into_iter().flatten() {
            let problem = location_problem(one);
            if !problem.is_empty() {
                return Some(format!(
                    "{at}.locations: {problem} — a location is an absolute \
                     URI with no fragment (RFC 9396 section 2.2)."
                ));
            }
        }
    }
    let identifier = detail.get("identifier")?;
    if identifier.as_str().is_some_and(|one| !one.is_empty()) {
        return None;
    }
    Some(format!(
        "{at}.identifier must be a non-empty string (RFC 9396 section 2.2)."
    ))
}

/// `schemaProblem()`, in the validator's own words; `None` where the value
/// is as the schema says. A schema that does not compile admits nothing.
fn schema_problem(schema: &Json, value: &Json) -> Option<String> {
    let built = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .build(schema);
    match built {
        Ok(validator) => validator.iter_errors(value).next().map(|e| {
            let at = e.instance_path().to_string();
            let at = if at.is_empty() { "(the detail)" } else { &at };
            format!("{at} {e}")
        }),
        Err(e) => Some(format!("its schema cannot be read: {e}")),
    }
}

/// `conformance()`: whether a detail is as its resource server defined it.
fn conformance(detail: &Json, definition: &Json, at: &str) -> Option<Refused> {
    let (kind, owner) =
        (text(&definition["type"]), text(&definition["identifier"]));
    let not = |said: String| {
        Some((
            codes::STS_OAUTH_0456,
            format!("{said} (RFC 9396 section 5)."),
        ))
    };
    for name in ["actions", "datatypes", "privileges"] {
        if !definition[name].is_array() {
            continue;
        }
        let allowed = list(&definition[name]);
        let asked = list(&detail[name]);
        let strangers: Vec<_> =
            asked.iter().filter(|one| !allowed.contains(one)).collect();
        if !strangers.is_empty() {
            return not(format!(
                "{at}.{name} names {}, and the type \"{kind}\" (declared by \
                 \"{owner}\") allows only {}",
                json!(strangers),
                json!(allowed)
            ));
        }
    }
    let missing: Vec<&str> = list(&definition["required"])
        .into_iter()
        .filter(|one| detail[*one].is_null())
        .collect();
    if !missing.is_empty() {
        return not(format!(
            "{at} carries no {}, which the type \"{kind}\" (declared by \
             \"{owner}\") requires",
            missing.join(", ")
        ));
    }
    if definition["schema"].is_object() {
        if let Some(why) = schema_problem(&definition["schema"], detail) {
            return not(format!(
                "{at} does not conform to the definition of \"{kind}\" that \
                 \"{owner}\" declares: {why}"
            ));
        }
    }
    if detail.get("limits").is_some() {
        return Some((
            codes::STS_OAUTH_0916,
            format!(
                "{at} carries limits, which this authorization server cannot \
                 count against a grant."
            ),
        ));
    }
    let known = list(&definition["identifiers"]);
    let strangers: Vec<String> = list(&detail["locations"])
        .into_iter()
        .filter(|one| !known.contains(one))
        .map(|one| format!("\"{one}\""))
        .collect();
    if strangers.is_empty() {
        return None;
    }
    let known: Vec<String> =
        known.iter().map(|one| format!("\"{one}\"")).collect();
    Some((
        codes::STS_OAUTH_0457,
        format!(
            "{at} names the location{} {}, and \"{owner}\", which declares \
             \"{kind}\", answers to {}. A token is addressed to its \
             locations, so a location nobody declared would be an audience \
             nobody checks.",
            if strangers.len() == 1 { "" } else { "s" },
            strangers.join(", "),
            known.join(", ")
        ),
    ))
}

/// `needsConsent()`: whether any of them is of a type an application
/// declares. OpenID4VCI's own is answered by the scope's consent.
#[tracing::instrument(level = "debug", skip_all)]
pub fn needs_consent(details: &[Json]) -> bool {
    details.iter().any(|one| !is_built_in(text(&one["type"])))
}

/// `digestOf()`: what an Allow is recorded under. Two documents that differ
/// only in the order of an object's members are one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn digest_of(details: &[Json]) -> String {
    let all = json!(details);
    let said = crate::identity_assurance::canonical(Some(&all));
    let digest = sts_crypto::jws_alg::Hash::Sha256.digest(said.as_bytes());
    sts_crypto::b64::encode(&digest)
}

/// `covers()`: whether a granted detail authorizes one asked for. An array
/// of section 2.2 may be narrowed; anything else has to be the same.
#[tracing::instrument(level = "debug", skip_all)]
pub fn covers(granted: &Json, asked: &Json) -> bool {
    granted["type"] == asked["type"]
        && asked
            .as_object()
            .into_iter()
            .flatten()
            .all(|(name, value)| {
                if !COMMON_ARRAYS.contains(&name.as_str()) {
                    return granted.get(name) == Some(value);
                }
                let allowed = granted[name].as_array();
                let asked = value.as_array();
                allowed.zip(asked).is_some_and(|(allowed, asked)| {
                    asked.iter().all(|one| allowed.contains(one))
                })
            })
}

/// `coveredProblem()` and `narrow()`: the details a Token Request asks for
/// out of what its grant authorized (section 6), or `STS-OAUTH-0458`. One
/// of this service's own comes back as the grant holds it, with the
/// identifiers it was granted.
#[tracing::instrument(level = "debug", skip_all)]
pub fn narrowed(asked: &[Json], granted: &Json) -> Result<Vec<Json>, Refused> {
    let empty = Vec::new();
    let grant = granted.as_array().unwrap_or(&empty);
    let mut out = Vec::new();
    for (i, one) in asked.iter().enumerate() {
        let Some(found) = grant.iter().find(|g| covers(g, one)) else {
            let held = if grant.is_empty() {
                "no authorization_details at all".to_string()
            } else {
                granted.to_string().chars().take(400).collect()
            };
            return Err((
                codes::STS_OAUTH_0458,
                format!(
                    "authorization_details[{i}] (type {}) is not covered by \
                     what this grant authorized — {held}. RFC 9396 section 6: \
                     a token request may ask for a subset of the authorized \
                     details and not for more.",
                    one["type"]
                ),
            ));
        };
        let ours = is_built_in(text(&one["type"]));
        out.push(if ours { found.clone() } else { one.clone() });
    }
    Ok(out)
}

/// `grantIdentifiers()`: what was authorized turned into what may be
/// requested — an OpenID4VCI credential dataset has a name for this person.
#[tracing::instrument(level = "debug", skip_all)]
pub fn with_identifiers(details: Vec<Json>, sub: &str) -> Vec<Json> {
    let sub = if sub.is_empty() { "anonymous" } else { sub };
    details
        .into_iter()
        .map(|mut one| {
            if one["type"] != "openid_credential"
                || one["credential_identifiers"].is_array()
            {
                return one;
            }
            let config = text(&one["credential_configuration_id"]).to_string();
            let digest = sts_crypto::jws_alg::Hash::Sha256
                .digest(format!("{sub}:{config}").as_bytes());
            let digest = sts_crypto::b64::encode(&digest);
            let named = digest.get(..16).unwrap_or(&digest);
            one["credential_identifiers"] =
                json!([format!("{config}:{named}")]);
            one
        })
        .collect()
}

impl RichAuthorization {
    /// `typesSupported()`, the metadata's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn types_supported(&self) -> Vec<String> {
        let mut out: Vec<String> =
            self.clients.access_types().keys().cloned().collect();
        if self.offers.get().is_some() {
            out.extend(
                AUTHORIZATION_DETAILS_BUILT_IN
                    .iter()
                    .map(|one| one.to_string()),
            );
        }
        out.sort();
        out
    }

    /// The types the authorization server asked publishes, where an
    /// administrator wrote a list of its own on its profile.
    fn published(&self) -> Option<Vec<String>> {
        const MEMBER: &str = "authorization_details_types_supported";
        let servers = self.servers.as_ref()?;
        let own = servers.capabilities_of(
            &authorization_servers::current(),
            json!({}),
            authorization_servers::document_of(MEMBER),
        );
        let names = own.get(MEMBER)?.as_array()?;
        Some(names.iter().map(|one| text(one).to_string()).collect())
    }

    /// `parseAuthorizationDetails()`: the details of a request, `None`
    /// where it sent none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse(
        &self,
        raw: Option<&Json>,
        client_id: &str,
    ) -> Result<Option<Vec<Json>>, Refused> {
        let unreadable = |why: String| Err((codes::STS_OAUTH_0450, why));
        let parsed: Json = match raw {
            None | Some(Json::Null) => return Ok(None),
            Some(Json::String(one)) if one.is_empty() => return Ok(None),
            Some(Json::String(one)) => match serde_json::from_str(one) {
                Ok(parsed) => parsed,
                Err(e) => {
                    return unreadable(format!(
                        "authorization_details is not readable JSON: {}",
                        crate::js::json_parse_message(one, &e)
                    ))
                }
            },
            Some(one) => one.clone(),
        };
        let Json::Array(asked) = parsed else {
            return unreadable(
                "authorization_details must be a JSON array of objects (RFC \
                 9396 section 2)."
                    .into(),
            );
        };
        if asked.is_empty() {
            return Ok(None);
        }
        let most = self
            .settings
            .value_of("oauth2.authorizationDetailsMaxEntries")
            .as_int();
        if asked.len() as i64 > most {
            return unreadable(format!(
                "authorization_details carries {} entries, and this \
                 authorization server accepts at most {most} in one request \
                 (oauth2.authorizationDetailsMaxEntries).",
                asked.len()
            ));
        }
        let client = self.clients.client_config_of(client_id);
        let registered = list(&client["authorization_details_types"]);
        let declared = self.clients.access_types();
        let published = self.published();
        let mut out = Vec::new();
        for (i, one) in asked.iter().enumerate() {
            let at = format!("authorization_details[{i}]");
            out.push(self.one(
                one,
                &at,
                &registered,
                published.as_deref(),
                &declared,
            )?);
        }
        Ok(Some(out))
    }

    fn one(
        &self,
        detail: &Json,
        at: &str,
        registered: &[&str],
        published: Option<&[String]>,
        declared: &Map<String, Json>,
    ) -> Result<Json, Refused> {
        let Some(members) = detail.as_object() else {
            return Err((
                codes::STS_OAUTH_0451,
                format!("{at} is not a JSON object."),
            ));
        };
        let kind = text(&detail["type"]);
        if kind.is_empty() {
            return Err((
                codes::STS_OAUTH_0451,
                format!(
                    "{at} has no `type`, which RFC 9396 section 2 makes \
                     REQUIRED: it is what says how the rest of the object is \
                     read."
                ),
            ));
        }
        if let Some(problem) = common_problem(members, at) {
            return Err((codes::STS_OAUTH_0452, problem));
        }
        let reader = self.offers.get().filter(|_| is_built_in(kind));
        let definition = declared.get(kind);
        if reader.is_none() && definition.is_none() {
            return Err((
                codes::STS_OAUTH_0453,
                format!(
                    "{at} is of type \"{kind}\", which no application in this \
                     realm declares (oauthAuthorizationDetailsType) and this \
                     service does not understand itself. RFC 9396 section 5 \
                     requires an unknown type to be refused. This \
                     authorization server supports {}.",
                    json!(self.types_supported())
                ),
            ));
        }
        if !registered.is_empty() && !registered.contains(&kind) {
            return Err((
                codes::STS_OAUTH_0454,
                format!(
                    "{at} is of type \"{kind}\", and this client registered \
                     authorization_details_types {} (RFC 9396 section 10).",
                    json!(registered)
                ),
            ));
        }
        if let Some(published) = published {
            if !published.iter().any(|one| one == kind) {
                return Err((
                    codes::STS_OAUTH_0455,
                    format!(
                        "{at} is of type \"{kind}\", and this authorization \
                         server publishes \
                         authorization_details_types_supported {}.",
                        json!(published)
                    ),
                ));
            }
        }
        if let Some(reader) = reader {
            return reader
                .detail(detail)
                .map_err(|why| (codes::STS_OAUTH_0153, why));
        }
        let Some(definition) = definition else {
            return Err((codes::STS_OAUTH_0453, format!("{at} is unknown.")));
        };
        if let Some(refused) = conformance(detail, definition, at) {
            return Err(refused);
        }
        Ok(detail.clone())
    }

    /// `audienceFor()`: who a token carrying these details is addressed to
    /// — each detail's own locations, else its resource server.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn audience_for(&self, details: &Json) -> DetailAudience {
        let mut out = DetailAudience::default();
        let add = |held: &mut Vec<String>, one: &str| {
            if !held.iter().any(|known| known == one) {
                held.push(one.to_string());
            }
        };
        for (detail, definition) in self.defined(details) {
            add(&mut out.resources, text(&definition["identifier"]));
            let mut named = list(&detail["locations"]);
            if named.is_empty() {
                named.push(text(&definition["primary"]));
            }
            for one in named {
                add(&mut out.audiences, one);
            }
            for one in list(&definition["identifiers"]) {
                add(&mut out.identifiers, one);
            }
        }
        out
    }

    /// The details of a type an application declares, each with its
    /// definition.
    fn defined(&self, details: &Json) -> Vec<(Json, Json)> {
        let all = details.as_array().filter(|all| {
            all.iter().any(|one| !is_built_in(text(&one["type"])))
        });
        let Some(all) = all else {
            return Vec::new();
        };
        let declared = self.clients.access_types();
        all.iter()
            .filter_map(|one| {
                let definition = declared.get(text(&one["type"]))?;
                Some((one.clone(), definition.clone()))
            })
            .collect()
    }

    /// `requiredAcrsOf()`: the authentication level each type needs.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn required_acrs_of(&self, details: &[Json]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (_, definition) in self.defined(&json!(details)) {
            let acr = text(&definition["acr"]).to_string();
            if !acr.is_empty() && !out.contains(&acr) {
                out.push(acr);
            }
        }
        out
    }

    /// `describe()`: each detail as the consent screen draws it. The type's
    /// words in other languages are not among them yet.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn describe(&self, details: &[Json]) -> Vec<Json> {
        let declared = self.clients.access_types();
        details
            .iter()
            .map(|detail| {
                let none = Json::Null;
                let kind = text(&detail["type"]);
                let definition = declared.get(kind).unwrap_or(&none);
                let members: Vec<Json> = detail
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter(|(name, _)| *name != "type")
                    .map(|(name, value)| {
                        let shown = match value {
                            Json::String(one) => one.clone(),
                            other => other.to_string(),
                        };
                        json!({ "name": name, "value": shown })
                    })
                    .collect();
                let locations = list(&detail["locations"]).join(", ");
                let audience = if locations.is_empty() {
                    text(&definition["primary"]).to_string()
                } else {
                    locations
                };
                json!({
                    "type": kind,
                    "description": text(&definition["description"]),
                    "resource": text(&definition["identifier"]),
                    "resourceName": text(&definition["name"]),
                    "audience": audience,
                    "members": members,
                })
            })
            .collect()
    }

    /// `exchangeBoundProblem()`: a detail of a type whose application
    /// enforces fine-grained authorization is carried by a token exchange
    /// only where the subject_token carries it. `subject` is the details of
    /// a subject_token this service issued and verified, `None` for any
    /// other: nothing but such a token covers anything.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn exchange_bound(
        &self,
        asked: &[Json],
        subject: Option<&Json>,
    ) -> Result<(), Refused> {
        let declared = self.clients.access_types();
        let granted = subject.and_then(Json::as_array);
        for (i, detail) in asked.iter().enumerate() {
            let kind = text(&detail["type"]);
            let enforced = declared
                .get(kind)
                .is_some_and(|one| one["fgaEnforced"] == json!(true));
            if !enforced
                || granted
                    .is_some_and(|all| all.iter().any(|g| covers(g, detail)))
            {
                continue;
            }
            let why = match subject {
                Some(_) => {
                    "none of the subject_token's authorization_details covers \
                     it (RFC 9396 section 6)."
                }
                None => {
                    "the subject_token is not one this authorization server \
                     issued and verified, so it carries no \
                     authorization_details to cover it."
                }
            };
            return Err((
                codes::STS_FGA_0017,
                format!(
                    "authorization_details[{i}] (type \"{kind}\") belongs to \
                     an application that enforces fine-grained \
                     authorization, so a token exchange may carry it only \
                     where the subject_token already does: {why}"
                ),
            ));
        }
        Ok(())
    }

    /// What the types of a token's details ask of it, at every mint
    /// (`tokenSet()`): a binding and an authentication. `facts` is the
    /// sign-in the grant rests on.
    /// `Ok` is the longest it may live, in seconds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn token_rules(
        &self,
        details: &Json,
        bound: bool,
        facts: &Json,
    ) -> Result<Option<f64>, Refused> {
        let mut life: Option<f64> = None;
        for (detail, definition) in self.defined(details) {
            let kind = text(&detail["type"]);
            if !bound && definition["bearer"] == json!(false) {
                return Err((
                    codes::STS_OAUTH_0878,
                    format!(
                        "authorization_details of type \"{kind}\" may be \
                         carried only by a sender-constrained access token, \
                         and this request presented neither a DPoP proof (RFC \
                         9449) nor a client certificate (RFC 8705): the \
                         resource server that declares the type does not \
                         accept a bearer token for it."
                    ),
                ));
            }
            let acr = text(&definition["acr"]);
            if !acr.is_empty() && !crate::step_up::meets(acr, facts) {
                let had = match text(&facts["acr"]) {
                    "" => "none",
                    had => had,
                };
                return Err((
                    codes::STS_OAUTH_0937,
                    format!(
                        "authorization_details of a type whose resource \
                         server requires authentication level {acr} cannot be \
                         issued on this grant: the authentication it rests on \
                         ({had}) does not meet it (RFC 9470)."
                    ),
                ));
            }
            if let Some(most) = definition["maxLifetimeS"].as_f64() {
                life = Some(life.map_or(most, |held| held.min(most)));
            }
        }
        Ok(life)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use crate::fine_grained::{Asked, FineGrained, Verdict};

    struct Realm;
    impl Clients for Realm {
        fn permissions_held_by(&self, _: &str) -> Vec<String> {
            Vec::new()
        }
        fn client_config_of(&self, client_id: &str) -> Json {
            if client_id == "narrow" {
                json!({ "authorization_details_types": ["other"] })
            } else {
                json!({})
            }
        }
        fn http_signatures_of(&self, _: &str) -> (bool, bool) {
            (false, false)
        }
        fn declared_flows_of(&self, _: &str) -> Option<Json> {
            None
        }
        fn access_types(&self) -> Map<String, Json> {
            let one = |more: Json| {
                let mut one = json!({
                    "identifier": "till", "primary": "https://till.example",
                    "identifiers": ["https://till.example", "till"],
                });
                for (name, value) in more.as_object().unwrap() {
                    one[name] = value.clone();
                }
                one
            };
            let types = json!({
                "pay": one(json!({
                    "type": "pay", "actions": ["read", "send"],
                    "required": ["actions"], "maxLifetimeS": 60,
                    "schema": { "type": "object", "properties": {
                        "to": { "type": "string" } } },
                })),
                "held": one(json!({ "type": "held", "bearer": false })),
                "sure": one(json!({ "type": "sure", "acr": "never" })),
                "fine": one(json!({ "type": "fine", "fgaEnforced": true })),
            });
            types.as_object().unwrap().clone()
        }
    }

    fn rich() -> RichAuthorization {
        RichAuthorization {
            settings: Arc::new(Settings::new(
                json!({ "oauth2.authorizationDetailsMaxEntries": 2 }),
                std::collections::HashMap::new(),
            )),
            clients: Arc::new(Realm),
            offers: Arc::default(),
            fine: Arc::default(),
            servers: None,
        }
    }

    #[test]
    fn a_detail_is_as_its_resource_server_defined_it() {
        let rich = rich();
        let said = |who: &str, raw: Json| {
            let raw = json!(raw.to_string());
            match rich.parse(Some(&raw), who) {
                Ok(details) => format!("{}", details.unwrap().len()),
                Err((code, _)) => code.as_str().replace("STS-OAUTH-", ""),
            }
        };
        let token = |raw| said("till", raw);
        let pay = json!({ "type": "pay", "actions": ["read"], "to": "a" });
        assert_eq!(token(json!([pay])), "1");
        assert_eq!(token(json!({})), "0450");
        assert_eq!(token(json!([pay, pay, pay])), "0450");
        assert_eq!(token(json!([{ "actions": ["read"] }])), "0451");
        let with = |name: &str, value: Json| {
            let mut one = pay.clone();
            one[name] = value;
            token(json!([one]))
        };
        assert_eq!(with("actions", json!([])), "0452");
        assert_eq!(with("actions", json!(["drop"])), "0456");
        assert_eq!(with("to", json!(1)), "0456");
        assert_eq!(with("limits", json!({ "count": 1 })), "0916");
        assert_eq!(with("locations", json!(["https://a.example"])), "0457");
        assert_eq!(with("locations", json!(["https://till.example"])), "1");
        assert_eq!(token(json!([{ "type": "pay" }])), "0456");
        assert_eq!(token(json!([{ "type": "nobodys" }])), "0453");
        // Nobody reads a credential's detail until the family is there.
        assert_eq!(token(json!([{ "type": "openid_credential" }])), "0453");
        assert_eq!(said("narrow", json!([pay])), "0454");
        assert_eq!(rich.parse(None, "till").unwrap(), None);
    }

    #[test]
    fn a_person_is_asked_about_a_detail_by_its_content() {
        let rich = rich();
        let one = [json!({ "type": "pay", "actions": ["read"], "to": "a" })];
        let same = [json!({ "to": "a", "actions": ["read"], "type": "pay" })];
        let other = [json!({ "type": "pay", "actions": ["read"], "to": "b" })];
        assert_eq!(digest_of(&one), digest_of(&same));
        assert_ne!(digest_of(&one), digest_of(&other));
        assert!(needs_consent(&one));
        assert!(!needs_consent(&[json!({ "type": "openid_credential" })]));
        let drawn = &rich.describe(&one)[0];
        assert_eq!(drawn["resource"], "till");
        assert_eq!(drawn["audience"], "https://till.example");
        assert_eq!(
            drawn["members"],
            json!([{ "name": "actions", "value": "[\"read\"]" },
                   { "name": "to", "value": "a" }])
        );
        let sure = [json!({ "type": "sure" }), json!({ "type": "pay" })];
        assert_eq!(rich.required_acrs_of(&sure), ["never"]);
        let fine = json!([{ "type": "pay" }, { "type": "fine" }]);
        // Nobody to ask, so what asks for a decision is not granted.
        let nobody = Asked::default();
        let refused = rich.fine_grained(&fine, &nobody).unwrap_err();
        assert_eq!(refused.code, codes::STS_FGA_0015);
        assert_eq!(refused.at_the_back(), (500, "server_error"));
        assert_eq!(refused.at_the_front(), "server_error");
        assert!(rich.fine_grained(&json!(one), &nobody).is_ok());
    }

    struct Reads;
    impl FineGrained for Reads {
        fn decide(
            &self,
            detail: &Json,
            _: &Map<String, Json>,
            asked: &Asked<'_>,
        ) -> Verdict {
            match detail["to"].as_str() {
                Some("nowhere") => Verdict::Undecided(codes::STS_FGA_0100),
                Some("a") if asked.stage == "token" => Verdict::Permitted,
                _ => Verdict::Denied(codes::STS_FGA_0014),
            }
        }
    }

    #[test]
    fn an_applications_own_policy_decides_each_detail_of_its_types() {
        let rich = rich();
        assert!(rich.fine.set(Arc::new(Reads)).is_ok());
        let ask = |to: &[&str], stage: &str| {
            let details: Vec<Json> = to
                .iter()
                .map(|to| json!({ "type": "fine", "to": to }))
                .collect();
            let asked = Asked {
                stage,
                ..Asked::default()
            };
            rich.fine_grained(&json!(details), &asked)
        };
        assert!(ask(&["a", "a"], "token").is_ok());
        // One refused is the whole grant refused, and it is named.
        let no = ask(&["a", "b", "nowhere"], "token").unwrap_err();
        assert_eq!((no.code, no.is_denied), (codes::STS_FGA_0014, true));
        assert!(no.why.starts_with("authorization_details[1]"), "{}", no.why);
        assert_eq!(no.at_the_back(), (400, "invalid_authorization_details"));
        assert_eq!(no.at_the_front(), "access_denied");
        assert!(ask(&["a"], "refresh").unwrap_err().is_denied);
        let no = ask(&["nowhere"], "token").unwrap_err();
        assert_eq!((no.code, no.is_denied), (codes::STS_FGA_0100, false));
        assert_eq!(no.at_the_back().0, 500);
    }

    #[test]
    fn a_request_may_narrow_what_was_granted_and_not_widen_it() {
        let granted = json!([
            { "type": "pay", "actions": ["read", "send"], "to": "a" },
            { "type": "openid_credential", "credential_configuration_id": "c",
              "credential_identifiers": ["c:1"] },
        ]);
        let less = [json!({ "type": "pay", "actions": ["read"], "to": "a" })];
        assert_eq!(narrowed(&less, &granted).unwrap(), less);
        let credential = [json!({ "type": "openid_credential",
                                  "credential_configuration_id": "c" })];
        assert_eq!(
            narrowed(&credential, &granted).unwrap()[0],
            granted[1],
            "as the grant holds it"
        );
        for more in [
            json!({ "type": "pay", "actions": ["read", "drop"] }),
            json!({ "type": "pay", "actions": ["read"], "to": "b" }),
            json!({ "type": "other" }),
        ] {
            let (code, _) = narrowed(&[more], &granted).unwrap_err();
            assert_eq!(code, codes::STS_OAUTH_0458);
        }
        assert!(narrowed(&less, &Json::Null).is_err());
    }

    #[test]
    fn an_exchange_adds_no_enforced_detail_to_its_subject() {
        let rich = rich();
        let fine = json!({ "type": "fine", "actions": ["read"] });
        let asked = [json!({ "type": "pay" }), fine.clone()];
        let wider = json!([{ "type": "fine", "actions": ["read", "send"] }]);
        assert!(rich.exchange_bound(&asked, Some(&wider)).is_ok());
        for subject in [None, Some(&Json::Null), Some(&asked[0])] {
            let (code, why) = rich.exchange_bound(&asked, subject).unwrap_err();
            assert_eq!(code, codes::STS_FGA_0017);
            assert!(why.starts_with("authorization_details[1]"), "{why}");
        }
        assert!(rich.exchange_bound(&asked[..1], None).is_ok());
    }

    #[test]
    fn a_type_decides_what_token_may_carry_it() {
        let rich = rich();
        let rules = |kind: &str, bound: bool| {
            let details = json!([{ "type": kind }]);
            rich.token_rules(&details, bound, &json!({ "acr": "1" }))
                .map_err(|(code, _)| code)
        };
        assert_eq!(rules("pay", false), Ok(Some(60.0)));
        assert_eq!(rules("held", false), Err(codes::STS_OAUTH_0878));
        assert_eq!(rules("held", true), Ok(None));
        assert_eq!(rules("sure", true), Err(codes::STS_OAUTH_0937));
        let audience = rich.audience_for(&json!([{ "type": "pay" }]));
        assert_eq!(audience.audiences, ["https://till.example"]);
        assert_eq!(audience.resources, ["till"]);
    }
}
