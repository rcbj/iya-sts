// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a resource server asks of this one (`gnap/gnap_rs.ts`; RFC 9767):
//! whether a token is active and what it allows, the resources it registers,
//! and a token presented here.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;

use crate::access::{self, Presentation};
use crate::callers::{Caller, Kind};
use crate::grants::{Answer, Grants};
use crate::js;
use crate::keys::Format;
use crate::ownership::Ownership;
use crate::proof::{self, Unspent, VerifiedKey};
use crate::refusal::Refusal;
use crate::request;
use crate::revocation::is_live;
use crate::service::{AuditRow, Incoming, Outcome, Service, TokenMint};
use crate::store::list;
use crate::tokens::{Verified, VerifyContext, FORMATS};

/// A token presented here whose key proof verified and is not spent yet.
/// Nothing may be done on it until [`Grants::authenticate`] has spent it.
struct Presented {
    record: Json,
    value: String,
    /// `None` for a bearer token.
    key: Option<Unspent<VerifiedKey>>,
    method: &'static str,
}

/// A token presented here, proved, spent and verified in its own format.
#[derive(Debug, Clone)]
pub struct Authenticated {
    pub record: Json,
    pub verified: Verified,
    /// The proofing method, or `bearer`.
    pub method: &'static str,
}

/// What a presented token is held to.
#[derive(Debug, Clone, Default)]
pub struct Demand {
    /// The resource server it is presented to.
    pub audience: Option<String>,
    pub required_access: Option<Json>,
}

fn at_token(
    code: sts_core::errors::ErrorCode,
    why: impl Into<String>,
    error: &'static str,
) -> Refusal {
    Refusal::new(code, why).answered(error).status(401)
}

/// The credential of `Authorization: <scheme> <credential>`, and whether the
/// scheme was `Bearer`. More than one field presents nothing.
fn presented_value(incoming: &Incoming) -> Option<(String, bool)> {
    let lines = incoming.request.lines("authorization");
    let [header] = lines.as_slice() else {
        return None;
    };
    let (scheme, rest) = header.split_once(char::is_whitespace)?;
    let value = rest.trim();
    if value.is_empty() || value.contains(char::is_whitespace) {
        return None;
    }
    let bearer = scheme.eq_ignore_ascii_case("bearer");
    (bearer || scheme == "GNAP").then(|| (value.to_string(), bearer))
}

fn is_bearer(record: &Json) -> bool {
    list(&record["flags"]).iter().any(|flag| flag == "bearer")
}

fn at_caller(refusal: Refusal) -> Refusal {
    refusal.answered("invalid_resource_server").status(400)
}

impl<S: Service, M: TokenMint> Grants<'_, S, M> {
    /// `liveProblem()`: why a token is not one to act on, or `None`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn live_problem(&self, record: Option<&Json>) -> Option<&'static str> {
        let Some(record) = record else {
            return Some("unknown");
        };
        let jti = record["jti"].as_str().unwrap_or("");
        if js::truthy(&record["revoked"]) || self.service.is_revoked(jti) {
            return Some("revoked");
        }
        let expiry = record["exp"].as_f64().filter(|exp| *exp != 0.0);
        if expiry.is_some_and(|exp| exp < self.service.now() as f64) {
            return Some("expired");
        }
        self.store
            .grant(record["grantId"].as_str().unwrap_or(""))
            .filter(|grant| !is_live(grant))
            .map(|_| "grant finalized")
    }

    /// Why an introspected token is answered inactive.
    fn inactive(
        &self,
        record: Option<&Json>,
        asked: &Json,
        caller: &Caller,
    ) -> Option<&'static str> {
        if let Some(problem) = self.live_problem(record) {
            return Some(problem);
        }
        let record = record?;
        if let Some(ended) = self.token_problem(record) {
            tracing::info!(
                code = %ended.code,
                why = ended.why,
                "gnap: a token was introspected that is no longer active"
            );
            return Some(ended.why);
        }
        let mut names = vec![caller.app.identifier.clone()];
        names.extend(caller.app.values("gnapResourceServerUri"));
        let audience = list(&record["aud"]);
        let ours = |aud: &Json| names.iter().any(|name| aud == name.as_str());
        if !audience.is_empty() && !audience.iter().any(ours) {
            return Some("not for this resource server");
        }
        if let Some(method) = asked["proof"].as_str() {
            if is_bearer(record) || record["proof"]["method"] != method {
                return Some("not bound using the proof method indicated");
            }
        }
        let wanted = Some(&asked["access"]).filter(|a| !a.is_null());
        if wanted.is_some() && !access::covers_value(&record["access"], wanted)
        {
            return Some("not appropriate for the access indicated");
        }
        None
    }

    /// `introspect()` (RFC 9767 section 3.3). The caller proves its key
    /// before anything is said of the token.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn introspect(
        &self,
        incoming: &Incoming<'_>,
    ) -> Result<Answer, Refusal> {
        if !self.service.settings().introspection {
            return Err(Refusal::new(
                codes::STS_GNAP_0520,
                "introspection is not offered by this authorization server.",
            )
            .status(404));
        }
        let body = proof::read_body(&incoming.request, incoming.raw.to_vec())?;
        let null = Json::Null;
        let asked =
            request::introspection(body.json.as_ref().unwrap_or(&null))?;
        let caller = self
            .identify(
                incoming,
                &body,
                &asked["resourceServer"],
                Kind::ResourceServer,
            )
            .await
            .map_err(at_caller)?;
        let name = caller.app.identifier.as_str();
        self.count(name, "rs.introspection", json!({}));
        let record = asked["accessToken"]
            .as_str()
            .and_then(|value| self.store.token_by_value(value));
        let why = self.inactive(record.as_ref(), &asked, &caller);
        self.audit(AuditRow {
            action: "gnap.rs.introspect",
            outcome: Outcome::Success,
            channel: "http",
            actor: name.to_string(),
            target: name.to_string(),
            summary: "A resource server introspected a GNAP access token"
                .to_string(),
            detail: json!({ "active": why.is_none(),
                            "why": why.unwrap_or("") }),
        });
        let (None, Some(record)) = (why, record) else {
            return Ok(Answer {
                status: 200,
                body: Some(json!({ "active": false })),
            });
        };
        self.count(name, "rs.introspection_active", json!({}));
        Ok(Answer {
            status: 200,
            body: Some(Json::Object(self.described(&record, name))),
        })
    }

    /// What an active token is, as one resource server sees it.
    fn described(&self, record: &Json, name: &str) -> Map<String, Json> {
        let access = Some(&record["access"]).filter(|a| js::truthy(a));
        let view = self.service.introspection_view(
            access.unwrap_or(&json!([])),
            name,
            &js::or_empty(record.get("username")),
        );
        let mut out = Map::new();
        out.insert("active".into(), json!(true));
        out.insert("access".into(), view["rights"].clone());
        out.insert("iss".into(), record["iss"].clone());
        if js::truthy(&record["key"]) && !is_bearer(record) {
            out.insert("key".into(), record["key"].clone());
        }
        for member in ["flags", "exp", "iat", "nbf", "sub", "label", "act"] {
            let value = &record[member];
            let empty = value.as_array().is_some_and(Vec::is_empty);
            if !value.is_null() && !empty {
                out.insert(member.into(), value.clone());
            }
        }
        match list(&record["aud"]) {
            [] => {}
            [one] => {
                out.insert("aud".into(), one.clone());
            }
            _ => {
                out.insert("aud".into(), record["aud"].clone());
            }
        }
        out.insert("instance_id".into(), record["instanceId"].clone());
        let grant = [&record["grant"], &record["grantId"]];
        if let Some(grant) = grant.into_iter().find(|g| js::truthy(g)) {
            out.insert("grant_id".into(), grant.clone());
        }
        out.insert("format".into(), record["format"].clone());
        for (claim, value) in view["claims"].as_object().into_iter().flatten() {
            if !out.contains_key(claim) {
                out.insert(claim.clone(), value.clone());
            }
        }
        out
    }

    /// `register()` (RFC 9767 section 3.4): one row for one set of rights of
    /// one resource server, however often it is registered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn register_resources(
        &self,
        incoming: &Incoming<'_>,
    ) -> Result<Answer, Refusal> {
        let settings = self.service.settings();
        if !settings.resource_registration {
            return Err(Refusal::new(
                codes::STS_GNAP_0530,
                "resource registration is not offered by this authorization \
                 server.",
            )
            .status(404));
        }
        let body = proof::read_body(&incoming.request, incoming.raw.to_vec())?;
        let null = Json::Null;
        let asked = request::registration(body.json.as_ref().unwrap_or(&null))?;
        let caller = self
            .identify(
                incoming,
                &body,
                &asked["resourceServer"],
                Kind::ResourceServer,
            )
            .await
            .map_err(at_caller)?;
        let app = &caller.app;
        let formats = self.formats_for(&asked)?;
        if asked["introspectionRequired"] == true && !settings.introspection {
            return Err(Refusal::new(
                codes::STS_GNAP_0532,
                "the resource server requires introspection and this \
                 authorization server does not offer it (RFC 9767 section \
                 3.4).",
            )
            .status(400));
        }
        let rights = list(&asked["access"]);
        self.may_register(&app.values("gnapAllowedAccess"), rights)?;
        let owners = &asked["resourceOwners"];
        let named = owners.as_object();
        for id in named.map(js::keys).unwrap_or_default() {
            let dn = owners[id].as_str().unwrap_or("");
            if Ownership::new(self.service).owner_kind(dn).is_none() {
                return Err(Refusal::new(
                    codes::STS_GNAP_0865,
                    format!(
                        "the owner of \"{}\" is not the DN of a person or a \
                         group in this realm's directory (resource_owners).",
                        js::slice(id, 80)
                    ),
                )
                .status(400));
            }
        }
        let canonical = crate::issuing::remembered_json(&json!({
            "access": rights, "formats": formats, "owners": owners,
        }));
        let name = app.identifier.as_str();
        let row = self
            .store
            .resource_by_canonical(&canonical, name)
            .unwrap_or_else(|| {
                let reference = self.service.random_id(12);
                let row = self.store.put_resource(
                    &reference,
                    json!({
                        "canonical": canonical,
                        "rsIdentity": name,
                        "rsIdentifier": name,
                        "access": rights,
                        "tokenFormats": formats,
                        "introspectionRequired":
                            asked["introspectionRequired"],
                        "resourceOwners": owners,
                    }),
                );
                self.count(name, "rs.registration", json!({}));
                row
            });
        self.keep_macaroon_key(name).await;
        let mut answer = json!({ "resource_reference": row["reference"] });
        if settings.introspection {
            answer["introspection_endpoint"] =
                json!(format!("{}/gnap/introspect", incoming.gnap_base));
        }
        let key = caller.key.key();
        if caller.instance.is_none()
            && settings.instance_ids
            && key.format != Format::Reference
        {
            let id = self.store.instance_id_for(name, &key.identity);
            self.store.put_instance(
                &id,
                json!({ "identifier": name, "key": key.value }),
            );
            answer["instance_id"] = json!(id);
        }
        self.audit(AuditRow {
            action: "gnap.rs.register",
            outcome: Outcome::Success,
            channel: "http",
            actor: name.to_string(),
            target: name.to_string(),
            summary: "A resource server registered a GNAP resource set"
                .to_string(),
            detail: json!({
                "reference": row["reference"], "rights": rights.len(),
                "formats": formats.unwrap_or_default().join(","),
                "owners": named.map_or(0, Map::len),
            }),
        });
        Ok(Answer {
            status: 200,
            body: Some(answer),
        })
    }

    /// The token formats a resource server named that are issued here.
    fn formats_for(
        &self,
        asked: &Json,
    ) -> Result<Option<Vec<String>>, Refusal> {
        let Some(named) = js::string_list(&asked["tokenFormats"]) else {
            return Ok(None);
        };
        let enabled = self
            .capability("", "token_formats_supported")
            .unwrap_or_else(|| FORMATS.map(str::to_string).to_vec());
        let shared: Vec<String> = named
            .into_iter()
            .map(|one| one.to_string())
            .filter(|one| enabled.contains(one))
            .collect();
        if shared.is_empty() {
            return Err(Refusal::new(
                codes::STS_GNAP_0531,
                format!(
                    "this authorization server supports none of the requested \
                     token formats (it issues {}; RFC 9767 section 3.4).",
                    enabled.join(", ")
                ),
            )
            .status(400));
        }
        Ok(Some(shared))
    }

    fn may_register(
        &self,
        allowed: &[String],
        rights: &[Json],
    ) -> Result<(), Refusal> {
        let name = |right: &Json| {
            js::string(if right.is_string() {
                right
            } else {
                &right["type"]
            })
        };
        let denied = rights
            .iter()
            .map(name)
            .find(|one| !allowed.is_empty() && !allowed.contains(one));
        match denied {
            None => Ok(()),
            Some(one) => Err(Refusal::new(
                codes::STS_GNAP_0533,
                format!(
                    "this resource server may not register access to \"{one}\"."
                ),
            )
            .answered("invalid_access")
            .status(400)),
        }
    }

    /// `ensureMacaroonKeyOf()`: a resource server that verifies macaroons
    /// itself finds its root key on its own entry.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn keep_macaroon_key(&self, resource_server: &str) {
        if self.service.application(resource_server).is_none() {
            return;
        }
        if let Err(why) = self.tokens.ensure_key(resource_server).await {
            tracing::warn!(
                code = %codes::STS_GNAP_0655,
                resource_server,
                why,
                "gnap: the macaroon root key was not recorded; a resource \
                 server verifying macaroons itself will not find it"
            );
        }
    }

    /// `presentation()`: the token a request carries and the proof of the
    /// key it is bound to.
    fn presentation(
        &self,
        incoming: &Incoming<'_>,
    ) -> Result<Presented, Refusal> {
        let Some((value, as_bearer)) = presented_value(incoming) else {
            return Err(at_token(
                codes::STS_GNAP_0540,
                "no GNAP access token was presented.",
                "invalid_token",
            ));
        };
        let record = self.store.token_by_value(&value);
        let problem = self.live_problem(record.as_ref());
        let (None, Some(record)) = (problem, record) else {
            let why = match problem {
                None | Some("unknown") => {
                    "not one this authorization server issued"
                }
                Some(problem) => problem,
            };
            return Err(at_token(
                codes::STS_GNAP_0541,
                format!("the access token is {why}."),
                "invalid_token",
            ));
        };
        if let Some(ended) = self.token_problem(&record) {
            let code = if ended.code == codes::STS_GNAP_0730 {
                codes::STS_GNAP_0734
            } else {
                codes::STS_GNAP_0735
            };
            return Err(at_token(
                code,
                format!("the access token is no longer active: {}.", ended.why),
                "invalid_token",
            ));
        }
        match (is_bearer(&record), as_bearer) {
            (true, false) => {
                return Err(at_token(
                    codes::STS_GNAP_0542,
                    "a bearer GNAP token is presented with the Bearer scheme \
                     (RFC 9635 section 7.2).",
                    "invalid_request",
                ))
            }
            (false, true) => {
                return Err(at_token(
                    codes::STS_GNAP_0543,
                    "this access token is bound to a key and is presented \
                     with the GNAP scheme and proof of that key (RFC 9635 \
                     section 7.2).",
                    "invalid_request",
                ))
            }
            (true, true) => {
                return Ok(Presented {
                    record,
                    value,
                    key: None,
                    method: "bearer",
                })
            }
            (false, false) => {}
        }
        let unread = |_| {
            at_token(
                codes::STS_GNAP_0544,
                "the token's key or the request content cannot be read.",
                "invalid_request",
            )
        };
        let key = self.describe(&record["key"]).map_err(unread)?;
        let body = proof::read_body(&incoming.request, incoming.raw.to_vec())
            .map_err(unread)?;
        let method = key.proof.method.name();
        // A client instance held to a PKI is held to it here as well.
        let trust =
            self.mtls_trust_of(record["instanceId"].as_str().unwrap_or(""));
        let key = self
            .prove(incoming, &body, key, Some(&value), trust)
            .map_err(|e| self.not_proved(&record, &e))?;
        Ok(Presented {
            record,
            value,
            key: Some(key),
            method,
        })
    }

    fn not_proved(&self, record: &Json, why: &Refusal) -> Refusal {
        self.count(
            record["instanceId"].as_str().unwrap_or(""),
            "proof.failed",
            json!({ "gnapError": "invalid_token" }),
        );
        at_token(
            why.code,
            format!("the key proof does not verify: {}", why.why),
            "invalid_token",
        )
    }

    /// `authenticate()`: a token presented here, in the order nothing may
    /// skip: it is live, its key is proved, the proof is spent, and the
    /// token itself verifies for what is asked. Verifying is CPU work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn authenticate(
        &self,
        incoming: &Incoming<'_>,
        demand: &Demand,
    ) -> Result<Authenticated, Refusal> {
        let Presented {
            record,
            value,
            key,
            method,
        } = self.presentation(incoming)?;
        let key = match key {
            None => None,
            Some(unspent) => {
                let key = unspent.spend(self.service).await;
                Some(key.map_err(|e| self.not_proved(&record, &e))?)
            }
        };
        let only = match list(&record["rsIdentifiers"]) {
            [one] => js::string(one),
            _ => String::new(),
        };
        let with = VerifyContext {
            base: incoming.base.to_string(),
            rs_identity: only,
            presentation: Presentation {
                now: self.service.now(),
                audience: demand.audience.clone(),
                key: key.map(|key| key.key().confirmation()),
                required_access: demand.required_access.clone(),
            },
        };
        let format = record["format"].as_str().unwrap_or("");
        let checked = self.tokens.check(format, &value, &with).await;
        let verified = checked.map_err(|e| {
            if e.code == codes::STS_GNAP_0308 {
                e.answered("insufficient_scope").status(403)
            } else {
                e.answered("invalid_token").status(401)
            }
        })?;
        Ok(Authenticated {
            record,
            verified,
            method,
        })
    }
}
