// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a grant releases (`gnap/gnap_grants.ts`): the rights as the
//! policies judge them, the access tokens, and what is said about the
//! resource owner.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;

use crate::access::{self, Confirmation};
use crate::application::Application;
use crate::grants::Grants;
use crate::ownership::{owners_from, owners_json, Ownership};
use crate::refusal::Refusal;
use crate::rights::{
    Client, Context, Judged, LeftOut, Nonconformance, Question, Rights,
    RightsPorts, Stage, Verdict,
};
use crate::service::{
    AuditRow, Event, Incoming, Issued, Outcome, Seen, Service, TokenMint,
};
use crate::store::{digest, list, Grant, Store};
use crate::subject::{Release, Subjects};
use crate::tokens::{MintContext, Minted, ResourceServer};
use crate::{application, js, tokens};

/// Whose rights are judged.
#[derive(Debug, Clone, Default)]
pub(crate) struct Judging {
    /// The authorization server's name, empty for the default one.
    pub server: String,
    /// The resource owner, once there is one: the grant's `ro`.
    pub owner: Json,
    pub approval: &'static str,
}

/// The rules about rights, over the service and the grant being judged.
pub(crate) struct Policies<'g, 'a, S, M> {
    grants: &'g Grants<'a, S, M>,
    server: &'g str,
    client: &'g str,
}

impl<S: Service, M: TokenMint> RightsPorts for Policies<'_, '_, S, M> {
    fn type_of(&self, name: &str) -> Option<Json> {
        self.grants.service.type_of(name)
    }

    fn conformance(
        &self,
        right: &Json,
        definition: &Json,
        at: &str,
    ) -> Option<(Nonconformance, String)> {
        self.grants.service.conformance(right, definition, at)
    }

    fn derivable_from(&self, name: &str, types: &[String]) -> Option<String> {
        self.grants.service.derivable_from(name, types)
    }

    fn introspection_view(
        &self,
        access: &Json,
        resource_server: &str,
        username: &str,
    ) -> Json {
        self.grants.service.introspection_view(
            access,
            resource_server,
            username,
        )
    }

    fn is_protected(&self, name: &str) -> bool {
        self.grants.service.is_protected(name)
    }

    fn declares(&self, application: &str, scope: &str) -> bool {
        self.grants.service.declares(application, scope)
    }

    fn ssf_scopes(&self) -> (String, String) {
        self.grants.service.ssf_scopes()
    }

    fn reference_registered(&self, reference: &str) -> bool {
        self.grants.store.resource(reference).is_some()
    }

    fn owner_facts(
        &self,
        right: &Json,
        targets: &[String],
        ctx: &Context,
    ) -> Json {
        Ownership::new(self.grants.service)
            .facts(
                right,
                targets,
                ctx.approver.as_deref().unwrap_or(""),
                &owners_from(&ctx.owners),
            )
            .to_json()
    }

    fn targets_of(&self, access: &[Json]) -> Vec<String> {
        self.grants.resource_servers_for(access)
    }

    fn format_of(&self, access: &[Json], targets: &[String]) -> String {
        self.grants
            .choose_format(self.server, self.client, access, targets)
            .unwrap_or_default()
    }

    fn judge(&self, question: &Question) -> Vec<Verdict> {
        self.grants.service.judge(question)
    }

    fn meets(&self, acr: &str, session: &Json) -> bool {
        self.grants.service.level_met(acr, session)
    }

    fn left_out(&self, what: &LeftOut) {
        self.grants.service.left_out(what);
    }
}

/// Every right of some tokens.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn rights_in(tokens: &[Json]) -> Vec<Json> {
    tokens
        .iter()
        .flat_map(|token| list(&token["access"]))
        .cloned()
        .collect()
}

/// `digestTokenOf()`: what a remembered approval of a right is kept as.
#[tracing::instrument(level = "debug", skip(right))]
pub fn remembered_as(right: &Json, bearer: bool) -> String {
    let text = if bearer {
        remembered_json(&json!({ "bearer": true, "right": right }))
    } else {
        remembered_json(right)
    };
    format!("gnap:{}", &digest(&text)[..22])
}

/// `canonicalJson()`: members in order, and a list of strings sorted too.
#[tracing::instrument(level = "trace", skip_all)]
pub fn remembered_json(value: &Json) -> String {
    match value {
        Json::Array(all) => {
            let mut items: Vec<String> =
                all.iter().map(remembered_json).collect();
            if all.iter().all(Json::is_string) {
                items.sort_by(|a, b| js::compare(a, b));
            }
            format!("[{}]", items.join(","))
        }
        Json::Object(map) => {
            let mut names: Vec<&String> = map.keys().collect();
            names.sort_by(|a, b| js::compare(a, b));
            let members: Vec<String> = names
                .into_iter()
                .map(|name| {
                    let value = remembered_json(&map[name]);
                    format!("{}:{value}", js::quoted(name))
                })
                .collect();
            format!("{{{}}}", members.join(","))
        }
        other => js::stringify(other),
    }
}

fn no(code: sts_core::errors::ErrorCode, why: String) -> Refusal {
    Refusal::new(code, why).status(400)
}

impl<'a, S: Service, M: TokenMint> Grants<'a, S, M> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn policies<'g>(
        &'g self,
        server: &'g str,
        client: &'g str,
    ) -> Policies<'g, 'a, S, M> {
        Policies {
            grants: self,
            server,
            client,
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn audit(&self, row: AuditRow) {
        self.service.tell(Event::Audit(row));
    }

    // -- who the rights are for ---------------------------------------------

    /// `resourceServersFor()`: the resource servers some rights are for: by
    /// reference, by location, or by who declares the type.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn resource_servers_for(&self, access: &[Json]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut add = |one: String| {
            if !one.is_empty() && !out.contains(&one) {
                out.push(one);
            }
        };
        let apps = if access.iter().any(Json::is_object) {
            self.applications()
        } else {
            Vec::new()
        };
        for right in access {
            if let Some(reference) = right.as_str() {
                if let Some(row) = self.store.resource(reference) {
                    add(js::or_empty(row.get("rsIdentifier")));
                }
                continue;
            }
            for location in list(&right["locations"]) {
                let location = js::string(location);
                for app in apps.iter().filter(|app| app.serves(&location)) {
                    add(app.identifier.clone());
                }
            }
        }
        for right in access {
            if right.is_object() && list(&right["locations"]).is_empty() {
                let owner = right["type"]
                    .as_str()
                    .and_then(|name| self.service.type_of(name))
                    .map(|entry| js::or_empty(entry.get("identifier")));
                add(owner.unwrap_or_default());
            }
        }
        out
    }

    /// `chooseFormat()`: the format a token is minted in, or `None` when no
    /// format suits every resource set it is for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn choose_format(
        &self,
        server: &str,
        client: &str,
        access: &[Json],
        targets: &[String],
    ) -> Option<String> {
        let mut candidates = self
            .capability(server, "token_formats_supported")
            .unwrap_or_else(|| tokens::FORMATS.map(String::from).to_vec());
        candidates.retain(|f| tokens::FORMATS.contains(&f.as_str()));
        for reference in access.iter().filter_map(Json::as_str) {
            let row = self.store.resource(reference).unwrap_or(Json::Null);
            let formats = list(&row["tokenFormats"]);
            if !formats.is_empty() {
                candidates.retain(|f| formats.iter().any(|one| one == f));
            }
        }
        let preferred = |name: &str| {
            self.service
                .application(name)
                .and_then(|app| app.value("gnapAccessTokenFormat"))
        };
        let only = match targets {
            [one] => preferred(one),
            _ => None,
        };
        let realm = Some(self.service.settings().access_token_format)
            .filter(|f| !f.is_empty())
            .unwrap_or_else(|| "jwt-signed".to_string());
        [only, preferred(client), Some(realm)]
            .into_iter()
            .flatten()
            .find(|f| candidates.contains(f))
            .or_else(|| candidates.first().cloned())
    }

    // -- judging what is asked for ------------------------------------------

    /// `sessionOfGrant()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn session_of(&self, owner: &Json) -> Option<Json> {
        let id = owner["sessionId"].as_str().filter(|id| !id.is_empty())?;
        self.service.session(id)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn context(
        &self,
        judging: &Judging,
        app: &Application,
        tokens: &[Json],
    ) -> Context {
        let owner = &judging.owner;
        let approver = owner["username"].as_str().filter(|n| !n.is_empty());
        let session = self.session_of(owner);
        let (risk, device) = approver.map_or((None, None), |name| {
            self.service.session_facts(name, session.as_ref())
        });
        let of_session = |name: &str| {
            Some(&owner[name])
                .filter(|v| js::truthy(v))
                .or_else(|| session.as_ref().map(|s| &s[name]))
                .filter(|v| js::truthy(v))
                .cloned()
        };
        let facts = approver.map(|_| {
            json!({
                "acr": of_session("acr").unwrap_or_else(|| json!("")),
                "amr": of_session("amr").unwrap_or_else(|| json!([])),
            })
        });
        let targets = |access: &[Json]| self.resource_servers_for(access);
        let owners = Ownership::new(self.service)
            .prefetch(tokens, &targets)
            .await;
        Context {
            client: Client {
                identifier: app.identifier.clone(),
                allowed_access: app.values("gnapAllowedAccess"),
                class_id: app.value("gnapClassId").unwrap_or_default(),
                bearer_refused: app.value("gnapBearerTokens").as_deref()
                    == Some("FALSE"),
            },
            approver: approver.map(str::to_string),
            approval: Some(judging.approval.to_string()),
            session: facts,
            device,
            risk,
            owners: owners_json(&owners),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn judge_with(
        &self,
        judging: &Judging,
        ctx: &Context,
        tokens: &[Json],
        stage: Stage,
    ) -> Result<Judged, Refusal> {
        let ports = self.policies(&judging.server, &ctx.client.identifier);
        Rights::new(&ports).judge(tokens, ctx, stage)
    }

    fn at(tokens: &[Json], index: usize) -> String {
        if tokens.len() > 1 {
            format!("access_token[{index}]")
        } else {
            "access_token".to_string()
        }
    }

    /// `unregisteredLocationRefusal()`.
    fn locations_registered(&self, tokens: &[Json]) -> Result<(), Refusal> {
        let servers: Vec<Application> = self
            .applications()
            .into_iter()
            .filter(|app| !app.registered_by.is_empty())
            .collect();
        for (t, token) in tokens.iter().enumerate() {
            for (r, right) in list(&token["access"]).iter().enumerate() {
                let locations: Vec<String> =
                    list(&right["locations"]).iter().map(js::string).collect();
                if locations.is_empty() {
                    continue;
                }
                let mut strangers =
                    self.service.unregistered_targets(&locations);
                strangers.retain(|l| !servers.iter().any(|app| app.serves(l)));
                if strangers.is_empty() {
                    continue;
                }
                let named = strangers
                    .iter()
                    .map(|one| format!("\"{}\"", js::slice(one, 200)))
                    .collect::<Vec<_>>()
                    .join(", ");
                let verb = if strangers.len() == 1 {
                    "names"
                } else {
                    "name"
                };
                return Err(no(
                    codes::STS_GNAP_0903,
                    format!(
                        "{}.access[{r}]'s location {named} {verb} no \
                         registered target. A token is addressed only to one \
                         of this service's own resource servers or to an \
                         application registered ahead of time (the console, \
                         /admin-api, RFC 7591, an LDAP add under \
                         ou=applications or an OpenID Federation), found by \
                         its oauthAudience, permission base URI, client_id \
                         or identifier; one that was only seen is not \
                         registered. A GNAP resource server is registered \
                         with its gnapResourceServerUri, and a location at \
                         or under it names it (RFC 9635 section 8).",
                        Self::at(tokens, t)
                    ),
                ));
            }
        }
        Ok(())
    }

    /// `noResourceServerRefusal()`: a token is for somebody.
    fn for_somebody(&self, tokens: &[Json]) -> Result<(), Refusal> {
        let (read, write) = self.service.ssf_scopes();
        let mut scopes = vec![read];
        if !scopes.contains(&write) {
            scopes.push(write);
        }
        let transmitter = |right: &Json| match right.as_str() {
            Some(name) => scopes.iter().any(|s| s == name),
            None => right["type"] == "ssf",
        };
        for (t, token) in tokens.iter().enumerate() {
            let access = list(&token["access"]);
            if access.is_empty()
                || access.iter().any(transmitter)
                || !self.resource_servers_for(access).is_empty()
            {
                continue;
            }
            return Err(no(
                codes::STS_GNAP_0904,
                format!(
                    "{}.access names no resource server, so the token would \
                     be for nobody in particular, and this authorization \
                     server issues none. Name one: a reference a resource \
                     server registered (RFC 9767 section 3.4), a location at \
                     or under a registered resource server's \
                     gnapResourceServerUri, or a type a registered resource \
                     server declares (RFC 9635 section 8) — or this \
                     service's Shared Signals transmitter, by \"{}\" or an \
                     object of type \"ssf\".",
                    Self::at(tokens, t),
                    scopes.join("\" or \"")
                ),
            ));
        }
        Ok(())
    }

    /// `judgeRequested()`: the rights a request asks for, as the policies
    /// leave them, before anybody is asked to approve them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn judge_requested(
        &self,
        judging: &Judging,
        app: &Application,
        tokens: &[Json],
    ) -> Result<Judged, Refusal> {
        {
            let ports = self.policies(&judging.server, &app.identifier);
            Rights::new(&ports).conforms(tokens)?;
        }
        self.locations_registered(tokens)?;
        let ctx = self.context(judging, app, tokens).await;
        let judged = self.judge_with(judging, &ctx, tokens, Stage::Request)?;
        self.for_somebody(&judged.tokens)?;
        Ok(judged)
    }

    /// `approverRefusal()`: whether what is asked for is this person's to
    /// give.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn may_approve(
        &self,
        grant: &Grant,
        username: &str,
    ) -> Result<(), Refusal> {
        let app = self.client_of(grant);
        let judging = Judging {
            server: js::or_empty(grant.get("as")),
            owner: json!({ "username": username, "amr": [], "acr": "" }),
            approval: "interaction",
        };
        let ctx = self.context(&judging, &app, grant.asked()).await;
        let owners = owners_from(&ctx.owners);
        let ownership = Ownership::new(self.service);
        let disputed: Vec<Json> = grant
            .asked()
            .iter()
            .filter_map(|token| {
                let access: Vec<Json> = list(&token["access"])
                    .iter()
                    .filter(|right| {
                        let one = std::slice::from_ref(*right);
                        let targets = self.resource_servers_for(one);
                        let facts =
                            ownership.facts(right, &targets, username, &owners);
                        facts.unresolved || facts.matches == Some(false)
                    })
                    .cloned()
                    .collect();
                let mut token = token.clone();
                let some = !access.is_empty();
                token["access"] = Json::Array(access);
                some.then_some(token)
            })
            .collect();
        if disputed.is_empty() {
            return Ok(());
        }
        self.judge_with(&judging, &ctx, &disputed, Stage::Request)
            .map(drop)
    }

    /// The client's entry, or one that carries its name and nothing else.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn client_of(&self, grant: &Grant) -> Application {
        self.service
            .application(grant.client())
            .unwrap_or_else(|| Application::named(grant.client()))
    }

    // -- access tokens ------------------------------------------------------

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn capped(grant: &Json, iat: i64, lifetime: i64) -> i64 {
        let until = js::number_or_zero(grant.get("grantExpiresAt")) as i64;
        if until > 0 {
            lifetime.min(until - iat).max(1)
        } else {
            lifetime
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn server_for(
        &self,
        targets: &[String],
    ) -> Option<ResourceServer> {
        let [only] = targets else {
            return None;
        };
        let app = self.service.application(only)?;
        let jwe_key = app.value("gnapJweKey").and_then(|raw| {
            let read = serde_json::from_str(&raw);
            if read.is_err() {
                tracing::warn!(
                    code = %codes::STS_GNAP_0654,
                    resource_server = app.identifier,
                    "gnap: a gnapJweKey is not JSON; encrypted tokens for it \
                     are encrypted to this authorization server instead"
                );
            }
            read.ok()
        });
        Some(ResourceServer {
            identity: app.identifier,
            jwe_key,
        })
    }

    /// `issueTokens()`: a token for each one judged. `None` when none could
    /// be issued.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn issue_tokens(
        &self,
        incoming: &Incoming<'_>,
        grant: &mut Grant,
        requests: &[Json],
    ) -> Result<Option<Json>, Refusal> {
        let client = grant.client().to_string();
        let owner = grant["ro"].clone();
        let username = owner["username"].as_str().filter(|n| !n.is_empty());
        let held = owner["sessionId"].as_str().filter(|s| !s.is_empty());
        let mut out: Vec<Json> = Vec::new();
        for asked in requests {
            let access = list(&asked["access"]);
            if access.is_empty() {
                continue;
            }
            let session = self.session_of(&owner);
            let left_out = |code, summary: &str, detail: Json| {
                self.audit(AuditRow {
                    action: "",
                    outcome: Outcome::Failed(code),
                    channel: "http",
                    actor: String::new(),
                    target: client.clone(),
                    summary: summary.to_string(),
                    detail,
                });
            };
            if let Err(e) = self.service.may_issue(
                Issued::AccessToken,
                &client,
                username,
                session.as_ref(),
            ) {
                left_out(
                    e.code,
                    "The issuance policy refused a GNAP access token",
                    json!({ "grant": grant.id(), "why": e.why }),
                );
                continue;
            }
            let targets = self.resource_servers_for(access);
            let server = js::or_empty(grant.get("as"));
            let Some(format) =
                self.choose_format(&server, &client, access, &targets)
            else {
                left_out(
                    codes::STS_GNAP_0091,
                    "No token format satisfies every requested resource set",
                    json!({ "grant": grant.id() }),
                );
                continue;
            };
            let key = self.describe(&grant["client"]["key"])?;
            let bearer = js::truthy(&asked["bearer"]);
            let iat = self.service.now();
            let set = match self.service.token_lifetime_s(&client) {
                0 => 3_600,
                n => n,
            };
            let mut lifetime = js::num(Self::capped(grant, iat, set) as f64);
            if let Some(most) = asked["maxLifetimeS"].as_f64() {
                if most < lifetime.as_f64().unwrap_or(0.0) {
                    lifetime = js::num(most);
                }
            }
            let expires = iat as f64 + lifetime.as_f64().unwrap_or(0.0);
            let durable = self.service.settings().durable_tokens;
            let flags: Vec<&str> = [("bearer", bearer), ("durable", durable)]
                .into_iter()
                .filter_map(|(name, on)| on.then_some(name))
                .collect();
            let confirmation: Json = if bearer {
                Json::Null
            } else {
                key.confirmation().to_json()
            };
            let subject = username.map(|name| self.service.person(name).sub);
            let truthy = |value: &Json| Some(value.clone()).filter(js::truthy);
            let of_grant = truthy(&grant["limitsGrant"])
                .unwrap_or_else(|| json!(grant.id()));
            let model = json!({
                "jti": self.store.handle(16),
                "iss": grant["grantEndpoint"],
                "sub": subject.flatten(),
                "aud": targets,
                "instanceId": client,
                "access": access,
                "flags": flags,
                "cnf": confirmation,
                "iat": iat,
                "nbf": iat,
                "exp": js::num(expires),
                "label": truthy(&asked["label"]),
                "act": truthy(&grant["actorChain"]),
                "grant": of_grant,
            });
            let with = MintContext {
                base: incoming.base.to_string(),
                set_id: Some(grant.id().to_string()),
                session_id: held.map(str::to_string),
                resource_server: self.server_for(&targets),
                application: Some(client.clone()),
                username: Some(username.unwrap_or("").to_string()),
            };
            let minted = match self.tokens.mint(&format, &model, &with).await {
                Ok(minted) => minted,
                Err(e) => {
                    tracing::error!(
                        code = %codes::STS_GNAP_0092,
                        grant = grant.id(),
                        format,
                        why = %e,
                        "gnap: an access token could not be minted"
                    );
                    continue;
                }
            };
            let mut record = model.clone();
            let own_key = if bearer {
                (Json::Null, Json::Null)
            } else {
                (grant["client"]["key"].clone(), key.proof.to_json())
            };
            for (name, value) in [
                ("format", json!(format)),
                ("grantId", json!(grant.id())),
                ("as", grant["as"].clone()),
                ("key", own_key.0),
                ("proof", own_key.1),
                ("revoked", json!(false)),
                ("createdAt", json!(iat)),
                ("rsIdentifiers", json!(targets)),
                ("username", json!(username)),
                ("grantExpiresAt", json!(truthy(&grant["grantExpiresAt"]))),
            ] {
                record[name] = value;
            }
            let mut record = self.keep_token(record, &minted);
            let mut answer = token_answer(&minted, access, &lifetime);
            describe_token(&mut answer, &model);
            if self.service.settings().token_management {
                let value = self.store.issue_management(&mut record);
                self.store.save_token(&record);
                answer["manage"] = manage_member(incoming, &record, &value);
            }
            let mut held_tokens = list(&grant["tokens"]).to_vec();
            held_tokens.push(record["jti"].clone());
            grant["tokens"] = Json::Array(held_tokens);
            self.count(&client, "token.issued", json!({ "format": format }));
            if let [only] = targets.as_slice() {
                self.count(only, "rs.presented", json!({}));
            }
            self.audit(AuditRow {
                action: "gnap.token.issue",
                outcome: Outcome::Success,
                channel: "http",
                actor: username.unwrap_or(&client).to_string(),
                target: client.clone(),
                summary: format!("A GNAP {format} access token was issued"),
                detail: json!({
                    "grant": grant.id(),
                    "jti": record["jti"],
                    "format": format,
                    "bearer": bearer,
                    "label": js::or_empty(asked.get("label")),
                }),
            });
            out.push(answer);
        }
        if self.service.application(&client).is_some() {
            self.service.seen(&Seen {
                identifier: &client,
                kind: Some(application::KIND_CLIENT),
                counts: true,
                user: username,
                session: held,
                ..Seen::default()
            });
        }
        let multiple = js::truthy(&grant["request"]["multiple"]);
        Ok(if out.is_empty() {
            None
        } else if multiple {
            Some(Json::Array(out))
        } else {
            out.into_iter().next()
        })
    }

    /// Keep the record of a token just minted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn keep_token(&self, mut record: Json, minted: &Minted) -> Json {
        record["statusIdx"] = json!(minted.status_idx);
        record["revocationIds"] = if minted.format == "biscuit" {
            json!(minted.revocation_ids)
        } else {
            Json::Null
        };
        self.store.put_token(record, &minted.value)
    }

    // -- the resource owner -------------------------------------------------

    /// `releaseSubject()`: what the grant asked to be told of the resource
    /// owner.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn release_subject(
        &self,
        incoming: &Incoming<'_>,
        grant: &Grant,
    ) -> Result<Json, Refusal> {
        let asked = &grant["request"]["subject"];
        let owner = &grant["ro"];
        if !js::truthy(asked) || !js::truthy(owner) {
            return Ok(Json::Null);
        }
        let server = js::or_empty(grant.get("as"));
        let offered = |member: &str, list_name: &str| -> Vec<String> {
            list(&asked[member])
                .iter()
                .map(js::string)
                .filter(|one| self.offers(&server, list_name, one))
                .collect()
        };
        let session = owner["sessionId"].as_str().filter(|s| !s.is_empty());
        let subjects = Subjects::new(self.service);
        let mut out = json!({});
        let ids = subjects.sub_ids(
            grant.owner(),
            &offered("subIdFormats", "sub_id_formats_supported"),
            grant.client(),
            incoming.issuer,
            session,
        );
        if !ids.is_empty() {
            out["sub_ids"] = Json::Array(ids);
        }
        let held = self.session_of(owner);
        let mut formats =
            offered("assertionFormats", "assertion_formats_supported");
        formats.retain(|format| {
            let what = if format == "id_token" {
                Issued::IdToken
            } else {
                Issued::SamlAssertion
            };
            self.service
                .may_issue(
                    what,
                    grant.client(),
                    Some(grant.owner()),
                    held.as_ref(),
                )
                .is_ok()
        });
        let auth_time = owner["authTime"].as_i64().filter(|at| *at != 0);
        if !formats.is_empty() {
            let release = Release {
                username: subject_name(grant),
                client: grant.client().to_string(),
                issuer: incoming.issuer.to_string(),
                base: incoming.base.to_string(),
                auth_time,
                amr: owner["amr"].clone(),
                acr: owner["acr"].clone(),
                session: session.map(str::to_string),
                grant: grant.id().to_string(),
            };
            let lifetime = self.service.settings().access_token_lifetime_s;
            out["assertions"] = Json::Array(
                subjects.assertions(&release, &formats, lifetime).await?,
            );
        }
        let at = auth_time.unwrap_or_else(|| self.service.now());
        out["updated_at"] = json!(crate::limits::date_text(at));
        self.count(grant.client(), "subject.released", json!({}));
        Ok(out)
    }

    /// The rules of the store, for the routes beside these.
    // A hot path, one copy of a borrow: no span.
    pub fn store(&self) -> Store<'a, S> {
        self.store
    }
}

fn subject_name(grant: &Grant) -> String {
    crate::subject::normal_name(grant.owner())
}

/// The members of an access token response.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn token_answer(
    minted: &Minted,
    access: &[Json],
    lifetime: &Json,
) -> Json {
    json!({
        "value": minted.value, "access": access, "expires_in": lifetime,
    })
}

/// The label and flags of one, when it has them.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn describe_token(answer: &mut Json, model: &Json) {
    if js::truthy(&model["label"]) {
        answer["label"] = model["label"].clone();
    }
    if !list(&model["flags"]).is_empty() {
        answer["flags"] = model["flags"].clone();
    }
}

/// The `manage` member of one (RFC 9635 section 3.2.1).
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn manage_member(
    incoming: &Incoming,
    record: &Json,
    value: &str,
) -> Json {
    json!({
        "uri": format!(
            "{}/gnap/token/{}",
            incoming.gnap_base,
            js::or_empty(record.get("manageHandle"))
        ),
        "access_token": { "value": value },
    })
}

/// What a token's record says it is bound to.
#[tracing::instrument(level = "trace", skip_all)]
pub fn bound_to(record: &Json) -> Option<Confirmation> {
    Confirmation::from_json(&record["cnf"]).ok()
}

/// Whether every right asked for is within those granted.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn within(granted: &[Json], asked: &[Json]) -> bool {
    access::covers(granted, asked)
        && crate::rights::limits_raised(granted, asked).is_none()
}
