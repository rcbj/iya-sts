// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! One client's service provider: what is asked of it, and how each answer
//! is read.
//!
//! **What it answers is a stranger's.** A member of the wrong type is a
//! member that is not there; nothing it says reaches a sentence of this
//! service's but a status and a `scimType` of the shape one has.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use url::form_urlencoded::Serializer;
use url::Url;

use super::outbound::CUSTOM_SCHEMA;
use super::rules::{eq_filter, error_of, number, retryable};
use super::{
    Channel, Channels, Client, Exchange, Failure, Host, NoReply, Secrets,
    Settings, What,
};
use crate::js;

const MEDIA_TYPE: &str = "application/scim+json";
pub(super) const PATCH_OP: &str =
    "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const DISCOVERY_TTL_MS: i64 = 600_000;
const TOKEN_MARGIN_MS: i64 = 60_000;
const TOKEN_LIFETIME_MS: f64 = 300_000.0;
const MAX_PAGES: usize = 10_000;

/// An answer, or how there was none.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Answer {
    pub ok: bool,
    pub failure: Option<Failure>,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub json: Option<Value>,
    pub scim_type: String,
    pub code: Option<ErrorCode>,
    pub why: String,
}

impl Answer {
    // A hot path: a field of an answer, several times per answer.
    pub(super) fn header(&self, name: &str) -> &str {
        let held = self.headers.iter().find(|(n, _)| n == name);
        held.map_or("", |(_, value)| value)
    }

    // A hot path: a field of an answer, several times per answer.
    pub(super) fn member(&self, name: &str) -> Option<&Value> {
        self.json.as_ref()?.get(name)
    }

    fn is_too_many(&self) -> bool {
        self.status == 400 && self.scim_type == "tooMany"
    }

    fn is_stale(&self) -> bool {
        self.status == 412
            || (self.status == 400 && self.scim_type == "invalidVers")
    }

    // A hot path: a field of an answer, once per write.
    /// `etagOf()`.
    pub(super) fn etag(&self) -> String {
        let header = self.header("etag");
        if !header.is_empty() {
            return header.to_string();
        }
        let meta = self.member("meta").and_then(|m| m.get("version"));
        js::or_empty(meta)
    }

    // A hot path: a comparison, once per answer.
    pub(super) fn is_unanswered(&self) -> bool {
        matches!(self.failure, Some(Failure::Timeout | Failure::Network))
    }

    fn resources(&self) -> &[Value] {
        self.member("Resources")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }
}

impl From<NoReply> for Answer {
    fn from(e: NoReply) -> Answer {
        Answer {
            failure: Some(e.how),
            code: e.code,
            why: e.why,
            ..Answer::default()
        }
    }
}

/// Why a delivery was not made, where it is known better than by the
/// answer.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Problem {
    pub answer: Box<Answer>,
    pub code: Option<ErrorCode>,
    pub why: String,
}

impl From<Answer> for Problem {
    fn from(answer: Answer) -> Problem {
        Problem {
            answer: Box::new(answer),
            ..Problem::default()
        }
    }
}

impl Problem {
    fn coded(answer: Answer, code: ErrorCode, why: String) -> Problem {
        Problem {
            answer: Box::new(answer),
            code: Some(code),
            why,
        }
    }
}

/// A resource that was found or made.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// Empty where there is none.
    pub id: String,
    pub etag: String,
    pub external_id: String,
}

/// A custom attribute the service provider defines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomMember {
    pub name: String,
    pub kind: String,
    pub multi_valued: bool,
}

/// What it says of the extension this service's custom attributes are in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Custom {
    pub offered: bool,
    pub members: Vec<CustomMember>,
    pub why: String,
}

/// `discovery()`: what a service provider can do.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Discovered {
    pub ok: bool,
    pub at: i64,
    pub patch: bool,
    pub filter: bool,
    pub max_results: f64,
    pub etag: bool,
    pub users: String,
    pub groups: String,
    pub required_of_users: Vec<String>,
    pub required_of_groups: Vec<String>,
    pub custom: Custom,
    pub why: String,
    /// The answer it could not be read from.
    pub answer: Option<Answer>,
}

impl Discovered {
    // A hot path: a field, several times per delivery.
    /// The extensions a resource type requires.
    pub fn required(&self, what: What) -> &[String] {
        match what {
            What::User => &self.required_of_users,
            What::Group => &self.required_of_groups,
        }
    }

    // A hot path: a field, several times per delivery.
    /// The path of a resource type.
    pub fn endpoint(&self, what: What) -> &str {
        match what {
            What::User => &self.users,
            What::Group => &self.groups,
        }
    }

    // A hot path: a path, once per delivery.
    pub(super) fn path(&self, what: What, id: &str) -> String {
        let id = js::encode_uri_component(id);
        format!("{}/{id}", self.endpoint(what))
    }
}

struct Token {
    token: String,
    expires_at: i64,
    endpoint: String,
    client_id: String,
}

/// What is remembered between deliveries, in memory only: the access tokens
/// this service was given, and what each service provider can do.
#[derive(Default)]
pub struct Remembered {
    // realm: forgotten with it.
    tokens: Mutex<HashMap<String, Token>>,
    // realm: forgotten with it.
    discovered: Mutex<HashMap<String, Arc<Discovered>>>,
}

// Never a token.
impl fmt::Debug for Remembered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Remembered").finish_non_exhaustive()
    }
}

/// A client's service provider.
#[derive(Clone, Copy)]
pub struct Provider<'a> {
    pub client: &'a Client,
    pub channels: &'a dyn Channels,
    pub secrets: &'a dyn Secrets,
    pub host: &'a dyn Host,
    pub settings: &'a Settings,
    pub remembered: &'a Remembered,
}

type Headers = Vec<(String, String)>;

fn header(name: &str, value: String) -> (String, String) {
    (name.to_string(), value)
}

impl Provider<'_> {
    // `exchange()`.
    fn exchange(
        &self,
        channel: &dyn Channel,
        request: &Exchange<'_>,
    ) -> Answer {
        let refused = |code, why: &str| {
            Answer::from(NoReply {
                how: Failure::Url,
                code,
                why: why.to_string(),
            })
        };
        let url = match Url::parse(request.url) {
            Ok(url) => url,
            Err(e) => {
                tracing::debug!("Caught in exchange(): {e}");
                return refused(None, "not a URL");
            }
        };
        if url.scheme() != "https"
            && !(url.scheme() == "http" && self.settings.http_allowed)
        {
            return refused(
                Some(codes::STS_SCIMC_0003),
                "plain http is refused (RFC 7644 section 7.2)",
            );
        }
        let reply = match channel.send(&Exchange {
            url: url.as_str(),
            ..request.clone()
        }) {
            Ok(reply) => reply,
            Err(e) => return e.into(),
        };
        let json = serde_json::from_str::<Value>(&reply.text)
            .map_err(|e| tracing::debug!("Caught in exchange(): {e}"))
            .ok();
        let status = reply.status;
        if (200..300).contains(&status) {
            return Answer {
                ok: true,
                status,
                headers: reply.headers,
                json,
                ..Answer::default()
            };
        }
        let (said, scim_type) = error_of(json.as_ref());
        let mut why = format!("HTTP {status}");
        if !scim_type.is_empty() {
            why.push_str(&format!(" (scimType {scim_type})"));
        }
        if said != 0 && said != status {
            why.push_str(&format!(" (the Error body says {said})"));
        }
        Answer {
            status,
            headers: reply.headers,
            json,
            scim_type,
            why,
            ..Answer::default()
        }
    }

    // `tokenFor()`: the token held, or a new one from the token endpoint.
    fn token(
        &self,
        channel: &dyn Channel,
        fresh: bool,
    ) -> Result<String, Box<Answer>> {
        let c = self.client;
        let tokens = || {
            let all = &self.remembered.tokens;
            all.lock().unwrap_or_else(PoisonError::into_inner)
        };
        let now = self.host.now_ms();
        if !fresh {
            let held = tokens();
            let usable = held.get(&self.of()).filter(|t| {
                t.expires_at > now + TOKEN_MARGIN_MS
                    && t.endpoint == c.token_endpoint
                    && t.client_id == c.oauth_client_id
            });
            if let Some(usable) = usable {
                return Ok(usable.token.clone());
            }
        }
        tokens().remove(&self.of());
        let secret = self.secrets.oauth_client_secret(&c.identifier);
        let mut form = Serializer::new(String::new());
        form.append_pair("grant_type", "client_credentials");
        for (name, value) in
            [("scope", &c.oauth_scope), ("resource", &c.oauth_resource)]
        {
            if !value.is_empty() {
                form.append_pair(name, value);
            }
        }
        let mut headers: Headers = vec![
            header(
                "Content-Type",
                "application/x-www-form-urlencoded".to_string(),
            ),
            header("Accept", "application/json".to_string()),
        ];
        if c.oauth_client_auth == "client_secret_post" {
            form.append_pair("client_id", &c.oauth_client_id);
            form.append_pair("client_secret", &secret);
        } else {
            let pair = format!(
                "{}:{}",
                js::encode_uri_component(&c.oauth_client_id),
                js::encode_uri_component(&secret)
            );
            let pair = format!("Basic {}", STANDARD.encode(pair));
            headers.push(header("Authorization", pair));
        }
        let answer = self.exchange(
            channel,
            &Exchange {
                url: &c.token_endpoint,
                method: "POST",
                headers: &headers,
                body: Some(&form.finish()),
                paced: false,
            },
        );
        let token = js::or_empty(answer.member("access_token"));
        if !answer.ok || token.is_empty() {
            let why = if answer.ok {
                "answered no access_token".to_string()
            } else {
                format!("failed: {}", answer.why)
            };
            return Err(Box::new(Answer {
                failure: answer.failure,
                status: answer.status,
                code: Some(codes::STS_SCIMC_0010),
                why: format!("the token request {why}"),
                ..Answer::default()
            }));
        }
        let seconds = number(answer.member("expires_in"));
        let lifetime = if seconds > 0.0 {
            seconds * 1000.0
        } else {
            TOKEN_LIFETIME_MS
        };
        let held = Token {
            token: token.clone(),
            // A lifetime past the end of time ends there.
            expires_at: now.saturating_add(lifetime as i64),
            endpoint: c.token_endpoint.clone(),
            client_id: c.oauth_client_id.clone(),
        };
        tokens().insert(self.of(), held);
        Ok(token)
    }

    /// `request()`: one request, with the client's credential. A token that
    /// is refused is replaced once.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        if_match: Option<&str>,
    ) -> Answer {
        let c = self.client;
        let failed = |how, code, why| NoReply { how, code, why }.into();
        if method != "GET" {
            let what = format!("a SCIM {method}");
            if let Some(open) = self.channels.held_back(&what) {
                let code = Some(codes::STS_STORE_0212);
                return failed(Failure::Network, code, open);
            }
        }
        let channel = match self.channels.open(c) {
            Ok(channel) => channel,
            Err(e) => {
                let why = format!("the TLS material is unusable: {e}");
                let code = Some(codes::STS_SCIMC_0004);
                return failed(Failure::Build, code, why);
            }
        };
        let url = format!("{}{path}", c.base_url.trim_end_matches('/'));
        let mut plain: Headers =
            vec![header("Accept", format!("{MEDIA_TYPE}, application/json"))];
        if let Some(version) = if_match {
            plain.push(header("If-Match", version.to_string()));
        }
        let text = body.map(Value::to_string);
        if text.is_some() {
            let kind = format!("{MEDIA_TYPE}; charset=utf-8");
            plain.push(header("Content-Type", kind));
        }
        let mut again = false;
        loop {
            let mut headers = plain.clone();
            if c.auth_method == "basic" {
                let password = self.secrets.password(&c.identifier);
                let pair =
                    STANDARD.encode(format!("{}:{password}", c.username));
                headers.push(header("Authorization", format!("Basic {pair}")));
            } else if c.auth_method == "oauth2" {
                match self.token(channel.as_ref(), again) {
                    Ok(token) => {
                        let value = format!("Bearer {token}");
                        headers.push(header("Authorization", value));
                    }
                    Err(e) => return *e,
                }
            }
            let answer = self.exchange(
                channel.as_ref(),
                &Exchange {
                    url: &url,
                    method,
                    headers: &headers,
                    body: text.as_deref(),
                    paced: true,
                },
            );
            let refused = answer.status == 401 && c.auth_method == "oauth2";
            if again || !refused {
                return answer;
            }
            again = true;
        }
    }

    // `customMembers()`, and the answer it could not be read from.
    fn custom(&self) -> (Custom, Option<Answer>) {
        let mut out = Custom {
            offered: true,
            ..Custom::default()
        };
        let path =
            format!("/Schemas/{}", js::encode_uri_component(CUSTOM_SCHEMA));
        let ours =
            |doc: &&Value| doc.get("id").is_some_and(|id| id == CUSTOM_SCHEMA);
        let one = self.request("GET", &path, None, None);
        let mut schema =
            one.json.as_ref().filter(|_| one.ok).filter(ours).cloned();
        let mut unread = None;
        if schema.is_none() {
            let all = self.request("GET", "/Schemas", None, None);
            schema = documents(&all).iter().find(ours).cloned();
            if schema.is_none() {
                let why = if all.ok {
                    format!("no schema {CUSTOM_SCHEMA}")
                } else {
                    all.why.clone()
                };
                out.why = format!("/Schemas: {why}");
                if !all.ok && (all.is_unanswered() || retryable(all.status)) {
                    unread = Some(all);
                }
            }
        }
        let Some(schema) = schema else {
            tracing::warn!(
                "{}scim client \"{}\": {}. The realm's custom attributes \
                 are not sent.",
                tag(codes::STS_SCIMC_0019),
                self.client.identifier,
                out.why
            );
            return (out, unread);
        };
        let listed = schema.get("attributes").and_then(Value::as_array);
        for one in listed.into_iter().flatten() {
            let name = js::or_empty(one.get("name"));
            let kind = js::or_empty(one.get("type"));
            let fixed = one.get("mutability").is_some_and(|m| m == "readOnly");
            if name.is_empty() || kind == "complex" || fixed {
                continue;
            }
            out.members.push(CustomMember {
                name,
                kind: if kind.is_empty() {
                    "string".to_string()
                } else {
                    kind
                },
                multi_valued: one.get("multiValued").is_some_and(js::truthy),
            });
        }
        (out, None)
    }

    fn key(&self) -> String {
        format!("{}|{}", self.of(), self.client.base_url)
    }

    // The client by its realm: another realm's of the same name is another
    // client, and a token is given to one of them.
    // A hot path (every request): no span.
    fn of(&self) -> String {
        format!(
            "{}|{}",
            sts_core::realm::current_id(),
            self.client.identifier
        )
    }

    /// Forgets what the service provider can do.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn forget(&self) {
        let all = &self.remembered.discovered;
        let mut all = all.lock().unwrap_or_else(PoisonError::into_inner);
        all.remove(&self.key());
    }

    /// `discovery()`: what the service provider can do, asked once in ten
    /// minutes, or now where `again`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn discovery(&self, again: bool) -> Arc<Discovered> {
        let all = || {
            let all = &self.remembered.discovered;
            all.lock().unwrap_or_else(PoisonError::into_inner)
        };
        let now = self.host.now_ms();
        if !again {
            let held = all().get(&self.key()).cloned();
            if let Some(held) = held.filter(|d| now - d.at < DISCOVERY_TTL_MS) {
                return held;
            }
        }
        let mut out = Discovered {
            at: now,
            users: "/Users".to_string(),
            groups: "/Groups".to_string(),
            ..Discovered::default()
        };
        let config = self.request("GET", "/ServiceProviderConfig", None, None);
        let is_document = config
            .json
            .as_ref()
            .is_some_and(|j| j.is_object() || j.is_array());
        if config.ok && is_document {
            let of = |name: &str, member: &str| {
                config.member(name).and_then(|v| v.get(member))
            };
            let on = |name: &str| of(name, "supported").is_some_and(js::truthy);
            out.ok = true;
            out.patch = on("patch");
            out.filter = on("filter");
            out.etag = on("etag");
            let most = number(of("filter", "maxResults"));
            out.max_results = if most.is_nan() { 0.0 } else { most };
        } else {
            let why = if config.why.is_empty() {
                "not a SCIM document"
            } else {
                &config.why
            };
            out.why = format!("/ServiceProviderConfig: {why}");
            out.answer = Some(config);
        }
        let types = self.request("GET", "/ResourceTypes", None, None);
        let mut offered = false;
        for one in documents(&types) {
            offered = resource_type(&mut out, one).unwrap_or(offered);
        }
        if offered {
            let (custom, unread) = self.custom();
            if unread.is_some() {
                out.ok = false;
                out.why.clone_from(&custom.why);
                out.answer = unread;
            }
            out.custom = custom;
        }
        if !out.ok {
            tracing::warn!(
                "{}scim client \"{}\": {}. Assuming /Users and /Groups, and \
                 no PATCH, filter or ETag support.",
                tag(codes::STS_SCIMC_0019),
                self.client.identifier,
                out.why
            );
        }
        let out = Arc::new(out);
        all().insert(self.key(), out.clone());
        out
    }

    /// `findBy()`: the one resource with this value, where there is one.
    #[tracing::instrument(level = "debug", skip(self, found, value))]
    pub fn find_by(
        &self,
        found: &Discovered,
        what: What,
        attribute: &str,
        value: &str,
    ) -> Result<Found, Problem> {
        if !found.filter || value.is_empty() {
            return Ok(Found::default());
        }
        let query = format!(
            "{}?filter={}&attributes={}",
            found.endpoint(what),
            js::encode_uri_component(&eq_filter(attribute, value)),
            js::encode_uri_component("id,externalId,meta")
        );
        let mut answer = self.request("GET", &query, None, None);
        if answer.is_too_many() {
            let two = format!("{query}&startIndex=1&count=2");
            answer = self.request("GET", &two, None, None);
            if answer.is_too_many() {
                return Err(Problem::coded(
                    answer,
                    codes::STS_SCIMC_0028,
                    format!(
                        "the service provider answered tooMany to an \
                         equality filter on {attribute}, even for a page of \
                         two"
                    ),
                ));
            }
        }
        if !answer.ok {
            return Err(answer.into());
        }
        let all = answer.resources();
        if all.len() > 1 {
            let why = format!(
                "the service provider holds {} {} resources with this \
                 {attribute}",
                all.len(),
                what.as_str()
            );
            return Err(Problem::coded(answer, codes::STS_SCIMC_0026, why));
        }
        let one = all.first();
        let of = |name: &str| js::or_empty(one.and_then(|o| o.get(name)));
        let meta = one.and_then(|o| o.get("meta"));
        Ok(Found {
            id: of("id"),
            etag: js::or_empty(meta.and_then(|m| m.get("version"))),
            external_id: of("externalId"),
        })
    }

    /// `writeKnown()`: a change to a resource, over the version it was
    /// worked out from. One that is stale is sent again over the version
    /// that is there.
    #[tracing::instrument(level = "debug", skip(self, found, body))]
    pub fn write(
        &self,
        found: &Discovered,
        method: &str,
        path: &str,
        body: Option<&Value>,
        etag: &str,
    ) -> Answer {
        let mut version = etag.to_string();
        let rounds = self.settings.etag_retries.saturating_add(1);
        for _ in 0..rounds {
            let over =
                Some(version.as_str()).filter(|v| found.etag && !v.is_empty());
            let answer = self.request(method, path, body, over);
            if !answer.is_stale() || !found.etag {
                return answer;
            }
            let fresh = self.request("GET", path, None, None);
            if !fresh.ok {
                return fresh;
            }
            version = fresh.etag();
        }
        Answer {
            status: 412,
            code: Some(codes::STS_SCIMC_0021),
            why: format!(
                "the {method} was refused as stale (HTTP 412 or \
                 invalidVers) {rounds} times"
            ),
            ..Answer::default()
        }
    }

    /// `deactivate()`.
    #[tracing::instrument(level = "debug", skip(self, found))]
    pub fn deactivate(
        &self,
        found: &Discovered,
        path: &str,
        etag: &str,
    ) -> Answer {
        if found.patch {
            let body = json!({
                "schemas": [PATCH_OP],
                "Operations": [
                    { "op": "replace", "path": "active", "value": false }
                ],
            });
            return self.write(found, "PATCH", path, Some(&body), etag);
        }
        let current = self.request("GET", path, None, None);
        if !current.ok {
            return current;
        }
        let Some(Value::Object(mut body)) = current.json.clone() else {
            // Nothing was deactivated, so it is not an answer that says so.
            return Answer {
                ok: false,
                why: "the service provider answered no resource to \
                      deactivate"
                    .to_string(),
                ..current
            };
        };
        body.insert("active".to_string(), json!(false));
        for name in ["id", "meta", "groups"] {
            body.shift_remove(name);
        }
        let etag = current.etag();
        self.write(found, "PUT", path, Some(&Value::Object(body)), &etag)
    }

    /// `create()`: makes a resource, or takes over the one that is there
    /// already and is this entry's. The found one's `external_id` is empty;
    /// the second answer is whether it was made.
    ///
    /// One found by its name is another entry's where it carries another
    /// `externalId`, and is left alone.
    #[tracing::instrument(level = "debug", skip(self, found, body))]
    pub fn create(
        &self,
        found: &Discovered,
        what: What,
        body: &Value,
        named: (&str, &str),
    ) -> Result<(Found, bool), Problem> {
        let answer =
            self.request("POST", found.endpoint(what), Some(body), None);
        if answer.ok {
            let id = js::or_empty(answer.member("id"));
            if id.is_empty() {
                let why = "the create answered no resource id".to_string();
                return Err(Problem::coded(answer, codes::STS_SCIMC_0025, why));
            }
            let etag = answer.etag();
            let made = Found {
                id,
                etag,
                ..Found::default()
            };
            return Ok((made, true));
        }
        if answer.status != 409 || answer.scim_type != "uniqueness" {
            return Err(answer.into());
        }
        let ours = js::or_empty(body.get("externalId"));
        let mut there = self.find_by(found, what, "externalId", &ours)?;
        if there.id.is_empty() && !named.1.is_empty() {
            there = self.find_by(found, what, named.0, named.1)?;
            let theirs = there.external_id.to_lowercase();
            if !there.id.is_empty()
                && !theirs.is_empty()
                && theirs != ours.to_lowercase()
            {
                let why = format!(
                    "HTTP 409 uniqueness, and the {} found by {} carries \
                     the externalId of another entry (a deleted one's, or \
                     another client's), so it was not adopted",
                    what.as_str(),
                    named.0
                );
                return Err(Problem::coded(answer, codes::STS_SCIMC_0035, why));
            }
        }
        if there.id.is_empty() {
            let why = format!(
                "HTTP 409 uniqueness, and nothing to adopt was found by \
                 externalId or {}",
                named.0
            );
            return Err(Problem::coded(answer, codes::STS_SCIMC_0020, why));
        }
        let path = found.path(what, &there.id);
        let put = self.write(found, "PUT", &path, Some(body), &there.etag);
        if !put.ok {
            return Err(put.into());
        }
        there.etag = put.etag();
        there.external_id.clear();
        Ok((there, false))
    }

    /// `listRemote()`: every resource of a type: its id, and the id it
    /// carries of an entry.
    #[tracing::instrument(level = "debug", skip(self, found))]
    pub fn list(
        &self,
        found: &Discovered,
        what: What,
    ) -> Result<Vec<(String, String)>, Problem> {
        let mut count = self.settings.page_size.max(1);
        if found.max_results > 0.0 {
            count = count.min(found.max_results as i64).max(1);
        }
        let mut filter = "";
        let mut out: Vec<(String, String)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut start = 1usize;
        for _ in 0..MAX_PAGES {
            let mut query = format!(
                "{}?startIndex={start}&count={count}",
                found.endpoint(what)
            );
            if !filter.is_empty() {
                query.push_str("&filter=");
                query.push_str(&js::encode_uri_component(filter));
            }
            query.push_str("&attributes=");
            query.push_str(&js::encode_uri_component("id,externalId"));
            let answer = self.request("GET", &query, None, None);
            if answer.is_too_many() {
                if count > 1 {
                    count /= 2;
                } else if filter.is_empty() && found.filter {
                    filter = "externalId pr";
                } else {
                    let why = "tooMany, even narrowed to one a page";
                    return Err(Problem::coded(
                        answer,
                        codes::STS_SCIMC_0028,
                        why.to_string(),
                    ));
                }
                continue;
            }
            if !answer.ok {
                return Err(answer.into());
            }
            let page = answer.resources();
            let mut fresh = 0;
            for one in page {
                let id = js::or_empty(one.get("id"));
                if !id.is_empty() && !seen.insert(id.clone()) {
                    continue;
                }
                fresh += 1;
                out.push((id, js::or_empty(one.get("externalId"))));
            }
            let total = answer
                .member("totalResults")
                .filter(|t| !t.is_null())
                .map(|t| number(Some(t)))
                .filter(|t| t.is_finite());
            start += page.len();
            let over = match total {
                Some(total) => start as f64 > total,
                None => fresh == 0,
            };
            if page.is_empty() || over {
                break;
            }
        }
        Ok(out)
    }
}

// A list of documents: a ListResponse's, or a bare array.
fn documents(answer: &Answer) -> &[Value] {
    if !answer.ok {
        return &[];
    }
    match &answer.json {
        Some(Value::Array(list)) => list,
        _ => answer.resources(),
    }
}

// What a ResourceType says; for a User, whether it has the extension this
// service's custom attributes are in.
fn resource_type(out: &mut Discovered, one: &Value) -> Option<bool> {
    let name = [one.get("name"), one.get("id")]
        .into_iter()
        .map(js::or_empty)
        .find(|name| !name.is_empty())?;
    let endpoint = js::or_empty(one.get("endpoint"));
    if endpoint.is_empty() {
        return None;
    }
    let endpoint = if endpoint.starts_with('/') {
        endpoint
    } else {
        format!("/{endpoint}")
    };
    let extensions = one.get("schemaExtensions").and_then(Value::as_array);
    let extensions = extensions.map_or(&[][..], Vec::as_slice);
    let schema = |e: &Value| {
        e.get("schema")
            .map_or_else(|| "undefined".to_string(), js::string)
    };
    let required = extensions
        .iter()
        .filter(|e| e.get("required").is_some_and(js::truthy))
        .map(schema)
        .collect();
    match name.as_str() {
        "User" => {
            out.users = endpoint;
            out.required_of_users = required;
            Some(extensions.iter().any(|e| schema(e) == CUSTOM_SCHEMA))
        }
        "Group" => {
            out.groups = endpoint;
            out.required_of_groups = required;
            None
        }
        _ => None,
    }
}

impl sts_core::realm_lifecycle::ForgetsRealm for Remembered {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        let of = format!("{id}|");
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|key, _| !key.starts_with(&of));
        self.discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|key, _| !key.starts_with(&of));
    }
}
