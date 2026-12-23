// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT SHARED SIGNALS SENDS OUT: the push of an event, and what is asked
//! of a federation partner (`ssf_transmitters.ts`' `call()` and
//! `accessToken()`, `client_jwks.js`' `ensure()`). All of it goes through
//! the runtime's one door ([`crate::outbound`]), which judges the address,
//! the certificate and the size; nothing here opens a connection.
//!
//! What a partner answered is kept in this process alone and for a while:
//! its keys, and the access token it issued this realm. Neither is stored.

use std::sync::Arc;
use std::time::Duration;

use hyper::Method;
use serde_json::Value as Json;
use sts_cache::{BoundedLru, LruOptions};
use sts_cluster::schedule::BoxFuture;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_directory::{Entry, EntryExt};
use sts_ssf::push::{self, PushRequest, Verify};
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::{FEDERATION, SSF};

use super::here::Here;
use super::send::Outbound;
use crate::outbound::{Answer, Ask, Effect, How, OutboundDoor, Unanswered};
use crate::remote_intents::Told;

/// `MAX_CACHED_KEY_SETS` of `oauth-oidc/properties`, and as many tokens.
const MOST_KEPT: usize = 256;
/// The prefix of a value that is stored sealed (`federation.js`).
const SEALED: &str = "sealed:";
const SIGNALS_LABEL: &str = "federation-signals-credential";
const CLIENT_LABEL: &str = "federation-client-secret";

/// A push, through the door.
pub(super) struct Door(pub Arc<OutboundDoor>);

impl Outbound for Door {
    fn send<'a>(
        &'a self,
        request: &'a PushRequest,
    ) -> BoxFuture<'a, push::Answer> {
        Box::pin(async move {
            if request.verify == Verify::OwnCertificate {
                // This service's own receivers collect from their streams
                // in this process, so none of them is pushed to.
                return push::Answer::NoOwnCertificate {
                    why: "this process does not push to itself".to_string(),
                };
            }
            let mut headers = vec![
                ("content-type", push::SET_MEDIA_TYPE.to_string()),
                ("accept", "application/json".to_string()),
            ];
            if !request.authorization.is_empty() {
                headers.push(("authorization", request.authorization.clone()));
            }
            let asked = Ask {
                family: &SSF,
                effect: Effect::Changes,
                url: request.url.as_str(),
                method: Method::POST,
                headers,
                body: request.body.clone().into_bytes(),
                agent: "ssf-transmitter",
                timeout: Duration::from_millis(request.timeout_ms as u64),
                cap: request.max_bytes as usize,
                ca: Vec::new(),
                identity: None,
                exemption: Exemption::default(),
                signed_artifact: false,
            };
            let sent: BoxFuture<'_, _> = Box::pin(self.0.send(asked));
            match sent.await {
                Ok(answer) => push::Answer::Response {
                    status: answer.status,
                    location: Some(answer.header("location").to_string()),
                    body: answer.body,
                    too_long: false,
                },
                Err(no) => unanswered(no),
            }
        })
    }
}

fn unanswered(no: Unanswered) -> push::Answer {
    let why = no.why;
    match no.how {
        How::Off | How::Url | How::Host => push::Answer::AddressRefused { why },
        How::Build | How::Peer => push::Answer::Untrusted { why },
        How::TimedOut => push::Answer::TimedOut,
        How::TooLarge => push::Answer::Response {
            status: 0,
            location: None,
            body: Vec::new(),
            too_long: true,
        },
        How::Network | How::InUnit => push::Answer::Failed { why },
    }
}

/// A key set as it was fetched.
#[derive(Clone)]
struct KeysHeld {
    keys: Arc<Vec<Json>>,
    fetched_at: i64,
    until: i64,
}

/// What this process holds of the partners.
pub(super) struct Partners {
    /// By realm and URI: what one realm may fetch says nothing of another.
    keys: BoundedLru<String, KeysHeld>,
    tokens: BoundedLru<String, (String, i64)>,
    /// This process's name on a stream it is polling (`POLLER`).
    pub poller: std::sync::OnceLock<String>,
}

impl Default for Partners {
    fn default() -> Partners {
        Partners {
            keys: BoundedLru::new(
                LruOptions::new("ssf-partner-keys", || MOST_KEPT),
                None,
            ),
            tokens: BoundedLru::new(
                LruOptions::new("ssf-partner-tokens", || MOST_KEPT),
                None,
            ),
            poller: std::sync::OnceLock::new(),
        }
    }
}

/// How this realm authenticates to a partner's stream
/// (`signalsCredentialOf()`). It has no `Debug`: it is a secret.
#[derive(Clone)]
pub(super) enum Credential {
    Bearer(String),
    Client {
        endpoint: String,
        id: String,
        secret: String,
        scope: String,
    },
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn read(body: &[u8]) -> Json {
    serde_json::from_slice(body).unwrap_or(Json::Null)
}

// A fault as `call()` says it: how it failed, and what the partner said.
fn said(status: u16, body: &Json) -> String {
    let words = ["description", "error_description", "error"]
        .iter()
        .find_map(|name| body[*name].as_str().filter(|s| !s.is_empty()));
    match words {
        Some(words) => {
            let short: String = words.chars().take(200).collect();
            format!("it answered {status} ({short})")
        }
        None => format!("it answered {status}"),
    }
}

/// What a partner answered, or why it did not.
pub(super) struct Heard {
    /// `None` where no answer came.
    pub status: Option<u16>,
    /// Whether it may have arrived.
    sent: bool,
    /// What went wrong; '' of a success.
    pub why: String,
    pub json: Json,
}

impl Heard {
    fn unsent(why: impl Into<String>) -> Heard {
        Heard {
            status: None,
            sent: false,
            why: why.into(),
            json: Json::Null,
        }
    }

    fn of(answer: Result<Answer, Unanswered>) -> Heard {
        let answer = match answer {
            Ok(answer) => answer,
            Err(no) => {
                let unsent = matches!(
                    no.how,
                    How::Off | How::Url | How::Host | How::Build | How::InUnit
                );
                return Heard {
                    sent: !unsent,
                    ..Heard::unsent(no.why)
                };
            }
        };
        let json = read(&answer.body);
        let good = (200..300).contains(&answer.status);
        Heard {
            status: Some(answer.status),
            sent: true,
            why: if good {
                String::new()
            } else {
                said(answer.status, &json)
            },
            json,
        }
    }

    // A hot path, so it carries no span.
    pub fn ok(&self) -> bool {
        self.why.is_empty()
    }

    /// Whether the partner says there is no such thing.
    // A hot path, so it carries no span.
    pub fn gone(&self) -> bool {
        self.status == Some(404)
    }

    /// What it did there, of an answer that is no success.
    // A hot path, so it carries no span.
    pub fn told(&self) -> Told {
        if self.sent {
            Told::failed(self.status)
        } else {
            Told::Nothing
        }
    }
}

impl Here {
    fn unsealed(&self, entry: &Entry, name: &str, label: &str) -> String {
        let text = entry.first(name).unwrap_or("");
        let Some(sealed) = text.strip_prefix(SEALED) else {
            return text.to_string();
        };
        let keys = self.shared.deps.persistence.data_keys();
        let opened = keys.open(sealed, label);
        if opened.is_none() && label == CLIENT_LABEL {
            tracing::warn!(
                "{}federation: the client secret of relationship \"{}\" is \
                 sealed and will not open under this process's \
                 key-encryption key; set it again.",
                tag(codes::STS_FED_0157),
                entry.first("cn").unwrap_or("")
            );
        }
        opened.unwrap_or_default()
    }

    /// `signalsCredentialOf(record)`. It opens what is sealed, so not on a
    /// request's thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn credential_of(&self, entry: &Entry) -> Credential {
        let bearer = self.unsealed(entry, "fedsignalsbearer", SIGNALS_LABEL);
        if !bearer.is_empty() {
            return Credential::Bearer(bearer);
        }
        let text =
            |name: &str| entry.first(name).unwrap_or("").trim().to_string();
        let either = |name: &str, other: &str| match text(name) {
            own if own.is_empty() => text(other),
            own => own,
        };
        // The secret goes with the client it belongs to.
        let mut secret =
            self.unsealed(entry, "fedsignalsclientsecret", SIGNALS_LABEL);
        if secret.is_empty() && text("fedsignalsclientid").is_empty() {
            secret = self.unsealed(entry, "fedclientsecret", CLIENT_LABEL);
        }
        let scope = text("fedsignalsscope");
        Credential::Client {
            endpoint: either("fedsignalstokenurl", "fedtokenurl"),
            id: either("fedsignalsclientid", "fedclientid"),
            secret,
            scope: if scope.is_empty() {
                "ssf.read ssf.manage".to_string()
            } else {
                scope
            },
        }
    }

    // `fetchPublished()`: one request of the federation family's.
    async fn ask(
        &self,
        effect: Effect,
        method: Method,
        url: &str,
        headers: Vec<(&str, String)>,
        body: Vec<u8>,
        timeout: &str,
    ) -> Result<Answer, Unanswered> {
        let millis = u64::try_from(self.number(timeout)).unwrap_or(0).max(1);
        let cap = self.number("federation.maxResponseBytes");
        let asked = Ask {
            family: &FEDERATION,
            effect,
            url,
            method,
            headers,
            body,
            agent: "federation",
            timeout: Duration::from_millis(millis),
            cap: usize::try_from(cap).unwrap_or(0),
            ca: Vec::new(),
            identity: None,
            exemption: Exemption::default(),
            signed_artifact: false,
        };
        let door = &self.shared.deps.trust.outbound;
        let sent: BoxFuture<'_, _> = Box::pin(door.send(asked));
        sent.await
    }

    // The key a token is kept under: the realm's, and gone from where the
    // endpoint or the client is another.
    fn token_key(fed_id: &str, endpoint: &str, client: &str) -> String {
        format!("{}|{fed_id}|{endpoint}|{client}", realm::current_id())
    }

    // `accessToken(record)`.
    async fn partner_token(
        &self,
        fed_id: &str,
        by: &Credential,
    ) -> Result<String, String> {
        let (endpoint, id, secret, scope) = match by {
            Credential::Bearer(token) => return Ok(token.clone()),
            Credential::Client {
                endpoint,
                id,
                secret,
                scope,
            } => (endpoint, id, secret, scope),
        };
        if endpoint.is_empty() || id.is_empty() {
            return Err("the relationship names no bearer token and no token \
                        endpoint and client for its signals"
                .to_string());
        }
        let key = Self::token_key(fed_id, endpoint, id);
        let tokens = &self.partners.tokens;
        if let Some((token, until)) = tokens.get(&key) {
            if until > now_ms() {
                return Ok(token);
            }
        }
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "client_credentials")
            .append_pair("client_id", id)
            .append_pair("client_secret", secret)
            .append_pair("scope", scope)
            .finish();
        let headers = vec![
            ("accept", "application/json".to_string()),
            (
                "content-type",
                "application/x-www-form-urlencoded".to_string(),
            ),
        ];
        let none = |why: String| {
            format!("the token endpoint gave no access token: {why}")
        };
        let answer = self
            .ask(
                Effect::Asks,
                Method::POST,
                endpoint,
                headers,
                form.into_bytes(),
                "ssf.foreignTimeoutMs",
            )
            .await
            .map_err(|no| none(no.why))?;
        let body = read(&answer.body);
        let token = body["access_token"].as_str().unwrap_or("");
        if !(200..300).contains(&answer.status) || token.is_empty() {
            return Err(none(match body["error"].as_str() {
                Some(error) if !error.is_empty() => error.to_string(),
                _ => answer.status.to_string(),
            }));
        }
        let lives = match sts_credentials::js::number_or_fallback(
            body.get("expires_in"),
            60.0,
        ) {
            n if n.is_nan() || n == 0.0 => 60.0,
            n => n.max(10.0),
        };
        let until = now_ms().saturating_add((lives * 1000.0) as i64 - 5000);
        tokens.insert(key, (token.to_string(), until));
        Ok(token.to_string())
    }

    /// `call()`: one request to an endpoint of the partner's, with this
    /// realm's token there. A token the partner no longer knows is asked for
    /// again, once.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn ask_partner(
        &self,
        fed_id: &str,
        by: &Credential,
        method: Method,
        url: &str,
        body: Option<&Json>,
    ) -> Heard {
        if url.is_empty() {
            return Heard::unsent(
                "the partner's configuration names no such endpoint",
            );
        }
        let effect = match method {
            Method::GET => Effect::Asks,
            _ => Effect::Changes,
        };
        let mut again = matches!(by, Credential::Client { .. });
        loop {
            let token = match self.partner_token(fed_id, by).await {
                Ok(token) => token,
                Err(why) => return Heard::unsent(why),
            };
            let mut headers = vec![
                ("accept", "application/json".to_string()),
                ("authorization", format!("Bearer {token}")),
            ];
            if body.is_some() {
                headers.push(("content-type", "application/json".into()));
            }
            let sent = body.map(|body| body.to_string().into_bytes());
            let answer = self
                .ask(
                    effect,
                    method.clone(),
                    url,
                    headers,
                    sent.unwrap_or_default(),
                    "ssf.foreignTimeoutMs",
                )
                .await;
            match answer {
                Ok(answer) if answer.status == 401 && again => {
                    again = false;
                    self.drop_token(fed_id, by);
                }
                other => return Heard::of(other),
            }
        }
    }

    /// Lets go of the token held for a partner's stream.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub fn drop_token(&self, fed_id: &str, by: &Credential) {
        if let Credential::Client { endpoint, id, .. } = by {
            let key = Self::token_key(fed_id, endpoint, id);
            let dropped = self.partners.tokens.remove(&key);
            tracing::debug!(dropped, "ssf: a partner's token let go of");
        }
    }

    /// The document at a partner's discovery URL.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn partner_document(&self, url: &str) -> Heard {
        let accept = vec![("accept", "application/json".to_string())];
        let timeout = "ssf.foreignTimeoutMs";
        Heard::of(
            self.ask(
                Effect::Asks,
                Method::GET,
                url,
                accept,
                Vec::new(),
                timeout,
            )
            .await,
        )
    }

    /// `ensure(uri, kid)`: the keys at a `jwks_uri`, fetched again where the
    /// copy held is old, or has no such key and was not just fetched.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn keys_at(&self, uri: &str, kid: &str) -> Arc<Vec<Json>> {
        let key = format!("{}|{uri}", realm::current_id());
        let now = now_ms();
        let held = self.partners.keys.get(&key).filter(|one| one.until > now);
        if let Some(held) = &held {
            let has = kid.is_empty()
                || held.keys.iter().any(|one| one["kid"].as_str() == Some(kid));
            let wait = self.number("oauth2.clientJwksRefetchS") * 1000;
            if has || now - held.fetched_at < wait {
                return held.keys.clone();
            }
        }
        match self.keys_afresh(uri).await {
            Ok(keys) => keys,
            Err(why) => {
                tracing::warn!(
                    "{}ssf: a partner's jwks_uri {uri} could not be read: \
                     {why}",
                    tag(codes::STS_OAUTH_0599)
                );
                held.map(|one| one.keys).unwrap_or_default()
            }
        }
    }

    /// The keys at a `jwks_uri` as they are now, whatever was held of them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn keys_afresh(
        &self,
        uri: &str,
    ) -> Result<Arc<Vec<Json>>, String> {
        let keys = Arc::new(self.fetch_keys(uri).await?);
        let now = now_ms();
        let lives = self.number("oauth2.clientJwksCacheS") * 1000;
        self.partners.keys.insert(
            format!("{}|{uri}", realm::current_id()),
            KeysHeld {
                keys: keys.clone(),
                fetched_at: now,
                until: now + lives.max(1000),
            },
        );
        Ok(keys)
    }

    async fn fetch_keys(&self, uri: &str) -> Result<Vec<Json>, String> {
        let accept = "application/jwk-set+json, application/json".to_string();
        let answer = self
            .ask(
                Effect::Asks,
                Method::GET,
                uri,
                vec![("accept", accept)],
                Vec::new(),
                "federation.outboundTimeoutMs",
            )
            .await
            .map_err(|no| no.why)?;
        if answer.status != 200 {
            return Err(format!("the jwks_uri answered {}", answer.status));
        }
        match read(&answer.body).get_mut("keys").map(Json::take) {
            Some(Json::Array(keys)) => Ok(keys),
            _ => Err("the jwks_uri did not answer a JSON Web Key Set".into()),
        }
    }
}
