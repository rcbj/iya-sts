// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID Connect CIBA Core 1.0's token half (`oauth-oidc/ciba.ts`'s
//! `poll()` and `redeem()`, #131, rule 3bc): the backchannel requests in
//! Node's store, `oauth2.cibaRequests` — keyed by `credentialDigest(
//! auth_req_id)` (#614), `{ key, authReqId, clientId, username, scope,
//! mode, state, expiresAt, interval, lastPolledAt, approval,
//! grantManagement, … }` — polled by a poll or ping client at the token
//! endpoint (section 10.1), the one token response of an approval claimed
//! across the cluster (`oauth.ciba`).
//!
//! What an answered request sends its client is [`CibaNotices`]'
//! (`ciba_notices.rs`, on the shared outbound queue). Where nothing delivers
//! it, an answer to a ping or push request is refused before it is claimed.
//!
//! NOT HERE, each Node's still: signed requests and FAPI-CIBA. The rows are
//! Node's shape both ways. Grant Management (#142)
//! is not ported: a request carrying a grant plan is issued with the plan's
//! scope, and the plan is not checked against, nor applied to, the grant
//! register.

use std::sync::{Arc, OnceLock};

use serde_json::{json, Value as Json};
use sts_cluster::scheduler::release_unless_committed;
use sts_core::errors::codes;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, Retain, StoreHandles, StoreSpec};
use sts_core::settings::Settings;
use sts_registers::applications::AppEffects;
use sts_threads::crypto::CryptoPool;

use crate::answered::{Answering, Unanswered};
use crate::token_endpoint::Awaited;

/// The CIBA grant type (section 10).
pub const GRANT_TYPE: &str = "urn:openid:params:grant-type:ciba";
const REDEEM_SCOPE: &str = "oauth.ciba";
const ANSWER_SCOPE: &str = "oauth.ciba-answer";
const RETENTION_MS: f64 = 60.0 * 60.0 * 1000.0;

fn num(v: Option<&Json>) -> f64 {
    v.map_or(0.0, crate::js::to_number)
}

/// `credentials.readCibaUserCode()` and `writeCibaUserCode()`: the hashed
/// user code on a person's entry.
pub trait UserCodes: Send + Sync {
    /// '' for none.
    fn read(&self, username: &str) -> String;
    /// '' clears it. False where the directory did not store it.
    fn write(&self, username: &str, hashed: &str) -> bool;
}

/// What an answered request sends (sections 10.2 and 10.3).
pub trait CibaNotices: Send + Sync {
    /// `notifyAnswered(record)`: queued for delivery, and never an error to
    /// the person who answered.
    fn answered<'a>(
        &'a self,
        requests: &'a CibaRequests,
        record: &'a Json,
    ) -> Awaited<'a, ()>;
    /// A push request nobody answered in time.
    fn expired(&self, record: &Json);
}

/// The requests, and the claims.
pub struct CibaRequests {
    pub settings: Arc<Settings>,
    pub requests: RealmMap<Json>,
    pub claims: Arc<dyn sts_cluster::scheduler::Claims>,
    pub now_ms: Arc<dyn Fn() -> f64 + Send + Sync>,
    pub user_codes: Arc<dyn UserCodes>,
    /// The audit log and the account signals.
    pub effects: Arc<dyn AppEffects>,
    /// What delivers a ping or a push. Set once, after the token endpoint
    /// that mints what a push carries.
    pub notices: OnceLock<Arc<dyn CibaNotices>>,
}

impl CibaRequests {
    /// Declares the store as Node declares it, before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        settings: Arc<Settings>,
        claims: Arc<dyn sts_cluster::scheduler::Claims>,
        now_ms: Arc<dyn Fn() -> f64 + Send + Sync>,
        user_codes: Arc<dyn UserCodes>,
        effects: Arc<dyn AppEffects>,
    ) -> Arc<CibaRequests> {
        let spec = StoreSpec {
            retain: Retain::Age,
            expires_at: Some(Arc::new(|row: &Json, _key: &str| {
                let ended = [&row["finishedAt"], &row["redeemedAt"]]
                    .into_iter()
                    .map(crate::js::to_number)
                    .find(|n| *n != 0.0 && !n.is_nan())
                    .unwrap_or_else(|| crate::js::to_number(&row["expiresAt"]));
                (row.is_object() && row["state"] != "pending" && ended > 0.0)
                    .then_some(ended + RETENTION_MS)
            })),
            ..StoreSpec::persisted("oauth2.cibaRequests")
        };
        Arc::new(CibaRequests {
            settings,
            requests: RealmMap::new(lifecycle, handles, spec),
            claims,
            now_ms,
            user_codes,
            effects,
            notices: OnceLock::new(),
        })
    }

    /// `enabled()`: `oauth2.ciba`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn enabled(&self) -> bool {
        self.settings.value_of("oauth2.ciba").as_bool()
    }

    fn setting(&self, key: &str) -> f64 {
        crate::grants::setting_number(&self.settings, key)
    }

    /// `expire(record)`: a push client is told, a poll or ping client finds
    /// out when it asks.
    fn expire(&self, record: &mut Json) {
        record["state"] = json!("expired");
        record["finishedAt"] = crate::js::number((self.now_ms)());
        if record["mode"] == "push" {
            if let Some(notices) = self.notices.get() {
                notices.expired(record);
            }
        }
        if let Some(m) = record.as_object_mut() {
            m.remove("authReqId");
        }
        self.save(record);
    }

    /// The tokens of an approved push were minted, or could not be.
    #[tracing::instrument(level = "debug", skip(self, record))]
    pub fn pushed(&self, record: &Json, minted: bool) {
        let mut record = record.clone();
        record["state"] = json!(if minted { "redeemed" } else { "failed" });
        record["redeemedAt"] = crate::js::number((self.now_ms)());
        self.save(&record);
    }

    /// `forgetId(record)`: the `auth_req_id` leaves the row once nothing
    /// here will send it again (#614).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn forget_id(&self, record: &Json) {
        let key = crate::js::string_of(record.get("key"));
        self.requests.update(&key, |row| {
            if let Some(m) = row.as_object_mut() {
                m.remove("authReqId");
            }
        });
    }

    /// `sweepRequests()`: in the ambient realm, requests nobody answered
    /// expired, and what finished longer ago than an hour dropped.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sweep(&self) -> Json {
        let now = (self.now_ms)();
        let (mut expired, mut dropped) = (0, 0);
        for (key, mut record) in self.requests.entries() {
            if record["state"] == "pending" {
                if num(record.get("expiresAt")) <= now {
                    self.expire(&mut record);
                    expired += 1;
                }
                continue;
            }
            let ended = ["finishedAt", "redeemedAt", "expiresAt"]
                .into_iter()
                .map(|member| num(record.get(member)))
                .find(|at| *at > 0.0)
                .unwrap_or(0.0);
            if ended < now - RETENTION_MS && self.requests.delete(&key) {
                dropped += 1;
            }
        }
        json!({ "expired": expired, "dropped": dropped })
    }

    /// `pendingFor(username)`: every request still waiting for a person,
    /// oldest first; an expired one is marked so on the way past.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pending_for(&self, username: &str) -> Vec<Json> {
        let who = username.to_lowercase();
        let now = (self.now_ms)();
        let mut out = Vec::new();
        for (_, mut record) in self.requests.entries() {
            if record["state"] == "pending"
                && num(record.get("expiresAt")) <= now
            {
                self.expire(&mut record);
                continue;
            }
            if record["state"] == "pending"
                && crate::js::string_of(record.get("username")).to_lowercase()
                    == who
            {
                out.push(record);
            }
        }
        out.sort_by(|a, b| {
            num(a.get("createdAt"))
                .partial_cmp(&num(b.get("createdAt")))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        out
    }

    /// `userCodeMatches(username, code)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn user_code_matches(&self, username: &str, code: &str) -> bool {
        let stored = self.user_codes.read(username);
        !stored.is_empty()
            && !code.is_empty()
            && sts_crypto::secrets::verify_secret(code, &stored)
    }

    /// `create(spec)`: `(record, auth_req_id, expires_in)`, or Node's
    /// `(code, error, description)` refusal.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn create(
        &self,
        spec: &Json,
    ) -> Result<
        (Json, String, i64),
        (sts_core::errors::ErrorCode, String, String),
    > {
        let text = |k: &str| crate::js::string_of(spec.get(k));
        let waiting = self.pending_for(&text("username")).len();
        if waiting as f64 >= self.setting("oauth2.cibaMaxPendingPerPerson") {
            return Err((
                sts_core::errors::codes::STS_OAUTH_0635,
                "access_denied".into(),
                format!(
                    "this person already has {} sign-in requests waiting, \
                     the most oauth2.cibaMaxPendingPerPerson allows; ask \
                     again once they have answered or those have expired.",
                    waiting
                ),
            ));
        }
        let max_expiry = self.setting("oauth2.cibaMaxExpiryS");
        let asked = crate::js::to_number(&spec["requestedExpiry"]);
        let expires_in = if asked > 0.0 {
            asked.floor().min(max_expiry)
        } else {
            self.setting("oauth2.cibaDefaultExpiryS").min(max_expiry)
        } as i64;
        // An id that could not be made at random is not made at all.
        let made = sts_crypto::random::random_bytes(32).and_then(|bytes| {
            let id = sts_crypto::b64::encode(&bytes);
            Ok((sts_crypto::secrets::credential_digest(&id)?, id))
        });
        let (key, id) = made.map_err(|why| {
            tracing::error!(
                "{}ciba: an auth_req_id could not be made ({why}). Refused.",
                sts_core::log::tag(codes::STS_HTTP_0001)
            );
            (
                codes::STS_HTTP_0001,
                "server_error".to_string(),
                "The authorization server could not answer this request."
                    .to_string(),
            )
        })?;
        let mode = text("mode");
        let now = (self.now_ms)();
        let mut record = serde_json::Map::new();
        record.insert("key".into(), json!(key));
        if mode != "poll" {
            record.insert("authReqId".into(), json!(id));
        }
        let client_id = text("clientId");
        let client_name = text("clientName");
        let scope = text("scope");
        for (k, v) in [
            ("state", json!("pending")),
            ("clientId", json!(client_id)),
            (
                "clientName",
                json!(if client_name.is_empty() {
                    client_id.clone()
                } else {
                    client_name
                }),
            ),
            ("username", json!(text("username"))),
            (
                "scope",
                json!(if scope.is_empty() {
                    "openid".into()
                } else {
                    scope
                }),
            ),
            (
                "acrValues",
                spec.get("acrValues").cloned().unwrap_or(json!([])),
            ),
            ("bindingMessage", json!(text("bindingMessage"))),
            (
                "requestContext",
                if spec["requestContext"].is_object() {
                    spec["requestContext"].clone()
                } else {
                    Json::Null
                },
            ),
            ("grantManagement", Json::Null),
            ("mode", json!(mode)),
            ("notificationToken", json!(text("notificationToken"))),
            ("notificationEndpoint", json!(text("notificationEndpoint"))),
            ("base", json!(text("base"))),
            ("createdAt", crate::js::number(now)),
            (
                "expiresAt",
                crate::js::number(now + expires_in as f64 * 1000.0),
            ),
            (
                "interval",
                crate::js::number(self.setting("oauth2.cibaIntervalS")),
            ),
            ("lastPolledAt", json!(0)),
            ("approval", Json::Null),
        ] {
            record.insert(k.into(), v);
        }
        let record = Json::Object(record);
        self.save(&record);
        tracing::info!(
            "ciba: \"{}\" asked to authenticate {} ({}, expires in {} s).",
            client_id,
            text("username"),
            mode,
            expires_in
        );
        Ok((record, id, expires_in))
    }

    fn save(&self, record: &Json) {
        self.requests
            .set(&crate::js::string_of(record.get("key")), record.clone());
    }

    /// What tells the client of an answer; nothing does for a poll client,
    /// which asks. Without it a ping or push client's request is not
    /// answered.
    fn notices_for(
        &self,
        record: &Json,
    ) -> Result<Option<&Arc<dyn CibaNotices>>, Unanswered> {
        if record["mode"] == "poll" {
            return Ok(None);
        }
        let Some(notices) = self.notices.get() else {
            tracing::error!(
                "{}ciba: an answer to a {} request from \"{}\" was refused: \
                 nothing here delivers its notification.",
                sts_core::log::tag(codes::STS_OAUTH_1033),
                crate::js::string_of(record.get("mode")),
                crate::js::string_of(record.get("clientId")),
            );
            return Err(Unanswered {
                code: Some(codes::STS_OAUTH_1033),
                answered: false,
                why: "the answer could not be recorded; try again.".into(),
            });
        };
        Ok(Some(notices))
    }

    /// `answerable(id, username)`: theirs, and pending; an expired one is
    /// marked so on the way.
    fn answerable(&self, id: &str, who: &str) -> Result<Json, Unanswered> {
        let key = sts_crypto::secrets::credential_digest(id).ok();
        let held = key.and_then(|key| self.requests.get(&key));
        let theirs = held.filter(|r| {
            crate::js::string_of(r.get("username")).to_lowercase()
                == who.to_lowercase()
        });
        let Some(mut record) = theirs else {
            return Err(Unanswered::nothing(
                false,
                "no such sign-in request is waiting for you.",
            ));
        };
        if record["state"] == "pending"
            && num(record.get("expiresAt")) <= (self.now_ms)()
        {
            self.expire(&mut record);
        }
        if record["state"] == "pending" {
            return Ok(record);
        }
        let expired = record["state"] == "expired";
        Err(Unanswered::nothing(
            !expired,
            if expired {
                "this request has already been left to expire."
            } else {
                "this request has already been answered."
            },
        ))
    }

    /// `answerAndNotify(id, username, approve, facts)`: the person's answer
    /// (section 8), by the hinted person and once across the cluster, and
    /// what it sends. `facts` is what the approving session proved: `acr`,
    /// `amr`, `authTime`, `sessionId`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn answer(
        &self,
        id: &str,
        username: &str,
        approve: bool,
        facts: &Json,
    ) -> Result<Json, Unanswered> {
        let found = self.answerable(id, username)?;
        let client = crate::js::string_of(found.get("clientId"));
        // Before the claim: the client would wait for a notification that is
        // never sent.
        let notices = self.notices_for(&found)?;
        Answering {
            scope: ANSWER_SCOPE,
            key: &crate::js::string_of(found.get("key")),
            ttl_ms: (num(found.get("expiresAt")) - (self.now_ms)()).max(0.0)
                + RETENTION_MS,
            client: &client,
            what: "ciba",
            used: "this request has already been answered.",
        }
        .claim(&self.claims)
        .await?;
        // Read again after the wait: what is held now is what is saved.
        let mut record = self.answerable(id, username)?;
        let now = (self.now_ms)();
        record["state"] = json!(if approve { "approved" } else { "denied" });
        record["finishedAt"] = crate::js::number(now);
        record["approval"] = if approve {
            let at = num(facts.get("authTime"));
            json!({
                "acr": crate::js::string_of(facts.get("acr")),
                "amr": facts.get("amr").filter(|a| a.is_array())
                    .cloned().unwrap_or_else(|| json!([])),
                "authTime": crate::js::number(if at > 0.0 { at }
                    else { (now / 1000.0).floor() }),
                "sessionId": crate::js::string_of(facts.get("sessionId")),
            })
        } else {
            Json::Null
        };
        self.save(&record);
        let who = crate::js::string_of(record.get("username"));
        self.effects.audit(&json!({
            "category": "authentication",
            "action": if approve { "ciba.approved" } else { "ciba.denied" },
            "actor": who, "target": client,
            "outcome": if approve { "success" } else { "refused" },
            "summary": format!(
                "{who} {} a backchannel sign-in request from \"{client}\"",
                if approve { "approved" } else { "denied" }),
            "detail": { "mode": record["mode"], "scope": record["scope"],
                        "bindingMessage": record["bindingMessage"] },
        }));
        if let Some(notices) = notices {
            notices.answered(self, &record).await;
        }
        Ok(record)
    }

    /// `setUserCode(username, code)` (section 7.1): 4 to 64 characters,
    /// stored hashed, '' to clear it. `Ok(set)`, or the sentence. The hash
    /// is made on a thread of `crypto`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn set_user_code(
        &self,
        crypto: &CryptoPool,
        username: &str,
        code: &str,
    ) -> Result<bool, Unanswered> {
        let not_stored = |code| Unanswered {
            code,
            answered: false,
            why: "the directory did not store it.".into(),
        };
        // JavaScript's length.
        let length = code.encode_utf16().count();
        if length > 0 && !(4..=64).contains(&length) {
            return Err(Unanswered::nothing(
                false,
                "a user code is 4 to 64 characters.",
            ));
        }
        let hashed = if code.is_empty() {
            String::new()
        } else {
            let code = code.to_string();
            let made = crypto.run(move || {
                sts_crypto::secrets::hash_secret(
                    &code,
                    sts_crypto::secrets::ScryptCost::default(),
                )
            });
            // A code that could not be hashed is refused, not stored.
            match made.await {
                Ok(Ok(hashed)) => hashed,
                Ok(Err(why)) => {
                    tracing::error!(
                        "{}ciba: a user code could not be hashed ({why}).",
                        sts_core::log::tag(codes::STS_HTTP_0001)
                    );
                    return Err(not_stored(Some(codes::STS_HTTP_0001)));
                }
                Err(why) => {
                    tracing::error!(
                        "{}ciba: a user code could not be hashed ({why}).",
                        sts_core::log::tag(why.code())
                    );
                    return Err(not_stored(Some(why.code())));
                }
            }
        };
        let had = !self.user_codes.read(username).is_empty();
        if !self.user_codes.write(username, &hashed) {
            return Err(not_stored(None));
        }
        let set = !hashed.is_empty();
        // CAEP `credential-change` (#237): a `pin`. Clearing a code nobody
        // held changes nothing and sends nothing.
        let (change, did) = match (set, had) {
            (true, false) => ("create", "set"),
            (true, true) => ("update", "changed"),
            (false, true) => ("delete", "cleared"),
            (false, false) => return Ok(false),
        };
        self.effects.credential_changed(&json!({
            "username": username, "credentialType": "pin",
            "changeType": change, "initiatingEntity": "user",
            "friendlyName": "CIBA user code", "via": "portal",
            "reasonAdmin": format!("{username} {did} their CIBA user code."),
            "reasonUser": format!("Your CIBA user code was {did}."),
        }));
        Ok(set)
    }

    /// `poll(id, clientId)`: the state — `pending`, `slow_down`,
    /// `approved`, `denied`, `expired`, `redeemed` or `unknown` — and the
    /// request, section 11's interval enforced.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn poll(&self, id: &str, client_id: &str) -> (String, Option<Json>) {
        let key =
            sts_crypto::secrets::credential_digest(id).unwrap_or_default();
        let Some(mut record) = self.requests.get(&key) else {
            return ("unknown".into(), None);
        };
        if crate::js::string_of(record.get("clientId")) != client_id {
            return ("unknown".into(), None);
        }
        let now = (self.now_ms)();
        if record["state"] == "pending" && num(record.get("expiresAt")) <= now {
            self.expire(&mut record);
        }
        if record["state"] != "pending" {
            return (crate::js::string_of(record.get("state")), Some(record));
        }
        let last = num(record.get("lastPolledAt"));
        let interval = num(record.get("interval"));
        let too_soon = last != 0.0 && now - last < interval * 1000.0;
        if too_soon {
            record["interval"] = crate::js::number(interval + 5.0);
        }
        record["lastPolledAt"] = crate::js::number(now);
        self.save(&record);
        (
            if too_soon { "slow_down" } else { "pending" }.into(),
            Some(record),
        )
    }

    /// `redeem(record)`: one token response per approval, cluster-wide.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn redeem(&self, record: &Json) -> bool {
        let ttl = (num(record.get("expiresAt")) - (self.now_ms)()).max(0.0)
            + RETENTION_MS;
        let claimed = self
            .claims
            .claim(
                REDEEM_SCOPE,
                &crate::js::string_of(record.get("key")),
                &sts_core::realm::current_id(),
                ttl,
            )
            .await;
        let Ok(claim) = claimed else {
            return false;
        };
        release_unless_committed(&self.claims, &claim);
        let mut record = record.clone();
        record["state"] = json!("redeemed");
        record["redeemedAt"] = crate::js::number((self.now_ms)());
        self.save(&record);
        true
    }
}
