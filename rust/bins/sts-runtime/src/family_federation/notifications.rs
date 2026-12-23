// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PROVIDER TELLS THIS SERVICE OF AN ACCOUNT
//! (`notificationsEndpoint()`, Apple's server-to-server notification), and
//! what a link that goes takes with it (`endPartnerSessions()`).
//!
//! **THE NOTIFICATION IS ONE USE OF ONE TOKEN.** It carries no credential of
//! a caller's: what is believed is the provider's signature, for this
//! relationship's own client, once.

use std::sync::PoisonError;

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::time::now_ms_f64;
use sts_federation::links::{self, Link};
use sts_federation::record::Record;
use sts_federation::relying::jwt::{Expected, Verified};
use sts_federation::subject::People as _;
use sts_federation::{person, providers, rules, surface};
use sts_oauth::consent::ConsentRegister;
use sts_oauth::used_assertions::{ClaimAsk, NotClaimed};
use sts_registers::js;

use super::ports::{relationship, Persons, Rules};
use super::{Federation, Step, Turn};
use crate::admin_api::LiveDir;

/// What takes a person's link with it.
const UNLINKING: [&str; 2] = ["consent-revoked", "account-delete"];

/// A notification that verified: what it is of, and until when it is one.
struct Told {
    kind: String,
    sub: String,
    jti: String,
    expires_at: i64,
}

fn answer(status: StatusCode, body: &Json) -> Response {
    let kind = "application/json; charset=utf-8";
    let mut out = sts_http::typed_text(kind, body.to_string());
    *out.status_mut() = status;
    out
}

// What a verified token says, or why it is no notification.
fn told(claims: &Json, now: i64, skew: i64) -> Result<Told, String> {
    let of = |name: &str| js::or_empty(claims.get(name));
    let event: Option<Json> = serde_json::from_str(&of("events"))
        .inspect_err(|e| tracing::debug!("a notification's events: {e}"))
        .ok();
    let event = event.unwrap_or(Json::Null);
    let (kind, sub) = (
        js::or_empty(event.get("type")),
        js::or_empty(event.get("sub")),
    );
    let jti = of("jti");
    if kind.is_empty() || sub.is_empty() || jti.is_empty() {
        return Err("it carries no event or no jti".to_string());
    }
    let most = surface::number("NOTIFICATION_MAX_AGE_S") as i64;
    let time = |name: &str| claims[name].as_f64().unwrap_or(0.0) as i64;
    let (exp, iat) = (time("exp"), time("iat"));
    if exp == 0 {
        if iat == 0 {
            return Err("it carries neither exp nor iat".to_string());
        }
        if iat > now + skew || now - iat > most + skew {
            return Err(format!(
                "it was issued at {iat}, outside the {most} seconds a \
                 notification with no exp is accepted for"
            ));
        }
    }
    // A token is taken for the skew after its end, and is remembered then.
    let last = if exp == 0 { iat + most } else { exp };
    Ok(Told {
        kind,
        sub,
        jti,
        expires_at: (last + skew) * 1000,
    })
}

impl Turn<'_> {
    /// `notificationsEndpoint()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn notified(&mut self) -> Step<Response> {
        let id = self.arrived.last_segment();
        let facts = Rules(self.deps());
        let found = relationship(&self.fed.shared, &id)
            .filter(|one| self.fed.enabled() && one.is_relying())
            .filter(|one| providers::adapts(one, "apple-notifications"))
            .filter(|one| rules::usable(&facts, one));
        let Some(record) = found else {
            let no =
                answer(StatusCode::NOT_FOUND, &json!({ "error": "not_found" }));
            return Ok(sts_http::mark(no, codes::STS_FED_0187));
        };
        Ok(match self.notification(&record) {
            Ok(told) => self.applied(&record, &told),
            Err(why) => {
                let id = record.id();
                self.deps().audit.failure(
                    codes::STS_FED_0186.as_str(),
                    &json!({
                        "protocol": "Federation", "channel": "http",
                        "target": id, "outcome": "refused",
                        "summary": format!(
                            "a notification for {id} was refused: {why}"
                        ),
                    }),
                );
                let no = answer(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "invalid_request" }),
                );
                sts_http::mark(no, codes::STS_FED_0186)
            }
        })
    }

    // The one notification a request brings, verified and spent.
    fn notification(&self, record: &Record) -> Result<Told, String> {
        let mut sent = self.arrived.form.iter();
        let payload = sent.find(|(name, _)| name == "payload");
        let token = payload.map_or_else(String::new, |(_, t)| t.clone());
        if token.is_empty() {
            return Err("no payload".to_string());
        }
        let audience = record.text("fedClientId").to_string();
        if audience.is_empty() {
            return Err("the relationship names no client".to_string());
        }
        let keys = self.dial().keys(record).map_err(|(_, why)| why)?;
        let expected = Expected {
            issuers: providers::issuers_for(record, &token),
            audience,
            algorithm: String::new(),
        };
        let (rules, ours) = (self.jwt_rules(), self.own_key());
        let (now, skew) = (rules.now, rules.skew);
        let checked = self
            .computed(move || {
                rules.verify(&token, &keys.keys, &expected, &ours)
            })
            .map_err(|no| self.pages().english(&no.why))?;
        let Verified { claims, .. } = checked.map_err(|(_, why)| why)?;
        let told = told(&claims, now, skew)?;
        let claim = ClaimAsk {
            format: "jwt".to_string(),
            use_: "provider-notification".to_string(),
            issuer: record.text("fedPeer").to_string(),
            identifier: told.jti.clone(),
            expires_at: told.expires_at,
            ..ClaimAsk::default()
        };
        let used = &self.deps().oauth.used;
        let claimed = self.rt.block_on(used.claim(&claim));
        claimed.map(|_| told).map_err(|no| match no {
            NotClaimed::Replay(_) => "it was already accepted once".into(),
            other => format!(
                "the replay history could not prove it unused ({other:?})"
            ),
        })
    }

    // `applyNotification()`, of this cell's people.
    fn applied(&self, record: &Record, told: &Told) -> Response {
        let id = record.id();
        let link = links::value(id, record.text("fedPeer"), &told.sub);
        let holders = Persons(&self.fed.shared).linked_by(&link);
        let mut unlinked = 0;
        if UNLINKING.contains(&told.kind.as_str()) {
            for username in &holders {
                match self.fed.unlink(username, &link) {
                    Ok(()) => unlinked += 1,
                    Err(why) => tracing::warn!(
                        "federation: {id}: a link was not removed: {why}"
                    ),
                }
            }
        }
        let people = holders.len();
        let kind = &told.kind;
        self.deps().audit.audit(&json!({
            "category": "federation",
            "action": "federation.provider-notification",
            "target": id,
            "outcome": "success",
            "summary": format!(
                "{id} notified {kind} for a subject held by {people} \
                 person(s); {unlinked} link(s) removed (#565, #727)"
            ),
            "detail": { "relationship": id, "type": kind, "people": people,
                        "unlinked": unlinked, "cellsUnreached": 0 },
        }));
        answer(StatusCode::OK, &json!({ "ok": true }))
    }
}

impl Federation {
    /// `writeFederationLink(name, value, false)`, and what follows a link
    /// that went: the sessions its partner signed the person in to.
    #[tracing::instrument(level = "debug", skip(self, link))]
    pub(super) fn unlink(
        &self,
        username: &str,
        link: &str,
    ) -> Result<(), String> {
        let now = ConsentRegister::generalized_time(now_ms_f64());
        self.shared.door.act(
            |dir| {
                let mut tree =
                    dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
                let r = LiveDir::realm_index(&tree, &realm::current_id())
                    .ok_or("the realm has no directory")?;
                let found = tree
                    .locate(r, username)
                    .filter(|one| tree.is_person_dn(r, &one.dn));
                let Some(mut entry) = found.cloned() else {
                    return Err(format!(
                        "There is no person called \"{username}\" in this \
                         realm's directory."
                    ));
                };
                person::relink(&mut entry, link, false, &now)
                    .map_err(|(_, why)| why)?;
                let all: Vec<_> =
                    entry.attributes.clone().into_iter().collect();
                tree.put_entry(
                    r,
                    &entry.dn,
                    &all,
                    entry.origin.as_deref(),
                    None,
                )
                .map_err(|e| e.message)?;
                if let Some(at) = entry.created_at.as_deref() {
                    tree.restamp_created(r, &entry.dn, at);
                }
                Ok(())
            },
            || "the directory never held still".to_string(),
        )?;
        if let Some(gone) = links::parse(link) {
            self.end_partner_sessions(username, &gone, "a directory write");
        }
        Ok(())
    }

    /// `endPartnerSessions()`: those one partner signed a person in to. The
    /// link is gone whatever becomes of them.
    #[tracing::instrument(level = "debug", skip(self, gone))]
    pub(super) fn end_partner_sessions(
        &self,
        username: &str,
        gone: &Link,
        by: &str,
    ) {
        let deps = &self.shared.deps;
        let sessions = &deps.sessions;
        // The link's own subject says whose a sign-in was, whatever the
        // person is called now; one that names none goes by the name.
        let named = username.to_lowercase();
        let through = |row: &Json| {
            let name = js::or_empty(row["user"].get("username"));
            let same = name.to_lowercase() == named;
            let events = row["events"].as_array().into_iter().flatten();
            events.into_iter().any(|event| {
                let from = &event["authority"];
                let subject = js::or_empty(from.get("subject"));
                from["kind"] == "federation"
                    && from["id"] == gone.relationship.as_str()
                    && match subject.as_str() {
                        "" => same,
                        subject => subject == gone.subject,
                    }
            })
        };
        let view = sessions.store().in_realm(&realm::current_id());
        let mine = view.pick(|_, row| through(row));
        let mut ended = 0;
        for (id, _) in &mine {
            let via = "an administrator removing the federation link it \
                       came through";
            match sessions.end_session_by_id(id, via, "admin") {
                Some(_) => ended += 1,
                None => tracing::warn!(
                    "{}federation: a session of {username} was gone before \
                     it was ended.",
                    tag(codes::STS_FED_0110)
                ),
            }
        }
        let id = &gone.relationship;
        deps.audit.audit(&json!({
            "action": "federation.unlink", "actor": "",
            "channel": "internal", "protocol": "Federation",
            "target": username,
            "summary": format!(
                "{username}'s federation link through {id} was removed \
                 ({by}); {ended} session(s) that partner signed them in to \
                 were ended"
            ),
            "detail": { "username": username, "ended": ended.to_string(),
                        "relationships": id },
        }));
        tracing::info!(
            "federation: {username} was unlinked from {id}; {ended} \
             session(s) ended."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_notification_is_recent_and_says_what_it_is_of() {
        let events = r#"{"type":"consent-revoked","sub":"s"}"#;
        let of = |more: Json| {
            let mut all = json!({ "jti": "j", "events": events, "iat": 1000 });
            for (name, value) in more.as_object().unwrap() {
                all[name] = value.clone();
            }
            told(&all, 1000, 60).map(|told| told.expires_at)
        };
        assert_eq!(of(json!({})), Ok((1000 + 86400 + 60) * 1000));
        assert_eq!(of(json!({ "exp": 2000 })), Ok(2060 * 1000));
        for bad in [
            json!({ "jti": "" }),
            json!({ "events": "" }),
            json!({ "events": "{\"type\":\"x\"}" }),
            json!({ "iat": null }),
            json!({ "iat": 1061 }),
            json!({ "iat": 1000 - 86461 }),
        ] {
            assert!(of(bad.clone()).is_err(), "{bad}");
        }
    }
}
