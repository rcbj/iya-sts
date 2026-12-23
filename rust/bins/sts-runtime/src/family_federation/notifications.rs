// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PROVIDER TELLS THIS SERVICE OF AN ACCOUNT
//! (`notificationsEndpoint()`, Apple's server-to-server notification), and
//! what a link that goes takes with it (`endPartnerSessions()`).
//!
//! **THE NOTIFICATION IS ONE USE OF ONE TOKEN.** It carries no credential of
//! a caller's: what is believed is the provider's signature, for this
//! relationship's own client, once.

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_federation::links;
use sts_federation::record::Record;
use sts_federation::relying::jwt::{Expected, Verified};
use sts_federation::subject::People as _;
use sts_federation::{providers, rules, surface};
use sts_oauth::used_assertions::{ClaimAsk, NotClaimed};
use sts_registers::js;

use super::ports::{relationship, Persons, Rules};
use super::{Step, Turn, Turns};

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
                match self.fed.relink(Turns::Taken, username, &link, false) {
                    Ok(_) => unlinked += 1,
                    Err((_, why)) => tracing::warn!(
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
