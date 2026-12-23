// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PARTNER SIGNS SOMEBODY OUT: OpenID Connect Back-Channel Logout
//! (`federation_slo.ts`' `backchannelEndpoint()`). Front-Channel Logout,
//! SAML's and WS-Federation's sign-out and a sign-out sent TO a partner are
//! not here, and nothing this service publishes names an address for them.

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_core::time::now_ms_f64;
use sts_federation::providers::Issuers;
use sts_federation::record::Record;
use sts_federation::relying::jwt::{self, Expected};
use sts_federation::relying::signout::{self, Told};
use sts_federation::relying::Said;
use sts_federation::rules;
use sts_logout::TerminateOptions;
use sts_oauth::used_assertions::{ClaimAsk, NotClaimed};

use super::ports::{relationship, Rules};
use super::{Step, Turn};

const HOW: &str = "Back-Channel Logout";

/// Why a Logout Token was not acted on.
struct No {
    status: StatusCode,
    code: ErrorCode,
    why: String,
}

fn no(code: ErrorCode, why: impl Into<String>) -> No {
    No {
        status: StatusCode::BAD_REQUEST,
        code,
        why: why.into(),
    }
}

impl Turn<'_> {
    /// `backchannelEndpoint()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn back_channel_logout(&mut self) -> Step<Response> {
        Ok(match self.signed_out_by_partner() {
            Ok(code) => {
                let mut out = Response::default();
                *out.status_mut() = StatusCode::OK;
                match code {
                    Some(code) => sts_http::mark(out, code),
                    None => out,
                }
            }
            Err(no) => {
                if let Some(record) = &self.record {
                    let why = format!("back-channel logout: {}", no.why);
                    let status = no.status.as_u16();
                    self.fed.not_used(self.rt, record.id(), why, status);
                }
                let error = if no.status.is_server_error() {
                    "temporarily_unavailable"
                } else {
                    "invalid_request"
                };
                let said =
                    json!({ "error": error, "error_description": no.why });
                let mut out = sts_http::typed_text(
                    "application/json; charset=utf-8",
                    said.to_string(),
                );
                *out.status_mut() = no.status;
                sts_http::mark(out, no.code)
            }
        })
    }

    // `relationshipFor()`.
    fn signs_out_here(&mut self) -> Result<Record, No> {
        if !self.fed.enabled() {
            let why = "federation.enabled is off";
            return Err(no(codes::STS_FED_0001, why));
        }
        let id = self.arrived.last_segment();
        let found = relationship(&self.fed.shared, &id)
            .filter(|one| one.is_relying() && one.signs_in());
        let Some(record) = found else {
            let why = format!(
                "there is no service-provider-side federation relationship \
                 \"{id}\""
            );
            return Err(no(codes::STS_FED_0002, why));
        };
        self.record = Some(record.clone());
        let facts = Rules(self.deps());
        if !record.enabled() {
            return Err(no(
                codes::STS_FED_0005,
                format!(
                    "the relationship \"{id}\" is disabled, and a message \
                     for a disabled relationship is refused without being \
                     looked at"
                ),
            ));
        }
        if !rules::usable(&facts, &record) {
            let missing = rules::missing(&facts, &record).join(", ");
            return Err(no(
                codes::STS_FED_0006,
                format!(
                    "the relationship \"{id}\" is enabled but not fully \
                     configured: {missing}"
                ),
            ));
        }
        Ok(record)
    }

    // What the token says, once it is the partner's.
    fn logout_token(&self, record: &Record) -> Result<Told, No> {
        let words = |said: &Said| self.pages().english(said);
        let mut sent = self.arrived.form.iter();
        let token = sent.find(|(name, _)| name == "logout_token");
        let mut token = token.map_or_else(String::new, |(_, t)| t.clone());
        if token.split('.').count() == 5 {
            token = self.opened(record, &token).map_err(|refused| {
                let why = words(&refused.why);
                let what = "the encrypted logout_token could not be read";
                no(refused.code, format!("{what}: {why}"))
            })?;
        }
        if token.split('.').count() != 3 {
            let why = match token.as_str() {
                "" => "the request carries no logout_token (section 2.5)",
                _ => "the logout_token is not a signed JWT",
            };
            return Err(no(codes::STS_FED_0127, why));
        }
        let typed = Rules(self.deps());
        use sts_federation::rules::Facts as _;
        let typed = typed.mode("requiresTypedLogoutToken");
        let header = jwt::header_of(&token).ok();
        signout::type_problem(header.as_ref(), typed)
            .map_or(Ok(()), |why| Err(no(codes::STS_FED_0129, why)))?;
        let keys = self.dial().keys(record).map_err(|(_, why)| {
            let what = "there is no partner key to verify it with";
            no(codes::STS_FED_0128, format!("{what}: {why}"))
        })?;
        let expected = Expected {
            issuers: Issuers::Of(vec![record.trimmed("fedPeer").to_string()]),
            audience: record.text("fedClientId").to_string(),
            algorithm: record.text("fedIdTokenSignedResponseAlg").into(),
        };
        let (rules, ours) = (self.jwt_rules(), self.own_key());
        let unverified = |why: String| {
            let what = "the Logout Token did not verify";
            no(codes::STS_FED_0128, format!("{what}: {why}"))
        };
        let checked = self
            .computed(move || {
                rules.verify(&token, &keys.keys, &expected, &ours)
            })
            .map_err(|refused| No {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code: codes::STS_FED_0136,
                why: words(&refused.why),
            })?;
        let claims = checked.map_err(|(_, why)| unverified(why))?.claims;
        let settings = &self.deps().settings;
        let number = |key: &str| settings.value_of(key).as_int() as f64;
        let fresh = signout::Fresh {
            now_ms: now_ms_f64(),
            skew_ms: number("oauth2.clockSkewS") * 1000.0,
            lives_ms: number("federation.requestTtlMin") * 60_000.0,
        };
        signout::told(&claims, &fresh).map_err(|(code, why)| no(code, why))
    }

    // Whom it signed out; the code of a sign-out that matched nobody.
    fn signed_out_by_partner(&mut self) -> Result<Option<ErrorCode>, No> {
        let record = self.signs_out_here()?;
        self.once_each().map_err(|refused| {
            no(refused.code, self.pages().english(&refused.why))
        })?;
        if record.protocol() != "oidc" {
            return Err(no(
                codes::STS_FED_0135,
                format!(
                    "the relationship \"{}\" is not OpenID Connect's, and a \
                     Logout Token belongs to one that is",
                    record.id()
                ),
            ));
        }
        let told = self.logout_token(&record)?;
        let id = record.id();
        if !record.on("fedAcceptSignout", true) {
            self.deps().audit.failure(
                codes::STS_FED_0123.as_str(),
                &json!({
                    "protocol": "Federation", "channel": "http",
                    "target": id, "outcome": "refused",
                    "summary": format!(
                        "a sign-out from the partner of {id} ({HOW}) was \
                         refused: fedAcceptSignout is off"
                    ),
                    "detail": { "relationship": id, "how": HOW },
                }),
            );
            return Err(no(
                codes::STS_FED_0123,
                "this relying party does not accept its partner's sign-out \
                 (fedAcceptSignout)",
            ));
        }
        let claim = ClaimAsk {
            format: "jwt".to_string(),
            use_: "federated-logout".to_string(),
            issuer: record.trimmed("fedPeer").to_string(),
            identifier: told.jti.clone(),
            expires_at: told.expires_ms as i64,
            // A sign-out that fails here is one the partner may repeat.
            reserve: true,
            ..ClaimAsk::default()
        };
        let used = self.deps().oauth.used.clone();
        let held = self.rt.block_on(used.claim(&claim)).map_err(|refused| {
            match refused {
                NotClaimed::Replay(_) => no(
                    codes::STS_FED_0120,
                    format!(
                        "this sign-out ({}) has already been accepted once, \
                         and a sign-out is accepted once ever",
                        told.jti
                    ),
                ),
                other => No {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    code: codes::STS_FED_0121,
                    why: format!(
                        "the replay history could not prove this sign-out \
                         unused ({other:?}), so it is refused"
                    ),
                },
            }
        })?;
        let ended = self.ends(&record, &told);
        self.rt.block_on(used.settle(&held, ended.is_ok()));
        if ended? > 0 {
            return Ok(None);
        }
        let named = told.named();
        self.deps().audit.failure(
            codes::STS_FED_0122.as_str(),
            &json!({
                "protocol": "Federation", "channel": "http", "target": id,
                "outcome": "refused",
                "summary": format!(
                    "a verified sign-out from the partner of {id} ({HOW}) \
                     matched no session here"
                ),
                "detail": { "relationship": id, "how": HOW, "named": named },
            }),
        );
        Ok(Some(codes::STS_FED_0122))
    }

    // `endSessions()`: how many there were.
    fn ends(&self, record: &Record, told: &Told) -> Result<usize, No> {
        let deps = self.deps();
        let id = record.id();
        let view = deps.sessions.store().in_realm(&realm::current_id());
        let mine = view.pick(|_, row| {
            told.names(id, &row["fedPartnerSession"])
                && deps.sessions.session_ended(Some(row), 0.0).is_empty()
        });
        if mine.is_empty() {
            return Ok(0);
        }
        let options = TerminateOptions {
            by: format!("the federation partner \"{id}\" ({HOW})"),
            issuer: crate::saml::issuer_of(&deps.settings, &self.arrived.base),
            channel: "back-channel".into(),
            initiating_entity: "user".into(),
            ..TerminateOptions::default()
        };
        for (_, session) in &mine {
            deps.logout.end_partner_session(session, &options).map_err(
                |why| {
                    tracing::error!(
                        "{}federation: {id}: a session its partner signed \
                         out was not ended: {why}",
                        sts_core::log::tag(codes::STS_FED_0136)
                    );
                    No {
                        status: StatusCode::INTERNAL_SERVER_ERROR,
                        code: codes::STS_FED_0136,
                        why: "this relying party failed while ending the \
                              session"
                            .to_string(),
                    }
                },
            )?;
        }
        let of = |read: fn(&Json) -> &str| {
            let all: Vec<&str> = mine.iter().map(|(_, s)| read(s)).collect();
            all.join(", ")
        };
        let n = mine.len();
        let actor = match record.text("fedPeer") {
            "" => id,
            peer => peer,
        };
        deps.audit.audit(&json!({
            "action": "federation.signout", "actor": actor,
            "protocol": "Federation", "channel": "back-channel",
            "target": id,
            "summary": format!(
                "the federation partner of {id} signed {n} session(s) out \
                 ({HOW})"
            ),
            "detail": {
                "relationship": id, "how": HOW,
                "sessions": of(|s| s["id"].as_str().unwrap_or("")),
                "people":
                    of(|s| s["user"]["username"].as_str().unwrap_or("")),
            },
        }));
        tracing::info!(
            "federation: {id}'s partner signed out {n} session(s) ({HOW})."
        );
        Ok(n)
    }
}
