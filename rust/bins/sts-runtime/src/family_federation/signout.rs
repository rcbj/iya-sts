// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PARTNER SIGNS SOMEBODY OUT (`federation_slo.ts`): what every such
//! sign-out goes through, and OpenID Connect Back-Channel Logout, which the
//! partner itself sends. The ones a browser carries are `slo.rs`'s.

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::time::now_ms_f64;
use sts_federation::providers::Issuers;
use sts_federation::record::Record;
use sts_federation::relying::jwt::{self, Expected};
use sts_federation::relying::signout::{self, Told};
use sts_federation::relying::{Refused, Said};
use sts_federation::rules;
use sts_http::i18n::Translator;
use sts_logout::signout::FanOut;
use sts_logout::{Logout, TerminateOptions};
use sts_oauth::used_assertions::{ClaimAsk, NotClaimed};
use sts_registers::js;

use super::ports::{relationship, Rules};
use super::{Step, Turn};

const HOW: &str = "Back-Channel Logout";

/// Why a sign-out was not acted on.
pub(super) struct No {
    pub status: StatusCode,
    pub code: ErrorCode,
    /// A page's heading of it.
    pub what: String,
    pub why: String,
}

// A hot path, a constructor: no span.
pub(super) fn no(code: ErrorCode, why: impl Into<String>) -> No {
    No {
        status: StatusCode::BAD_REQUEST,
        code,
        what: String::new(),
        why: why.into(),
    }
}

impl No {
    // A hot path, a constructor: no span.
    pub fn called(self, what: &str) -> No {
        No {
            what: what.to_string(),
            ..self
        }
    }

    // A hot path, a constructor: no span.
    pub fn with(self, status: StatusCode) -> No {
        No { status, ..self }
    }
}

/// The sessions a sign-out ended, and what became of each.
pub(super) struct Ended {
    sessions: Vec<Json>,
    results: Vec<Json>,
}

impl Ended {
    // A hot path: no span.
    pub fn none(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Whether a service provider is still to be told by the browser.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn partial(&self) -> bool {
        self.results.iter().any(|one| {
            let mut all =
                one["logoutRequests"].as_array().into_iter().flatten();
            all.any(|to| js::truthy(&to["url"]))
        })
    }

    /// What the browser has to do for them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fan(&self, logout: &Logout) -> FanOut {
        logout.fan_out_of(&self.results.iter().collect::<Vec<_>>())
    }

    /// The sessions, as items of a list.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn summary(&self, t: &Translator<'_>) -> String {
        let of = |one: &Json| {
            let who = js::or_empty(one["user"].get("username"));
            let who = if who.is_empty() { "?" } else { &who };
            let id = js::or_empty(one.get("id"));
            let item = super::pages::html(
                t,
                "handoff.federation.slo.sessionItem",
                &[("username", who), ("session", &id)],
            );
            format!("<li>{item}</li>")
        };
        self.sessions.iter().map(of).collect()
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
                // Section 2.8 has one status for a token that is refused.
                let refusal = match no.status.is_server_error() {
                    true => no.status,
                    false => StatusCode::BAD_REQUEST,
                };
                if let Some(record) = &self.record {
                    let why = format!("back-channel logout: {}", no.why);
                    let status = refusal.as_u16();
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
                *out.status_mut() = refusal;
                sts_http::mark(out, no.code)
            }
        })
    }

    // `relationshipFor()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn signs_out_here(&mut self) -> Result<Record, No> {
        if !self.fed.enabled() {
            let why = "federation.enabled is off";
            return Err(no(codes::STS_FED_0001, why)
                .called("Federation is off")
                .with(StatusCode::NOT_FOUND));
        }
        let id = self.arrived.last_segment();
        let found = relationship(&self.fed.shared, &id)
            .filter(|one| one.is_relying() && one.signs_in());
        let Some(record) = found else {
            let why = format!(
                "There is no service-provider-side relationship called \
                 \"{id}\"."
            );
            return Err(no(codes::STS_FED_0002, why)
                .called("No such single logout service")
                .with(StatusCode::NOT_FOUND));
        };
        self.record = Some(record.clone());
        let unusable = |code, why| {
            Err(no(code, why)
                .called("That relationship is not usable")
                .with(StatusCode::FORBIDDEN))
        };
        let facts = Rules(self.deps());
        if !record.enabled() {
            return unusable(
                codes::STS_FED_0005,
                format!(
                    "the relationship \"{id}\" is disabled, and a message \
                     for a disabled relationship is refused without being \
                     looked at"
                ),
            );
        }
        if !rules::usable(&facts, &record) {
            let missing = rules::missing(&facts, &record).join(", ");
            return unusable(
                codes::STS_FED_0006,
                format!(
                    "the relationship \"{id}\" is enabled but not fully \
                     configured: {missing}"
                ),
            );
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
            .map_err(|refused| self.not_done(&refused))?;
        let claims = checked.map_err(|(_, why)| unverified(why))?.claims;
        signout::told(&claims, &self.fresh())
            .map_err(|(code, why)| no(code, why))
    }

    /// The clock a sign-out is read by.
    // A hot path: no span.
    pub fn fresh(&self) -> signout::Fresh {
        let settings = &self.deps().settings;
        let number = |key: &str| settings.value_of(key).as_int() as f64;
        signout::Fresh {
            now_ms: now_ms_f64(),
            skew_ms: number("oauth2.clockSkewS") * 1000.0,
            lives_ms: number("federation.requestTtlMin") * 60_000.0,
        }
    }

    /// Something of this service's own went wrong.
    // A hot path, a constructor: no span.
    pub fn failed(&self, why: impl std::fmt::Display) -> No {
        let id = self.record.as_ref().map_or("", Record::id);
        tracing::error!(
            "{}federation: {id}: a partner's sign-out was not finished: \
             {why}",
            tag(codes::STS_FED_0136)
        );
        let why = "this relying party failed while handling the sign-out";
        no(codes::STS_FED_0136, why)
            .called("This service failed while reading the sign-out")
            .with(StatusCode::INTERNAL_SERVER_ERROR)
    }

    /// Something could not be asked, or worked out, now.
    // A hot path, a constructor: no span.
    pub fn not_done(&self, refused: &Refused) -> No {
        self.failed(self.pages().english(&refused.why))
            .with(StatusCode::SERVICE_UNAVAILABLE)
    }

    /// Whether a partner's sign-out is taken: its relationship may say no.
    #[tracing::instrument(level = "debug", skip(self, record))]
    pub fn accepts(&self, record: &Record, how: &str) -> Result<(), No> {
        if record.on("fedAcceptSignout", true) {
            return Ok(());
        }
        let id = record.id();
        self.deps().audit.failure(
            codes::STS_FED_0123.as_str(),
            &json!({
                "protocol": "Federation", "channel": "http",
                "target": id, "outcome": "refused",
                "summary": format!(
                    "a sign-out from the partner of {id} ({how}) was \
                     refused: fedAcceptSignout is off"
                ),
                "detail": { "relationship": id, "how": how },
            }),
        );
        Err(no(
            codes::STS_FED_0123,
            format!("fedAcceptSignout is off on \"{id}\"."),
        )
        .called("This relationship does not accept a sign-out")
        .with(StatusCode::FORBIDDEN))
    }

    /// `recordNoMatch()`.
    #[tracing::instrument(level = "debug", skip(self, record))]
    pub fn matched_nobody(&self, record: &Record, how: &str, named: &str) {
        let id = record.id();
        self.deps().audit.failure(
            codes::STS_FED_0122.as_str(),
            &json!({
                "protocol": "Federation", "channel": "http", "target": id,
                "outcome": "refused",
                "summary": format!(
                    "a verified sign-out from the partner of {id} ({how}) \
                     matched no session here"
                ),
                "detail": { "relationship": id, "how": how, "named": named },
            }),
        );
    }

    /// `spendOnce()`: a sign-out is accepted once, at every node. One that
    /// `work` fails at is one the partner may repeat.
    #[tracing::instrument(level = "debug", skip(self, record, work))]
    pub fn spent_once<T>(
        &mut self,
        format: &str,
        record: &Record,
        id: &str,
        until: f64,
        what: &str,
        work: impl FnOnce(&mut Self) -> Result<T, No>,
    ) -> Result<T, No> {
        let claim = ClaimAsk {
            format: format.to_string(),
            use_: "federated-logout".to_string(),
            issuer: record.trimmed("fedPeer").to_string(),
            identifier: id.to_string(),
            expires_at: until as i64,
            reserve: true,
            ..ClaimAsk::default()
        };
        let used = self.deps().oauth.used.clone();
        let held = self.rt.block_on(used.claim(&claim)).map_err(|refused| {
            match refused {
                NotClaimed::Replay(_) => no(
                    codes::STS_FED_0120,
                    format!(
                        "this sign-out ({id}) has already been accepted \
                         once, and a sign-out is accepted once ever"
                    ),
                )
                .called(&format!("{what} was replayed"))
                .with(StatusCode::FORBIDDEN),
                other => no(
                    codes::STS_FED_0121,
                    format!(
                        "the replay history could not prove this sign-out \
                         unused ({other:?}), so it is refused"
                    ),
                )
                .called(&format!("{what} could not be checked for a replay"))
                .with(StatusCode::SERVICE_UNAVAILABLE),
            }
        })?;
        let done = work(self);
        self.rt.block_on(used.settle(&held, done.is_ok()));
        done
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
        self.accepts(&record, HOW).map_err(|no| No {
            why: "this relying party does not accept its partner's sign-out \
                  (fedAcceptSignout)"
                .to_string(),
            ..no
        })?;
        let (jti, until) = (told.jti.clone(), told.expires_ms);
        let what = "The Logout Token";
        let ended =
            self.spent_once("jwt", &record, &jti, until, what, |turn| {
                turn.ends(&record, HOW, false, &|held| told.names(id, held))
            })?;
        if !ended.none() {
            return Ok(None);
        }
        self.matched_nobody(&record, HOW, &told.named());
        Ok(Some(codes::STS_FED_0122))
    }

    /// The sessions a sign-out names, ended. `names` is asked of what each
    /// says of its partner.
    #[tracing::instrument(level = "debug", skip(self, record, names))]
    pub fn ends(
        &self,
        record: &Record,
        how: &str,
        browser: bool,
        names: &dyn Fn(&Json) -> bool,
    ) -> Result<Ended, No> {
        let sessions = &self.deps().sessions;
        let view = sessions.store().in_realm(&realm::current_id());
        let mine = view.pick(|_, row| {
            names(&row["fedPartnerSession"])
                && sessions.session_ended(Some(row), 0.0).is_empty()
        });
        let mine = mine.into_iter().map(|(_, row)| row).collect();
        self.ends_these(record, how, browser, mine)
    }

    /// `endSessions()`. `browser` is whether one is here, to tell others.
    #[tracing::instrument(level = "debug", skip(self, record, mine))]
    pub fn ends_these(
        &self,
        record: &Record,
        how: &str,
        browser: bool,
        mine: Vec<Json>,
    ) -> Result<Ended, No> {
        let deps = self.deps();
        let id = record.id();
        let channel = if browser { "http" } else { "back-channel" };
        if mine.is_empty() {
            return Ok(Ended {
                sessions: mine,
                results: Vec::new(),
            });
        }
        let options = TerminateOptions {
            by: format!("the federation partner \"{id}\" ({how})"),
            issuer: crate::saml::issuer_of(&deps.settings, &self.arrived.base),
            channel: channel.into(),
            initiating_entity: "user".into(),
            ..TerminateOptions::default()
        };
        let ends = |one| deps.logout.end_partner_session(one, &options);
        let results: Result<Vec<Json>, _> = mine.iter().map(ends).collect();
        let results = results.map_err(|why| self.failed(why))?;
        let of = |read: fn(&Json) -> &str| {
            let all: Vec<&str> = mine.iter().map(read).collect();
            all.join(", ")
        };
        let n = mine.len();
        let actor = match record.text("fedPeer") {
            "" => id,
            peer => peer,
        };
        deps.audit.audit(&json!({
            "action": "federation.signout", "actor": actor,
            "protocol": "Federation", "channel": channel,
            "target": id,
            "summary": format!(
                "the federation partner of {id} signed {n} session(s) out \
                 ({how})"
            ),
            "detail": {
                "relationship": id, "how": how,
                "sessions": of(|s| s["id"].as_str().unwrap_or("")),
                "people":
                    of(|s| s["user"]["username"].as_str().unwrap_or("")),
            },
        }));
        tracing::info!(
            "federation: {id}'s partner signed out {n} session(s) ({how})."
        );
        Ok(Ended {
            sessions: mine,
            results,
        })
    }
}
