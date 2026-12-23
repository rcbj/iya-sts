// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PARTNER'S REFRESH TOKEN, held sealed for the session it vouches for
//! (`holdPartnerRefresh()`, `refreshDue()`): used when it is due, by one
//! node, and the session ends where the partner refuses it or answers for
//! somebody else.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::time::now_ms_f64;
use sts_federation::providers::Issuers;
use sts_federation::record::Record;
use sts_federation::relying::client::{self, Held, Refresh};
use sts_federation::relying::fapi::{self, Profile};
use sts_federation::relying::flow::Flow;
use sts_federation::relying::jwt::Expected;
use sts_federation::relying::oauth::{self, Sent};
use sts_federation::secrets::{open_partner_token, seal_partner_token};
use sts_federation::{rules, surface};
use sts_logout::logout::TerminateOptions;
use sts_registers::js;
use tokio::runtime::Handle;

use super::dial::Fetched;
use super::ports::{relationship, Rules};
use super::wire::Arrived;
use super::{Federation, Turn};

const CLAIM: &str = "federation_sp.partner-refresh";
/// How long until a partner that could not be asked is asked again.
const AGAIN_S: f64 = 60.0;

/// How a refresh ended a session.
type Ended = (ErrorCode, String);

impl Turn<'_> {
    /// `completeOidc()`'s part: what the token response leaves to be held.
    /// Nothing is held that could not be sealed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refresh_of(
        &self,
        record: &Record,
        flow: &Flow,
        tokens: &Sent,
        claims: &Json,
    ) -> Option<Refresh> {
        let token = js::or_empty(tokens.get("refresh_token"));
        if token.is_empty() || !record.refreshes_tokens() {
            return None;
        }
        let key = match (Profile::of(record), &flow.fapi_key) {
            (Some(profile), Some(key)) if profile.is_two() => {
                serde_json::to_string(key).ok()?
            }
            _ => String::new(),
        };
        let sealed = self.with_vault(move |vault| {
            let token = seal_partner_token(vault, &token)?;
            let key = match key.as_str() {
                "" => String::new(),
                key => seal_partner_token(vault, key)?,
            };
            Some((token, key))
        });
        let (token, dpop_key) = sealed.ok()??;
        Some(Refresh {
            token,
            expires_in: seconds(tokens),
            iss: js::or_empty(claims.get("iss")),
            sub: js::or_empty(claims.get("sub")),
            endpoints: flow.discovered.clone().unwrap_or(Json::Null),
            dpop_key,
            dpop_nonce: flow.fapi_nonce.clone(),
            dpop_resource_nonce: String::new(),
        })
    }

    // The refresh request, as the relationship has the token endpoint
    // asked.
    fn refreshes(
        &self,
        record: &Record,
        flow: &mut Flow,
        token: &str,
    ) -> Fetched {
        let form = client::refresh_form(token);
        if Profile::of(record).is_some() {
            return self.fapi_token(record, flow, &form);
        }
        match self.shared_secret(record) {
            Ok(secret) => self
                .dial()
                .token(record, &oauth::authenticated(record, form, &secret)),
            Err(no) => {
                let why = self.pages().english(&no.why);
                Fetched::failed(record.text("fedTokenUrl"), no.code, why)
            }
        }
    }

    // `refreshOne()`: the row as it is to be kept, `None` where the partner
    // is asked again, or why the session ends.
    fn refreshed(
        &self,
        stored: &Record,
        held: &Held,
    ) -> Result<Option<Held>, Ended> {
        let record = &held.over(stored);
        let (sealed, key) = (held.token.clone(), held.dpop_key.clone());
        let opened = self.with_vault(move |vault| {
            let open = |text: &str| match text {
                "" => String::new(),
                text => open_partner_token(vault, text),
            };
            (open(&sealed), open(&key))
        });
        let Ok((token, key)) = opened else {
            return Ok(None);
        };
        if token.is_empty() {
            let why = "the held refresh token will not open";
            return Err((codes::STS_FED_0210, why.into()));
        }
        let profile = Profile::of(record);
        let mut flow = Flow {
            fapi_nonce: held.dpop_nonce.clone(),
            ..Flow::default()
        };
        if profile.is_some_and(Profile::is_two) {
            flow.fapi_key = client::proof_key(&key);
            if flow.fapi_key.is_none() {
                let why = "the DPoP key held for this session is not a key \
                           that will open";
                return Err((codes::STS_FED_0247, why.into()));
            }
        }
        let answer = self.refreshes(record, &mut flow, &token);
        let own = [
            codes::STS_FED_0185,
            codes::STS_FED_0245,
            codes::STS_FED_0247,
            codes::STS_FED_0252,
        ];
        if let Some(code) = answer.code.filter(|code| own.contains(code)) {
            return Err((code, answer.why));
        }
        let Some(Json::Object(tokens)) = answer.document() else {
            if (400..500).contains(&answer.status) {
                return Err((
                    codes::STS_FED_0210,
                    format!("the partner refused the refresh ({})", answer.why),
                ));
            }
            tracing::warn!(
                "{}federation: {} could not be asked to refresh session {} \
                 ({}); trying again in a minute.",
                tag(codes::STS_FED_0210),
                record.id(),
                held.session_id,
                answer.why
            );
            return Ok(None);
        };
        fapi::is_bound(record, tokens).map_err(|no| {
            (
                codes::STS_FED_0251,
                format!(
                    "the refreshed token response cannot be used: {}",
                    self.pages().english(&no.why)
                ),
            )
        })?;
        self.same_token(record, held, tokens)?;
        let mut next = held.clone();
        if !flow.fapi_nonce.is_empty() {
            next.dpop_nonce = flow.fapi_nonce.clone();
        }
        self.same_profile(record, &mut next, &flow, tokens)?;
        let sent = js::or_empty(tokens.get("refresh_token"));
        if !sent.is_empty() {
            let sealed =
                self.with_vault(move |vault| seal_partner_token(vault, &sent));
            if let Ok(Some(sealed)) = sealed {
                next.token = sealed;
            }
        }
        next.refreshes += 1;
        let after = stored.refresh_after_seconds(Some(seconds(tokens)));
        next.due = Federation::due_after(after);
        Ok(Some(next))
    }

    // A new ID Token still names the person (OpenID Connect Core 1.0
    // section 12.2). An answer need not carry one.
    fn same_token(
        &self,
        record: &Record,
        held: &Held,
        tokens: &Sent,
    ) -> Result<(), Ended> {
        let mut token = js::or_empty(tokens.get("id_token"));
        if token.is_empty() {
            return Ok(());
        }
        let ends = |why: String| (codes::STS_FED_0211, why);
        let unverified = |why: String| {
            ends(format!("the refreshed ID Token did not verify: {why}"))
        };
        if token.split('.').count() == 5 {
            token = self
                .opened(record, &token)
                .map_err(|no| unverified(self.pages().english(&no.why)))?;
        }
        let keys = self
            .dial()
            .keys(record)
            .map_err(|(_, why)| unverified(why))?;
        let expected = Expected {
            issuers: Issuers::Of(vec![held.iss.clone()]),
            audience: record.text("fedClientId").to_string(),
            algorithm: record.text("fedIdTokenSignedResponseAlg").into(),
        };
        let (rules, ours) = (self.jwt_rules(), self.own_key());
        let checked = self
            .computed(move || {
                rules.verify(&token, &keys.keys, &expected, &ours)
            })
            .map_err(|no| unverified(self.pages().english(&no.why)))?;
        let claims = checked.map_err(|(_, why)| unverified(why))?.claims;
        let said = |name: &str| js::or_empty(claims.get(name));
        if said("sub") == held.sub && said("iss") == held.iss {
            return Ok(());
        }
        Err(ends(format!(
            "the refreshed ID Token names iss \"{}\" and sub \"{}\", not \
             the session's",
            said("iss"),
            said("sub")
        )))
    }

    // So does UserInfo, where it can be asked.
    fn same_profile(
        &self,
        record: &Record,
        held: &mut Held,
        flow: &Flow,
        tokens: &Sent,
    ) -> Result<(), Ended> {
        let access = js::or_empty(tokens.get("access_token"));
        if access.is_empty()
            || record.trimmed("fedUserinfoUrl").is_empty()
            || !record.asks_userinfo()
        {
            return Ok(());
        }
        let answer = if Profile::of(record).is_some() {
            let flow = Flow {
                fapi_key: flow.fapi_key.clone(),
                fapi_nonce: held.dpop_resource_nonce.clone(),
                ..Flow::default()
            };
            self.fapi_profile(record, &flow, &access)
        } else {
            self.dial().profile(record, "fedUserinfoUrl", &access)
        };
        if !answer.nonce.is_empty() {
            held.dpop_resource_nonce.clone_from(&answer.nonce);
        }
        let Some(claims) = self.userinfo_claims(record, &answer) else {
            return Ok(());
        };
        let sub = js::or_empty(claims.get("sub"));
        if sub == held.sub {
            return Ok(());
        }
        Err((
            codes::STS_FED_0202,
            format!(
                "UserInfo answered the refreshed access token for sub \
                 \"{sub}\""
            ),
        ))
    }
}

fn seconds(tokens: &Sent) -> f64 {
    let said = tokens.get("expires_in");
    said.map_or(0.0, |n| match n {
        Json::Number(n) => n.as_f64().unwrap_or(0.0),
        other => js::string(other).trim().parse().unwrap_or(0.0),
    })
}

impl Federation {
    /// `refreshDue()`: this realm's, that are due.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn refresh_due(self: &Arc<Self>, rt: &Handle) -> Json {
        let now = now_ms_f64();
        let mut counts = json!({ "refreshed": 0, "ended": 0, "dropped": 0,
                                 "retried": 0, "skipped": 0 });
        for held in self.stores.refreshes().into_iter() {
            if held.due > now {
                continue;
            }
            let outcome = self.refresh_once(rt, held);
            let so_far = counts[outcome].as_i64().unwrap_or(0);
            counts[outcome] = json!(so_far + 1);
        }
        counts
    }

    // `refreshOnce()`: under a claim, which stands: a partner that rotates
    // its tokens takes a second use of one for theft.
    fn refresh_once(self: &Arc<Self>, rt: &Handle, held: Held) -> &'static str {
        let deps = &self.shared.deps;
        let ttl = surface::number("REFRESH_CLAIM_MS");
        let here = realm::current_id();
        let once = held.once();
        let claim = deps.claims.claim(CLAIM, &once, &here, ttl);
        if rt.block_on(claim).is_err() {
            return "skipped";
        }
        let session = deps.sessions.session_by_id(&held.session_id);
        let stored = relationship(&self.shared, &held.fed_id)
            .filter(|one| one.refreshes_tokens())
            .filter(|one| rules::usable(&Rules(deps), one));
        let (Some(session), Some(stored)) = (session, stored) else {
            self.stores.drop_refresh(&held.session_id);
            return "dropped";
        };
        let turn = Turn::begun(self, rt, Arrived::nobody());
        match turn.refreshed(&stored, &held) {
            Ok(Some(next)) => {
                self.stores.hold_refresh(&next);
                tracing::info!(
                    "federation: {} refreshed the partner's tokens for \
                     session {}.",
                    stored.id(),
                    held.session_id
                );
                "refreshed"
            }
            Ok(None) => {
                let due = Federation::due_after(AGAIN_S);
                self.stores.hold_refresh(&Held { due, ..held });
                "retried"
            }
            Err((code, why)) => {
                self.end_for_refresh(&session, &held, code, &why);
                "ended"
            }
        }
    }

    // `endForRefresh()`.
    fn end_for_refresh(
        &self,
        session: &Json,
        held: &Held,
        code: ErrorCode,
        why: &str,
    ) {
        let deps = &self.shared.deps;
        let id = held.fed_id.as_str();
        tracing::warn!(
            "{}federation: {id} ends session {}: {why}.",
            tag(code),
            held.session_id
        );
        deps.audit.failure(
            code.as_str(),
            &json!({
                "protocol": "Federation", "channel": "http", "target": id,
                "summary": format!(
                    "the federated session of {} through {id} was ended at \
                     its partner refresh: {why}", held.sub
                ),
                "outcome": "denied",
                "detail": { "session": held.session_id },
            }),
        );
        let options = TerminateOptions {
            issuer: held.iss.clone(),
            by: format!("federation:{id}"),
            initiating_entity: "policy".into(),
            channel: "http".into(),
            ..TerminateOptions::default()
        };
        match deps.logout.end_partner_session(session, &options) {
            Ok(_) => self.stores.drop_refresh(&held.session_id),
            // The row is kept and due: the job tries again.
            Err(e) => tracing::error!(
                "{}federation: the session {} could not be ended: {e}",
                tag(codes::STS_FED_0210),
                held.session_id
            ),
        }
    }
}
