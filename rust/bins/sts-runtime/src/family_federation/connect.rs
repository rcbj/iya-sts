// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON CONNECTS A PROVIDER TO THEIR OWN ACCOUNT (#565):
//! `beginConnect()` and `finishConnect()` of `federation/federation_sp.ts`,
//! and what the portal's page asks of the register.
//!
//! The provider's verified subject becomes a link on the entry of whoever
//! asked, and nothing else is written. **IT IS NOT A SIGN-IN**: no session
//! is started, and nothing the provider said of the person is kept.
//!
//! What is asked when the provider has answered is the account-linking
//! question: the browser the connect began in, the sign-on session it began
//! on, whether the provider may stand for this person, and whether somebody
//! else carries the link. The browser goes back to the portal's page with
//! what became of it, and the page's address was this service's own when it
//! was kept.
//!
//! A provider is reached by one address and nothing is dialled for it, so a
//! relationship whose request has to be pushed, or whose addresses its
//! discovery document names, cannot be connected here.

use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::time::now_ms_f64;
use sts_crypto::{b64, random, secrets};
use sts_directory::EntryExt;
use sts_federation::links;
use sts_federation::providers;
use sts_federation::record::Record;
use sts_federation::relying::fapi::Profile;
use sts_federation::relying::flow::{self, Flow};
use sts_federation::relying::sign_in::SignIn;
use sts_federation::rules;
use sts_federation::subject::People as _;
use sts_registers::js;
use sts_registers::people::encode_uri_component;
use tokio::runtime::Handle;

use super::finish::LINK_COOKIE;
use super::ports::{relationship, Persons, Rules};
use super::wire::Arrived;
use super::{failed, Federation, Step, Turn, Turns};

/// The portal's page, below the realm's address.
pub(crate) const PAGE: &str = "/portal/connected-accounts";

/// Who asks, for what, and where they came from.
pub(crate) struct Wanted<'a> {
    pub username: &'a str,
    pub relationship: &'a str,
    /// The sign-on session their token was issued on.
    pub session: &'a str,
    /// The realm's address, as the request reached it.
    pub base: &'a str,
    /// The page of this service the browser comes back to.
    pub back: &'a str,
    /// What it is for, where it is not the portal's own page; or ''.
    pub purpose: &'static str,
}

/// Where the browser goes, and the cookie that says it is the one.
pub(crate) struct Connecting {
    pub location: String,
    pub cookie: String,
}

/// Why a provider's connection was not removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kept {
    NotConnected,
    /// They could not sign in without it.
    OnlyWayIn,
    /// It could not be written, or not be asked.
    Failed(ErrorCode, String),
}

// `connectDraft()`'s first question.
fn connectable(facts: &Rules<'_>, record: &Record) -> bool {
    record.is_relying()
        && record.signs_in()
        && rules::usable(facts, record)
        && record.is_consumer()
        && matches!(record.protocol(), "oidc" | "oauth2")
        && !providers::adapts(record, "atproto-oauth")
        && !record.is_anchored()
        && Profile::of(record).is_none()
        // What its discovery document or its registration would say is not
        // asked for here.
        && !record.trimmed("fedSsoUrl").is_empty()
}

impl Federation {
    /// `linksOf(username)`: each link's relationship, and its value.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn links_held(&self, username: &str) -> Vec<(String, String)> {
        let held = self.shared.door.read(|tree, r| {
            let entry = tree.existing_user_entry(r, username)?;
            Some(entry.values("federationlink").to_vec())
        });
        let all = held.flatten().unwrap_or_default().into_iter();
        all.filter_map(|value| {
            links::parse(&value).map(|link| (link.relationship, value))
        })
        .collect()
    }

    // Whether a relationship signs people in now, its own settings aside.
    fn lets_in(&self, id: &str) -> bool {
        relationship(&self.shared, id)
            .is_some_and(|r| r.is_relying() && r.signs_in() && r.enabled())
    }

    /// The person's connection through a provider, taken away. Never the
    /// last way they have in: `other` says whether they hold one that is no
    /// provider's.
    ///
    /// **WHAT IS LEFT IS COUNTED WHILE NOBODY ELSE, AT ANY NODE, TAKES ONE
    /// AWAY**: two at once would each count the other's.
    #[tracing::instrument(level = "debug", skip(self, rt, other))]
    pub(crate) fn disconnect(
        &self,
        rt: &Handle,
        username: &str,
        id: &str,
        other: &dyn Fn() -> bool,
    ) -> Result<(), Kept> {
        // An enterprise partner's links are an administrator's. One that is
        // disabled since can still be taken away.
        let own = relationship(&self.shared, id);
        if !own.is_some_and(|record| record.is_consumer()) {
            return Err(Kept::NotConnected);
        }
        self.drop_links(rt, username, (id, ""), other)
    }

    /// Keeps whoever else would take a way in of this person away waiting,
    /// until the operation it is asked in has ended.
    #[tracing::instrument(level = "debug", skip(self, rt))]
    pub(crate) fn ways_in_of(
        &self,
        rt: &Handle,
        username: &str,
    ) -> Result<(), String> {
        // A relationship's id has no space in it, so this is none's.
        self.alone(rt, &format!("person {}", username.to_lowercase()))
    }

    /// Whether a provider signs this person in.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn has_way_in(&self, username: &str) -> bool {
        let held = self.links_held(username);
        held.iter().any(|(through, _)| self.lets_in(through))
    }

    /// The links through one relationship taken away, or the one of a
    /// subject there.
    #[tracing::instrument(level = "debug", skip(self, rt, other))]
    pub(crate) fn drop_links(
        &self,
        rt: &Handle,
        username: &str,
        (id, subject): (&str, &str),
        other: &dyn Fn() -> bool,
    ) -> Result<(), Kept> {
        let failed = |why| Kept::Failed(codes::STS_FED_0109, why);
        self.shared.stored(
            rt,
            "a provider disconnected",
            || {
                let _turn = self.shared.door.turn();
                self.ways_in_of(rt, username).map_err(failed)?;
                self.drop_links_alone(username, (id, subject), other)
            },
            |_| false,
            |refusal| failed(refusal.to_string()),
        )
    }

    fn drop_links_alone(
        &self,
        username: &str,
        (id, subject): (&str, &str),
        other: &dyn Fn() -> bool,
    ) -> Result<(), Kept> {
        let is_meant = |value: &str| {
            subject.is_empty()
                || links::parse(value).is_some_and(|one| one.subject == subject)
        };
        let (gone, left): (Vec<_>, Vec<_>) = self
            .links_held(username)
            .into_iter()
            .partition(|(through, value)| through == id && is_meant(value));
        if gone.is_empty() {
            return Err(Kept::NotConnected);
        }
        if !other() && !left.iter().any(|(through, _)| self.lets_in(through)) {
            return Err(Kept::OnlyWayIn);
        }
        for (_, value) in &gone {
            self.relink(Turns::Held, username, value, false)
                .map_err(|(code, why)| Kept::Failed(code, why))?;
        }
        Ok(())
    }

    /// `beginConnect()`: `None` for a provider that cannot be connected now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn connect(
        self: &Arc<Self>,
        rt: &Handle,
        wanted: &Wanted<'_>,
    ) -> Option<Connecting> {
        if !self.enabled() {
            return None;
        }
        let record = relationship(&self.shared, wanted.relationship)?;
        if !connectable(&Rules(&self.shared.deps), &record) {
            return None;
        }
        let mut arrived = Arrived::nobody();
        arrived.base = wanted.base.to_string();
        let turn = Turn::begun(self, rt, arrived);
        match turn.connecting(&record, wanted) {
            Ok(done) => Some(done),
            Err(no) => {
                tracing::warn!(
                    "{}federation: {} could not be connected to {}: the \
                     request to it was not made.",
                    tag(no.code),
                    wanted.username,
                    record.id()
                );
                None
            }
        }
    }
}

impl Turn<'_> {
    // The flow kept, and the provider's address with it.
    fn connecting(
        &self,
        record: &Record,
        wanted: &Wanted<'_>,
    ) -> Step<Connecting> {
        let binding = b64::encode(&random::random_bytes(24).map_err(failed)?);
        let mut flow = Flow::begin(record).map_err(failed)?;
        flow.connect = Some(json!({
            "username": wanted.username, "at": now_ms_f64(),
            "session": wanted.session,
            "bindingHash":
                secrets::credential_digest(&binding).map_err(failed)?,
            "back": format!("{}{}", wanted.base, wanted.back),
        }));
        if let (Some(asked), true) =
            (flow.connect.as_mut(), !wanted.purpose.is_empty())
        {
            asked["purpose"] = json!(wanted.purpose);
        }
        let nonce = sts_federation::relying::consumer::takes_nonce(record);
        let started = flow.start(nonce).map_err(failed)?;
        self.fed.stores.put(&started).map_err(failed)?;
        let location = self.request_address(record, &started)?;
        let https = self.deps().settings.value_of("global.https").as_bool();
        // A provider that answers by a form posts from its own site, and a
        // browser sends no Lax cookie with that.
        let posted = record.text("fedResponseMode") == "form_post" && https;
        let cookie = format!(
            "{LINK_COOKIE}={binding}; Path=/; HttpOnly; SameSite={}; \
             Max-Age={}{}",
            if posted { "None" } else { "Lax" },
            self.cookie_age(),
            if https { "; Secure" } else { "" }
        );
        Ok(Connecting { location, cookie })
    }

    // The portal's page again, with the provider that was connected or with
    // why it was not.
    fn back(&self, asked: &Json, name: &str, said: &str) -> Response {
        let to = match js::or_empty(asked.get("back")) {
            to if to.is_empty() => PAGE.to_string(),
            to => to,
        };
        let joiner = if to.contains('?') { '&' } else { '?' };
        let said = encode_uri_component(said);
        sts_http::redirect_with(
            StatusCode::SEE_OTHER,
            &format!("{to}{joiner}{name}={said}"),
        )
    }

    fn not_connected(
        &self,
        asked: &Json,
        code: ErrorCode,
        why: &str,
    ) -> Response {
        sts_http::mark(self.back(asked, "problem", why), code)
    }

    // One of the refusals that are written down.
    fn refused_connection(&self, record: &Record, who: &str, no: Refusal<'_>) {
        self.deps().audit.failure(
            no.code.as_str(),
            &json!({
                "protocol": "Federation", "channel": "http",
                "target": record.id(),
                "summary": format!(
                    "{who} was not connected to {}: {}", record.id(), no.why
                ),
                "outcome": "refused",
                "detail": { "relationship": record.id(), "username": who },
            }),
        );
    }

    /// `finishConnect()`: the provider answered, and its answer verified.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn finish_connect(
        &mut self,
        record: &Record,
        result: &SignIn,
        asked: &Json,
    ) -> Step<Response> {
        let presented = self.arrived.cookie(LINK_COOKIE);
        self.out.append_cookie(format!(
            "{LINK_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
        ));
        let held = js::or_empty(asked.get("bindingHash"));
        let here = flow::same_browser(&presented, &held);
        if asked["purpose"] == "registration" {
            return Ok(self.registration_is_not_here(here));
        }
        if !here {
            return Ok(self.not_connected(
                asked,
                codes::STS_FED_0111,
                "The provider was not connected: this request was started \
                 in another browser. Start it again from this page.",
            ));
        }
        let who = js::or_empty(asked.get("username"));
        if !self.still_signed_in(&js::or_empty(asked.get("session")), &who) {
            return Ok(self.not_connected(
                asked,
                codes::STS_FED_0181,
                "The provider was not connected: the sign-in it was started \
                 from has ended. Sign in again and connect from there.",
            ));
        }
        let alone =
            |me: &mut Self| me.connected_alone(record, result, asked, &who);
        if let Some(no) = self.stored("a provider connected", alone)? {
            return Ok(no);
        }
        let name = record.label();
        self.deps().audit.audit(&json!({
            "category": "portal", "action": "federation.connected",
            "actor": who, "target": record.id(), "outcome": "success",
            "summary": format!(
                "\"{who}\" connected {} ({name}) to their account (#565)",
                record.id()
            ),
        }));
        tracing::warn!(
            "federation: {who} connected {} and was not mailed about it \
             (account-connected): this runtime sends no mail yet.",
            record.id()
        );
        Ok(self.back(asked, "done", name))
    }

    // The link given, or the page that says why it is not.
    fn connected_alone(
        &mut self,
        record: &Record,
        result: &SignIn,
        asked: &Json,
        who: &str,
    ) -> Step<Option<Response>> {
        // Nobody else, at any node, is linked through this relationship
        // until this is decided and written.
        let _turn = self.fed.shared.door.turn();
        self.alone(record)?;
        let refused = self.may_connect(record, who);
        if let Some((code, why)) = refused {
            return Ok(Some(self.not_connected(asked, code, why)));
        }
        let stable = links::stable_subject(record, &result.asserted());
        if let Some(most) = self.over_the_limit(record, who, &stable.subject) {
            let noun = if most == 1 { "identity" } else { "identities" };
            let why = format!(
                "This account may link at most {most} {noun} from one \
                 provider."
            );
            self.deps().audit.audit(&json!({
                "action": "registration.link", "actor": who,
                "errorCode": codes::STS_SREG_0019.as_str(),
                "outcome": "refused", "protocol": "Registration",
                "channel": "https", "target": record.id(), "summary": why,
                "detail": { "relationship": record.id(), "limit": most },
            }));
            return Ok(Some(self.not_connected(
                asked,
                codes::STS_SREG_0019,
                &why,
            )));
        }
        let written = match stable.link.as_str() {
            "" => Err(stable.why.clone()),
            link => self
                .fed
                .relink(Turns::Held, who, link, true)
                .map_err(|(_, why)| why),
        };
        if let Err(why) = written {
            let code = codes::STS_FED_0182;
            self.refused_connection(record, who, Refusal { code, why: &why });
            return Ok(Some(self.not_connected(
                asked,
                code,
                "The provider was not connected: that account at the \
                 provider is already connected to somebody here.",
            )));
        }
        Ok(None)
    }

    // `finishRegistration()` where there is no registration to finish: an
    // account is made nowhere else, and never by going on as a sign-in.
    fn registration_is_not_here(&self, here: bool) -> Response {
        let code = if here {
            codes::STS_SREG_0016
        } else {
            codes::STS_FED_0111
        };
        let to = "/authn/register";
        sts_http::mark(sts_http::redirect_with(StatusCode::SEE_OTHER, to), code)
    }

    // The sign-on session a connect was started on is live, and theirs.
    fn still_signed_in(&self, sid: &str, who: &str) -> bool {
        let sessions = &self.deps().sessions;
        let Some(held) = sessions.session_by_id(sid) else {
            return false;
        };
        let name = js::or_empty(held["user"].get("username"));
        sessions.session_ended(Some(&held), 0.0).is_empty()
            && held["authenticated"] != json!(false)
            && !name.is_empty()
            && name.to_lowercase() == who.to_lowercase()
    }

    // Whether the partner may stand for this person at all.
    fn may_connect(
        &self,
        record: &Record,
        who: &str,
    ) -> Option<(ErrorCode, &'static str)> {
        let people = Persons(&self.fed.shared);
        if !record.on("fedMayAssertAdministrators", false)
            && !people.administrator_role(who).is_empty()
        {
            let code = codes::STS_FED_0183;
            let why = "a console administrator's account is not connected to \
                       a provider unless the relationship allows it";
            self.refused_connection(record, who, Refusal { code, why });
            return Some((
                code,
                "The provider was not connected: an administrator's account \
                 cannot be signed in to through it.",
            ));
        }
        people.block(record.id(), who).map(|_| {
            (
                codes::STS_FED_0156,
                "The provider was not connected: it has said this account \
                 is disabled at its end.",
            )
        })
    }

    // `providerLinkLimit()`: how many accounts of one provider a person may
    // link, where the realm lets people link them themselves and this would
    // be one too many.
    fn over_the_limit(
        &self,
        record: &Record,
        who: &str,
        subject: &str,
    ) -> Option<i64> {
        let settings = &self.deps().settings;
        let on = |key: &str| settings.value_of(key).as_bool();
        if subject.is_empty()
            || !on("selfService.enabled")
            || !on("selfService.identityLinking")
        {
            return None;
        }
        let most = settings.value_of("selfService.identitiesPerProvider");
        let most = most.as_int().clamp(1, 10);
        let mut others = std::collections::BTreeSet::new();
        for (_, value) in self.fed.links_held(who) {
            match links::parse(&value) {
                Some(one) if one.relationship != record.id() => {}
                Some(one) if one.subject == subject => return None,
                Some(one) => {
                    others.insert(one.subject);
                }
                None => {}
            }
        }
        (others.len() as i64 >= most).then_some(most)
    }
}

/// Why a connection was refused, for the audit log.
struct Refusal<'a> {
    code: ErrorCode,
    why: &'a str,
}
