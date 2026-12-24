// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A VERIFIED ANSWER, FROM HERE ON THE SAME IN EVERY PROTOCOL
//! (`completeSignIn()` to `sendSignedIn()`): who it is here, whether they
//! have to sign in here before the partner's account is linked to theirs,
//! and their session.

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_authn_api::flow::Call;
use sts_authn_api::flow::StartedHere;
use sts_core::errors::{self, codes};
use sts_core::log::tag;
use sts_core::time::now_ms_f64;
use sts_crypto::{b64, random, secrets};
use sts_federation::map::{map_incoming, Incoming};
use sts_federation::record::Record;
use sts_federation::relying::client::Held;
use sts_federation::relying::flow::{self, Flow};
use sts_federation::relying::sign_in::{self, SignIn, Signer};
use sts_federation::relying::{bag_rows, Refused, Said};
use sts_federation::subject::{self, Decision, How};
use sts_federation::surface;
use sts_oauth::signin::{Begin, SignInHandOff as _};

use super::ports::{relationship, Persons, Rules};
use super::start::served;
use super::step_up::Wanted;
use super::stores::NotTaken;
use super::{answer, failed, Step, Turn};

/// How a sign-in here that links an account names itself.
const LINK_VIA: &str = "Federation link";
/// The cookie that says which browser is linking.
pub(super) const LINK_COOKIE: &str = "sts_fed_link";
/// What the application register calls a partner.
const PARTNER_KIND: &str = "federation-identity-provider";

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn said(key: &'static str) -> Said {
    Said::Message(key, Vec::new())
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn told(key: &'static str, params: &[(&'static str, &str)]) -> Said {
    let params = params.iter().map(|(n, v)| (*n, json!(v))).collect();
    Said::Message(key, params)
}

/// What became of a sign-in that was let through.
enum Begun {
    Session(Json),
    /// What the person is asked for before they are made.
    Lacks(Vec<String>),
    /// A second factor is to be proved here first.
    StepUp(Wanted),
}

impl Turn<'_> {
    fn mapped(&self, record: &Record, result: &SignIn) -> Incoming {
        let prefix = self.deps().settings.value_of("federation.usernamePrefix");
        let register = &self.deps().oauth.consent.register;
        map_incoming(
            record,
            &result.bag,
            &result.subject,
            prefix.as_str(),
            &|value| register.identity_key_of(value),
        )
    }

    /// `completeSignIn()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn complete(
        &mut self,
        record: &Record,
        flow: &Flow,
        result: SignIn,
    ) -> Step<Response> {
        if flow.ignored_fresh(result.authenticated_at) {
            return Err(Refused::new(
                401,
                codes::STS_FED_0242,
                "The sign-in was refused",
                "This sign-in had to be a fresh one, and the partner \
                 answered with an earlier authentication.",
            ));
        }
        // A provider connected from the portal signs nobody in.
        if let Some(asked) = result.connect.clone() {
            return self.finish_connect(record, &result, &asked);
        }
        let mut mapped = self.mapped(record, &result);
        self.fed.stores.note_unmapped(record.id(), &mapped.unmapped);
        if mapped.who.username.is_empty() {
            let mut no = sign_in::unnamed(record, &result);
            no.rows = bag_rows(&result.bag);
            return Err(no);
        }
        // Whoever else signs in through this process waits until this one is
        // decided and written: a cap is counted, and a link looked for,
        // before somebody is made.
        let turn = self.fed.shared.door.turn();
        let first = self.decide(record, &result, &mapped);
        // And at every other node, where somebody is to be made or linked.
        // A refusal is asked again too: the directory is read more than once
        // to decide, and whoever was made in between had no link yet and a
        // name that was taken.
        let settled = |one: &Decision| !one.create && one.how != How::Matched;
        let (decision, begun) = match first {
            Ok(one) if settled(&one) => {
                let begun = self.let_in(record, &result, &mut mapped, &one)?;
                drop(turn);
                (one, begun)
            }
            _ => {
                // The operation takes it for itself.
                drop(turn);
                self.stored("a first sign-in through a partner", |me| {
                    let _turn = me.fed.shared.door.turn();
                    me.alone(record)?;
                    let one = me.decided(record, &result, &mapped)?;
                    let begun =
                        me.let_in(record, &result, &mut mapped, &one)?;
                    Ok((one, begun))
                })?
            }
        };
        let Some(begun) = begun else {
            return self.begin_linking(record, result, &decision);
        };
        self.began(record, result, &mapped, &decision, begun)
    }

    // The session of whoever was decided on; `None` where they are to sign
    // in here first.
    fn let_in(
        &mut self,
        record: &Record,
        result: &SignIn,
        mapped: &mut Incoming,
        decision: &Decision,
    ) -> Step<Option<Begun>> {
        if decision.how == How::Confirm {
            return Ok(None);
        }
        // What the partner did not send and the realm requires of everybody
        // is asked of the person first, once.
        if let Some(given) = result.supplied(decision) {
            super::profile::with_supplied(mapped, given);
        }
        self.session(record, result, mapped, decision).map(Some)
    }

    /// `work`, stored before anybody is answered or none of it kept
    /// ([`Shared::stored`]): a session's cookie is not sent either.
    ///
    /// [`Shared::stored`]: crate::family::Shared::stored
    #[tracing::instrument(level = "debug", skip(self, work))]
    pub(super) fn stored<T>(
        &mut self,
        what: &str,
        work: impl FnOnce(&mut Self) -> Step<T>,
    ) -> Step<T> {
        let (fed, rt) = (self.fed.clone(), self.rt);
        let before = self.out.cookies.len();
        let mut lost = false;
        let done = fed.shared.stored(
            rt,
            what,
            || work(self),
            // As a request's own unit: a refusal keeps what it recorded.
            |no| no.status < 500,
            |refusal| {
                lost = true;
                let mut no =
                    failed(format!("{what} was not stored: {refusal}"));
                if !refusal.permanent {
                    no.status = 503;
                }
                no
            },
        );
        if lost {
            self.out.cookies.truncate(before);
        }
        done
    }

    fn began(
        &mut self,
        record: &Record,
        result: SignIn,
        mapped: &Incoming,
        decision: &Decision,
        begun: Begun,
    ) -> Step<Response> {
        match begun {
            Begun::Session(session) => {
                self.signed_in(record, &result, mapped, decision, &session)
            }
            Begun::Lacks(asked) => {
                self.begin_profile(record, result, decision, asked)
            }
            Begun::StepUp(wanted) => {
                self.begin_step_up(record, result, decision, &wanted)
            }
        }
    }

    // Nobody else, at any node, is let in for the first time through this
    // relationship until the operation has ended.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn alone(&self, record: &Record) -> Step<()> {
        self.fed.alone(self.rt, record.id()).map_err(|why| {
            let mut no = failed(format!(
                "who comes in through {} cannot be decided: {why}",
                record.id()
            ));
            no.status = 503;
            no
        })
    }

    // `subjectDecision()`.
    fn decide(
        &self,
        record: &Record,
        result: &SignIn,
        mapped: &Incoming,
    ) -> Result<Decision, subject::Refusal> {
        subject::decide(
            &Rules(self.deps()),
            &Persons(&self.fed.shared),
            record,
            &result.asserted(),
            mapped,
        )
    }

    // The same, and `refuseSubject()` where it is a refusal.
    fn decided(
        &self,
        record: &Record,
        result: &SignIn,
        mapped: &Incoming,
    ) -> Step<Decision> {
        self.decide(record, result, mapped).map_err(|no| {
            let issuer = match result.issuer.as_str() {
                "" => record.text("fedPeer"),
                issuer => issuer,
            };
            let username = &mapped.who.username;
            self.deps().audit.failure(
                no.code.as_str(),
                &json!({
                    "protocol": "Federation", "channel": "http",
                    "target": record.id(),
                    "summary": format!(
                        "a federated sign-in through {} for the subject {} \
                         ({username}) was refused by the {} rule: {}",
                        record.id(), result.subject, no.rule, no.what
                    ),
                    "outcome": "refused",
                    "detail": {
                        "relationship": record.id(), "rule": no.rule,
                        "subject": result.subject, "issuer": issuer,
                        "username": username,
                    },
                }),
            );
            Refused::new(403, no.code, no.what, no.why)
        })
    }

    // `beginLinking()`: they sign in here first, and the partner's answer
    // waits for them.
    fn begin_linking(
        &mut self,
        record: &Record,
        result: SignIn,
        decision: &Decision,
    ) -> Step<Response> {
        let binding = b64::encode(&random::random_bytes(24).map_err(failed)?);
        let who = decision.username.clone();
        let held = Flow {
            kind: "link".to_string(),
            id: record.id().to_string(),
            protocol: record.protocol().to_string(),
            username: who.clone(),
            link: decision.link.clone(),
            link_started_at: now_ms_f64(),
            binding_hash: secrets::credential_digest(&binding)
                .map_err(failed)?,
            result: Some(result),
            ..Flow::default()
        };
        let started = held.start(false).map_err(failed)?;
        self.fed.stores.put(&started).map_err(failed)?;
        let peer = match record.text("fedPeer") {
            "" => record.id(),
            peer => peer,
        };
        let begin = Begin {
            return_to: format!("{}/{}", surface::path("link"), started.handle),
            protocol: LINK_VIA.to_string(),
            locked_username: who.clone(),
            details: json!([{
                "label": "Linking",
                "value": format!("{} ({peer})", record.label()),
                "note": format!(
                    "sign in as {who} to link the partner's account to it"
                ),
            }]),
            ..Begin::default()
        };
        let request = self.arrived.session_request();
        let to = self
            .fed
            .begin
            .begin_authentication(&begin, &request)
            .map_err(|why| {
                Refused::new(
                    500,
                    codes::STS_FED_0042,
                    "This service failed while starting the linking sign-in",
                    why,
                )
            })?;
        tracing::info!(
            "federation: {} asserted {who}, whose account is not linked to \
             the partner; they are asked to sign in here first \
             (link-at-first-sign-in).",
            record.id()
        );
        let cookie = self.step_cookie(&binding);
        self.out.append_cookie(cookie);
        Ok(self.sent_to(&to))
    }

    // A redirect inside this service, in the realm's own address.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn sent_to(&self, target: &str) -> Response {
        let call = Call {
            request: (*self.arrived.session_request()).clone(),
            base: self.arrived.base.clone(),
            prefix: self.arrived.prefix.clone(),
            certificate: None,
        };
        let to = self.deps().signin.location_of(&call, target);
        sts_http::redirect_with(StatusCode::SEE_OTHER, &to)
    }

    /// `GET /federation/link/{handle}` (`linkEndpoint()`): they are back
    /// from signing in here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn link(&mut self) -> Step<Response> {
        self.surface = true;
        if !self.fed.enabled() {
            return Ok(self.not_here(json!({ "kind": "off" })));
        }
        let handle = self.arrived.last_segment();
        let none = || {
            Refused::new(
                400,
                codes::STS_FED_0100,
                said("refusals.federation.what.noLinkWaiting"),
                told(
                    "refusals.federation.noLinkWaiting",
                    &[("handle", &handle)],
                ),
            )
        };
        // A sign-in in flight is not taken up here, and stays.
        let waiting = flow::is_handle(&handle)
            && self
                .fed
                .stores
                .held(&handle)
                .is_some_and(|flow| flow.kind == "link");
        if !waiting {
            return Err(none());
        }
        let held = match self.fed.stores.take(self.rt, &handle) {
            Ok(flow) => flow,
            Err(NotTaken::Unknown) => return Err(none()),
            Err(NotTaken::Unasked) => return Err(answer::not_now()),
        };
        let who = held.username.clone();
        let record = self.still_usable(
            &held.id,
            "refusals.federation.relationshipGonePartner",
        )?;
        let presented = self.arrived.cookie(LINK_COOKIE);
        self.drop_step_cookie();
        let not_linked = |code, why| {
            let what = "refusals.federation.what.accountNotLinked";
            Refused::new(403, code, said(what), why)
        };
        if !flow::same_browser(&presented, &held.binding_hash) {
            return Err(not_linked(
                codes::STS_FED_0111,
                said("refusals.federation.linkOtherBrowser"),
            ));
        }
        let Some(result) = held.result.clone() else {
            return Err(none());
        };
        let asked = self.arrived.asked("authn_error").to_string();
        if !asked.is_empty() {
            self.not_signed_in_here(&record, &who, &result, &asked);
            return Err(not_linked(
                codes::STS_FED_0099,
                told(
                    "refusals.federation.linkSignInEnded",
                    &[("username", &who), ("asked", &asked)],
                ),
            ));
        }
        let request = self.arrived.session_request();
        let sessions = &self.deps().sessions;
        sessions.hint_account(&request, &json!({ "loginHint": who }));
        let session = sessions.session_of(&request, false);
        if !session
            .as_ref()
            .is_some_and(|s| signed_in_here(s, &who, held.link_started_at))
        {
            let has = if session.is_some() {
                "different"
            } else {
                "none"
            };
            return Err(not_linked(
                codes::STS_FED_0101,
                told(
                    "refusals.federation.linkNeedsSignIn",
                    &[("username", &who), ("held", has)],
                ),
            ));
        }
        let mapped = self.mapped(&record, &result);
        // What verified the answer is asked for again before anything is
        // decided: it was held for as long as the person took.
        let signer = self.held_signer(&result)?;
        self.still_accepted(&record, &signer)?;
        let (decision, begun) = self.stored("a confirmed link", |me| {
            let _turn = me.fed.shared.door.turn();
            me.alone(&record)?;
            let mut decision = me.decided(&record, &result, &mapped)?;
            let same = decision.username.to_lowercase() == who.to_lowercase();
            if !same || !matches!(decision.how, How::Confirm | How::Linked) {
                let changed = "refusals.federation.linkSubjectChanged";
                return Err(not_linked(
                    codes::STS_FED_0101,
                    told(
                        changed,
                        &[("named", &decision.username), ("username", &who)],
                    ),
                ));
            }
            decision.how = How::Confirmed;
            decision.create = false;
            if !held.link.is_empty() {
                decision.link = held.link.clone();
            }
            let begun = me.session(&record, &result, &mapped, &decision)?;
            Ok((decision, begun))
        })?;
        self.began(&record, result, &mapped, &decision, begun)
    }

    /// `heldSigner()`: what verified an answer that was held.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn held_signer(&self, result: &SignIn) -> Step<Signer> {
        result.signer.clone().ok_or_else(|| {
            Refused::new(
                500,
                codes::STS_FED_0194,
                "This service failed while finishing the sign-in",
                "The partner's answer was held while you were asked for \
                 something here, and what verified it was not held with it, \
                 so whether that signer may still be used cannot be asked. \
                 Start the federated sign-in again.",
            )
        })
    }

    // The relationship an answer was held for, if it may still sign in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn still_usable(
        &mut self,
        id: &str,
        gone: &'static str,
    ) -> Step<Record> {
        let record = relationship(&self.fed.shared, id);
        let facts = Rules(self.deps());
        let usable = record.as_ref().is_some_and(|r| {
            r.is_relying()
                && r.signs_in()
                && sts_federation::rules::usable(&facts, r)
        });
        self.record = record.clone();
        match record {
            Some(record) if usable => {
                served(&record)?;
                Ok(record)
            }
            other => Err(Refused::new(
                403,
                if other.is_some_and(|r| r.enabled()) {
                    codes::STS_FED_0006
                } else {
                    codes::STS_FED_0005
                },
                said("refusals.federation.what.relationshipNotUsable"),
                told(gone, &[("id", id)]),
            )),
        }
    }

    fn not_signed_in_here(
        &self,
        record: &Record,
        who: &str,
        result: &SignIn,
        asked: &str,
    ) {
        self.deps().audit.failure(
            codes::STS_FED_0099.as_str(),
            &json!({
                "protocol": "Federation", "channel": "http",
                "target": record.id(),
                "summary": format!(
                    "linking {who} to the partner of {} ended without a \
                     local sign-in ({asked}); nothing was linked or written",
                    record.id()
                ),
                "outcome": "refused",
                "detail": {
                    "relationship": record.id(), "username": who,
                    "subject": result.subject,
                    "rule": "link-at-first-sign-in", "error": asked,
                },
            }),
        );
    }

    // `creationRefusal()`: whether the issuance policy lets this sign-in
    // make an account, asked with the sign-in's risk before anybody is made.
    // With no risk to tell it of there is nothing to ask.
    fn creation_refused(
        &self,
        record: &Record,
        result: &SignIn,
        username: &str,
        (amr, detail): (&[String], &Map<String, Json>),
    ) -> bool {
        let sessions = &self.deps().sessions;
        let risk = sessions.risk_of(detail.get("risk").unwrap_or(&Json::Null));
        let facts = sessions.risk_facts(&risk, amr, &result.acr);
        if facts.is_null() {
            return false;
        }
        let null = Json::Null;
        let fed = detail.get("federation").unwrap_or(&null);
        let or = |name: &str, none: &str| match fed[name].as_str() {
            None | Some("") => none.to_string(),
            Some(text) => text.to_string(),
        };
        let verified = fed["mailVerified"] != json!(false);
        let answer = self.fed.shared.issuance.check(
            sts_pdp::issuance::Kind::Account,
            &json!({
                "application": "",
                "subject": { "kind": "user", "name": username,
                             "authenticated": true },
                "claims": null, "risk": facts, "rolesWaived": true,
                "deviceDeferred": true, "browser": true,
                "authenticationEvent": { "authority": {
                    "kind": "federation", "id": record.id(),
                    "category": or("category", "enterprise"),
                    "provider": or("provider", ""),
                    "emailVerified": if verified { "true" } else { "false" },
                } },
            }),
        );
        !answer.allowed
    }

    // `startFederatedSession()`: the session, or why there is none. What is
    // missing is asked for after the sign-in's risk, so nobody it refuses is
    // shown the form.
    fn session(
        &mut self,
        record: &Record,
        result: &SignIn,
        mapped: &Incoming,
        decision: &Decision,
    ) -> Step<Begun> {
        let username = decision.username.as_str();
        let via = sign_in::via(record);
        let now = now_ms_f64() as i64;
        let mut detail =
            sign_in::session_detail(record, result, mapped, decision, now);
        detail
            .insert("application".into(), json!(record.text("fedApplication")));
        let by = json!({ "kind": "federation", "id": record.id(),
                         "relationship": record.id() });
        detail.insert("credential".into(), by);
        // A newcomer holds no factor here to step up with, and a step-up is
        // asked for once.
        let may_step_up = !decision.create && !result.stepped_up;
        detail.insert("conditionalAccessCanStepUp".into(), json!(may_step_up));
        let no_session = |code| {
            Refused::new(
                403,
                code,
                said("refusals.federation.what.authenticationFailed"),
                said("refusals.federation.noSessionStarted"),
            )
        };
        let request = self.arrived.session_request();
        let sessions = self.deps().sessions.clone();
        let amr = sign_in::federated_amr(
            &result.amr.iter().map(|m| json!(m)).collect::<Vec<_>>(),
        );
        // Each relationship is a credential of its own to the history, and
        // somebody this would make is assessed as the partner's subject.
        let mut about = detail.clone();
        if decision.create {
            let text = format!("{} {}", record.id(), result.subject);
            let digest =
                sts_crypto::jws_alg::Hash::Sha256.digest(text.as_bytes());
            about.insert(
                "provisionalSubject".into(),
                json!(format!(
                    "urn:sts:federation-newcomer:{}",
                    sts_crypto::b64::encode(&digest)
                )),
            );
        }
        let made = sessions.assess_sign_in(&request, username, &via, &about);
        if let Some(made) = made {
            detail.insert("risk".into(), made);
        }
        if decision.create
            && self.creation_refused(record, result, username, (&amr, &detail))
        {
            return Err(Refused::new(
                403,
                codes::STS_FED_0179,
                said("refusals.federation.what.authenticationFailed"),
                said("refusals.federation.noAccountCreated"),
            ));
        }
        let not_provisioned = |code, why| {
            let what = "refusals.federation.what.notProvisioned";
            Refused::new(403, code, said(what), why)
        };
        if decision.create && result.supplied(decision).is_none() {
            let asked = self.to_ask(username, mapped);
            if !asked.is_empty() {
                return Ok(Begun::Lacks(asked));
            }
        }
        if decision.create {
            let missing = self.lacking(username, mapped).join(", ");
            if !missing.is_empty() {
                return Err(not_provisioned(
                    codes::STS_FED_0158,
                    told(
                        "refusals.federation.attributePolicyMissing",
                        &[("missing", &missing)],
                    ),
                ));
            }
        }
        let started = sessions.start_session(
            &mut self.out,
            username,
            &amr,
            &result.acr,
            &via,
            &mut detail,
            Some(&request),
        );
        if let Some(session) = started {
            let sid = session["id"].as_str().unwrap_or("");
            sessions.backdate_authentication(sid, result.authenticated_at);
            if let Some(one) = &result.partner_refresh {
                let held = Held::of(record, sid, one, now_ms_f64());
                self.fed.stores.hold_refresh(&held);
            }
            if decision.create && decision.how == How::Created {
                // For risk scoring's `network-signups`: who, and from
                // which network. No refusal of a password.
                self.deps().risk.signed_up(username);
            }
            return Ok(Begun::Session(session));
        }
        let refused = detail
            .get("refusedWith")
            .and_then(Json::as_str)
            .unwrap_or("");
        tracing::info!(
            "federation: no session for {username} arriving through {} \
             ({refused}).",
            record.id()
        );
        if refused == codes::STS_AUTHN_0180.as_str() {
            let creates = subject::creates_people(&Rules(self.deps()), record);
            let why = if creates {
                "refusals.federation.noEntryNotCreated"
            } else {
                "refusals.federation.noEntryAutocreateOff"
            };
            return Err(not_provisioned(
                codes::STS_FED_0090,
                told(why, &[("username", username)]),
            ));
        }
        let asked = |name: &str| detail.get(name).and_then(Json::as_str);
        let on_risk = asked("riskStepUp")
            .filter(|_| refused.starts_with("STS-RISK-"))
            .unwrap_or("");
        let on_access = refused == codes::STS_CA_0004.as_str()
            && asked("conditionalAccessStepUp").is_some();
        if may_step_up && (on_access || !on_risk.is_empty()) {
            return Ok(Begun::StepUp(Wanted {
                on_risk: on_risk.to_string(),
                assessed: detail.get("risk").cloned().unwrap_or_default(),
            }));
        }
        if refused.starts_with("STS-RISK-") || refused.starts_with("STS-CA-") {
            let code = errors::known(refused).unwrap_or(codes::STS_FED_0044);
            return Err(no_session(code));
        }
        Err(Refused::new(
            403,
            codes::STS_FED_0044,
            said("refusals.federation.what.policyRefusedSession"),
            told(
                "refusals.federation.policyRefusedSession",
                &[("username", username)],
            ),
        ))
    }

    // `finishSignIn()`'s records, the groups, and `sendSignedIn()`.
    fn signed_in(
        &mut self,
        record: &Record,
        result: &SignIn,
        mapped: &Incoming,
        decision: &Decision,
        session: &Json,
    ) -> Step<Response> {
        let username = decision.username.as_str();
        let sid = session["id"].as_str().unwrap_or("");
        tracing::info!(
            "federation: {username} signed in through {} ({} from {}). {} \
             attribute(s) mapped, {} unmapped. Session {sid}.",
            record.id(),
            sign_in::protocol_name(record),
            record.label(),
            mapped.mapped.len(),
            mapped.unmapped.len()
        );
        self.groups(record, username, mapped, decision);
        self.read_sources()?;
        self.fed.used(record.id(), username, &result.application);
        self.partner_seen(record);
        if result.return_to.is_empty() {
            let creates = subject::creates_people(&Rules(self.deps()), record);
            let view = sign_in::signed_in_view(
                record, result, mapped, username, sid, creates,
            );
            let application = result.application.as_str();
            let pages = self.pages();
            // The linking step is a page of this service's own. A partner's
            // answer arrives where no script may be needed.
            return Ok(if self.surface {
                pages.view(200, view, application, username)
            } else {
                pages.signed_in(&view, application, username)
            });
        }
        let to = self.deps().sessions.account_ticket_for(
            &self.arrived.session_request(),
            &result.return_to,
            &json!({ "sid": sid }),
        );
        Ok(self.sent_to(&to))
    }

    // `afterSignIn()`: the realm's own databases (#94), after what the
    // partner said, so a source's value is the one that stands. A source
    // that refuses the sign-in ends the session.
    fn read_sources(&self) -> Step<()> {
        let started = StartedHere::of(&self.out, &Json::Null);
        let Some(started) = started else {
            return Ok(());
        };
        let request = self.arrived.session_request();
        let signin = &self.deps().signin;
        signin
            .read_sources_here(self.rt, &started, &request)
            .map_err(|refused| {
                Refused::new(
                    403,
                    refused.code,
                    said("refusals.federation.what.attributeSourceRefused"),
                    told(
                        "refusals.federation.attributeSourceRefused",
                        &[("why", &refused.why)],
                    ),
                )
            })
    }

    // `applications.seen()`: the partner, in the register of applications.
    // A sign-in stands without it.
    fn partner_seen(&self, record: &Record) {
        let peer = match record.text("fedPeer") {
            "" => record.id(),
            peer => peer,
        };
        let detail = json!({
            "identifier": peer,
            "kind": PARTNER_KIND,
            "protocol": sign_in::protocol_name(record),
            "note": format!(
                "a FOREIGN IDENTITY PROVIDER this service federates with as \
                 a service provider, through the relationship \"{}\". It is \
                 not a client of this service: it authenticates people TO \
                 it.",
                record.id()
            ),
            "fields": sign_in::application_fields(record),
        });
        let shared = &self.fed.shared;
        let kept = shared.door.act(
            |_| Ok(shared.registers.apps.seen(&detail).is_some()),
            || "the directory never held still",
        );
        if let Err(why) = kept {
            tracing::error!(
                "{}federation: the application registry was not told of a \
                 partner; the sign-in itself stands: {why}",
                tag(codes::STS_FED_0045)
            );
        }
    }
}

// Whether the session's latest event is this person signing in here, for
// this link, since it was begun.
fn signed_in_here(session: &Json, who: &str, since: f64) -> bool {
    let of = |v: &Json| v.as_str().unwrap_or("").to_string();
    let latest = session["events"].as_array().and_then(|all| all.last());
    let Some(event) = latest else {
        return false;
    };
    let authority = match &event["authority"]["kind"] {
        Json::Null => "local".to_string(),
        kind => of(kind),
    };
    of(&session["user"]["username"]).to_lowercase() == who.to_lowercase()
        && event["via"] == LINK_VIA
        && event["authenticated"] != json!(false)
        && authority == "local"
        && event["at"].as_f64().unwrap_or(0.0) * 1000.0 >= since - 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_fresh_sign_in_here_for_the_link_confirms_it() {
        let session = |event: Json| json!({ "user": { "username": "Ann" }, "events": [event] });
        let good = json!({ "via": LINK_VIA, "at": 100, "authenticated": true });
        let ok = |s: &Json| signed_in_here(s, "ann", 100_500.0);
        assert!(ok(&session(good.clone())));
        assert!(!signed_in_here(&session(good.clone()), "bob", 0.0));
        for (name, value) in [
            ("via", json!("OAuth")),
            ("at", json!(99)),
            ("authenticated", json!(false)),
            ("authority", json!({ "kind": "federation" })),
        ] {
            let mut event = good.clone();
            event[name] = value;
            assert!(!ok(&session(event)), "{name}");
        }
        assert!(!ok(&json!({ "user": { "username": "ann" } })));
    }
}
