// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS SERVICE SAYS OF ITSELF: CAEP's events of a session
//! (`caepAutoEmit()`), of a credential (`emitCredentialChange()`) and of the
//! claims in tokens already issued (`claimsFanOut()`), and RISC's of an
//! account (`emitRiscAccountAct()`, `riscAutoEmit()`), each sent to every
//! stream that asked for its type and covers whom it is about.
//!
//! A session's change is written to the register once it is kept and before
//! it is answered; the events are built and signed after it, on the
//! blocking pool, so a sign-in never waits for a receiver's.

use std::sync::{Arc, Weak};

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_authn::ports::{Request, SessionObserver};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit;
use sts_credentials::js::string_or;
use sts_directory::{DomainMap, FromOptions};
use sts_oauth::grant_signals::EndedGrant;
use sts_registers::applications::record::values_of;
use sts_ssf::application_sessions;
use sts_ssf::caep::{self, Principal, SessionDue, SessionNotice};
use sts_ssf::events::{
    self, generate, validate_event, CAEP_PREFIX, RISC_PREFIX, STS_PREFIX,
};
use sts_ssf::ports::{Clock, People as _, Random as _};
use sts_ssf::register::{self, Payload, Reasons, StoreError};
use sts_ssf::risc::{
    AccountDue, AccountNotice, ActContext, EntryNotice, EntryReader, Risc,
    Write,
};
use sts_ssf::streams::StreamStore as _;
use sts_ssf::subjects::{
    application_subject, complex_subject, describe_subject, workload_subject,
};
use sts_ssf::transmit::{under_stream_issuer, Event};
use sts_store::model::StoredEntry;
use tokio::runtime::Handle;

use super::here::Here;
use super::stores::Object;
use super::Ssf;
use crate::family_authzen::Finished;
use crate::family_gnap::signals::ProtocolEvent;

/// What an embedded enforcement point pulls moved.
pub(super) struct PoliciesMoved {
    pub application: String,
    pub pep: String,
    pub changed: Vec<String>,
    pub sync_token: String,
}

/// What an event came to.
#[derive(Clone, Copy, Default)]
pub(super) struct Emitted {
    pub sent: usize,
    pub streams: usize,
}

impl Emitted {
    // A hot path (once an event), so it carries no span.
    pub fn add(&mut self, other: Emitted) {
        self.sent += other.sent;
        self.streams += other.streams;
    }
}

impl Here {
    /// The streams that take an event.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn takers(
        &self,
        uri: &str,
        subject: Option<&Json>,
    ) -> Result<Vec<Object>, StoreError> {
        let mut out = Vec::new();
        let own = self.issuer(None);
        for record in self.stores.records()? {
            let owner = self.owner_of(&record).map_err(StoreError)?;
            let takes = owner.delivered(&record).iter().any(|one| one == uri);
            // `coversSubject()`: a receiver added the person under the
            // issuer it discovered, which is its stream's.
            let covers = || {
                let theirs =
                    subject.map(|one| under_stream_issuer(&record, &own, one));
                sts_ssf::owner::covers(
                    self.world(),
                    self,
                    &owner,
                    &record,
                    theirs.as_ref(),
                )
            };
            if takes && covers() {
                out.push(record);
            }
        }
        Ok(out)
    }

    // One `txn` for every SET one event becomes (SSF 1.0 section 4.1.9).
    fn send_all(&self, rt: &Handle, to: &[Object], event: &Event) -> Emitted {
        let sent = to
            .iter()
            .filter(|record| match self.transmit(rt, record, event) {
                Ok(_) => true,
                Err(no) => {
                    tracing::debug!("ssf: an event was not sent: {}", no.why);
                    false
                }
            })
            .count();
        Emitted {
            sent,
            streams: to.len(),
        }
    }

    /// The event, with a `txn` of its own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn event_of(
        &self,
        uri: &str,
        payload: &Payload,
        subject: Option<&Json>,
    ) -> Event {
        Event {
            uri: uri.to_string(),
            payload: payload.clone(),
            subject: subject.cloned(),
            txn: self.id(16),
            toe: payload.body.get("event_timestamp").and_then(Json::as_f64),
        }
    }

    // ---- a session -------------------------------------------------------

    // `principalOfSession(username, sub)`.
    fn principal_of(&self, username: &str, sub: &str) -> Option<Principal> {
        let starts = |text: &str, with: &str| {
            text.get(..with.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(with))
        };
        if starts(username, "spiffe://") {
            return Some(Principal::Workload(username.to_string()));
        }
        if username.is_empty() || starts(sub, "urn:uuid:") {
            return None;
        }
        let apps = &self.shared.registers.apps;
        apps.read_application(username)
            .map(|_| Principal::Application(username.to_string()))
    }

    /// The register's half of `caepAutoEmit(notice)`: what is due.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn session_changed(
        &self,
        notice: &Json,
        user_agent: &str,
    ) -> Result<Option<SessionDue>, StoreError> {
        let session = &notice["session"];
        let text = |value: &Json| value.as_str().unwrap_or("").to_string();
        let kind = text(&notice["kind"]);
        // The parties of a session that is ending are kept first (#2234):
        // the event that ends it still reaches their streams.
        if kind == "revoked" {
            application_sessions::note_ended(
                self.world(),
                self,
                &Self::held_session(session),
            )?;
        }
        let issuer = self.issuer(None);
        let id = text(&session["id"]);
        let (sub, username) = (
            text(&session["user"]["sub"]),
            text(&session["user"]["username"]),
        );
        let device = session["events"]
            .as_array()
            .and_then(|all| all.last())
            .map(|one| text(&one["registeredDevice"]["id"]))
            .unwrap_or_default();
        let amr = match &session["amr"] {
            Json::Null => json!([]),
            amr => amr.clone(),
        };
        let ask = |name: &str, sub: &str| self.principal_of(name, sub);
        let told = SessionNotice {
            kind: &kind,
            session_id: &id,
            sub: &sub,
            username: &username,
            acr: &text(&session["acr"]),
            amr,
            device_id: &device,
            previous_acr: &text(&notice["previous"]["acr"]),
            issuer: &issuer,
            via: &text(&notice["via"]),
            user_agent,
            by_admin: notice["byAdmin"] == json!(true),
            expired: notice["expired"] == json!(true),
            initiating_entity: &text(&notice["initiatingEntity"]),
            reason: &text(&notice["reason"]),
            classify: Some(&ask),
        };
        let world = self.world();
        let mut due = None;
        self.stores.caep_row(world, &id, &mut |rows| {
            due = caep::observe(world, rows, &told);
        });
        Ok(due)
    }

    /// The other half: the event sent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn session_event(
        &self,
        rt: &Handle,
        due: &SessionDue,
    ) -> Result<Emitted, StoreError> {
        let to = self.takers(&due.uri, Some(&due.subject))?;
        let short = due.uri.strip_prefix(CAEP_PREFIX).unwrap_or(&due.uri);
        if to.is_empty() {
            tracing::info!(
                "caep: a {short} is due for session {} and NO STREAM takes \
                 it \u{2014} {} stream(s) exist, and none both delivers that \
                 type and covers {}. The event is recorded on \
                 /admin/caep-sessions with nothing sent.",
                due.session_id,
                self.stores.streams.in_realm(&realm::current_id()).len(),
                describe_subject(&due.subject)
            );
            self.stores
                .caep_row(self.world(), &due.session_id, &mut |rows| {
                    if let Some(row) = rows.get_mut(&due.session_id) {
                        no_taker(row, short);
                    }
                });
            return Ok(Emitted::default());
        }
        let event = self.event_of(&due.uri, &due.payload, Some(&due.subject));
        Ok(self.send_all(rt, &to, &event))
    }

    // ---- another protocol's ----------------------------------------------

    /// What GNAP says of a grant.
    fn grant_event(
        &self,
        rt: &Handle,
        said: &ProtocolEvent,
    ) -> Result<Emitted, StoreError> {
        let mut subject = json!({ "format": "complex" });
        let sub = match said.username.as_str() {
            "" => String::new(),
            name => self.world().people.subject_for_name(name),
        };
        if !sub.is_empty() {
            subject["user"] = json!({
                "format": "iss_sub",
                "iss": self.issuer(said.base.as_deref()), "sub": sub,
            });
        }
        subject["session"] = json!({ "format": "opaque", "id": said.session });
        self.protocol_event(
            rt,
            Raising {
                protocol: "GNAP",
                uri: format!("{CAEP_PREFIX}{}", said.kind),
                subject: Some(subject),
                values: said.values.clone(),
                why: Reasons {
                    initiating_entity: said.entity.clone(),
                    admin: said.reason.clone(),
                    user: said.reason.clone(),
                    ..Reasons::default()
                },
            },
        )
    }

    /// `announce(one)`: an OAuth grant that ended, and before it the risk
    /// where its credential was used twice.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn oauth_grant_event(
        &self,
        rt: &Handle,
        ended: &EndedGrant,
    ) -> Result<Emitted, StoreError> {
        if !self.acts_on("revoked") {
            tracing::info!(
                "caep: OAuth grant {} of \"{}\" was revoked and NO \
                 session-revoked was sent: caep.enabled, caep.autoEmit or \
                 caep.autoEmitTypes excludes it.",
                ended.grant_id,
                ended.client_id
            );
            return Ok(Emitted::default());
        }
        let session = json!({ "format": "opaque", "id": ended.session() });
        let subject = if ended.application.is_empty() {
            let mut sub = self.subject_for_name(&ended.username);
            for other in [&ended.sub, &ended.username] {
                if sub.is_empty() {
                    sub = other.clone();
                }
            }
            json!({ "format": "complex",
                    "user": { "format": "iss_sub", "iss": self.issuer(None),
                              "sub": sub },
                    "session": session })
        } else {
            json!({ "format": "complex",
                    "application": { "format": "opaque",
                                     "id": ended.application },
                    "session": session })
        };
        let raise = |kind: &str, values: Json, entity: &str| {
            self.protocol_event(
                rt,
                Raising {
                    protocol: "OAuth 2.0",
                    uri: format!("{CAEP_PREFIX}{kind}"),
                    subject: Some(subject.clone()),
                    values,
                    why: Reasons {
                        initiating_entity: entity.to_string(),
                        admin: ended.reason_admin(),
                        user: ended.reason_user(),
                        ..Reasons::default()
                    },
                },
            )
        };
        let mut all = Emitted::default();
        if !ended.replay.is_empty() && self.acts_on("risk") {
            let risk = json!({ "principal": "SESSION",
                               "current_level": "HIGH",
                               "risk_reason": ended.replay });
            all = raise("risk-level-change", risk, "policy")?;
        }
        let gone = raise("session-revoked", json!({}), &ended.entity)?;
        all.sent += gone.sent;
        all.streams += gone.streams;
        Ok(all)
    }

    // ---- an account ------------------------------------------------------

    /// `makeOptOutsEffective()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn opt_outs(&self, rt: &Handle) -> Result<Json, StoreError> {
        let world = self.world();
        let (purged, due) = register::change(&self.stores.risc(), |rows| {
            let mut risc = Risc::new(world, rows);
            (risc.purge_markers(), risc.opt_outs_due())
        })?;
        let mut results = Vec::new();
        for username in &due {
            let why = format!(
                "The opt-out {username} asked for took effect after \
                 risc.optOutDelayHours."
            );
            let who = username.clone();
            let done = self
                .item(rt, "risc.opt-out", Result::is_ok, move |here, rt| {
                    here.account_act(
                        rt,
                        &AccountNotice {
                            act: "optOutEffective",
                            username: &who,
                            context: ActContext {
                                reason_admin: &why,
                                ..ActContext::default()
                            },
                            ..AccountNotice::default()
                        },
                    )
                })
                .map_err(StoreError)??;
            results.push(json!({ "sent": done.sent, "streams": done.streams }));
        }
        Ok(json!({ "effective": due.len(), "markersPurged": purged,
                   "results": results }))
    }

    /// `emitRiscAccountAct(notice)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn account_act(
        &self,
        rt: &Handle,
        notice: &AccountNotice<'_>,
    ) -> Result<Emitted, StoreError> {
        if !self.on("ssf.enabled") {
            return Ok(Emitted::default());
        }
        let world = self.world();
        let here = realm::current_id();
        let issuer = self.issuer(None);
        let notice = AccountNotice {
            realm: &here,
            issuer: &issuer,
            ..notice.clone()
        };
        let due = register::change(&self.stores.risc(), |rows| {
            Risc::new(world, rows).observe_act(&notice)
        })?;
        let mut all = Emitted::default();
        for one in due {
            let done = self.account_event(rt, one)?;
            all.sent += done.sent;
            all.streams += done.streams;
        }
        Ok(all)
    }

    /// `riscAutoEmit(notice)`: one entry a door of this process wrote. A
    /// name taken again starts fresh in the register whether or not
    /// anything is sent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn entry_written(
        &self,
        rt: &Handle,
        written: &Written,
    ) -> Result<Emitted, StoreError> {
        let world = self.world();
        let here = realm::current_id();
        let issuer = self.issuer(None);
        let notice = EntryNotice {
            write: written.write,
            username: &written.username,
            dn: &written.dn,
            realm: &here,
            issuer: &issuer,
            before: attributes(written.before.as_deref()),
            after: attributes(written.after.as_deref()),
            context: ActContext {
                reason: &written.reason,
                ..ActContext::default()
            },
        };
        let on = self.on("ssf.enabled");
        let due = register::change(&self.stores.risc(), |rows| {
            let mut risc = Risc::new(world, rows);
            if on {
                return risc.observe(self, &notice);
            }
            risc.retire_namesake(self, &notice);
            Vec::new()
        })?;
        let mut all = Emitted::default();
        for one in due {
            let done = self.account_event(rt, one)?;
            all.sent += done.sent;
            all.streams += done.streams;
        }
        Ok(all)
    }

    // `sendOneRiscEvent(due)`.
    fn account_event(
        &self,
        rt: &Handle,
        mut due: AccountDue,
    ) -> Result<Emitted, StoreError> {
        let world = self.world();
        let to = self.takers(&due.uri, due.subject.as_ref())?;
        let short = due.uri.strip_prefix(RISC_PREFIX).unwrap_or(&due.uri);
        if to.is_empty() {
            tracing::info!(
                "risc: a {short} is due for account {} and NO STREAM takes \
                 it. The event is recorded on /admin/risc-accounts with \
                 nothing sent.",
                due.account_id
            );
            register::change(&self.stores.risc(), |rows| {
                if let Some(row) = rows.get_mut(&due.account_id) {
                    no_taker(row, short);
                }
                // The register follows the act, whoever was told.
                Risc::new(world, rows).apply_due(&due);
            })?;
            return Ok(Emitted::default());
        }
        let event = {
            let txn = self.id(16);
            register::change(&self.stores.risc(), |rows| {
                let mut risc = Risc::new(world, rows);
                risc.count_opt_move(&mut due);
                if due.initiating_entity == "user" {
                    risc.note_own_act(&due.account_id, &txn);
                }
            })?;
            Event {
                txn,
                ..self.event_of(&due.uri, &due.payload, due.subject.as_ref())
            }
        };
        let done = self.send_all(rt, &to, &event);
        tracing::info!(
            "risc: a {} for account {} went to {} of {} stream(s).",
            due.uri.strip_prefix(RISC_PREFIX).unwrap_or(&due.uri),
            due.account_id,
            done.sent,
            done.streams
        );
        Ok(done)
    }
}

/// One entry of a person's before and after a write.
pub(super) struct Written {
    pub write: Write,
    pub username: String,
    pub dn: String,
    pub before: Option<Arc<StoredEntry>>,
    pub after: Option<Arc<StoredEntry>>,
    pub reason: String,
    /// Whether the same step wrote groups, which their members' back links
    /// follow.
    pub with_groups: bool,
}

// A hot path (every write of an entry), so it carries no span.
pub(super) fn attributes(entry: Option<&StoredEntry>) -> Object {
    let all = entry.into_iter().flat_map(|e| &e.attributes);
    all.map(|(name, values)| (name.to_lowercase(), json!(values)))
        .collect()
}

// `DomainMap.fieldOf(concept, field, attributes)`.
// A hot path too.
pub(super) fn field_of(
    concept: &str,
    field: &str,
    attributes: &Object,
) -> Option<Json> {
    let held = attributes
        .iter()
        .map(|(name, values)| (name.clone(), values_of(Some(values))))
        .collect();
    DomainMap::default()
        .field_of(concept, field, &held, &FromOptions::default())
        .inspect_err(|e| tracing::warn!("ssf: {concept}.{field}: {e}"))
        .ok()
        .flatten()
}

impl EntryReader for Here {
    fn entry_uuid(&self, attributes: &Object) -> String {
        let held = values_of(attributes.get("entryuuid"));
        held.into_iter().next().unwrap_or_default()
    }
    fn locked(&self, attributes: &Object) -> bool {
        field_of("Credential", "lockedSince", attributes).is_some()
    }
    fn service_account(&self, attributes: &Object) -> bool {
        field_of("ServiceAccount", "serviceAccount", attributes)
            == Some(json!(true))
    }
}

/// `SET_OF_KIND`'s one kind the removal of a scope reaches: a scope is a
/// claim of an access token alone.
const ACCESS_TOKEN: &str = "access_token";

/// `announceScopeRemoval()`'s notice.
pub(super) struct Withdrawn {
    /// The application whose entry lost the value.
    pub identifier: String,
    pub attribute: String,
    pub scope: String,
    /// The tokens' audience, '' for any.
    pub audience: String,
}

fn words(value: &Json) -> impl Iterator<Item = &str> {
    value.as_str().unwrap_or("").split_whitespace()
}

impl Withdrawn {
    // `match(token)`: a permission that no longer exists is every client's,
    // the others the application's own.
    fn reaches(&self, token: &Json) -> bool {
        token["kind"] == ACCESS_TOKEN
            && (self.attribute == "oauthPermission"
                || token["client_id"] == self.identifier.as_str())
            && (self.audience.is_empty()
                || words(&token["audience"]).any(|one| one == self.audience))
            && words(&token["scope"]).any(|one| one == self.scope)
    }

    // `claimsFor(bearer)`.
    fn left_of(&self, token: &Json) -> Json {
        let left: Vec<&str> = words(&token["scope"])
            .filter(|one| *one != self.scope)
            .collect();
        json!({ "scope": left.join(" ") })
    }
}

/// Who holds a token, a person and an application of one name being two.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum Bearer {
    Person(String),
    Application(String),
}

/// An event a door of this service raised (`emitProtocolEvent(asked)`).
pub(super) struct Raising<'a> {
    pub protocol: &'a str,
    pub uri: String,
    pub subject: Option<Json>,
    pub values: Json,
    pub why: Reasons,
}

impl Here {
    // A hot path (every write of the directory), so it carries no span.
    pub(super) fn acts_on(&self, act: &str) -> bool {
        self.on("ssf.enabled")
            && caep::auto_emit_acts(self.world()).contains(&act)
    }

    /// `riskAutoEmit(notice)`: a person's risk level moved. A level a
    /// receiver has no word for is not sent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn risk_event(
        &self,
        rt: &Handle,
        notice: &Json,
    ) -> Result<Emitted, StoreError> {
        let text = |name: &str| string_or(notice.get(name), "");
        let known = |level: &str| ["LOW", "MEDIUM", "HIGH"].contains(&level);
        let (sub, current) = (text("sub"), text("current"));
        if sub.is_empty() || !known(&current) || !self.acts_on("risk") {
            return Ok(Emitted::default());
        }
        let mut values = json!({ "principal": "USER",
                                 "current_level": current });
        let previous = text("previous");
        let mut from = "none";
        if known(&previous) {
            values["previous_level"] = json!(previous);
            from = &previous;
        }
        let mut because = text("reason");
        if !because.is_empty() {
            values["risk_reason"] = json!(because);
            because = format!(" ({because})");
        }
        let who = match text("username") {
            nobody if nobody.is_empty() => "A person".to_string(),
            name => name,
        };
        let user = if current == "HIGH" {
            "Sign-ins to your account looked unusually risky, and your \
             sessions have been ended as a precaution."
        } else {
            "The risk this service sees in your sign-ins changed."
        };
        self.protocol_event(
            rt,
            Raising {
                protocol: "Risk scoring",
                uri: format!("{CAEP_PREFIX}risk-level-change"),
                subject: Some(complex_subject(vec![(
                    "user",
                    Some(json!({ "format": "iss_sub",
                        "iss": self.issuer(None), "sub": sub })),
                )])),
                values,
                why: Reasons {
                    initiating_entity: "system".to_string(),
                    admin: format!(
                        "{who}'s risk level went from {from} to \
                         {current}{because}."
                    ),
                    user: user.to_string(),
                    ..Reasons::default()
                },
            },
        )
    }

    /// `emitDeviceEvent(notice)`: about a registered device and whoever
    /// owns it, a person or an application.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn device_event(
        &self,
        rt: &Handle,
        asked: &Object,
    ) -> Result<Emitted, StoreError> {
        let text = |name: &str| string_or(asked.get(name), "");
        let device = text("deviceId");
        if device.is_empty() || !self.on("ssf.enabled") {
            return Ok(Emitted::default());
        }
        if !self.acts_on(&text("act")) {
            tracing::info!(
                "caep: a {} about device {device} was NOT emitted: \
                 caep.enabled, caep.autoEmit or caep.autoEmitTypes excludes \
                 it.",
                string_or(asked.get("type"), "device event")
            );
            return Ok(Emitted::default());
        }
        let (username, application) = (text("username"), text("application"));
        let owner = if !username.is_empty() {
            self.person(&username)["user"].take()
        } else {
            Json::Null
        };
        let member = Some(application)
            .filter(|one| username.is_empty() && !one.is_empty())
            .and_then(|one| application_subject(&one, ""))
            .map(|mut subject| subject["application"].take());
        let subject = complex_subject(vec![
            ("user", Some(owner)),
            ("application", member),
            ("device", Some(self.device_subject(&device))),
        ]);
        self.protocol_event(
            rt,
            Raising {
                protocol: "Device register",
                uri: format!("{CAEP_PREFIX}{}", text("type")),
                subject: Some(subject),
                values: asked.get("values").cloned().unwrap_or(json!({})),
                why: Reasons {
                    initiating_entity: string_or(
                        asked.get("initiatingEntity"),
                        "system",
                    ),
                    admin: text("reasonAdmin"),
                    user: text("reasonUser"),
                    ..Reasons::default()
                },
            },
        )
    }

    /// `deviceSubjectOf(deviceId)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn device_subject(&self, device: &str) -> Json {
        json!({ "format": "iss_sub", "iss": self.issuer(None),
                "sub": device })
    }

    // The complex subject of a person, as every token names them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn person(&self, username: &str) -> Json {
        let sub = match self.subject_for_name(username) {
            sub if sub.is_empty() => username.to_string(),
            sub => sub,
        };
        let user = json!({ "format": "iss_sub", "iss": self.issuer(None),
                           "sub": sub });
        complex_subject(vec![("user", Some(user))])
    }

    // ---- a credential ----------------------------------------------------

    /// `emitCredentialChange(asked)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn credential_event(
        &self,
        rt: &Handle,
        asked: &Object,
    ) -> Result<Emitted, StoreError> {
        let text = |name: &str| string_or(asked.get(name), "");
        let (application, workload) = (text("application"), text("workload"));
        let username =
            [text("username"), application.clone(), workload.clone()]
                .into_iter()
                .find(|one| !one.is_empty())
                .unwrap_or_default();
        if username.is_empty() || !self.acts_on("credential") {
            return Ok(Emitted::default());
        }
        let uri = format!("{CAEP_PREFIX}credential-change");
        let values = json!({
            "credential_type": string_or(
                asked.get("credentialType"), "password"),
            "change_type": string_or(asked.get("changeType"), "update"),
            "friendly_name": text("friendlyName"),
            "x509_issuer": text("x509Issuer"),
            "x509_serial": text("x509Serial"),
            "fido2_aaguid": text("fido2Aaguid"),
        });
        let why = Reasons {
            event_timestamp: asked
                .get("eventTimestamp")
                .and_then(Json::as_f64)
                .filter(|at| *at > 0.0),
            initiating_entity: string_or(
                asked.get("initiatingEntity"),
                "admin",
            ),
            admin: text("reasonAdmin"),
            user: text("reasonUser"),
        };
        let payload = caep::build_payload(self.world(), &uri, &values, &why);
        let body = Json::Object(payload.body.clone());
        let verdict = validate_event(&uri, &body);
        if !verdict.ok() {
            tracing::error!(
                "{}caep: a credential-change about {username} is not a valid \
                 event: {}",
                tag(codes::STS_SSF_0091),
                verdict.errors.join(" ")
            );
            return Ok(Emitted::default());
        }
        let subject = if !application.is_empty() {
            application_subject(&application, "")
        } else if !workload.is_empty() {
            workload_subject(&workload, "")
        } else {
            Some(self.person(&username))
        };
        let to = self.takers(&uri, subject.as_ref())?;
        let (kind, change) = (
            string_or(body.get("credential_type"), ""),
            string_or(body.get("change_type"), ""),
        );
        self.audit(json!({
            "action": "caep.event.auto", "protocol": "CAEP",
            "target": username,
            "summary": format!(
                "A CAEP credential-change ({kind}, {change}) is due for \
                 {username}"),
            "detail": { "type": uri, "streams": to.len(),
                        "via": text("via") },
        }));
        if to.is_empty() {
            tracing::info!(
                "caep: a credential-change about {username} is due and NO \
                 STREAM takes it \u{2014} none both delivers that type and \
                 covers {}.",
                subject.as_ref().map(describe_subject).unwrap_or_default()
            );
            return Ok(Emitted::default());
        }
        let event = self.event_of(&uri, &payload, subject.as_ref());
        let done = self.send_all(rt, &to, &event);
        tracing::info!(
            "caep: credential-change ({kind}, {change}) about {username} \
             went to {} of {} stream(s).",
            done.sent,
            done.streams
        );
        Ok(done)
    }

    // ---- the claims of tokens already issued -----------------------------

    /// The records of the realm's tokens that are neither spent nor
    /// revoked. They hold no token.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn live_tokens(&self) -> Vec<Json> {
        let register = &self.shared.deps.oauth.tokens.register;
        let skew = self.number("oauth2.clockSkewS") as f64;
        let now = Clock::now_ms(self) as f64 / 1000.0;
        let at = |token: &Json, name: &str| token[name].as_f64().unwrap_or(0.0);
        let live = |token: &Json| {
            let (exp, nbf) = (at(token, "exp"), at(token, "nbf"));
            token["revoked"] != json!(true)
                && (exp == 0.0 || exp + skew > now)
                && (nbf == 0.0 || nbf - skew <= now)
                && !register.is_revoked(token["jti"].as_str().unwrap_or(""))
        };
        let mut all = register.records_in(&realm::current_id());
        all.retain(|token| {
            !token["username"].as_str().unwrap_or("").is_empty() && live(token)
        });
        all
    }

    /// `liveClaimBearers(match)`: whoever holds a live token the change
    /// reaches, with the newest such token of each. It is said whether the
    /// token is an application's own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn bearers(
        &self,
        reaches: &dyn Fn(&Json, bool) -> bool,
    ) -> Vec<(Bearer, Json)> {
        let at = |token: &Json, name: &str| token[name].as_f64().unwrap_or(0.0);
        let mut newest: IndexMap<Bearer, Json> = IndexMap::new();
        for token in self.live_tokens() {
            let text = |name: &str| token[name].as_str().unwrap_or("");
            // `applicationOfToken()`: the client of a client_credentials
            // grant holds the token itself.
            let own = text("grant") == "client_credentials";
            if !reaches(&token, own) {
                continue;
            }
            let username = text("username").to_string();
            let who = if own {
                match text("client_id") {
                    "" => Bearer::Application(username),
                    client => Bearer::Application(client.to_string()),
                }
            } else {
                Bearer::Person(username)
            };
            let older = newest
                .get(&who)
                .is_some_and(|held| at(&token, "iat") <= at(held, "iat"));
            if !older {
                newest.insert(who, token);
            }
        }
        newest.into_iter().collect()
    }

    /// `claimsFanOut()` of a scope that is granted no more: a
    /// token-claims-change about each holder of a token that carries it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn scope_withdrawn(
        &self,
        rt: &Handle,
        of: &Withdrawn,
    ) -> Result<Emitted, StoreError> {
        let mut all = Emitted::default();
        let uri = format!("{CAEP_PREFIX}token-claims-change");
        if !self.acts_on("claims") || self.takers_of(&uri)?.is_empty() {
            return Ok(all);
        }
        let what = format!(
            "\"{}\" is no longer granted through {} on \"{}\"",
            of.scope, of.attribute, of.identifier
        );
        for (who, token) in self.bearers(&|token, _| of.reaches(token)) {
            let (subject, admin, user) = match &who {
                Bearer::Person(name) => (
                    Some(self.person(name)),
                    format!("{what} ({name}: scope)"),
                    "A permission that tokens already issued to you carry \
                     was withdrawn.",
                ),
                Bearer::Application(id) => (
                    application_subject(id, ""),
                    format!("{what} (the application {id}'s own token: scope)"),
                    "Claims in an access token already issued to this \
                     application changed.",
                ),
            };
            let done = self.protocol_event(
                rt,
                Raising {
                    protocol: "Applications",
                    uri: uri.clone(),
                    subject,
                    values: json!({ "claims": of.left_of(&token) }),
                    why: Reasons {
                        initiating_entity: "admin".into(),
                        admin,
                        user: user.into(),
                        ..Reasons::default()
                    },
                },
            )?;
            all.sent += done.sent;
            all.streams += done.streams;
        }
        Ok(all)
    }

    /// `pepPoliciesChanged(notice)`: to the streams the application owns
    /// that take it, about the application.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn policies_moved(
        &self,
        rt: &Handle,
        of: &PoliciesMoved,
    ) -> Result<Emitted, StoreError> {
        let uri = format!("{STS_PREFIX}pep-policies-changed");
        let mut to = Vec::new();
        for record in self.stores.records()? {
            let owner = self.owner_of(&record).map_err(StoreError)?;
            let own = owner
                .app
                .as_ref()
                .is_some_and(|app| app.identifier == of.application);
            if own && owner.delivered(&record).contains(&uri) {
                to.push(record);
            }
        }
        if to.is_empty() {
            return Ok(Emitted::default());
        }
        let values = json!({ "pep": of.pep, "changed": of.changed,
                             "sync_token": of.sync_token });
        let payload = Payload {
            body: events::generate(self.world(), &uri, &values),
            ..Payload::default()
        };
        let subject = application_subject(&of.application, "");
        let event = self.event_of(&uri, &payload, subject.as_ref());
        let done = self.send_all(rt, &to, &event);
        tracing::info!(
            "ssf: pep-policies-changed ({}) for the remote PEP \"{}\" \
             embedded in \"{}\" went to {} of {} stream(s).",
            of.changed.join(", "),
            of.pep,
            of.application,
            done.sent,
            done.streams
        );
        Ok(done)
    }

    // The streams that deliver a type, whomever they cover.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn takers_of(
        &self,
        uri: &str,
    ) -> Result<Vec<Object>, StoreError> {
        let mut out = Vec::new();
        for record in self.stores.records()? {
            let owner = self.owner_of(&record).map_err(StoreError)?;
            if owner.delivered(&record).iter().any(|one| one == uri) {
                out.push(record);
            }
        }
        Ok(out)
    }

    /// `kerberosTicketsInvalidated()`: about no subject, so to every stream
    /// that takes the type.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn tickets_invalidated(
        &self,
        rt: &Handle,
        values: &Json,
    ) -> Result<Emitted, StoreError> {
        let uri = format!("{STS_PREFIX}kerberos-tickets-invalidated");
        let to = self.takers_of(&uri)?;
        if to.is_empty() {
            return Ok(Emitted::default());
        }
        let payload = Payload {
            body: events::generate(self.world(), &uri, values),
            ..Payload::default()
        };
        let sent = self.send_all(rt, &to, &self.event_of(&uri, &payload, None));
        tracing::info!(
            "ssf: kerberos-tickets-invalidated for the {} realm went to {} \
             of {} stream(s).",
            values["realm"],
            sent.sent,
            sent.streams
        );
        Ok(sent)
    }

    /// `serviceKeyChanged(kind, notice)`: this service's own event for a key
    /// relying parties pin, to every stream of the realm that takes it, with
    /// the address to fetch again.
    #[tracing::instrument(level = "debug", skip(self, rt))]
    pub fn service_key_changed(
        &self,
        rt: &Handle,
        kind: &str,
        rotated: &str,
        reason: &str,
    ) -> Result<Emitted, StoreError> {
        let (name, member, path) = match kind {
            "federation" => (
                "federation-key-rotated",
                "entity_configuration_uri",
                "/.well-known/openid-federation",
            ),
            other => {
                return Err(StoreError(format!("no such kind of key: {other}")))
            }
        };
        let uri = format!("{STS_PREFIX}{name}");
        let id = realm::current_id();
        let mut values =
            json!({ "realm": id, "reason": reason, "rotated": rotated });
        values[member] = json!(format!("{}{path}", self.own_base_url()));
        let to = self.takers_of(&uri)?;
        if to.is_empty() {
            tracing::debug!("ssf: a {name} is due and no stream takes it.");
            return Ok(Emitted::default());
        }
        let payload = Payload {
            body: generate(self.world(), &uri, &values),
            ..Payload::default()
        };
        let sent = self.send_all(rt, &to, &self.event_of(&uri, &payload, None));
        tracing::info!(
            "ssf: {name} for the \"{id}\" realm went to {} of {} stream(s).",
            sent.sent,
            sent.streams
        );
        Ok(sent)
    }

    /// `emitProtocolEvent(asked)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn protocol_event(
        &self,
        rt: &Handle,
        asked: Raising<'_>,
    ) -> Result<Emitted, StoreError> {
        let Raising {
            protocol,
            uri,
            subject,
            values,
            why,
        } = asked;
        let short = uri.strip_prefix(CAEP_PREFIX).unwrap_or(&uri).to_string();
        let payload = caep::build_payload(self.world(), &uri, &values, &why);
        let verdict = validate_event(&uri, &Json::Object(payload.body.clone()));
        if !verdict.ok() {
            tracing::warn!(
                "{}ssf: a CAEP {short} from {protocol} is not a valid event \
                 and was not sent: {}",
                tag(codes::STS_SSF_0074),
                verdict.errors.join(" ")
            );
            return Ok(Emitted::default());
        }
        let to = self.takers(&uri, subject.as_ref())?;
        if to.is_empty() {
            tracing::info!(
                "ssf: a {short} from {protocol} is due about {} and NO \
                 STREAM takes it.",
                subject.as_ref().map(describe_subject).unwrap_or_default()
            );
            return Ok(Emitted::default());
        }
        let session = subject.as_ref().map(caep::session_id_of);
        self.audit(json!({
            "action": "caep.event.emit", "protocol": "CAEP",
            "target": session.unwrap_or(""),
            "summary": format!("A CAEP {short} was emitted for {protocol}"),
            "detail": { "type": uri, "streams": to.len(), "via": protocol },
        }));
        let event = self.event_of(&uri, &payload, subject.as_ref());
        Ok(self.send_all(rt, &to, &event))
    }
}

// The last five notes are kept.
fn no_taker(row: &mut Object, short: &str) {
    let notes = row.entry("notes").or_insert_with(|| json!([]));
    if let Some(notes) = notes.as_array_mut() {
        notes.push(json!(format!("A {short} was due and no stream takes it.")));
        let over = notes.len().saturating_sub(5);
        notes.drain(..over);
    }
}

/// The session core's one observer. It holds the family weakly: the family
/// holds the sessions.
pub(super) struct Watching(pub Weak<Ssf>);

impl SessionObserver for Watching {
    // A hot path (every presented session), so it carries no span.
    fn notice(
        &self,
        notice: &Json,
        request: Option<&Request>,
    ) -> Result<(), String> {
        let Some(ssf) = self.0.upgrade() else {
            return Ok(());
        };
        let here = ssf.here("http");
        if !here.on("ssf.enabled") {
            return Ok(());
        }
        let agent = request.map_or(String::new(), |r| r.user_agent.clone());
        let runtime = Handle::try_current().map_err(|e| e.to_string())?;
        // The register is a record of what sessions did, so it is written
        // once they did it: two requests of one session would otherwise be
        // two edits of one row, and the later of the two be refused.
        let notice = notice.clone();
        unit::after_commit(move || {
            let due = match here.session_changed(&notice, &agent) {
                Ok(Some(due)) => due,
                Ok(None) => return,
                Err(e) => return failed(&e),
            };
            here.after(
                &runtime,
                "an event of a session is the receivers' and not the sign-in's",
                |here| async move {
                    let me = here.clone();
                    let sent =
                        here.apart(move |rt| me.session_event(rt, &due)).await;
                    if let Some(Err(e)) = sent {
                        failed(&e);
                    }
                },
            );
        });
        Ok(())
    }
}

fn failed(why: &StoreError) {
    tracing::error!(
        "{}caep: automatic emission failed: {why}",
        tag(codes::STS_SSF_0056)
    );
}

// What GNAP says of itself, sent once its operation is kept.
fn of_gnap(ssf: &Weak<Ssf>, runtime: &Handle, said: ProtocolEvent) {
    let Some(ssf) = ssf.upgrade() else {
        return;
    };
    let here = ssf.here("http");
    if !here.on("ssf.enabled") {
        return;
    }
    here.after(
        runtime,
        "an event of a grant is the receivers' and not the grant's",
        |here| async move {
            let me = here.clone();
            let sent = here.apart(move |rt| me.grant_event(rt, &said)).await;
            if let Some(Err(e)) = sent {
                tracing::error!(
                    "{}ssf: a CAEP event from GNAP could not be delivered: \
                     {e}",
                    tag(codes::STS_SSF_0075)
                );
            }
        },
    );
}

impl Ssf {
    /// `accessRequestFinished()`: an access request that ended, to the
    /// streams its application owns and takes the event on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn access_request_finished(&self, said: Finished) {
        let here = self.here("http");
        if !here.on("ssf.enabled") {
            return;
        }
        let me = here.clone();
        let sent = here.apart(move |rt| me.request_finished(rt, &said)).await;
        if let Some(Err(e)) = sent {
            tracing::error!(
                "{}ssf: access-request-finished could not be sent: {e}",
                tag(codes::STS_SSF_0169)
            );
        }
    }
}

impl Here {
    fn request_finished(
        &self,
        rt: &Handle,
        said: &Finished,
    ) -> Result<(), StoreError> {
        let uri = format!("{STS_PREFIX}access-request-finished");
        let values = json!({ "task_id": said.task, "status": said.status,
                             "status_endpoint": said.status_endpoint,
                             "event_timestamp": said.at_s });
        let payload = Payload {
            body: generate(self.world(), &uri, &values),
            common: None,
            opt_move_counted: false,
        };
        let mut to = Vec::new();
        for record in self.takers_of(&uri)? {
            let owner = self.owner_of(&record).map_err(StoreError)?;
            if owner
                .app
                .is_some_and(|app| app.identifier == said.application)
            {
                to.push(record);
            }
        }
        if to.is_empty() {
            return Ok(());
        }
        let subject = application_subject(&said.application, "");
        let event = self.event_of(&uri, &payload, subject.as_ref());
        let done = self.send_all(rt, &to, &event);
        tracing::info!(
            "ssf: access-request-finished ({}) for {} went to {} of {} \
             stream(s) of \"{}\".",
            said.status,
            said.task,
            done.sent,
            done.streams,
            said.application
        );
        Ok(())
    }
}

/// Installs it, and what sends GNAP's events.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn watch(ssf: &Arc<Ssf>) {
    let of = Arc::downgrade(ssf);
    ssf.shared.deps.oauth.gnap.transmit_through(Box::new(
        move |runtime, said| of_gnap(&of, runtime, said),
    ));
    let sessions = &ssf.shared.deps.sessions;
    sessions.set_session_observer(Arc::new(Watching(Arc::downgrade(ssf))));
}
