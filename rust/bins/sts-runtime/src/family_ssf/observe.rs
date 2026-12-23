// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS SERVICE SAYS OF ITSELF: CAEP's events of a session
//! (`caepAutoEmit()`) and RISC's of an account (`emitRiscAccountAct()`),
//! each sent to every stream that asked for its type and covers whom it is
//! about.
//!
//! A session's change is written to the register once it is kept and before
//! it is answered; the events are built and signed after it, on the
//! blocking pool, so a sign-in never waits for a receiver's.

use std::sync::{Arc, Weak};

use serde_json::{json, Value as Json};
use sts_authn::ports::{Request, SessionObserver};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit;
use sts_ssf::application_sessions;
use sts_ssf::caep::{self, Principal, SessionDue, SessionNotice};
use sts_ssf::events::{self, CAEP_PREFIX, RISC_PREFIX};
use sts_ssf::ports::Random as _;
use sts_ssf::register::{self, Payload, Reasons, StoreError};
use sts_ssf::risc::{AccountDue, AccountNotice, ActContext, Risc};
use sts_ssf::streams::StreamStore as _;
use sts_ssf::subjects::describe_subject;
use sts_ssf::transmit::Event;
use tokio::runtime::Handle;

use super::here::Here;
use super::stores::Object;
use super::Ssf;
use crate::family_gnap::signals::ProtocolEvent;

/// What an event came to.
#[derive(Clone, Copy, Default)]
pub(super) struct Emitted {
    pub sent: usize,
    pub streams: usize,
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
        for record in self.stores.records()? {
            let owner = self.owner_of(&record).map_err(StoreError)?;
            let takes = owner.delivered(&record).iter().any(|one| one == uri);
            let covers = || {
                sts_ssf::owner::covers(
                    self.world(),
                    self,
                    &owner,
                    &record,
                    subject,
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

    /// `emitProtocolEvent()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn protocol_event(
        &self,
        rt: &Handle,
        protocol: &str,
        said: &ProtocolEvent,
    ) -> Result<Emitted, StoreError> {
        let world = self.world();
        let uri = format!("{CAEP_PREFIX}{}", said.kind);
        let why = Reasons {
            initiating_entity: said.entity.clone(),
            admin: said.reason.clone(),
            user: said.reason.clone(),
            ..Reasons::default()
        };
        let payload = caep::build_payload(world, &uri, &said.values, &why);
        let body = Json::Object(payload.body.clone());
        let verdict = events::validate_event(&uri, &body);
        if !verdict.errors.is_empty() {
            tracing::warn!(
                "{}ssf: a CAEP {} from {protocol} is not a valid event and \
                 was not sent: {}",
                tag(codes::STS_SSF_0074),
                said.kind,
                verdict.errors.join(" ")
            );
            return Ok(Emitted::default());
        }
        let mut subject = json!({ "format": "complex" });
        let sub = match said.username.as_str() {
            "" => String::new(),
            name => world.people.subject_for_name(name),
        };
        if !sub.is_empty() {
            subject["user"] = json!({
                "format": "iss_sub",
                "iss": self.issuer(said.base.as_deref()), "sub": sub,
            });
        }
        subject["session"] = json!({ "format": "opaque", "id": said.session });
        let to = self.takers(&uri, Some(&subject))?;
        if to.is_empty() {
            tracing::info!(
                "ssf: a {} from {protocol} is due about {} and NO STREAM \
                 takes it.",
                said.kind,
                describe_subject(&subject)
            );
            return Ok(Emitted::default());
        }
        self.audit(json!({
            "action": "caep.event.emit", "protocol": "CAEP",
            "channel": "http", "target": said.session,
            "summary": format!(
                "A CAEP {} was emitted for {protocol}", said.kind),
            "detail": { "type": uri, "streams": to.len(), "via": protocol },
        }));
        let event = self.event_of(&uri, &payload, Some(&subject));
        Ok(self.send_all(rt, &to, &event))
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
            let sent = here
                .apart(move |rt| me.protocol_event(rt, "GNAP", &said))
                .await;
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
