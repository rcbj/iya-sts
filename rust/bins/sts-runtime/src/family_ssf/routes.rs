// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TRANSMITTER'S ENDPOINTS (SSF 1.0 sections 7 and 8, RFC 8936), as
//! `registerRoutes()` of `ssf/ssf.ts` answers them.
//!
//! Each asks in Node's order: whether the family is on, who the caller is,
//! whether the body is JSON, whether the stream is theirs, and only then
//! does what was asked.

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_credentials::js;
use sts_ssf::auth::{self, Caller, Need};
use sts_ssf::receivers;
use sts_ssf::register::Payload;
use sts_ssf::streams::{
    self, Asker, Rules, StreamRefusal, StreamStore as _, SubjectChange,
};
use sts_ssf::subjects::describe_subject;
use sts_ssf::transmit::{Event, NewStatus};
use sts_ssf::{events, owner, queue};
use tokio::runtime::Handle;

use super::here::Here;
use super::stores::{field, Object};
use super::wire::{
    broken, document, empty, not_allowed, not_done, refuse, Arrived,
};

pub(super) const WELL_KNOWN: &str = "/.well-known/ssf-configuration";

const NOT_JSON: &str = "The request body is not JSON.";

/// What every step of a route may end in.
type Step<T> = Result<T, Box<Response>>;

// Either way it is the answer.
fn either(done: Step<Response>) -> Response {
    done.unwrap_or_else(|refused| *refused)
}

fn text(body: &Json, name: &str) -> String {
    js::string_or(body.get(name), "")
}

impl Here {
    // `offCheck()`: 501 and not 404.
    fn is_on(&self) -> Step<()> {
        if self.on("ssf.enabled") {
            return Ok(());
        }
        Err(refuse(
            codes::STS_SSF_0001,
            501,
            "invalid_request",
            "The Shared Signals Framework is turned off on this service \
             (ssf.enabled). The routes stay registered and answer 501 rather \
             than 404, because the feature being off and the URL being wrong \
             are different sentences to a client. \
             /.well-known/ssf-configuration still answers, so a receiver can \
             discover that this service speaks SSF and is not currently \
             doing it.",
        )
        .into())
    }

    fn gate(&self, rt: &Handle, sent: &Arrived, need: Need) -> Step<Caller> {
        self.authenticate(rt, sent, need)
            .map_err(|no| not_allowed(&no).into())
    }

    fn body(sent: &Arrived, more: &str) -> Step<Json> {
        sent.json().ok_or_else(|| {
            refuse(
                codes::STS_SSF_0011,
                400,
                "invalid_request",
                &format!("{NOT_JSON}{more}"),
            )
            .into()
        })
    }

    // `ownedStream()`: somebody else's is not there.
    fn owned(&self, by: &Caller, id: &str, hint: &str) -> Step<Object> {
        streams::change(self.stores.as_ref(), id, |unit| {
            streams::owned_activity(self.world(), unit, id, &by.principal)
        })
        .map_err(|e| broken(&e.to_string()))?
        .map_err(|mut no| {
            if !hint.is_empty() {
                no.errors.push(hint.to_string());
            }
            not_done(&no).into()
        })
    }

    /// `streamView()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, base: &str, record: &Object) -> Result<Json, String> {
        let owner = self.owner_of(record)?;
        let poll = format!("{base}/ssf/poll");
        Ok(streams::configuration(self.world(), &owner, record, &poll).into())
    }

    fn shown(&self, sent: &Arrived, record: &Object) -> Step<Json> {
        self.view(&sent.base, record).map_err(|e| broken(&e).into())
    }

    // An act on one stream as its owner may make it.
    fn act<T>(
        &self,
        sent: &Arrived,
        record: &Object,
        mut work: impl FnMut(
            Rules<'_>,
            &mut streams::StreamUnit,
        ) -> Result<T, StreamRefusal>,
    ) -> Step<T> {
        let owner = self.owner_of(record).map_err(|e| broken(&e))?;
        let issuer = self.issuer(Some(&sent.base));
        let endpoints = self.endpoints();
        let rules = Rules {
            world: self.world(),
            reach: self,
            endpoints: &endpoints,
            issuer: &issuer,
            owner: &owner,
        };
        let id = field(record, "stream_id");
        streams::change(self.stores.as_ref(), &id, |unit| work(rules, unit))
            .map_err(|e| broken(&e.to_string()))?
            .map_err(|no| not_done(&no).into())
    }

    fn done_by(&self, by: &Caller, mut row: Json) {
        row["actor"] = json!(by.principal);
        self.audit(row);
    }

    // ---- the metadata ----------------------------------------------------

    /// `metadata(req)`: the transmitter configuration, of the ambient realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn metadata(&self, base: &str) -> Json {
        let world = self.world();
        let at = |path: &str| format!("{base}/ssf{path}");
        let defaults = self.text("ssf.defaultSubjects").to_uppercase();
        let mut out = json!({
            "spec_version": "1_0",
            "issuer": self.issuer(Some(base)),
            "jwks_uri": format!("{base}/oauth2/jwks"),
            "delivery_methods_supported": streams::offered_methods(world),
            "configuration_endpoint": at("/stream"),
            "status_endpoint": at("/status"),
            "add_subject_endpoint": at("/subjects/add"),
            "remove_subject_endpoint": at("/subjects/remove"),
            "verification_endpoint": at("/verify"),
            "default_subjects":
                if defaults.is_empty() { "ALL" } else { &defaults },
            "authorization_schemes": auth::schemes_for_metadata(world),
        });
        let critical = streams::critical_members(world);
        if !critical.is_empty() {
            out["critical_subject_members"] = json!(critical);
        }
        out
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn configuration(&self, _: &Handle, sent: &Arrived) -> Response {
        document(200, &self.metadata(&sent.base))
    }

    // The document of an issuer that has a path (SSF 1.0 section 7.2).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn configuration_at(&self, _: &Handle, sent: &Arrived) -> Response {
        let rest = sent.path.strip_prefix(WELL_KNOWN).unwrap_or("");
        let rest = sts_http::cors::percent_decode_strict(rest)
            .unwrap_or_else(|| rest.to_string());
        let asked = format!("/{}", rest.trim_matches('/'));
        let prefix = self.shared.deps.registry.current_prefix();
        let origin = sent.base.strip_suffix(&prefix).unwrap_or(&sent.base);
        let found =
            self.shared.deps.registry.list().into_iter().find_map(|r| {
                realm::run_sync(r, || {
                    let here = self.shared.deps.registry.current_prefix();
                    let doc = self.metadata(&format!("{origin}{here}"));
                    let issuer = doc["issuer"].as_str().unwrap_or("");
                    let path = axum::http::Uri::try_from(issuer)
                        .map(|uri| uri.path().trim_end_matches('/').to_string())
                        .unwrap_or_default();
                    (path == asked).then_some(doc)
                })
            });
        match found {
            Some(doc) => document(200, &doc),
            None => refuse(
                codes::STS_SSF_0103,
                404,
                "invalid_request",
                &format!(
                    "No transmitter here has an issuer whose path is \
                     \"{asked}\". The document for an issuer with a path is \
                     at {WELL_KNOWN} followed by that path (SSF 1.0 section \
                     7.2); the default realm's is {WELL_KNOWN} itself, and a \
                     realm's is {WELL_KNOWN}/realm/<id>."
                ),
            ),
        }
    }

    // ---- the streams -----------------------------------------------------

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn create(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_create(rt, sent))
    }

    fn pep_member(sent: &Arrived) -> Step<String> {
        // Several headers are one that no name can be.
        let all: Vec<&str> = sent
            .headers
            .get_all("x-iya-pep-name")
            .iter()
            .map(|v| v.to_str().unwrap_or(","))
            .collect();
        let given = (!all.is_empty()).then(|| all.join(","));
        auth::pep_member(given.as_deref()).map_err(|no| not_allowed(&no).into())
    }

    fn try_create(&self, rt: &Handle, sent: &Arrived) -> Step<Response> {
        self.is_on()?;
        let by = self.gate(rt, sent, Need::Write)?;
        let pep_member = Self::pep_member(sent)?;
        let body = Self::body(
            sent,
            " A Stream Configuration is a JSON object; see \
             /.well-known/ssf-configuration for what this transmitter \
             supports.",
        )?;
        let endpoints = self.endpoints();
        let delivery = &body["delivery"];
        if delivery["method"] == json!(streams::DELIVERY_PUSH) {
            use sts_ssf::streams::Endpoints as _;
            let url = js::string_or_empty(delivery.get("endpoint_url"));
            if let Some((code, why)) = endpoints.problem(&url) {
                return Err(refuse(
                    code,
                    400,
                    "invalid_request",
                    &format!(
                        "delivery.endpoint_url cannot be dialled by this \
                         transmitter: {why}. It is refused now rather than \
                         at delivery time, because a stream that is accepted \
                         and then silently delivers nothing is the worst \
                         outcome available here."
                    ),
                )
                .into());
            }
        }
        let owner = owner::receiver(self, &by.principal)
            .map_err(|e| broken(&e.to_string()))?;
        let issuer = self.issuer(Some(&sent.base));
        let rules = Rules {
            world: self.world(),
            reach: self,
            endpoints: &endpoints,
            issuer: &issuer,
            owner: &owner,
        };
        let asker = Asker {
            who: by.who.clone(),
            pep_member,
            internal: None,
        };
        let mut made = None;
        self.stores
            .create(&by.principal, &mut |held| {
                let done = streams::create_stream(rules, &asker, &body, held);
                let row = done.as_ref().ok().cloned();
                made = Some(done);
                row
            })
            .map_err(|e| broken(&e.to_string()))?;
        let record = made
            .ok_or_else(|| broken("no stream was made"))?
            .map_err(|no| not_done(&no))?;
        if !by.principal.is_empty() {
            self.seen(&by.principal);
        }
        let method = record["delivery"]["method"].as_str().unwrap_or("");
        self.done_by(
            &by,
            json!({
                "action": "ssf.stream.create",
                "target": record["stream_id"],
                "summary": format!(
                    "A Shared Signals stream was created over {}",
                    streams::delivery_name(method)),
                "detail": {
                    "events": record["events_delivered"],
                    "endpoint": record["delivery"].get("endpoint_url"),
                },
            }),
        );
        // The register may have changed whose application it is.
        Ok(document(201, &self.shown(sent, &record)?))
    }

    // `applications.seen()`: the receiver, in the register of applications.
    fn seen(&self, principal: &str) {
        let shared = &self.shared;
        let detail = json!({
            "identifier": principal,
            "kind": "ssf-receiver",
            "protocol": "SSF",
            "fields": { "ssfReceiverId": principal },
        });
        let kept = shared.door.act(
            |_| Ok(shared.registers.apps.seen(&detail).is_some()),
            || "the directory never held still",
        );
        match kept {
            Ok(kept) => tracing::debug!(kept, "ssf: a receiver seen"),
            Err(why) => tracing::warn!("ssf: a receiver was not seen: {why}"),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read_streams(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_read(rt, sent))
    }

    fn try_read(&self, rt: &Handle, sent: &Arrived) -> Step<Response> {
        self.is_on()?;
        let by = self.gate(rt, sent, Need::Read)?;
        let member = Self::pep_member(sent)?;
        let id = sent.asked("stream_id");
        if !id.is_empty() {
            let hint = "A GET with no stream_id lists every stream this \
                        receiver holds.";
            let record = self.owned(&by, &id, hint)?;
            return Ok(document(200, &self.shown(sent, &record)?));
        }
        let view = self.stores.streams.in_realm(&realm::current_id());
        let mine = view.pick(|_, row| {
            row.as_object().is_some_and(|row| {
                owner::owned_by(row, &by.principal)
                    && (member.is_empty() || field(row, "pepMember") == member)
            })
        });
        let mut out = Vec::new();
        for (id, _) in mine {
            // One deleted meanwhile is not listed.
            if let Ok(record) = self.owned(&by, &id, "") {
                out.push(self.shown(sent, &record)?);
            }
        }
        Ok(document(200, &Json::Array(out)))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn replace(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_update(rt, sent, true))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn merge(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_update(rt, sent, false))
    }

    // `body.stream_id`, or the query's.
    fn id_of(sent: &Arrived, body: &Json) -> String {
        js::string_or(body.get("stream_id"), &sent.asked("stream_id"))
    }

    fn try_update(
        &self,
        rt: &Handle,
        sent: &Arrived,
        replace: bool,
    ) -> Step<Response> {
        self.is_on()?;
        let by = self.gate(rt, sent, Need::Write)?;
        let body = Self::body(sent, "")?;
        let id = Self::id_of(sent, &body);
        let hint = "The id goes in the body as stream_id, or in the query \
                    string.";
        let record = self.owned(&by, &id, hint)?;
        let record = self.act(sent, &record, |rules, unit| {
            streams::update_stream(rules, unit, &id, &body, replace)
        })?;
        self.done_by(
            &by,
            json!({
                "action": "ssf.stream.update", "target": id,
                "summary": format!(
                    "A Shared Signals stream was {}",
                    if replace { "replaced" } else { "merged" }),
                "detail": { "events": record["events_delivered"] },
            }),
        );
        Ok(document(200, &self.shown(sent, &record)?))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn delete(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_delete(rt, sent))
    }

    fn try_delete(&self, rt: &Handle, sent: &Arrived) -> Step<Response> {
        self.is_on()?;
        let by = self.gate(rt, sent, Need::Write)?;
        let body = sent.json().unwrap_or_else(|| json!({}));
        let id = Self::id_of(sent, &body);
        self.owned(&by, &id, "")?;
        self.remove_stream(&id).map_err(|e| broken(&e))?;
        self.done_by(
            &by,
            json!({
                "action": "ssf.stream.delete", "target": id,
                "summary": "A Shared Signals stream was deleted",
            }),
        );
        Ok(empty(StatusCode::NO_CONTENT))
    }

    // ---- the status ------------------------------------------------------

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read_status(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_status(rt, sent))
    }

    fn try_status(&self, rt: &Handle, sent: &Arrived) -> Step<Response> {
        self.is_on()?;
        let by = self.gate(rt, sent, Need::Read)?;
        let record = self.owned(&by, &sent.asked("stream_id"), "")?;
        Ok(document(200, &status_of(&record)))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn write_status(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_set_status(rt, sent))
    }

    fn try_set_status(&self, rt: &Handle, sent: &Arrived) -> Step<Response> {
        self.is_on()?;
        let by = self.gate(rt, sent, Need::Write)?;
        let body = Self::body(sent, "")?;
        let id = text(&body, "stream_id");
        let record = self.owned(&by, &id, "")?;
        let to = NewStatus {
            status: &text(&body, "status"),
            reason: &text(&body, "reason"),
            for_health: false,
        };
        let changed = self
            .change_status(rt, &record, to)
            .map_err(|no| not_done(&no))?;
        let now = &changed.record;
        self.done_by(
            &by,
            json!({
                "action": "ssf.stream.status", "target": id,
                "summary": format!(
                    "The stream is now {}", field(now, "status")),
                "detail": {
                    "reason": now["statusReason"],
                    "streamUpdated": match &changed.announced {
                        Some(Ok(_)) => "sent",
                        Some(Err(no)) => &no.why,
                        None => "none",
                    },
                },
            }),
        );
        Ok(document(200, &status_of(now)))
    }

    // ---- the subjects ----------------------------------------------------

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn add_subject(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_add(rt, sent))
    }

    fn try_add(&self, rt: &Handle, sent: &Arrived) -> Step<Response> {
        self.is_on()?;
        let by = self.gate(rt, sent, Need::Write)?;
        let body = Self::body(sent, "")?;
        let id = text(&body, "stream_id");
        let record = self.owned(&by, &id, "")?;
        let subject = &body["subject"];
        let verified = body["verified"] != json!(false);
        let critical = streams::critical_members(self.world());
        self.act(sent, &record, |rules, unit| {
            streams::add_subject(rules, unit, &id, subject, verified, &critical)
        })?;
        self.done_by(
            &by,
            json!({
                "action": "ssf.subject.change", "target": id,
                "summary": format!("A subject was added to {id}"),
                "detail": { "subject": describe_subject(subject),
                            "verified": verified },
            }),
        );
        Ok(empty(StatusCode::OK))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn remove_subject(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_remove(rt, sent))
    }

    fn try_remove(&self, rt: &Handle, sent: &Arrived) -> Step<Response> {
        self.is_on()?;
        let by = self.gate(rt, sent, Need::Write)?;
        let body = Self::body(sent, "")?;
        let id = text(&body, "stream_id");
        let record = self.owned(&by, &id, "")?;
        let subject = &body["subject"];
        let done = self.act(sent, &record, |rules, unit| {
            streams::remove_subject(rules.world, unit, &id, subject)
        })?;
        self.done_by(
            &by,
            json!({
                "action": "ssf.subject.change", "target": id,
                "summary": format!("A subject was removed from {id}"),
                "detail": { "subject": describe_subject(subject),
                            "wasThere": done == SubjectChange::Removed },
            }),
        );
        Ok(empty(StatusCode::NO_CONTENT))
    }

    // ---- verification and poll -------------------------------------------

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verify(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_verify(rt, sent))
    }

    // The event is signed and queued before the answer, and pushed after
    // it; Node does all of it after. What becomes of it is the stream's to
    // say either way.
    fn try_verify(&self, rt: &Handle, sent: &Arrived) -> Step<Response> {
        self.is_on()?;
        let by = self.gate(rt, sent, Need::Write)?;
        let body = Self::body(sent, "")?;
        let id = text(&body, "stream_id");
        self.owned(&by, &id, "")?;
        let asked = streams::change(self.stores.as_ref(), &id, |unit| {
            unit.record.as_mut().map(|record| {
                streams::ask_verification(self.world(), record)
                    .map(|()| record.clone())
            })
        })
        .map_err(|e| broken(&e.to_string()))?;
        let record = match asked {
            Some(Ok(record)) => record,
            Some(Err(no)) => {
                let after = no.retry_after_s;
                let status = if after.is_some() { 429 } else { 400 };
                let mut out =
                    refuse(no.code, status, "invalid_request", &no.why);
                if let Some(seconds) = after {
                    out.headers_mut().insert(
                        axum::http::header::RETRY_AFTER,
                        seconds.into(),
                    );
                }
                return Err(out.into());
            }
            None => return Err(broken("the stream is gone").into()),
        };
        let mut said = Object::new();
        if let Some(state) = body["state"].as_str().filter(|s| !s.is_empty()) {
            said.insert("state".to_string(), json!(state));
        }
        let event = Event {
            uri: format!("{}verification", events::SSF_PREFIX),
            payload: Payload {
                body: said,
                ..Payload::default()
            },
            ..Event::default()
        };
        if let Err(no) = self.transmit(rt, &record, &event) {
            tracing::debug!("ssf: no verification on {id}: {}", no.why);
        }
        Ok(empty(StatusCode::NO_CONTENT))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn poll(&self, rt: &Handle, sent: &Arrived) -> Response {
        either(self.try_poll(rt, sent))
    }

    fn try_poll(&self, rt: &Handle, sent: &Arrived) -> Step<Response> {
        self.is_on()?;
        let early = sent.json();
        let id = Self::id_of(sent, early.as_ref().unwrap_or(&Json::Null));
        // One of this service's own streams is the surface's alone, and is
        // told before anybody's credential is.
        let own = self.stream(&id).filter(owner::is_internal);
        let record = match own {
            Some(record) => {
                if !receivers::authorizes_poll(
                    self.world(),
                    &realm::current_id(),
                    &record,
                    &self.receiver_secrets(),
                    sent.header("authorization"),
                ) {
                    return Err(refuse(
                        codes::STS_SSF_0145,
                        401,
                        "access_denied",
                        &format!(
                            "Stream {id} is one of this service's own \
                             receiver streams, and only that receiver holds \
                             the credential a poll of it presents."
                        ),
                    )
                    .into());
                }
                record
            }
            None => {
                let need =
                    auth::need_of_poll(early.as_ref().unwrap_or(&Json::Null));
                let by = self.gate(rt, sent, need)?;
                Self::body(sent, "")?;
                self.owned(
                    &by,
                    &id,
                    "RFC 8936 has no stream_id member \u{2014} a real poll \
                     endpoint is per stream, and this transmitter publishes \
                     one URL, so the id goes in the body or the query \
                     string. The stream configuration says so in \
                     delivery.endpoint_url.",
                )?
            }
        };
        let method = record["delivery"]["method"].as_str().unwrap_or("");
        if method != streams::DELIVERY_POLL {
            let to =
                js::string_or_empty(record["delivery"].get("endpoint_url"));
            return Err(refuse(
                codes::STS_SSF_0021,
                400,
                "invalid_request",
                &format!(
                    "Stream {id} is a PUSH stream ({method}), so its events \
                     are POSTed to {to} and there is nothing here to \
                     collect. Change the delivery method on the stream first."
                ),
            )
            .into());
        }
        let owner = self.owner_of(&record).map_err(|e| broken(&e))?;
        let asked = early.unwrap_or_else(|| json!({}));
        let polled = self
            .stores
            .collect(&id, |unit| {
                queue::poll(self.world(), &owner, unit, &asked)
            })
            .ok_or_else(|| broken("the stream ran no change"))?;
        Ok(document(200, &polled.document().into()))
    }
}

fn status_of(record: &Object) -> Json {
    json!({
        "stream_id": record["stream_id"],
        "status": record["status"],
        "reason": record.get("statusReason"),
    })
}
