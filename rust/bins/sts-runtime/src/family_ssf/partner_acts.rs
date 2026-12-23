// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ADMINISTRATOR DOES ABOUT A PARTNER'S SIGNALS
//! (`ssf_transmitters.ts`' `act()`): the partner's configuration
//! discovered, this realm's stream there made, read, changed, verified,
//! polled and deleted, and a sign-in the partner blocked let in again; and
//! what a page shows of it.
//!
//! **NO PARTNER IS ASKED WHILE ANYTHING IS HELD** ([`crate::let_go`]). An
//! act reads the relationship and the stream's row ([`Read`]), lets go,
//! asks, and writes only where both are still what it read
//! ([`Here::stands`]); otherwise it is refused as a conflict and nothing of
//! the answer is kept. What was CHANGED at the partner by then is undone
//! there ([`crate::remote_intents`]), and so is one that could not be
//! recorded.

use std::sync::Arc;
use std::time::Duration;

use hyper::Method;
use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{release_unless_committed, ClaimRefused};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_directory::{Entry, EntryExt};
use sts_federation::record::Record;
use sts_federation::rules;
use sts_registers::applications::checks::validation::json_parse;
use sts_ssf::ports::{Clock as _, Random as _};
use sts_ssf::transmitters::{self, adopt_stream};
use sts_ssf::{model, owner, partner_stream as stream, queue, streams};
use tokio::runtime::Handle;

use super::dial::{Credential, Heard};
use super::here::Here;
use super::partner::block_key;
use super::stores::{field, object, Object};
use super::Ssf;
use crate::family_federation::record_of;
use crate::let_go::while_nothing_is_held;
use crate::remote_intents::{Act, NotSettled, Recovered, RemoteIntents, Told};

/// What an act came to: the answer, or why not and under which code.
pub(crate) type Acted = Result<Json, (ErrorCode, Vec<String>)>;
type Refusal = (ErrorCode, Vec<String>);

const LANE: &str = "ssf.stream";
const CREATE: &str = "ssf.create-stream";
const CHANGE: &str = "ssf.change-stream";
const DELETE: &str = "ssf.delete-stream";

/// `ACTIONS`.
const ACTIONS: [&str; 13] = [
    "signals-discover",
    "signals-create-stream",
    "signals-read-stream",
    "signals-update-stream",
    "signals-replace-stream",
    "signals-delete-stream",
    "signals-read-status",
    "signals-set-status",
    "signals-add-subject",
    "signals-remove-subject",
    "signals-verify",
    "signals-poll-now",
    "signals-unblock",
];

/// What an act takes from the relationship: who is asked, as whom, and for
/// what.
const RELIED_ON: [&str; 15] = [
    "fedRole",
    "fedProtocol",
    "fedPeer",
    "fedSignalsEnabled",
    "fedSignalsIssuer",
    "fedSignalsDelivery",
    "fedSignalsEvents",
    "fedSignalsBearer",
    "fedSignalsClientId",
    "fedSignalsClientSecret",
    "fedSignalsTokenUrl",
    "fedSignalsScope",
    "fedTokenUrl",
    "fedClientId",
    "fedClientSecret",
];

/// How often another process's poll is looked at again, waiting for it.
const POLL_LOOK: Duration = Duration::from_millis(250);
/// How long the claim on one version of a stream stands: longer than the
/// row that follows it needs to reach every node.
const VERSION_MS: f64 = 10.0 * 60.0 * 1000.0;

fn refused<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Refusal> {
    Err((code, vec![why.into()]))
}

/// What an act read, and relies on.
struct Read {
    id: String,
    record: Record,
    credential: Credential,
    row: Object,
}

impl Read {
    // The endpoint of the partner's a stream's own request goes to.
    fn endpoint(&self, name: &str) -> String {
        stream::endpoint_of(&self.row, name)
    }

    fn stream_url(&self, name: &str) -> String {
        stream::endpoint_for_stream(&self.row, name)
    }

    fn events(&self) -> Vec<String> {
        self.record.list("fedSignalsEvents").to_vec()
    }
}

fn relied_on(record: &Record) -> Vec<Vec<String>> {
    let named = RELIED_ON.iter();
    named.map(|name| record.list(name).to_vec()).collect()
}

/// A conflict, for the administrator to look at and ask again.
fn changed_meanwhile(id: &str) -> Refusal {
    let why = format!(
        "The relationship {id} or its stream was changed while the partner \
         was asked, so nothing was kept here. Look at it and try again."
    );
    (codes::STS_SSF_0113, vec![why])
}

fn removed_meanwhile(id: &str) -> Refusal {
    let why = format!(
        "The relationship {id} was removed while the partner was asked, so \
         nothing was kept here. What the partner made without its being \
         recorded, if anything, is named by the audit log and is to be \
         removed at the partner."
    );
    (codes::STS_SSF_0113, vec![why])
}

impl Here {
    fn partner_state(&self, id: &str) -> Object {
        let held = self.stores.partner_streams.get(id).map(object);
        held.unwrap_or_else(|| stream::fresh(id, self.now_ms()))
    }

    fn entry_of(&self, id: &str) -> Option<Entry> {
        let all = self.relationships();
        let named = |e: &&Entry| !id.is_empty() && e.first("cn") == Some(id);
        all.iter().find(named).cloned()
    }

    fn reading(&self, id: &str) -> Result<Read, Refusal> {
        // The families' own copy, which the end of a call does not refill.
        self.shared.door.refresh();
        let found = self.entry_of(id).map(|e| (record_of(&e), e));
        let Some((record, entry)) = found.filter(|(r, _)| r.is_relying())
        else {
            return refused(
                codes::STS_SSF_0113,
                format!(
                    "There is no service-provider-side federation \
                     relationship \"{id}\" in this realm."
                ),
            );
        };
        Ok(Read {
            id: id.to_string(),
            credential: self.credential_of(&entry),
            row: self.partner_state(id),
            record,
        })
    }

    /// Whether what was read is still so: the relationship was not removed
    /// or made again, what the act took from it is the same, and, where the
    /// act is about the stream, no other change to that was recorded.
    fn stands(&self, read: &Read, its_stream: bool) -> Result<(), Refusal> {
        self.shared.door.refresh();
        let now = self.partner_state(&read.id);
        let Some(entry) = self.entry_of(&read.id) else {
            return Err(removed_meanwhile(&read.id));
        };
        if field(&now, "epoch") != field(&read.row, "epoch")
            || stream::is_forgotten(&now) != stream::is_forgotten(&read.row)
        {
            return Err(removed_meanwhile(&read.id));
        }
        let same = relied_on(&record_of(&entry)) == relied_on(&read.record)
            && (!its_stream
                || stream::version_of(&now) == stream::version_of(&read.row));
        if same {
            Ok(())
        } else {
            Err(changed_meanwhile(&read.id))
        }
    }

    // `call()`, waited for. Only with nothing held.
    fn asks(
        &self,
        rt: &Handle,
        read: &Read,
        method: Method,
        url: &str,
        body: Option<&Json>,
    ) -> Heard {
        let by = &read.credential;
        rt.block_on(self.ask_partner(&read.id, by, method, url, body))
    }

    fn told_of(&self, read: &Read, action: &str, what: &str) {
        let row = self.partner_state(&read.id);
        self.audit(json!({
            "action": format!("ssf.signals.{action}"),
            "protocol": "Shared Signals", "target": read.id,
            "summary": format!(
                "the Shared Signals of the federation relationship {}: \
                 {what}", read.id),
            "detail": { "relationship": read.id,
                        "issuer": read.record.signals_issuer(),
                        "streamId": field(&row, "streamId") },
        }));
    }

    fn note_error(&self, id: &str, why: &str) {
        self.stores.partner_row(id, self.now_ms(), &mut |row| {
            row.insert("lastError".into(), json!(why));
        });
    }

    // ---- discovery --------------------------------------------------------

    // `discover()`.
    fn discover(&self, rt: &Handle, read: &Read) -> Result<String, Refusal> {
        let id = read.id.as_str();
        let issuer = read.record.signals_issuer();
        let url = transmitters::discovery_url(issuer)
            .map_err(|no| (no.code, vec![no.description]))?;
        let found = while_nothing_is_held(rt, || {
            self.partner_configuration(rt, issuer, &url)
        })
        .map_err(|no| (no.code, vec![no.why]))?;
        self.stands(read, false)?;
        let config = match found {
            Ok(config) => config,
            Err((noted, why)) => {
                self.note_error(id, &format!("discovery: {noted}"));
                return refused(codes::STS_SSF_0114, why);
            }
        };
        let now = self.now_ms();
        let mut fill = |row: &mut Object| {
            row.insert("config".into(), config.clone().into());
            row.insert("discoveryUrl".into(), json!(url));
            row.insert("discoveredAt".into(), json!(now));
            row.insert("lastError".into(), json!(""));
            if ["", "new"].contains(&field(row, "state").as_str()) {
                row.insert("state".into(), json!("discovered"));
            }
        };
        if stream::is_forgotten(&read.row) || read.row.get("at").is_none() {
            // Its first, or one made again over the marker the last one
            // left, of which it inherits nothing.
            let mut anew = stream::fresh(id, now);
            fill(&mut anew);
            if stream::is_forgotten(&read.row) {
                anew.insert("epoch".into(), json!(self.id(8)));
            }
            let epoch = field(&read.row, "epoch");
            // It is written whole, over what another node wrote since if this
            // one has not heard of it: one node's word begins it.
            self.first_on(rt, id, &format!("anew\n{epoch}"))?;
            if !self.stores.partner_anew(id, now, &epoch, anew) {
                return Err(removed_meanwhile(id));
            }
        } else {
            self.stores.partner_row(id, now, &mut fill);
        }
        self.told_of(read, "discover", &format!("discovered from {url}"));
        Ok(format!(
            "Discovered {id}'s Shared Signals configuration at {url}."
        ))
    }

    // The document and its keys, or what the row and what the
    // administrator are told.
    fn partner_configuration(
        &self,
        rt: &Handle,
        issuer: &str,
        url: &str,
    ) -> Result<Object, (String, String)> {
        let heard = rt.block_on(self.partner_document(url));
        if !heard.ok() || heard.json.is_null() {
            let why = match heard.ok() {
                true => "it is not JSON".to_string(),
                false => heard.why,
            };
            let said = format!(
                "The configuration document at {url} could not be read: \
                 {why}."
            );
            return Err((why, said));
        }
        let read = transmitters::read_configuration(issuer, &heard.json);
        let config = read.map_err(|no| {
            ("not the issuer's document".to_string(), no.description)
        })?;
        // As they are now: it is what an administrator does when the
        // partner has changed them.
        let keys = rt.block_on(self.keys_afresh(config.jwks_uri()));
        if let Err(why) = keys {
            let said =
                format!("The partner's jwks_uri could not be read: {why}.");
            return Err((format!("the jwks_uri: {why}"), said));
        }
        Ok(config.to_row().clone())
    }

    // ---- a change to the stream -------------------------------------------

    // `changeStream()`: one change at the partner, recorded or undone.
    // `send` makes it, given its reference; `apply` keeps a success.
    fn change(
        &self,
        rt: &Handle,
        read: &Read,
        (kind, action): (&'static str, &str),
        (data, secret): (Json, &str),
        send: impl FnOnce(&str) -> Heard,
        apply: impl Fn(&mut Object, &Json),
    ) -> Result<Json, Refusal> {
        let id = read.id.as_str();
        let act = Act {
            kind,
            target: id,
            data,
            secret,
        };
        let deps = &self.shared.deps;
        let version = stream::version_of(&read.row);
        let done = self.shared.intents.perform(
            deps,
            rt,
            &act,
            |reference| {
                // What an earlier act left was put right first, and that
                // may be what this one is about.
                let now = self.partner_state(id);
                if stream::version_of(&now) != version {
                    return (Told::Nothing, None);
                }
                let heard = send(reference);
                let made = field(&object(heard.json.clone()), "stream_id");
                let told = match heard.ok() {
                    true if kind == CREATE => Told::Done {
                        data: json!({ "streamId": made }),
                        secret: String::new(),
                    },
                    true => Told::Done {
                        data: json!({}),
                        secret: String::new(),
                    },
                    false => heard.told(),
                };
                (told, Some(heard))
            },
            |reference, heard: Option<Heard>| {
                self.settle_change(rt, read, action, reference, heard, &apply)
            },
        );
        match done {
            Ok(done) => done,
            Err(NotSettled::Busy(why)) => refused(
                codes::STS_SSF_0167,
                format!(
                    "Another change to this relationship's stream at the \
                     partner is being made or undone ({why}). Try again \
                     shortly."
                ),
            ),
            Err(NotSettled::NotSent(no)) => refused(no.code, no.why),
            Err(NotSettled::Refused(no)) => Err(no),
            Err(NotSettled::NotStored(code, why)) => refused(
                code,
                format!(
                    "The change to the stream could not be recorded here, \
                     and is undone at the partner: {why}"
                ),
            ),
        }
    }

    // Whether this is the first change made to `version` of the
    // relationship's stream, on any node. Kept with what is written now.
    fn first_on(
        &self,
        rt: &Handle,
        id: &str,
        version: &str,
    ) -> Result<(), Refusal> {
        let claims = &self.shared.deps.claims;
        let named = format!("{id}\n{version}");
        let here = realm::current_id();
        let asked =
            claims.claim("ssf.stream-version", &named, &here, VERSION_MS);
        match rt.block_on(asked) {
            Ok(claim) => {
                release_unless_committed(claims, &claim);
                Ok(())
            }
            Err(ClaimRefused::Held) => Err(changed_meanwhile(id)),
            Err(ClaimRefused::Store(why)) => {
                let code = codes::STS_CLUSTER_0013;
                tracing::error!(
                    "{}ssf: whether another node changed the stream of {id} \
                     could not be asked: {why}",
                    sts_core::log::tag(code)
                );
                refused(
                    code,
                    "Whether another change to this stream was recorded \
                     could not be asked just now. Try again shortly.",
                )
            }
        }
    }

    // The outer refusal undoes what was done; the inner one is the
    // partner's own, which is recorded.
    fn settle_change(
        &self,
        rt: &Handle,
        read: &Read,
        action: &str,
        reference: &str,
        heard: Option<Heard>,
        apply: &impl Fn(&mut Object, &Json),
    ) -> Result<Result<Json, Refusal>, Refusal> {
        let id = read.id.as_str();
        let gone = field(&self.partner_state(id), "streamId").is_empty();
        if action == "delete-stream" && gone {
            // An answer that never came, and the recovery finished it.
            self.stands(read, false)?;
            return Ok(Ok(Json::Null));
        }
        self.stands(read, true)?;
        let Some(heard) = heard else {
            return Err(changed_meanwhile(id));
        };
        if !heard.ok() {
            let why = heard.why;
            let (noted, said) = match action {
                "create-stream" => (
                    format!("create stream: {why}"),
                    format!("The partner did not create the stream: {why}."),
                ),
                _ => (
                    format!("{action}: {why}"),
                    format!("The partner refused {action}: {why}."),
                ),
            };
            self.note_error(id, &noted);
            return Ok(refused(codes::STS_SSF_0115, said));
        }
        // One node's word on this version of the stream: a second change to
        // it is not recorded over the first, whichever node made it.
        let version = stream::version_of(&read.row).join("\n");
        self.first_on(rt, id, &version)?;
        self.stores.partner_row(id, self.now_ms(), &mut |row| {
            apply(row, &heard.json);
            row.insert("lastError".into(), json!(""));
            // What a recovery asks first: this change is recorded.
            row.insert("lastChange".into(), json!(reference));
        });
        Ok(Ok(heard.json))
    }

    // `createStream()`.
    fn create_stream(
        &self,
        rt: &Handle,
        id: &str,
        base: &str,
    ) -> Result<String, Refusal> {
        let mut read = self.reading(id)?;
        let missing = rules::signals_missing(&read.record);
        if !missing.is_empty() {
            return refused(
                codes::STS_SSF_0113,
                format!(
                    "The relationship {id} cannot reach the partner's stream \
                     yet: {} still to set.",
                    missing.join(", ")
                ),
            );
        }
        let issuer = |read: &Read| stream::endpoint_of(&read.row, "issuer");
        if issuer(&read) != read.record.signals_issuer() {
            self.discover(rt, &read)?;
            read = self.reading(id)?;
        }
        let held = field(&read.row, "streamId");
        if !held.is_empty() {
            return refused(
                codes::STS_SSF_0113,
                format!("The relationship {id} already has stream {held}."),
            );
        }
        let wanted = read.record.text("fedSignalsDelivery");
        let delivery = stream::delivery_of(wanted);
        if !stream::offers(&read.row, delivery) {
            return refused(
                codes::STS_SSF_0113,
                format!(
                    "The partner does not offer {delivery} delivery \
                     (fedSignalsDelivery)."
                ),
            );
        }
        let new = stream::supplied(id, delivery, base, &read.events(), || {
            self.id(32)
        });
        let endpoint = read.endpoint("configuration_endpoint");
        self.change(
            rt,
            &read,
            (CREATE, "create-stream"),
            (json!({ "endpoint": endpoint }), ""),
            |reference| {
                let mut asked = new.asked.clone();
                // What it is found again by, where the answer never comes.
                let about = asked["description"].as_str().unwrap_or("");
                asked["description"] = json!(format!("{about} ({reference})"));
                let asked =
                    stream::sending("stream-configuration", asked, true);
                let mut heard =
                    self.asks(rt, &read, Method::POST, &endpoint, Some(&asked));
                let named = object(heard.json.clone());
                if heard.ok() && field(&named, "stream_id").is_empty() {
                    heard.why = "it answered no stream_id".to_string();
                }
                heard
            },
            |row, made| {
                let digest = match new.secret.as_str() {
                    "" => None,
                    secret => stream::secret_digest(secret),
                };
                stream::created(row, delivery, made, digest);
            },
        )?;
        let made = field(&self.partner_state(id), "streamId");
        let what = format!("stream {made} created ({delivery})");
        self.told_of(&read, "stream", &what);
        Ok(format!("Stream {made} created at {}.", issuer(&read)))
    }

    // ---- the acts on a stream there is ------------------------------------

    // One request that changes nothing this service would have to undo,
    // and what it said kept.
    fn plainly(
        &self,
        rt: &Handle,
        read: &Read,
        action: &str,
        (method, url): (Method, String),
        body: Option<Json>,
        keep: impl Fn(&mut Object, &Json),
    ) -> Result<Json, Refusal> {
        let heard = while_nothing_is_held(rt, || {
            self.asks(rt, read, method, &url, body.as_ref())
        })
        .map_err(|no| (no.code, vec![no.why]))?;
        self.stands(read, true)?;
        if !heard.ok() {
            self.note_error(&read.id, &format!("{action}: {}", heard.why));
            return refused(
                codes::STS_SSF_0115,
                format!("The partner refused {action}: {}.", heard.why),
            );
        }
        self.stores
            .partner_row(&read.id, self.now_ms(), &mut |row| {
                keep(row, &heard.json);
                row.insert("lastError".into(), json!(""));
            });
        Ok(heard.json)
    }

    // `streamAct()`: what the partner answered, and what was done.
    fn stream_act(
        &self,
        rt: &Handle,
        read: &Read,
        action: &str,
        body: &Json,
        base: &str,
    ) -> Result<(Json, String), Refusal> {
        let id = field(&read.row, "streamId");
        if id.is_empty() || !read.row.get("config").is_some_and(Json::is_object)
        {
            return refused(
                codes::STS_SSF_0113,
                format!("The relationship {} has no stream yet.", read.id),
            );
        }
        let adopt = |row: &mut Object, answer: &Json| {
            if answer.is_object() {
                adopt_stream(row, answer);
            }
        };
        let status_of = |row: &mut Object, answer: &Json, other: &str| {
            let said = answer["status"].as_str().filter(|s| !s.is_empty());
            if let Some(status) = said.or(Some(other)).filter(|s| !s.is_empty())
            {
                row.insert("streamStatus".into(), json!(status));
            }
        };
        let configuration = read.endpoint("configuration_endpoint");
        // What undoes a change: which it was, and to which stream.
        let data = |more: Json| {
            let mut data = json!({ "act": action, "streamId": id });
            for (name, value) in object(more) {
                data[name] = value;
            }
            data
        };
        let text =
            |name: &str| sts_credentials::js::string_or(body.get(name), "");
        let (answer, what) = match action {
            "read-stream" => (
                self.plainly(
                    rt,
                    read,
                    action,
                    (Method::GET, read.stream_url("configuration_endpoint")),
                    None,
                    adopt,
                )?,
                "stream read".to_string(),
            ),
            "read-status" => (
                self.plainly(
                    rt,
                    read,
                    action,
                    (Method::GET, read.stream_url("status_endpoint")),
                    None,
                    |row, answer| status_of(row, answer, ""),
                )?,
                "status read".to_string(),
            ),
            "update-stream" => {
                let asked = json!({ "stream_id": id,
                                    "events_requested": read.events() });
                let asked =
                    stream::sending("stream-configuration", asked, true);
                let answer = self.change(
                    rt,
                    read,
                    (CHANGE, action),
                    (data(json!({})), ""),
                    |_| {
                        let to = configuration.as_str();
                        self.asks(rt, read, Method::PATCH, to, Some(&asked))
                    },
                    adopt,
                )?;
                (answer, "events_requested set to fedSignalsEvents".into())
            }
            "replace-stream" => self.replace_stream(rt, read, base, &data)?,
            "delete-stream" => {
                let url = read.stream_url("configuration_endpoint");
                let answer = self.change(
                    rt,
                    read,
                    (DELETE, action),
                    (data(json!({})), ""),
                    |_| {
                        let mut heard =
                            self.asks(rt, read, Method::DELETE, &url, None);
                        if heard.gone() {
                            heard.why = String::new();
                        }
                        heard
                    },
                    |row, _| stream::clear(row),
                )?;
                (answer, "stream deleted".to_string())
            }
            "set-status" => {
                let status = text("status");
                let all = model::list("stream-statuses");
                if !all.contains(&status.as_str()) {
                    let (last, others) = all.split_last().unwrap_or((&"", &[]));
                    return refused(
                        codes::STS_SSF_0113,
                        format!(
                            "status must be {} or {last}.",
                            others.join(", ")
                        ),
                    );
                }
                let reason = match text("reason") {
                    none if none.is_empty() => "set by an administrator".into(),
                    reason => reason,
                };
                let asked = json!({ "stream_id": id, "status": status,
                                    "reason": reason });
                let asked = stream::sending("stream-status", asked, false);
                let to = read.endpoint("status_endpoint");
                let answer = self.change(
                    rt,
                    read,
                    (CHANGE, action),
                    (data(json!({})), ""),
                    |_| self.asks(rt, read, Method::POST, &to, Some(&asked)),
                    |row, answer| status_of(row, answer, &status),
                )?;
                (answer, format!("status set to {status}"))
            }
            "add-subject" | "remove-subject" => {
                let subject = match &body["subject"] {
                    Json::String(text) => {
                        json_parse(text).unwrap_or(Json::Null)
                    }
                    other => other.clone(),
                };
                if !sts_credentials::js::truthy_opt(subject.get("format")) {
                    return refused(
                        codes::STS_SSF_0113,
                        "subject must be an SSF subject identifier with a \
                         format.",
                    );
                }
                let mut asked = json!({ "stream_id": id, "subject": subject });
                let adds = action == "add-subject";
                if adds {
                    asked["verified"] = json!(true);
                }
                let asked = stream::sending("subject-request", asked, false);
                let (to, what) = match adds {
                    true => ("add_subject_endpoint", "subject added"),
                    false => ("remove_subject_endpoint", "subject removed"),
                };
                let to = (Method::POST, read.endpoint(to));
                let answer =
                    self.plainly(rt, read, action, to, Some(asked), |_, _| {})?;
                (answer, what.to_string())
            }
            "verify" => {
                let state = self.id(16);
                // Kept before it is asked for: the event may come, at
                // another process, before this request is answered.
                self.stores
                    .partner_row(&read.id, self.now_ms(), &mut |row| {
                        row.insert("verifyState".into(), json!(state));
                    });
                let asked = json!({ "stream_id": id, "state": state });
                let asked =
                    stream::sending("verification-request", asked, false);
                let to = (Method::POST, read.endpoint("verification_endpoint"));
                let answer =
                    self.plainly(rt, read, action, to, Some(asked), |_, _| {})?;
                (answer, "verification asked".to_string())
            }
            _ => return refused(codes::STS_SSF_0113, "Unknown stream act."),
        };
        Ok((answer, what))
    }

    // SSF 1.0 section 8.1.1.4: a PUT of the stream_id and every property a
    // receiver supplies, the delivery as the stream has it. A push stream's
    // secret is new, and the one held is another only once the partner has
    // taken it.
    fn replace_stream(
        &self,
        rt: &Handle,
        read: &Read,
        base: &str,
        data: &impl Fn(Json) -> Json,
    ) -> Result<(Json, String), Refusal> {
        let delivery = stream::delivery_of(&field(&read.row, "delivery"));
        let new =
            stream::supplied(&read.id, delivery, base, &read.events(), || {
                self.id(32)
            });
        let mut asked = new.asked.clone();
        asked["stream_id"] = json!(field(&read.row, "streamId"));
        let asked = stream::sending("stream-configuration", asked, true);
        // Kept without the secret, which is sealed beside it.
        let mut kept = new.asked.clone();
        if let Some(delivery) = kept["delivery"].as_object_mut() {
            delivery.shift_remove("authorization_header");
        }
        let to = read.endpoint("configuration_endpoint");
        let answer = self.change(
            rt,
            read,
            (CHANGE, "replace-stream"),
            (data(json!({ "asked": kept })), &new.secret),
            |_| self.asks(rt, read, Method::PUT, &to, Some(&asked)),
            |row, answer| {
                if answer.is_object() {
                    adopt_stream(row, answer);
                }
                put_secret(row, &new.secret);
            },
        )?;
        let what = format!(
            "stream replaced ({delivery}, events_requested fedSignalsEvents)"
        );
        Ok((answer, what))
    }

    // `pollOnce()` for an administrator, who waits for one under way.
    fn poll_now(&self, rt: &Handle, read: &Read) -> Result<Json, Refusal> {
        let failed = |why: &str| {
            refused(codes::STS_SSF_0116, format!("The poll failed: {why}."))
        };
        let polls = field(&read.row, "delivery") == "poll"
            && !field(&read.row, "pollEndpoint").is_empty();
        if !polls {
            return failed("no poll stream");
        }
        if !self.receives_from(&read.id) {
            return failed("the relationship, or its signals, are turned off");
        }
        let bound = u64::try_from(self.poll_bound_ms()).unwrap_or(0);
        let until = std::time::Instant::now() + Duration::from_millis(bound);
        let polled = while_nothing_is_held(rt, || loop {
            let left =
                until.saturating_duration_since(std::time::Instant::now());
            match self.poll_partner(rt, &read.id, left) {
                Ok(None) if !left.is_zero() => {
                    rt.block_on(async { tokio::time::sleep(POLL_LOOK).await });
                }
                other => return other,
            }
        })
        .map_err(|no| (no.code, vec![no.why]))?;
        let polled = match polled {
            Ok(Some(polled)) => polled,
            Ok(None) => return failed("another poll of it did not end"),
            Err(why) => return failed(&why),
        };
        if !polled.why.is_empty() && polled.received == 0 {
            return failed(&polled.why);
        }
        Ok(json!({
            "polled": {
                "received": polled.received, "acted": polled.acted,
                "refused": polled.refused, "rounds": polled.rounds,
                "why": polled.why,
            },
            "message": format!(
                "Polled {}: {} received, {} refused, {} reaction(s).",
                read.id, polled.received, polled.refused, polled.acted),
        }))
    }

    fn unblock_by_hand(
        &self,
        read: &Read,
        body: &Json,
    ) -> Result<String, Refusal> {
        let named =
            |name: &str| sts_credentials::js::string_or(body.get(name), "");
        let who = match named("user") {
            none if none.is_empty() => named("username"),
            who => who,
        };
        let who = who.trim();
        let key = block_key(&read.id, who);
        if who.is_empty() || !self.stores.blocks.delete(&key) {
            let who = if who.is_empty() { "Nobody" } else { who };
            return refused(
                codes::STS_SSF_0132,
                format!("{who} is not blocked through {}.", read.id),
            );
        }
        let what = format!(
            "{who}'s sign-ins through it unblocked by an administrator"
        );
        self.told_of(read, "unblock", &what);
        Ok(format!("{who} may sign in through {} again.", read.id))
    }

    // `act()`.
    fn partner_act(
        &self,
        rt: &Handle,
        action: &str,
        body: &Json,
        base: &str,
    ) -> Acted {
        if !ACTIONS.contains(&action) {
            return refused(
                codes::STS_SSF_0113,
                format!(
                    "Unknown action \"{action}\". The {} are: {}.",
                    ACTIONS.len(),
                    ACTIONS.join(", ")
                ),
            );
        }
        let named =
            |name: &str| sts_credentials::js::string_or(body.get(name), "");
        let id = match named("id") {
            none if none.is_empty() => named("relationship"),
            id => id,
        };
        let id = id.trim();
        let read = self.reading(id)?;
        let mut out = json!({ "ok": true });
        if action == "signals-unblock" {
            out["message"] = json!(self.unblock_by_hand(&read, body)?);
        } else if !read.record.signals_enabled() {
            return refused(
                codes::STS_SSF_0132,
                format!(
                    "The relationship {id}'s Shared Signals are off: turn \
                     fedSignalsEnabled on first."
                ),
            );
        } else {
            match action {
                "signals-discover" => {
                    out["message"] = json!(self.discover(rt, &read)?);
                }
                "signals-create-stream" => {
                    out["message"] = json!(self.create_stream(rt, id, base)?);
                }
                "signals-poll-now" => {
                    for (name, value) in object(self.poll_now(rt, &read)?) {
                        out[name] = value;
                    }
                }
                _ => {
                    let act = action.trim_start_matches("signals-");
                    let (answer, what) =
                        self.stream_act(rt, &read, act, body, base)?;
                    self.told_of(&read, act, &what);
                    out["answer"] = answer;
                    out["message"] =
                        json!(format!("{id}'s Shared Signals: {what}."));
                }
            }
        }
        out["signals"] = self.partner_view(id);
        Ok(out)
    }

    // ---- a relationship deleted -------------------------------------------

    // `forget()`'s first half: the stream at the partner, as far as it can
    // be deleted, while the entry still says where.
    fn leave_partner(&self, rt: &Handle, id: &str) {
        let Ok(read) = self.reading(id) else {
            return;
        };
        if field(&read.row, "streamId").is_empty() {
            return;
        }
        let none = json!({});
        match self.stream_act(rt, &read, "delete-stream", &none, "") {
            Ok((_, what)) => self.told_of(&read, "delete-stream", &what),
            Err((code, why)) => tracing::warn!(
                "{}ssf: the stream of the relationship {id} is left at the \
                 partner: {}",
                sts_core::log::tag(code),
                why.join(" ")
            ),
        }
    }

    // Its second: what this realm holds because of it, once it is gone. The
    // accounts it disabled stay disabled.
    fn forget_partner(&self, id: &str, credential: &Credential) {
        let now = self.now_ms();
        let row = self.partner_state(id);
        let epoch = field(&row, "epoch");
        let marker = stream::forgotten(id, &self.id(8), now);
        if !self.stores.partner_anew(id, now, &epoch, marker) {
            tracing::debug!("ssf: the row of {id} was another's by then");
        }
        // The credential went with it, so nothing more can be asked.
        self.shared.intents.forget(LANE, id);
        let its = |row: &Json| row["relationship"].as_str() == Some(id);
        let here = realm::current_id();
        for store in [
            &self.stores.partner_inbox,
            &self.stores.partner_locks,
            &self.stores.blocks,
        ] {
            store.in_realm(&here).retain(|_, row| !its(row));
        }
        self.drop_token(id, credential);
    }

    // ---- a change nobody recorded -----------------------------------------

    // `recoverStream()`, with nothing held.
    fn recover_stream(
        &self,
        rt: &Handle,
        row: &Json,
        secret: &str,
    ) -> Recovered {
        let id = row["target"].as_str().unwrap_or("");
        let reference = row["id"].as_str().unwrap_or("");
        let data = &row["data"];
        let read = self
            .reading(id)
            .ok()
            .filter(|read| read.row.get("config").is_some_and(Json::is_object));
        let held = self.partner_state(id);
        if field(&held, "lastChange") == reference {
            return Recovered::Done("it is recorded here".into());
        }
        let Some(read) = read else {
            return Recovered::Abandon(
                "the relationship or its configuration is gone, and with it \
                 the credential to ask the partner with"
                    .into(),
            );
        };
        let kind = row["kind"].as_str().unwrap_or("");
        let ours = data["streamId"].as_str().unwrap_or("");
        if kind == CREATE {
            return self.undo_create(rt, &read, reference, data);
        }
        if field(&read.row, "streamId") != ours {
            return Recovered::Done(format!(
                "stream {ours} is no longer held here"
            ));
        }
        if kind == DELETE {
            self.finish_delete(rt, &read, reference)
        } else {
            self.undo_change(rt, &read, data, secret)
        }
    }

    // A stream made and never recorded, deleted: found by its reference
    // where the answer never came (section 8.1.1.2). Never the one held.
    fn undo_create(
        &self,
        rt: &Handle,
        read: &Read,
        reference: &str,
        data: &Json,
    ) -> Recovered {
        let held = field(&read.row, "streamId");
        let endpoint = data["endpoint"].as_str().unwrap_or("");
        let ids = match data["streamId"].as_str().filter(|id| !id.is_empty()) {
            Some(id) if id == held => {
                return Recovered::Done(format!("stream {held} is in use here"))
            }
            Some(id) => vec![id.to_string()],
            None => {
                let heard = self.asks(rt, read, Method::GET, endpoint, None);
                if !heard.ok() {
                    return Recovered::Retry(format!(
                        "whether the partner made a stream could not be \
                         read: {}",
                        heard.why
                    ));
                }
                let all = match heard.json {
                    Json::Array(all) => all,
                    one => vec![one],
                };
                let sign = format!("({reference})");
                all.into_iter()
                    .map(object)
                    .filter(|one| field(one, "description").contains(&sign))
                    .map(|one| field(&one, "stream_id"))
                    .filter(|id| !id.is_empty() && *id != held)
                    .collect()
            }
        };
        for id in &ids {
            let url = stream::with_stream(endpoint, id);
            let gone = self.asks(rt, read, Method::DELETE, &url, None);
            if !gone.ok() && !gone.gone() {
                return Recovered::Retry(format!(
                    "stream {id}, which nothing here uses, could not be \
                     deleted: {}",
                    gone.why
                ));
            }
        }
        Recovered::Done(match ids.is_empty() {
            true => "the partner made no stream".to_string(),
            false => {
                format!("stream {} was deleted at the partner", ids.join(", "))
            }
        })
    }

    // What the partner's side was put to, recorded where the relationship
    // is still the one it was done for.
    fn put_right(&self, read: &Read, work: impl Fn(&mut Object)) {
        if self.stands(read, true).is_err() {
            return;
        }
        self.stores
            .partner_row(&read.id, self.now_ms(), &mut |row| work(row));
    }

    fn finish_delete(
        &self,
        rt: &Handle,
        read: &Read,
        reference: &str,
    ) -> Recovered {
        let id = field(&read.row, "streamId");
        let url = read.stream_url("configuration_endpoint");
        let gone = self.asks(rt, read, Method::DELETE, &url, None);
        if !gone.ok() && !gone.gone() {
            return Recovered::Retry(format!(
                "stream {id} could not be deleted: {}",
                gone.why
            ));
        }
        self.put_right(read, |row| {
            stream::clear(row);
            row.insert("lastChange".into(), json!(reference));
        });
        Recovered::Done(format!(
            "stream {id} is deleted at the partner and here"
        ))
    }

    // `undoChange()`: the partner's side put back to what is held here. A
    // replaced push stream takes the replacement's secret, the one value
    // both sides can be made to agree on: of the one before only a digest
    // was kept.
    fn undo_change(
        &self,
        rt: &Handle,
        read: &Read,
        data: &Json,
        secret: &str,
    ) -> Recovered {
        let act = data["act"].as_str().unwrap_or("");
        let id = field(&read.row, "streamId");
        let status = field(&read.row, "streamStatus");
        let events = read.row.get("stream").map(|s| &s["events_requested"]);
        let events = events.filter(|one| one.is_array());
        let (method, url, body) = if act == "set-status" {
            if status.is_empty() {
                // Never read, so there is nothing to put back: what it is
                // now is recorded.
                (Method::GET, read.stream_url("status_endpoint"), None)
            } else {
                let body = json!({
                    "stream_id": id, "status": status,
                    "reason": "a change that was not recorded is undone" });
                (Method::POST, read.endpoint("status_endpoint"), Some(body))
            }
        } else if act != "replace-stream" && events.is_none() {
            (Method::GET, read.stream_url("configuration_endpoint"), None)
        } else {
            let mut body = object(data["asked"].clone());
            body.insert("stream_id".into(), json!(id));
            body.shift_remove("events_requested");
            if let Some(events) = events {
                body.insert("events_requested".into(), events.clone());
            }
            let mut body = Json::Object(body);
            if !secret.is_empty() && body["delivery"].is_object() {
                body["delivery"]["authorization_header"] =
                    json!(format!("Bearer {secret}"));
            }
            let method = match act {
                "replace-stream" => Method::PUT,
                _ => Method::PATCH,
            };
            (method, read.endpoint("configuration_endpoint"), Some(body))
        };
        let heard = self.asks(rt, read, method, &url, body.as_ref());
        if !heard.ok() {
            return Recovered::Retry(format!(
                "{act} of stream {id} could not be undone: {}",
                heard.why
            ));
        }
        self.put_right(read, |row| {
            if act == "set-status" {
                let said = heard.json["status"].as_str().unwrap_or("");
                if !said.is_empty() {
                    row.insert("streamStatus".into(), json!(said));
                }
                return;
            }
            if heard.json.is_object() {
                adopt_stream(row, &heard.json);
            }
            put_secret(row, secret);
        });
        Recovered::Done(format!(
            "{act} of stream {id} was undone at the partner"
        ))
    }

    // ---- what a page shows ------------------------------------------------

    // `view(record)`.
    fn partner_view(&self, id: &str) -> Json {
        let Ok(read) = self.reading(id) else {
            return Json::Null;
        };
        let credential = match &read.credential {
            Credential::Bearer(_) => json!({
                "method": "bearer", "tokenEndpoint": "", "clientId": "",
                "scope": "", "secretHeld": true }),
            Credential::Client {
                endpoint,
                id,
                secret,
                scope,
            } => json!({
                "method": "client_credentials", "tokenEndpoint": endpoint,
                "clientId": id, "scope": scope,
                "secretHeld": !secret.is_empty() }),
        };
        let of = stream::Configured {
            fed_id: id.to_string(),
            name: read.record.text("fedName").to_string(),
            signs_in: read.record.signs_in(),
            enabled: read.record.enabled(),
            signals_enabled: read.record.signals_enabled(),
            issuer: read.record.signals_issuer().to_string(),
            delivery: read.record.text("fedSignalsDelivery").to_string(),
            events: read.events(),
            credential,
            missing: rules::signals_missing(&read.record),
        };
        stream::view(&of, &read.row, self.blocks_of(id))
    }

    // `blocks.list(fedId)`, of one or, for '', of every relationship.
    fn blocks_of(&self, id: &str) -> Vec<Json> {
        stream::newest_first(its_rows(&self.stores.blocks.entries(), id), "at")
    }

    // `arrivals(fedId, limit)`.
    fn arrivals_of(&self, id: &str, most: usize) -> Vec<Json> {
        let rows = its_rows(&self.stores.partner_inbox.entries(), id);
        let mut rows = stream::newest_first(rows, "receivedAt");
        rows.truncate(most);
        rows
    }

    /// `report()`: every relationship whose signals are on or that holds a
    /// stream, what arrived (from `only`, or from all), and whom partners
    /// blocked or locked.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn partners_report(&self, only: &str) -> Json {
        let relationships: Vec<Json> = self
            .relationships()
            .iter()
            .map(record_of)
            .filter(|record| {
                let held = self.stores.partner_streams.get(record.id());
                let held = held.map(object);
                record.is_relying()
                    && (record.signals_enabled()
                        || held.is_some_and(|row| !stream::is_forgotten(&row)))
            })
            .map(|record| self.partner_view(record.id()))
            .collect();
        let locks: Vec<Json> = self
            .stores
            .partner_locks
            .entries()
            .into_iter()
            .map(|(username, row)| {
                let at = row["at"].as_f64().unwrap_or(0.0) as i64;
                json!({ "username": username,
                        "relationship": row["relationship"],
                        "at": stream::iso_at(at) })
            })
            .collect();
        json!({
            "relationships": relationships,
            "received": self.arrivals_of(only, usize::MAX),
            "blocks": self.blocks_of(""),
            "locks": locks,
            "observeOnly": self.signal_mode().observes_only,
        })
    }

    // `outboundFor(record)`: the streams of this service's own transmitter
    // that the relationship's application owns.
    fn outbound_of(&self, record: &Record) -> Json {
        let application = record.trimmed("fedApplication");
        let none = json!({ "application": application, "streams": [] });
        if application.is_empty() {
            return none;
        }
        let (units, _) = self.stores.units();
        let mut rows = Vec::new();
        for unit in &units {
            let Some(one) = &unit.record else {
                continue;
            };
            let owned = self.owner_of(one).ok().and_then(|of| of.app);
            if owner::is_internal(one)
                || owned.is_none_or(|app| app.identifier != application)
            {
                continue;
            }
            let status = field(one, "status");
            let method = one.get("delivery").map(|d| &d["method"]);
            let method = method.and_then(Json::as_str).unwrap_or("");
            let active = one.get("lastActivityAt").and_then(Json::as_f64);
            let active = active.unwrap_or(0.0) * 1000.0;
            rows.push(json!({
                "streamId": field(one, "stream_id"),
                "delivery": streams::delivery_name(method),
                "status": if status.is_empty() { "enabled" } else { &status },
                "eventsDelivered":
                    one.get("events_delivered").unwrap_or(&json!([])),
                "createdBy": field(one, "createdBy"),
                "lastActivityAt": stream::iso_at(active as i64),
                "dead": queue::is_dead(one),
                "deadLetters": unit.dead_letters().len(),
            }));
        }
        json!({ "application": application, "streams": rows })
    }
}

impl Ssf {
    /// What undoes a change at a partner that nobody recorded.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn define_undoing(self: &Arc<Self>) {
        let intents: &RemoteIntents = &self.shared.intents;
        for (kind, title) in [
            (
                CREATE,
                "A Shared Signals stream created at a federation partner",
            ),
            (
                CHANGE,
                "A Shared Signals stream changed at a federation partner",
            ),
            (
                DELETE,
                "A Shared Signals stream deleted at a federation partner",
            ),
        ] {
            let me = Arc::downgrade(self);
            intents.define(kind, LANE, title, move |rt, row, secret| match me
                .upgrade()
            {
                Some(ssf) => {
                    ssf.here("internal").recover_stream(rt, row, secret)
                }
                None => Recovered::Retry("the service is stopping".into()),
            });
        }
    }

    /// `act()`: one of a relationship's `signals-*` acts, in a request of
    /// the management API.
    #[tracing::instrument(level = "debug", skip(self, rt, body))]
    pub(crate) fn partner_act(
        &self,
        rt: &Handle,
        action: &str,
        body: &Json,
        base: &str,
    ) -> Acted {
        self.here("http").partner_act(rt, action, body, base)
    }

    /// `forget()`: a relationship deleted. Its stream at the partner first,
    /// while the entry still says where; then `remove`, which takes the
    /// entry; then what this realm holds because of it.
    #[tracing::instrument(level = "debug", skip(self, rt, remove))]
    pub(crate) fn forgetting<T, E>(
        &self,
        rt: &Handle,
        id: &str,
        remove: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let here = self.here("http");
        here.leave_partner(rt, id);
        let credential = here.reading(id).ok().map(|read| read.credential);
        let gone = remove()?;
        if let Some(credential) = credential {
            here.forget_partner(id, &credential);
        }
        Ok(gone)
    }

    /// What a relationship's page shows of its signals: `signals`,
    /// `signalArrivals` and `outboundSignals`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn shown_of(&self, record: &Record) -> [Json; 3] {
        let here = self.here("http");
        if !record.is_relying() {
            return [Json::Null, json!([]), here.outbound_of(record)];
        }
        let id = record.id();
        [
            here.partner_view(id),
            here.arrivals_of(id, 10).into(),
            Json::Null,
        ]
    }
}

fn put_secret(row: &mut Object, secret: &str) {
    let digest = match secret {
        "" => None,
        secret => stream::secret_digest(secret),
    };
    if let Some(digest) = digest {
        row.insert("pushSecretDigest".into(), json!(digest));
    }
}

fn its_rows(rows: &[(String, Json)], id: &str) -> Vec<Json> {
    rows.iter()
        .filter(|(_, row)| {
            id.is_empty() || row["relationship"].as_str() == Some(id)
        })
        .map(|(_, row)| row.clone())
        .collect()
}
