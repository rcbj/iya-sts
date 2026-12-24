// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A FEDERATION PARTNER'S SIGNALS (`ssf/ssf_transmitters.ts`): the push
//! endpoint of a relationship, and what an event of the partner's does to
//! the people here.
//!
//! **ONE SET IS TAKEN ONCE**, however it came and wherever: it is checked
//! first, with the partner's keys, then claimed, and only then acted on. The
//! acts, the arrival's row and the relationship's counts are one unit of
//! work, a push's request's or the poll's own for each SET, so a SET whose
//! effects were not kept is not acknowledged and comes again.
//!
//! A POLL (RFC 8936) is a conversation with no unit open: what one answer
//! brought is kept before the next request acknowledges it.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::Response;
use hyper::Method;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_directory::{Directory as Tree, Entry, EntryExt};
use sts_logout::TerminateOptions;
use sts_ssf::ports::{Clock as _, Random as _};
use sts_ssf::received::ReceivedSet;
use sts_ssf::register::StoreError;
use sts_ssf::transmitters::{
    self, Cause, Checked, PartnerDesk, PartnerKeys, PartnerRealm,
    PartnerRefusal, PartnerSession, PollRun, Question, Relationship,
    RevokedGrants, Taken, PUSH_PATH,
};
use tokio::runtime::Handle;

use super::here::Here;
use super::stores::{field, keep_last, make_room_when_kept, object, Object};
use super::wire::{compact, empty, Arrived};

/// `FederationLinks.OPAQUE`: the issuer's place in a link to an opaque
/// identifier.
const OPAQUE: &str = "opaque";

/// The keys as they were had before the check.
struct Had(Result<Vec<Json>, String>);

impl PartnerKeys for Had {
    async fn keys(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Vec<Json>, String> {
        self.0.clone()
    }
}

/// What one poll came to (`pollOnce()`).
#[derive(Default)]
pub(super) struct Polled {
    pub received: usize,
    /// What was done to people here because of it.
    pub acted: usize,
    pub rounds: usize,
    pub refused: usize,
    /// Why it stopped short; '' where it did not.
    pub why: String,
}

// `boolOf(value, dflt)`, of an attribute.
fn is_true(entry: &Entry, name: &str) -> bool {
    let text = entry.first(name).unwrap_or("").trim().to_uppercase();
    matches!(text.as_str(), "TRUE" | "YES" | "1" | "ON")
}

fn relationship_of(entry: &Entry) -> Relationship {
    let first = |name: &str| entry.first(name).unwrap_or("").to_string();
    let own = first("fedsignalsissuer").trim().to_string();
    let peer = first("fedpeer");
    let only_signals = first("fedprotocol") == "ssf";
    let signals = only_signals || is_true(entry, "fedsignalsenabled");
    Relationship {
        fed_id: first("cn"),
        signals_issuer: if own.is_empty() {
            peer.trim().to_string()
        } else {
            own
        },
        peer,
        signs_in: !only_signals,
        email_match: is_true(entry, "fedsignalemailmatch"),
        receives: first("fedrole") == "service-provider"
            && is_true(entry, "fedenabled")
            && signals,
    }
}

fn refusal(no: &PartnerRefusal) -> Response {
    let body = json!({ "err": no.err, "description": no.description });
    sts_http::mark(compact(no.status, &body), no.code)
}

fn not_read(why: &str) -> Response {
    tracing::warn!("{}ssf: {why}", tag(codes::STS_SSF_0118));
    refusal(&PartnerRefusal {
        code: codes::STS_SSF_0118,
        status: 500,
        err: "invalid_request",
        description: "It could not be read.".to_string(),
    })
}

impl Here {
    /// The relationships of the ambient realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn relationships(&self) -> Arc<Vec<Entry>> {
        let here = realm::current_id();
        let found = self.shared.door.dir().container(&here, "federations");
        found.map(|(_, all)| all).unwrap_or_default()
    }

    fn relationship(&self, id: &str) -> Option<Relationship> {
        self.relationships()
            .iter()
            .find(|e| !id.is_empty() && e.first("cn") == Some(id))
            .map(relationship_of)
    }

    /// Whether a relationship's signals are taken: it is on, and they are.
    /// A hot path, so it carries no span.
    pub fn receives_from(&self, id: &str) -> bool {
        self.relationship(id).is_some_and(|one| one.receives)
    }

    /// `POST /federation/signals/{id}`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn partner_push(&self, rt: &Handle, sent: &Arrived) -> Response {
        unsaid(self.take_push(rt, sent))
    }

    fn take_push(&self, rt: &Handle, sent: &Arrived) -> Response {
        let id = sent.path.strip_prefix(PUSH_PATH).unwrap_or("");
        let id = id.trim_start_matches('/').trim_end_matches('/');
        let id = sts_http::cors::percent_decode_strict(id).unwrap_or_default();
        let known = self.relationship(&id);
        let row = self.stores.partner_streams.get(&id).map(object);
        let admitted = transmitters::admit_push(
            row.as_ref(),
            known.as_ref().is_some_and(|one| one.receives),
            sent.header("authorization"),
        );
        if let Err(no) = admitted {
            return refusal(&no);
        }
        let Some(relationship) = known else {
            return not_read("an admitted push names no relationship");
        };
        match self.take_set(rt, &relationship, sent.body.trim(), "push") {
            Ok(Taken::Refused(no)) => refusal(&no),
            Ok(Taken::Acted(_) | Taken::Duplicate) => {
                empty(StatusCode::ACCEPTED)
            }
            Err(e) => not_read(&e),
        }
    }

    // `receive()`: one SET, from the token to what it did.
    fn take_set(
        &self,
        rt: &Handle,
        relationship: &Relationship,
        token: &str,
        via: &'static str,
    ) -> Result<Taken, String> {
        let desk = PartnerDesk {
            world: self.world(),
            realm: self,
            relationship,
            mode: self.signal_mode(),
        };
        let received = ReceivedSet::read(token);
        let id = relationship.fed_id.as_str();
        let checked = self.check_set(rt, id, &received)?;
        let checked = match checked {
            Ok(checked) => checked,
            Err(no) => {
                return transmitters::refused(&desk, &received, no, via)
                    .map_err(|e| e.to_string())
            }
        };
        let turn = match &checked {
            // One that did not verify is recorded and never acted on.
            Checked::Unverified { .. } => None,
            Checked::Verified(_) => {
                let key = format!("{id}|{}", received.jti());
                let arrivals = &self.stores.partner_inbox;
                self.claim_set(rt, "ssf.partner-set", arrivals, &key)?
            }
        };
        let taken = transmitters::take(&desk, &checked, via);
        let took = matches!(taken, Ok(Taken::Acted(_) | Taken::Duplicate));
        self.turn_over(rt, turn, took);
        taken.map_err(|e| e.to_string())
    }

    // `check()`: the keys fetched first, and the signature on a crypto
    // thread.
    fn check_set(
        &self,
        rt: &Handle,
        id: &str,
        received: &ReceivedSet,
    ) -> Result<Result<Checked, PartnerRefusal>, String> {
        let row = self.stores.partner_streams.get(id).map(object);
        let row = row.unwrap_or_default();
        // One that is not on this stream is refused without a request.
        let sources = match received.mismatch(&transmitters::expected_of(&row))
        {
            Some(_) => Ok(Vec::new()),
            None => rt.block_on(self.partner_keys(id, &row, &received.kid())),
        };
        let door = self.shared.deps.trust.door.clone();
        let refuses = self.signal_mode().refuses_unverified;
        let (received, inner) = (received.clone(), rt.clone());
        let work = self.shared.deps.threads.crypto.run(move || {
            // A key that carries a certificate is held to it (#1360).
            let ask = sts_trust::checks::Ask::default();
            let keys = sources.map(|all| {
                all.into_iter()
                    .filter(|key| {
                        door.bare_key(key, &ask).is_ok_and(|held| held.ok)
                    })
                    .collect()
            });
            let had = Had(keys);
            inner.block_on(transmitters::check(&row, &received, &had, refuses))
        });
        rt.block_on(work).map_err(|e| e.to_string())
    }

    // Which keys count (`verifies()`, #2149): the discovered `jwks_uri`'s
    // where the `ssf-set` use case keeps them, and the key sets bound to
    // this partner.
    async fn partner_keys(
        &self,
        id: &str,
        row: &Object,
        kid: &str,
    ) -> Result<Vec<Json>, String> {
        let sources = self
            .shared
            .deps
            .trust
            .truststores
            .key_sources("ssf-set", "federation", id, None)
            .map_err(|fault| fault.to_string())?;
        let uri = row
            .get("config")
            .and_then(|config| config["jwks_uri"].as_str())
            .unwrap_or("");
        let discovered = sources.registered && !uri.is_empty();
        if !discovered && sources.sets.is_empty() {
            let why = if sources.registered {
                "the partner's configuration was never discovered"
            } else {
                "no key set bound to this partner is named by the ssf-set \
                 use case"
            };
            return Err(why.to_string());
        }
        let mut keys = Vec::new();
        if discovered {
            keys.extend(self.keys_at(uri, kid).await.iter().cloned());
        }
        for set in &sources.sets {
            match &set.uri {
                Some(uri) => {
                    keys.extend(self.keys_at(uri, kid).await.iter().cloned());
                }
                None => keys.extend(set.keys.iter().flatten().cloned()),
            }
        }
        Ok(keys)
    }

    /// How long one poll may take, which bounds its mark (`pollBoundMs()`).
    // A hot path, so it carries no span.
    pub fn poll_bound_ms(&self) -> i64 {
        let rounds = self.number("ssf.foreignPollMaxRounds").max(1) + 1;
        rounds * 3 * self.number("ssf.foreignTimeoutMs").max(1)
    }

    // This process's name on a stream it polls.
    fn poller(&self) -> &str {
        self.partners.poller.get_or_init(|| self.id(8))
    }

    /// `pollOnce()`: a partner's stream asked, what it held taken, and that
    /// acknowledged. `None` where another poll of it is under way: this
    /// process's own is waited for as long as `waits`.
    #[tracing::instrument(level = "debug", skip(self, rt))]
    pub fn poll_partner(
        &self,
        rt: &Handle,
        id: &str,
        waits: Duration,
    ) -> Result<Option<Polled>, String> {
        let named = format!("{} ssf.poll {id}", realm::current_id());
        let Some(_mine) = self.mine(rt, named, waits) else {
            return Ok(None);
        };
        let entries = self.relationships();
        let entry = entries
            .iter()
            .find(|e| !id.is_empty() && e.first("cn") == Some(id))
            .ok_or("the relationship is gone")?;
        let relationship = relationship_of(entry);
        let row = self.stores.partner_streams.get(id).map(object);
        let row = row.unwrap_or_default();
        let Some(mut run) = PollRun::of(self.world(), &row) else {
            return Ok(None);
        };
        let now = self.now_ms();
        let mut other = false;
        self.stores.partner_row(id, now, &mut |row| {
            let by = field(row, "pollingBy");
            let until = row.get("pollingUntil").and_then(Json::as_f64);
            other = !by.is_empty()
                && by != self.poller()
                && until.unwrap_or(0.0) > now as f64;
            if !other {
                row.insert("pollingBy".into(), json!(self.poller()));
                let until = now + self.poll_bound_ms();
                row.insert("pollingUntil".into(), json!(until));
            }
        });
        if other {
            return Ok(None);
        }
        let credential = self.credential_of(entry);
        let endpoint = field(&row, "pollEndpoint");
        let mut out = Polled::default();
        while let Some(body) = run.next_request() {
            let heard = rt.block_on(self.ask_partner(
                id,
                &credential,
                Method::POST,
                &endpoint,
                Some(&body),
            ));
            out.rounds += 1;
            if !heard.ok() || !heard.json.is_object() {
                out.why = match heard.ok() {
                    true => "it did not answer a JSON object".to_string(),
                    false => heard.why,
                };
                run.failed();
                break;
            }
            let answer = heard.json;
            for (jti, token) in run.answered(&answer) {
                out.received += 1;
                let one = relationship.clone();
                let taken = self.item(
                    rt,
                    "ssf.partner-set",
                    Result::is_ok,
                    move |here, rt| here.take_set(rt, &one, &token, "poll"),
                );
                match taken.and_then(|taken| taken) {
                    Ok(Taken::Refused(no)) => {
                        out.refused += 1;
                        run.settled(&jti, Some(&no));
                    }
                    Ok(taken) => {
                        if let Taken::Acted(done) = taken {
                            out.acted += done;
                        }
                        run.settled(&jti, None);
                    }
                    // Neither acknowledged nor refused: it is sent again.
                    Err(why) => {
                        out.why = format!("a SET was not taken: {why}");
                    }
                }
            }
        }
        let said = if out.why.is_empty() {
            format!("{} received, {} refused", out.received, out.refused)
        } else {
            format!("failed: {}", out.why)
        };
        let now = self.now_ms();
        self.stores.partner_row(id, now, &mut |row| {
            row.insert("lastPollAt".into(), json!(now));
            row.insert("lastPollResult".into(), json!(said));
            if field(row, "pollingBy") == self.poller() {
                row.insert("pollingBy".into(), json!(""));
                row.insert("pollingUntil".into(), json!(0));
            }
        });
        Ok(Some(out))
    }

    fn sign_out(cause: &Cause) -> TerminateOptions {
        TerminateOptions {
            by: cause.by.clone(),
            actor: cause.actor.clone(),
            channel: "internal".to_string(),
            initiating_entity: "policy".to_string(),
            ..Default::default()
        }
    }

    // The people whose entry holds a link, by username.
    fn people_linked(&self, value: &str) -> Vec<String> {
        self.read(|t, r| {
            t.realms()[r]
                .entries
                .values()
                .filter(|e| t.is_person_dn(r, &e.dn))
                .filter(|e| {
                    e.values("federationlink").iter().any(|v| v == value)
                })
                .map(Tree::person_name_of)
                .collect()
        })
    }
}

// Node's push answers with no `Cache-Control` of its own.
fn unsaid(mut out: Response) -> Response {
    out.headers_mut().remove(axum::http::header::CACHE_CONTROL);
    out
}

fn terminated(done: &Json) -> &[Json] {
    done["terminated"].as_array().map_or(&[], Vec::as_slice)
}

/// The key of a person's block by a partner.
/// A hot path: a text made of two, so it carries no span.
pub(super) fn block_key(fed_id: &str, username: &str) -> String {
    format!("{fed_id}|{}", username.to_lowercase())
}

impl PartnerRealm for Here {
    fn stream(
        &self,
        fed_id: &str,
        work: &mut dyn FnMut(&mut Object),
    ) -> Result<(), StoreError> {
        self.stores.partner_row(fed_id, self.now_ms(), work);
        Ok(())
    }
    fn arrival(
        &self,
        key: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) -> Result<(), StoreError> {
        self.stores.row(&self.stores.partner_inbox, key, work);
        Ok(())
    }
    fn keep_arrivals(&self, keep: usize) -> Result<(), StoreError> {
        let inbox = &self.stores.partner_inbox;
        make_room_when_kept(inbox, move |view| keep_last(view, keep));
        Ok(())
    }
    fn permitted(&self, asked: &Question) -> Result<Vec<String>, StoreError> {
        self.reactions_to(asked)
    }
    fn linked(
        &self,
        fed_id: &str,
        issuer: Option<&str>,
        subject: &str,
    ) -> Result<Vec<String>, StoreError> {
        let issuer = issuer.unwrap_or(OPAQUE);
        Ok(self.people_linked(&format!("{fed_id} {issuer} {subject}")))
    }
    fn people_by_mail(&self, mail: &str) -> Result<Vec<String>, StoreError> {
        Ok(self.people_with_mail(mail))
    }
    fn partner_sessions(
        &self,
        fed_id: &str,
    ) -> Result<Vec<PartnerSession>, StoreError> {
        let sessions = &self.shared.deps.sessions;
        let view = sessions.store().in_realm(&realm::current_id());
        let mine = view.pick(|_, row| {
            row["fedPartnerSession"]["relationship"] == json!(fed_id)
        });
        Ok(mine
            .into_iter()
            .map(|(id, row)| {
                let held = &row["fedPartnerSession"];
                let text = |v: &Json| v.as_str().unwrap_or("").to_string();
                let sid = text(&held["sid"]);
                PartnerSession {
                    id,
                    username: text(&row["user"]["username"]),
                    partner_sid: if sid.is_empty() {
                        text(&held["sessionIndex"])
                    } else {
                        sid
                    },
                    ended: !sessions.session_ended(Some(&row), 0.0).is_empty(),
                }
            })
            .collect())
    }
    fn end_partner_session(
        &self,
        id: &str,
        cause: &Cause,
    ) -> Result<bool, StoreError> {
        let deps = &self.shared.deps;
        let Some(session) = deps.sessions.session_by_id(id) else {
            return Ok(false);
        };
        deps.logout
            .end_partner_session(&session, &Self::sign_out(cause))
            .map(|done| !terminated(&done).is_empty())
            .map_err(StoreError)
    }
    fn end_person_sessions(
        &self,
        username: &str,
        cause: &Cause,
    ) -> Result<usize, StoreError> {
        let logout = &self.shared.deps.logout;
        logout
            .terminate(username, &[], &Self::sign_out(cause))
            .map(|done| terminated(&done).len())
            .map_err(StoreError)
    }
    fn revoke_grants(
        &self,
        username: &str,
        sessions: Option<&[String]>,
        cause: &Cause,
    ) -> Result<RevokedGrants, StoreError> {
        let logout = &self.shared.deps.logout;
        let done = logout
            .revoke_grants_of(username, sessions, &Self::sign_out(cause))
            .map_err(StoreError)?;
        let all = terminated(&done);
        let of = |family: &str| {
            all.iter()
                .filter(|one| one["family"] == json!(family))
                .count()
        };
        Ok(RevokedGrants {
            all: all.len(),
            gnap_grants: of("gnap"),
            oauth_grants: of("oauth-grant"),
            tokens: of("token"),
            codes: of("code"),
        })
    }
    fn block(
        &self,
        fed_id: &str,
        username: &str,
        cause: &Cause,
    ) -> Result<bool, StoreError> {
        let mut fresh = false;
        let key = block_key(fed_id, username);
        self.stores.row(&self.stores.blocks, &key, &mut |row| {
            fresh = row.is_none();
            *row = Some(object(json!({
                "relationship": fed_id, "username": username,
                "at": chrono::Utc::now().timestamp_millis(),
                "event": cause.event, "jti": cause.jti, "by": cause.by,
            })));
        });
        Ok(fresh)
    }
    fn unblock(
        &self,
        fed_id: &str,
        username: &str,
    ) -> Result<bool, StoreError> {
        let key = block_key(fed_id, username);
        Ok(self.stores.blocks.delete(&key))
    }
    fn is_disabled(&self, username: &str) -> Result<bool, StoreError> {
        Ok(self.shared.deps.credentials.account_disabled(username))
    }
    // `accountState.setDisabled()`: the lock, what the account held ended,
    // and the row that says so.
    fn set_disabled(
        &self,
        username: &str,
        disabled: bool,
        cause: &Cause,
    ) -> Result<Result<(), String>, StoreError> {
        let deps = &self.shared.deps;
        let done = deps.credentials.set_account_disabled(username, disabled);
        if done.value["ok"] != json!(true) {
            let why = done.value["errors"]
                .as_array()
                .and_then(|all| all.first())
                .and_then(Json::as_str)
                .unwrap_or("The account could not be changed.");
            return Ok(Err(why.to_string()));
        }
        let ended = if disabled {
            Some(self.end_person_sessions(username, cause)?)
        } else {
            None
        };
        let (action, word) = if disabled {
            ("account.disable", "DISABLED")
        } else {
            ("account.enable", "enabled")
        };
        let tail = ended.map_or(String::new(), |n| {
            format!("; {n} live item(s) were ended")
        });
        let row = json!({
            "action": action, "actor": cause.actor, "channel": "http",
            "protocol": "Directory", "target": username,
            "summary": format!(
                "{username}'s account was {word} from {}{tail}", cause.actor),
            "detail": {
                "username": username, "attribute": "pwdAccountLockedTime",
                "reason": cause.by,
                "ended": ended.map_or(String::new(), |n| n.to_string()),
            },
        });
        if deps.audit.audit(&row).is_none() {
            tracing::debug!("ssf: an audit row was not kept.");
        }
        Ok(Ok(()))
    }
    fn lock_of(&self, username: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .stores
            .partner_locks
            .get(username)
            .and_then(|row| row["relationship"].as_str().map(str::to_string)))
    }
    fn set_lock(
        &self,
        username: &str,
        fed_id: Option<&str>,
    ) -> Result<(), StoreError> {
        let locks = &self.stores.partner_locks;
        self.stores.row(locks, username, &mut |row| {
            *row = fed_id.map(|id| {
                object(json!({
                    "relationship": id,
                    "at": chrono::Utc::now().timestamp_millis(),
                }))
            });
        });
        Ok(())
    }
    fn device(
        &self,
        id: &str,
        thumbprint: &str,
    ) -> Result<Option<String>, StoreError> {
        Ok(self.shared.deps.devices.read(|reader| {
            reader
                .by_id(id)
                .or_else(|| reader.by_key(thumbprint, ""))
                .map(|device| device.id)
        }))
    }
    fn set_compliance(
        &self,
        device: &str,
        status: &str,
        reason: &str,
        cause: &Cause,
    ) -> Result<(), StoreError> {
        let devices = &self.shared.deps.devices;
        let done = devices.act(false, |register| {
            let actor = &cause.actor;
            register.set_compliance(device, status, "caep", actor, reason)
        });
        match done {
            Ok(done) => {
                devices.follow(&done.steps);
            }
            // The event was still read: its record says what it asked for.
            Err(no) => tracing::info!(
                "{}ssf: the compliance of device {device} was not set: {}",
                tag(no.code),
                no.why
            ),
        }
        Ok(())
    }
    // One that is not recorded does not fail the delivery.
    fn note_signal(
        &self,
        username: &str,
        event: &str,
    ) -> Result<(), StoreError> {
        let service = &self.shared.deps.conditional.service;
        let noted = service.note_signal(&realm::current_id(), username, event);
        if let Err(why) = noted {
            tracing::error!(
                "{}ssf: the conditional-access signal for {username} was \
                 not recorded: {why}",
                tag(codes::STS_CA_0002)
            );
        }
        Ok(())
    }
}
