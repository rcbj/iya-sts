// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A FEDERATION PARTNER'S SIGNALS (`ssf/ssf_transmitters.ts`): the push
//! endpoint of a relationship, and what an event of the partner's does to
//! the people here.
//!
//! **A PARTNER'S KEYS ARE FETCHED, AND THIS RUNTIME FETCHES NOTHING YET**
//! ([`NoKeys`]): every signature is one that did not verify, so product
//! refuses the event, and development records it and acts on none of it.

use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_directory::{Directory as Tree, Entry, EntryExt};
use sts_logout::TerminateOptions;
use sts_ssf::register::StoreError;
use sts_ssf::transmitters::{
    self, Cause, PartnerDesk, PartnerKeys, PartnerRealm, PartnerRefusal,
    PartnerSession, Question, Relationship, RevokedGrants, Taken, PUSH_PATH,
};
use tokio::runtime::Handle;

use super::here::Here;
use super::stores::{object, pick, Object};
use super::wire::{compact, empty, Arrived};

/// `FederationLinks.OPAQUE`: the issuer's place in a link to an opaque
/// identifier.
const OPAQUE: &str = "opaque";

/// No partner's key can be had.
struct NoKeys;

impl PartnerKeys for NoKeys {
    async fn keys(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Vec<Json>, String> {
        Err("this runtime makes no outbound request yet".to_string())
    }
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
        let desk = PartnerDesk {
            world: self.world(),
            realm: self,
            relationship: &relationship,
            mode: self.signal_mode(),
        };
        let token = sent.body.trim();
        let taken = transmitters::receive(&desk, &NoKeys, token, "push");
        match rt.block_on(taken) {
            Ok(Taken::Refused(no)) => refusal(&no),
            Ok(Taken::Acted(_) | Taken::Duplicate) => {
                empty(StatusCode::ACCEPTED)
            }
            Err(e) => not_read(&e.to_string()),
        }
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

fn block_key(fed_id: &str, username: &str) -> String {
    format!("{fed_id}|{}", username.to_lowercase())
}

impl PartnerRealm for Here {
    fn stream(
        &self,
        fed_id: &str,
        work: &mut dyn FnMut(&mut Object),
    ) -> Result<(), StoreError> {
        self.stores
            .row(&self.stores.partner_streams, fed_id, &mut |row| {
                work(row.get_or_insert_with(Object::new));
            });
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
    // In the order they came, as Node's map has them.
    fn keep_arrivals(&self, keep: usize) -> Result<(), StoreError> {
        let view = self.stores.partner_inbox.in_realm(&realm::current_id());
        let over = view.len().saturating_sub(keep);
        for key in view.keys().into_iter().take(over) {
            view.delete(&key);
        }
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
        let mine = pick(&view, |_, row| {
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
    // The register of devices is not in this runtime: a device nobody here
    // knows, which is what the event's record then says.
    fn device(&self, _: &str, _: &str) -> Result<Option<String>, StoreError> {
        Ok(None)
    }
    fn set_compliance(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &Cause,
    ) -> Result<(), StoreError> {
        Err(StoreError("there is no register of devices here".into()))
    }
    // Conditional access is not in this runtime, so nothing here reads a
    // signal kept for it.
    fn note_signal(&self, _: &str, event: &str) -> Result<(), StoreError> {
        tracing::debug!("ssf: no conditional access to tell of {event}.");
        Ok(())
    }
}
