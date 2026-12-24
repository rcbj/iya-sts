// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S IDENTITY VERIFICATIONS ON THE MANAGEMENT API
//! (`credentialAdminAction()`'s `record-verification` and
//! `remove-verification`, `verificationsJson()`): recorded on the entry,
//! taken off it, and listed. What is kept of one, and what is refused, is
//! `sts_mgmt_api::identity_verifications`.
//!
//! The list is one value of the entry, so a record is put in front of the
//! list as it is when it is written: the directory's act runs again where
//! another node wrote meanwhile.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_cluster::schedule::JobSpec;
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::SettingValue;
use sts_credentials::js::{string_or, trim};
use sts_directory::directory::{Directory, OPERATIONAL};
use sts_directory::EntryExt;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::identity_verifications as ida;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_oauth::identity_assurance::{ATTRIBUTE, VERIFIABLE_CLAIMS};

use crate::account_events::Change;
use crate::admin_api::LiveDir;
use crate::family::{Family, Shared};
use crate::family_oid4vc::person_dids::Turn;

pub(crate) mod retention;

/// The family.
pub struct Verifications {
    shared: Arc<Shared>,
    /// When each person's oldest evidence was verified.
    due: Arc<retention::Due>,
}

/// One write of a person's list, as it was made.
struct Written {
    before: Vec<Json>,
    after: Vec<Json>,
}

const NOT_STORED: &str = "the directory did not store the change.";

// The person's entry, by whatever name `who` is.
fn held(tree: &Directory, r: usize, who: &str) -> Option<Vec<Json>> {
    let entry = tree.locate(r, who)?;
    let raw = entry
        .values(&ATTRIBUTE.to_lowercase())
        .first()
        .map_or("", String::as_str);
    Some(ida::records_of(raw, who))
}

// `writeIdaVerifications()`.
fn write(tree: &mut Directory, r: usize, who: &str, records: &[Json]) -> bool {
    let Some(entry) = tree.locate(r, who).cloned() else {
        return false;
    };
    let name = ATTRIBUTE.to_lowercase();
    let mut attributes: Vec<(String, Vec<String>)> = entry
        .attributes
        .iter()
        .filter(|(held, _)| {
            !OPERATIONAL.contains(&held.as_str()) && **held != name
        })
        .map(|(held, values)| (held.clone(), values.clone()))
        .collect();
    let value = ida::written(records);
    if !value.is_empty() {
        attributes.push((name, value));
    }
    let origin = entry.origin.as_deref();
    if let Err(e) = tree.put_entry(r, &entry.dn, &attributes, origin, None) {
        tracing::warn!("identity-assurance: {}: {}", entry.dn, e.message);
        return false;
    }
    if let Some(created) = &entry.created_at {
        tree.restamp_created(r, &entry.dn, created);
    }
    true
}

fn refused(code: ErrorCode, why: &str) -> Answered {
    Answered {
        status: 400,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}

fn answered(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

// The person a body or a query names: `user`, else `username`.
fn person(named: impl Fn(&str) -> String) -> String {
    let who = match named("user") {
        who if who.is_empty() => named("username"),
        who => who,
    };
    trim(&who).to_string()
}

impl Verifications {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let due = retention::Due::declare(&shared.deps);
        shared.deps.signals.followed_by(
            crate::account_events::Keeps::EvidenceRetention,
            due.clone(),
        );
        let me = Arc::new(Verifications {
            shared: shared.clone(),
            due,
        });
        if shared.verifications.set(Arc::downgrade(&me)).is_err() {
            tracing::debug!("identity-assurance: declared twice.");
        }
        me
    }

    fn frameworks(&self) -> Vec<String> {
        let settings = &self.shared.deps.settings;
        let configured = match settings.value_of("oauth2.idaTrustFrameworks") {
            SettingValue::List(all) => all,
            one => one.as_str().split(',').map(str::to_string).collect(),
        };
        ida::trust_frameworks(&configured)
    }

    /// `verificationsJson()`.
    fn list(&self, asked: &Asked<'_>) -> Answered {
        let who = person(|name| string_or(asked.query.get(name), ""));
        let held = self
            .shared
            .door
            .read(|tree, r| held(tree, r, &who))
            .flatten()
            .unwrap_or_default();
        let options = Options {
            noun: "identity verifications",
            ..Options::default()
        };
        let paging = Paging::of(asked.query, held.len(), options);
        answered(json!({
            "user": who,
            "trustFrameworks": self.frameworks(),
            "evidenceTypes": ida::EVIDENCE_TYPES,
            "documentTypes": ida::DOCUMENT_TYPES,
            "checkMethods": ida::CHECK_METHODS,
            "electronicRecordTypes": ida::ELECTRONIC_RECORD_TYPES,
            "attestationTypes": ida::ATTESTATION_TYPES,
            "verifiableClaims": VERIFIABLE_CLAIMS,
            "verifications": paging.slice(&held),
            "page": paging.page, "pages": paging.pages,
            "perPage": paging.per_page, "total": paging.total,
            "paging": paging.to_json(),
        }))
    }

    // What the entry holds of these claims, in the directory as it is.
    fn current(&self, who: &str, names: &[String]) -> ida::Current {
        let issuing = &self.shared.deps.issuing;
        let made = issuing.ask(|resolver| resolver.requested(who, names));
        ida::Current::of(made, names)
    }

    // One act on a person's list: `f` answers what it is to be. It reads the
    // person's claims, and with them everything a token would say, so it is
    // asked while the tree is let go: the turn keeps the list as it is.
    fn act<T>(
        &self,
        turn: Turn,
        who: &str,
        mut f: impl FnMut(&[Json]) -> Result<(T, Vec<Json>), String>,
    ) -> Result<(T, Written), String> {
        let realm = sts_core::realm::current_id();
        let act = |dir: &Arc<LiveDir>| {
            let read = |tree: &Directory| -> Result<_, String> {
                let r = LiveDir::realm_index(tree, &realm)
                    .ok_or_else(|| NOT_STORED.to_string())?;
                Ok((r, held(tree, r, who).unwrap_or_default()))
            };
            // `f` reads the person's claims through a view of its own, so
            // the tree is let go of while it does; it is asked again where
            // the list moved meanwhile.
            loop {
                let (_, before) = read(&dir.tree())?;
                let (done, after) = f(&before)?;
                let mut tree = dir.tree();
                let (r, now) = read(&tree)?;
                if now != before {
                    continue;
                }
                if !write(&mut tree, r, who, &after) {
                    return Err(NOT_STORED.to_string());
                }
                return Ok((done, Written { before, after }));
            }
        };
        let not_stored = || NOT_STORED.to_string();
        match turn {
            Turn::Held => self.shared.door.act_in_turn(act, not_stored),
            Turn::Wanted => self.shared.door.act(act, not_stored),
        }
    }

    /// `recordAutomatic()`: what a sign-in verified of the claims it was
    /// `presented`. A sign-in stands whether or not this is kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn record_automatic(
        &self,
        who: &str,
        by: &ida::Verified<'_>,
        presented: &Map<String, Json>,
    ) {
        let settings = &self.shared.deps.settings;
        let on = "oauth2.idaAutomaticVerifications";
        if settings.value_of(on) != SettingValue::Bool(true) {
            return;
        }
        let frameworks = self.frameworks();
        let framework = frameworks.first().map(String::as_str);
        let now = chrono::Utc::now().timestamp_millis();
        let done = self.act(Turn::Wanted, who, |held| {
            ida::automatic(by, presented, framework, held, now, |names| {
                self.current(who, names)
            })
        });
        match done {
            Ok((_, written)) => self.announce(who, &written),
            Err(why) => tracing::debug!(
                "identity-assurance: nothing recorded for {who}: {why}"
            ),
        }
    }

    /// `announce()`: what the write moved is said once it is kept.
    fn announce(&self, who: &str, written: &Written) {
        let told = ida::told(&written.before, &written.after);
        let signals = &self.shared.deps.signals;
        if told.claims {
            let names = ida::claims_named(&written.after);
            let now = if names.is_empty() {
                Map::new()
            } else {
                self.current(who, &names).values
            };
            signals.say(Change::Verified {
                username: who.to_string(),
                claims: ida::releasable(&written.after, &now),
            });
        }
        if let Some(level) = told.level {
            signals.say(Change::Assurance {
                username: who.to_string(),
                level,
            });
        }
    }

    // `audited()`.
    fn audit(
        &self,
        asked: &Asked<'_>,
        who: &str,
        action: &str,
        summary: &str,
        more: Json,
    ) {
        let is_done = more.get("errors").is_none();
        let mut detail = json!({ "username": who, "via": "/admin-api/users" });
        let evidence = string_or(asked.body.get("evidence"), "");
        let evidence = sts_registers::js::slice_utf16(trim(&evidence), 500);
        if !evidence.is_empty() {
            detail["evidence"] = json!(evidence);
        }
        for (name, value) in more.as_object().into_iter().flatten() {
            detail[name] = value.clone();
        }
        let row = json!({
            "category": "admin", "action": action,
            "actor": asked.caller.map_or("", |c| c.name.as_str()),
            "target": who,
            "outcome": if is_done { "success" } else { "failure" },
            "summary": summary, "detail": detail,
        });
        if self.shared.deps.audit.audit(&row).is_none() {
            tracing::debug!("identity-assurance: an audit row was not kept.");
        }
    }

    /// `record-verification`.
    fn record(&self, asked: &Asked<'_>, who: &str) -> Answered {
        let input = ida::from_form(asked.body);
        let by = asked.caller.map_or("", |c| c.name.as_str());
        let frameworks = self.frameworks();
        let now = chrono::Utc::now().timestamp_millis();
        let done = self.act(Turn::Held, who, |held| {
            ida::record(who, &input, by, &frameworks, held, now, |names| {
                self.current(who, names)
            })
        });
        let action = "admin.ida.recorded";
        let (record, written) = match done {
            Ok(done) => done,
            Err(why) => {
                let said = format!(
                    "could not record an identity verification for {who}"
                );
                let more = json!({ "errors": [why] });
                self.audit(asked, who, action, &said, more);
                return refused(codes::STS_ADMIN_0807, &why);
            }
        };
        self.announce(who, &written);
        let verification = &record["verification"];
        let framework = string_or(verification.get("trust_framework"), "");
        let evidence = verification["evidence"].as_array();
        let evidence: Vec<&Json> =
            evidence.into_iter().flatten().map(|e| &e["type"]).collect();
        let claims = ida::claims_named(std::slice::from_ref(&record));
        self.audit(
            asked,
            who,
            action,
            &format!("recorded an identity verification for {who}"),
            json!({ "id": record["id"], "trustFramework": framework,
                    "evidence": evidence, "claims": claims }),
        );
        let message = format!(
            "An identity verification under {framework} is recorded for \
             {who}, covering {}. A client asking for verified_claims is \
             answered from it while the entry still holds those values.",
            claims.join(", ")
        );
        answered(json!({ "ok": true, "username": who,
                         "verification": record, "message": message }))
    }

    /// `remove-verification`.
    fn remove(&self, asked: &Asked<'_>, who: &str) -> Answered {
        let id = string_or(asked.body.get("id"), "");
        let id = trim(&id);
        let done = self.act(Turn::Held, who, |held| {
            let kept = ida::without(held, id).ok_or_else(|| {
                format!(
                    "no verification with that id is recorded for \"{who}\"."
                )
            })?;
            Ok(((), kept))
        });
        let action = "admin.ida.removed";
        let ((), written) = match done {
            Ok(done) => done,
            Err(why) => {
                let said = format!(
                    "could not remove identity verification {id} of {who}"
                );
                let more = json!({ "id": id, "errors": [why] });
                self.audit(asked, who, action, &said, more);
                return refused(codes::STS_ADMIN_0808, &why);
            }
        };
        self.announce(who, &written);
        let said = format!("removed identity verification {id} of {who}");
        self.audit(asked, who, action, &said, json!({ "id": id }));
        let message = format!(
            "Identity verification {id} of {who} is removed; nothing is \
             released from it any more."
        );
        answered(json!({ "ok": true, "username": who, "removed": id,
                         "message": message }))
    }
}

impl Family for Verifications {
    fn name(&self) -> &'static str {
        "identity-verifications"
    }

    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        vec![retention::job(&self)]
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        if asked.action.is_empty() {
            return Some(self.list(asked));
        }
        let who = person(|name| string_or(asked.body.get(name), ""));
        if who.is_empty() {
            let why = "Name the person in `user`.";
            return Some(refused(codes::STS_ADMIN_0518, why));
        }
        Some(match asked.action {
            "record-verification" => self.record(asked, &who),
            _ => self.remove(asked, &who),
        })
    }
}
