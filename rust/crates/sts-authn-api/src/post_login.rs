// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO IS ASKED FOR AN ACTIVITY AFTER SIGNING IN, and what they did about it
//! (`common/post_login.ts`, `common/post_login_kinds.ts`).
//!
//! WHO ASKS. The post-login profile selected for the person with the activity
//! on; or, where that profile is `default` and has it off, a running started
//! activity whose population holds them, under the profile's own rules. A
//! NAMED profile that has it off asks nobody, a started activity's people
//! included: it is how a group or an application is left out.
//!
//! THE ORDER. What is required first, then what is exposed most, then the
//! table's order. A sign-in asks every required one and at most one that may
//! be skipped.
//!
//! An activity is an [`Activity`]. The passkey migration is the first, and
//! the runtime adds those that need a certificate authority. A row whose
//! activity nobody answers for is asked of nobody, and
//! [`PostLoginRegister::answers`] says so to whoever draws the policy.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles, StoreSpec};
use sts_credentials::credentials::Credentials;
use sts_credentials::webauthn::policy::WebauthnPolicy;
use sts_credentials::webauthn::trust::recorded_algorithms;
use sts_policy::kinds::post_login::PostLoginPolicy;
use sts_policy::ports::Ports;

use crate::passkey_wiring::PasskeyProfiles;
use crate::ports::PivReissue;

const DAY_MS: f64 = 24.0 * 60.0 * 60.0 * 1000.0;

/// The profile a person nobody names one for has.
const DEFAULT_PROFILE: &str = "default";

/// `common/post_login_kinds.ts`'s ids.
pub const PASSKEY: &str = "pqc-passkey-migration";
pub const MAIL_ENCRYPTION: &str = "pqc-mail-encryption";
pub const PIV_REISSUE: &str = "piv-reissue";

/// The table's rows, in its order: an activity's id, the policy row that
/// turns it on, and its exposure's rank (what can be read later first, then
/// what can be forged).
const KINDS: [(&str, &str, u8); 3] = [
    (PASSKEY, "enabled", 1),
    (MAIL_ENCRYPTION, "mailEnabled", 0),
    (PIV_REISSUE, "pivEnabled", 1),
];

/// What makes a person due an activity, in its own words.
#[derive(Debug, Clone, Default)]
pub struct Reason {
    pub reason: String,
    /// Whether it can ever be required.
    pub enforceable: bool,
    pub method: String,
    /// `none` or `classical`.
    pub fallback: String,
    /// What the step needs besides: `slots` of the certificates' activity.
    pub facts: serde_json::Map<String, Json>,
}

/// One activity.
pub trait Activity: Send + Sync {
    /// Its row in the table.
    fn id(&self) -> &'static str;
    /// The profile with it turned on, for a started activity.
    fn turned_on(&self, profile: &Json) -> Json;
    /// Skip's length and the time allowed, in days.
    fn timing(&self, rules: &Json) -> (f64, f64);
    /// Why a person is due it, or `None`.
    ///
    /// # Errors
    ///
    /// Where that cannot be said; the others are still asked.
    fn due(
        &self,
        username: &str,
        rules: &Json,
        application: &str,
    ) -> Result<Option<Reason>, String>;
}

fn days(value: &Json, otherwise: f64) -> f64 {
    let held = crate::flow::number(Some(value));
    if held.is_finite() && held != 0.0 {
        held
    } else {
        otherwise
    }
}

fn is_on(activity: &str, profile: &Json) -> bool {
    KINDS.iter().any(|(id, switch, _)| {
        *id == activity && profile[*switch] == Json::Bool(true)
    }) && (activity != PASSKEY || profile["activity"] == PASSKEY)
}

/// `keyToUpgrade(username, prefer)`: the classical passkey named, or else
/// the one used last.
#[tracing::instrument(level = "debug", skip(credentials))]
pub fn key_to_upgrade(
    credentials: &Credentials,
    username: &str,
    prefer: &str,
) -> Option<Json> {
    let mut classical = credentials.keys_of(username);
    classical.retain(|key| {
        Credentials::key_algorithm(key)["postQuantum"] != json!(true)
    });
    let is_named = |key: &Json| key["credentialId"] == prefer;
    if let Some(at) = classical.iter().position(is_named) {
        return Some(classical.swap_remove(at));
    }
    let used = |key: &Json| {
        let at_of = |name: &str| crate::flow::number(key.get(name));
        let at = [at_of("lastUsedAt"), at_of("createdAt")];
        at.into_iter().find(|at| *at > 0.0).unwrap_or(0.0)
    };
    // The first of those used last, as a stable sort has it.
    classical.into_iter().reduce(|best, one| {
        if used(&one) > used(&best) {
            one
        } else {
            best
        }
    })
}

/// THE PASSKEY MIGRATION (`PostLogin.passkeyKind()`).
pub struct PasskeyMigration {
    pub credentials: Arc<Credentials>,
    pub webauthn: Arc<WebauthnPolicy>,
}

/// `canRegister(method)`: whether the realm can make the passkey at all.
/// What `upgradeRefusal()` asks of an upgrade is among these.
#[tracing::instrument(level = "debug", skip_all)]
pub fn can_register(webauthn: &WebauthnPolicy) -> bool {
    webauthn.offered()
        && webauthn.enrolment_allowed().ok()
        && webauthn.offers_post_quantum(None)
        && !webauthn.upgrade_algorithms().is_empty()
        && (!webauthn.alongside_classical()
            || webauthn.lane_refusal("pqc").ok())
}

impl PasskeyMigration {
    // `methodFor(rules, reason)`.
    fn method_for(&self, rules: &Json, reason: &str) -> String {
        let asked = rules["method"].as_str().unwrap_or("automatic");
        match (reason, asked) {
            ("none", _) => "register",
            ("attestation", _) => "alongside",
            (_, "upgrade" | "alongside") => asked,
            _ if self.webauthn.alongside_classical() => "alongside",
            _ => "upgrade",
        }
        .to_string()
    }

    // `reasonFor(username, rules)`.
    fn reason_for(&self, username: &str, rules: &Json) -> Option<&'static str> {
        let keys = self.credentials.keys_of(username);
        if keys.is_empty() {
            let asks = matches!(
                rules["noPasskey"].as_str(),
                Some("invite" | "require")
            );
            return (asks && can_register(&self.webauthn)).then_some("none");
        }
        let is_pq = |key: &Json| {
            Credentials::key_algorithm(key)["postQuantum"] == json!(true)
        };
        let attested = |key: &Json| {
            let signed = recorded_algorithms(&key["attestation"]);
            signed["recorded"] == json!(true)
                && signed["postQuantum"] == json!(true)
        };
        let with_attestation = rules["attestation"] == "post-quantum";
        if keys
            .iter()
            .any(|key| is_pq(key) && (!with_attestation || attested(key)))
        {
            return None;
        }
        let reason = if keys.iter().all(is_pq) {
            "attestation"
        } else {
            "classical"
        };
        can_register(&self.webauthn).then_some(reason)
    }
}

impl Activity for PasskeyMigration {
    fn id(&self) -> &'static str {
        PASSKEY
    }

    fn turned_on(&self, profile: &Json) -> Json {
        let mut out = profile.clone();
        out["enabled"] = json!(true);
        out["activity"] = json!(PASSKEY);
        out
    }

    fn timing(&self, rules: &Json) -> (f64, f64) {
        (
            days(&rules["snoozeDays"], 1.0),
            days(&rules["graceDays"], 0.0),
        )
    }

    fn due(
        &self,
        username: &str,
        rules: &Json,
        application: &str,
    ) -> Result<Option<Reason>, String> {
        self.webauthn.select(username, application);
        Ok(self.reason_for(username, rules).map(|reason| Reason {
            reason: reason.to_string(),
            enforceable: reason != "none" || rules["noPasskey"] == "require",
            method: self.method_for(rules, reason),
            fallback: if reason == "none"
                && rules["noPasskeyFallback"] == "classical"
            {
                "classical"
            } else {
                "none"
            }
            .to_string(),
            facts: serde_json::Map::new(),
        }))
    }
}

/// The register: the progress rows, the started activities as their
/// administrator left them, and the activities somebody answers for.
pub struct PostLoginRegister {
    profiles: Arc<PasskeyProfiles>,
    progress: RealmMap<Json>,
    started: RealmMap<Json>,
    /// By their place in the table.
    activities: [OnceLock<Arc<dyn Activity>>; KINDS.len()],
    piv: OnceLock<Arc<dyn PivReissue>>,
    // realm: none; what was said once in this process, by activity.
    said: Mutex<HashSet<&'static str>>,
}

impl PostLoginRegister {
    /// Declares the two stores, under Node's names, before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        profiles: Arc<PasskeyProfiles>,
    ) -> PostLoginRegister {
        let map = |name: &str| {
            RealmMap::new(lifecycle, handles, StoreSpec::persisted(name))
        };
        PostLoginRegister {
            profiles,
            progress: map("post_login.progress"),
            started: map("post_login.activities"),
            activities: Default::default(),
            piv: OnceLock::new(),
            said: Mutex::default(),
        }
    }

    /// An activity somebody answers for. False where it is none of the
    /// table's, or somebody does already.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn answered_by(&self, activity: Arc<dyn Activity>) -> bool {
        let at = KINDS.iter().position(|(id, ..)| *id == activity.id());
        at.is_some_and(|at| self.activities[at].set(activity).is_ok())
    }

    /// The certificates' activity, whole: who is due it and its acts.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reissued_by<P: Activity + PivReissue + 'static>(
        &self,
        piv: Arc<P>,
    ) -> bool {
        self.answered_by(piv.clone()) && self.piv.set(piv).is_ok()
    }

    /// Its acts, where the runtime has them.
    // A hot path (every sign-in): no span.
    pub fn piv(&self) -> Option<&Arc<dyn PivReissue>> {
        self.piv.get()
    }

    fn asked(&self) -> impl Iterator<Item = &(dyn Activity + 'static)> + '_ {
        let answered = self.activities.iter().filter_map(OnceLock::get);
        answered.map(AsRef::as_ref)
    }

    /// Whether anybody is asked for the activity a policy row turns on.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn answers(&self, switch: &str) -> bool {
        KINDS
            .iter()
            .filter(|(_, row, _)| *row == switch)
            .any(|(id, ..)| self.asked().any(|one| one.id() == *id))
    }

    fn policy(&self) -> PostLoginPolicy<'_> {
        PostLoginPolicy::new(Ports {
            directory: self.profiles.as_ref(),
            applications: self.profiles.as_ref(),
            env: self.profiles.as_ref(),
        })
    }

    fn key(username: &str, activity: &str) -> String {
        format!("{}|{activity}", username.trim().to_lowercase())
    }

    /// `stateOf(username, activity)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn state_of(&self, username: &str, activity: &str) -> Json {
        let mut out = json!({ "invitedAt": 0, "snoozedUntil": 0, "asks": 0,
            "skips": 0, "doneAt": 0, "mails": 0, "firstMailedAt": 0,
            "lastMailedAt": 0, "askedBy": "" });
        let held = self.progress.get(&Self::key(username, activity));
        if let Some(Json::Object(held)) = held {
            for (key, value) in held {
                out[key] = value;
            }
        }
        out
    }

    // `runningOf(activity)`: a realm keeps fifty rows at most, ended ones
    // included. Oldest first, so the answer does not move when another is
    // started.
    fn running(&self, activity: &str) -> Vec<(String, Vec<String>)> {
        let mut found: Vec<(f64, String, Vec<String>)> = self
            .started
            .entries()
            .into_iter()
            .filter(|(_, one)| {
                one["state"] == "running" && one["activity"] == activity
            })
            .map(|(_, one)| {
                let groups = one["groups"].as_array().into_iter().flatten();
                (
                    days(&one["startedAt"], 0.0),
                    one["id"].as_str().unwrap_or_default().to_string(),
                    groups
                        .filter_map(Json::as_str)
                        .map(str::to_lowercase)
                        .collect(),
                )
            })
            .filter(|(_, id, _)| !id.is_empty())
            .collect();
        found.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        found
            .into_iter()
            .map(|(_, id, groups)| (id, groups))
            .collect()
    }

    // `dueOf()`.
    fn due_of(
        &self,
        activity: &dyn Activity,
        username: &str,
        application: &str,
        selected: &Json,
        started_for: impl Fn(&[(String, Vec<String>)]) -> Option<String>,
    ) -> Result<Option<Json>, String> {
        let id = activity.id();
        let (rules, asked_by) = if is_on(id, selected) {
            (selected.clone(), "policy".to_string())
        } else if selected["name"] != DEFAULT_PROFILE {
            return Ok(None);
        } else {
            match started_for(&self.running(id)) {
                Some(by) => (activity.turned_on(selected), by),
                None => return Ok(None),
            }
        };
        let Some(found) = activity.due(username, &rules, application)? else {
            return Ok(None);
        };
        let (snooze, grace) = activity.timing(&rules);
        let state = self.state_of(username, id);
        let now = now();
        let invited = days(&state["invitedAt"], 0.0);
        let deadline = if grace > 0.0 && invited > 0.0 {
            invited + grace * DAY_MS
        } else {
            0.0
        };
        let required = found.enforceable && deadline > 0.0 && now >= deadline;
        if !required && days(&state["snoozedUntil"], 0.0) > now {
            return Ok(None);
        }
        let mut out = Json::Object(found.facts);
        for (key, value) in [
            ("activity", json!(id)),
            ("reason", json!(found.reason)),
            ("required", json!(required)),
            ("enforceable", json!(found.enforceable)),
            ("method", json!(found.method)),
            ("fallback", json!(found.fallback)),
            ("snoozeDays", whole(snooze)),
            ("graceDays", whole(grace)),
            ("invitedAt", whole(invited)),
            (
                "deadline",
                whole(if found.enforceable { deadline } else { 0.0 }),
            ),
            ("profile", selected["name"].clone()),
            ("askedBy", json!(asked_by)),
        ] {
            out[key] = value;
        }
        Ok(Some(out))
    }

    /// `dueListFor(username, application)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn due_list_for(&self, username: &str, application: &str) -> Vec<Json> {
        if username.is_empty() {
            return Vec::new();
        }
        // THE CHEAP QUESTION FIRST: a realm with every profile off and
        // nothing started, which every realm is until somebody decides
        // otherwise, reads no key, no group and no row.
        let realm = sts_core::realm::current_id();
        let policy = self.policy();
        let is_on_somewhere = || {
            let all = policy.list(&realm);
            self.asked()
                .any(|a| all.iter().any(|profile| is_on(a.id(), profile)))
        };
        if self.started.is_empty() && !is_on_somewhere() {
            return Vec::new();
        }
        let selected = policy.for_person(&realm, username, application);
        let groups: OnceLock<Vec<String>> = OnceLock::new();
        let started_for = |running: &[(String, Vec<String>)]| {
            let holds = |wanted: &Vec<String>| {
                wanted.is_empty() || {
                    let mine = groups.get_or_init(|| {
                        let held = policy.person_groups(&realm, username);
                        held.iter().map(|g| g.dn.to_lowercase()).collect()
                    });
                    wanted.iter().any(|dn| mine.contains(dn))
                }
            };
            let first = running.iter().find(|(_, wanted)| holds(wanted));
            first.map(|(id, _)| id.clone())
        };
        let mut out: Vec<(bool, u8, usize, Json)> = Vec::new();
        for (at, activity) in self.asked().enumerate() {
            match self.due_of(
                activity,
                username,
                application,
                &selected,
                started_for,
            ) {
                Ok(None) => {}
                Ok(Some(due)) => out.push((
                    due["required"] != json!(true),
                    exposure(activity.id()),
                    at,
                    due,
                )),
                Err(why) => self.cannot_say(activity.id(), username, &why),
            }
        }
        out.sort_by_key(|(skippable, exposure, at, _)| {
            (*skippable, *exposure, *at)
        });
        out.into_iter().map(|(.., due)| due).collect()
    }

    // It may be required of this person and is not asked: an error, once in
    // this process (one for each sign-in would bury the log).
    fn cannot_say(&self, activity: &'static str, username: &str, why: &str) {
        let first = self
            .said
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(activity);
        if first {
            tracing::error!(
                "{}post-login: the activity \"{activity}\" could not say \
                 whether \"{username}\" is due it, so it is not asked: \
                 {why}. Logged once in this process.",
                tag(codes::STS_AUTHN_0582)
            );
        } else {
            tracing::debug!("post-login: \"{activity}\": {why}");
        }
    }

    // A change of one row, with what applied when it was made.
    fn note(
        &self,
        username: &str,
        due: &Json,
        change: impl FnOnce(&mut Json, f64),
    ) -> Json {
        let activity = due["activity"].as_str().unwrap_or(PASSKEY);
        let mut row = self.state_of(username, activity);
        change(&mut row, now());
        row["profile"] = json!(due["profile"].as_str().unwrap_or_default());
        row["graceDays"] = if due["enforceable"] == json!(false) {
            json!(0)
        } else {
            whole(days(&due["graceDays"], 0.0))
        };
        row["askedBy"] = json!(due["askedBy"].as_str().unwrap_or_default());
        self.progress
            .set(&Self::key(username, activity), row.clone());
        row
    }

    /// `eachProgressAsync()`: the realm's rows one at a time, as the person,
    /// the activity and what is held, until `one` answers false. No row but
    /// the one in hand is copied.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn each_progress(
        &self,
        mut one: impl FnMut(&str, &str, &Json) -> bool,
    ) {
        for key in self.progress.keys() {
            let Some((username, activity)) = key.rsplit_once('|') else {
                continue;
            };
            // Gone since the names were read.
            let Some(row) = self.progress.get(&key) else {
                continue;
            };
            let is_row = !username.is_empty() && row.is_object();
            if is_row && !one(username, activity, &row) {
                return;
            }
        }
    }

    /// The profile that reaches a person now, by their groups alone, and the
    /// days it allows for an activity (`timingOf()`); none for one nobody
    /// answers for.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn allowed_now(&self, username: &str, activity: &str) -> (String, f64) {
        let realm = sts_core::realm::current_id();
        let rules = self.policy().for_person(&realm, username, "");
        let asked = self.asked().find(|one| one.id() == activity);
        let days = asked.map_or(0.0, |one| one.timing(&rules).1);
        let name = rules["name"].as_str().unwrap_or_default();
        (name.to_string(), days)
    }

    /// `forgetPerson(username)`: a person made again under the name starts
    /// without the deleted one's progress. A key for each activity, never a
    /// walk.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget_person(&self, username: &str) {
        for (id, ..) in KINDS {
            self.progress.delete(&Self::key(username, id));
        }
    }

    /// `nextDue()`: of what the person is due, the first not asked at this
    /// sign-in yet; one that may be skipped only where none was.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn next_due(
        &self,
        username: &str,
        application: &str,
        asked: &[String],
        skippable_asked: bool,
    ) -> Option<Json> {
        self.due_list_for(username, application)
            .into_iter()
            .find(|due| {
                let id = due["activity"].as_str().unwrap_or_default();
                !asked.iter().any(|one| one == id)
                    && (due["required"] == json!(true) || !skippable_asked)
            })
    }

    /// `noteAsked(username, due)`: the row; the first invitation starts the
    /// time allowed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn note_asked(&self, username: &str, due: &Json) -> Json {
        self.note(username, due, |row, now| {
            invited(row, now);
            counted(row, "asks");
        })
    }

    /// `noteSkipped(username, due)`: `{ ok, snoozedUntil }`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn note_skipped(&self, username: &str, due: &Json) -> Json {
        if due["required"] == json!(true) {
            return json!({ "ok": false });
        }
        let row = self.note(username, due, |row, now| {
            invited(row, now);
            counted(row, "skips");
            let until = now + days(&due["snoozeDays"], 1.0) * DAY_MS;
            row["snoozedUntil"] = whole(until);
        });
        json!({ "ok": true, "snoozedUntil": row["snoozedUntil"] })
    }

    /// `noteDone(username, due)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn note_done(&self, username: &str, due: &Json) {
        self.note(username, due, |row, now| {
            row["doneAt"] = whole(now);
            row["snoozedUntil"] = json!(0);
        });
    }
}

fn exposure(activity: &str) -> u8 {
    let row = KINDS.iter().find(|(id, ..)| *id == activity);
    row.map_or(u8::MAX, |(.., rank)| *rank)
}

fn now() -> f64 {
    sts_core::time::now_ms_f64().floor()
}

fn whole(n: f64) -> Json {
    crate::flow::num(n)
}

fn invited(row: &mut Json, now: f64) {
    if days(&row["invitedAt"], 0.0) == 0.0 {
        row["invitedAt"] = whole(now);
    }
}

fn counted(row: &mut Json, what: &str) {
    row[what] = whole(days(&row[what], 0.0) + 1.0);
}
