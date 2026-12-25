// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PERSON DOES WITH THEIR OWN ACCOUNT
//! (`portal/portal_registration.ts`, `/account-api/self-service/*`): their
//! profile, the ways they sign in, the providers linked, their sessions,
//! their consent to marketing, a copy of everything, and the request to
//! have the account deleted.
//!
//! * EACH IS SWITCHED BY THE REALM (`selfService.*`, `OwnAct`), and what is
//!   off is refused and written down.
//! * THE LAST WAY IN IS KEPT, and what is left is counted while nobody else,
//!   at any node, takes one away (`Federation::ways_in_of()`).
//! * A REQUEST FOR DELETION IS A REQUEST: the account is disabled, the time
//!   goes on the entry, and nothing here deletes anybody.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::unit;
use sts_credentials::webauthn::enrolment::key_credential_type;
use sts_directory::model::DirectoryModel;
use sts_directory::{Attributes, EntryExt, ProtectedFields};
use sts_federation::links;
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};
use sts_oauth::consent::ConsentRegister;
use sts_registers::people::AccountChange;
use sts_registers::registration_policy::{self, OwnAct, Switches};
use tokio::runtime::Handle;

use super::connected::{recent_enough, risk_of, RECENT};
use super::Account;
use crate::admin_api::LiveDir;
use crate::family_federation::connect::{Kept, Wanted, PAGE};
use crate::family_registration::{write_facts, Facts, NotWritten};

const NOT_STORED: &str = "The directory did not store that change.";
const FIELD: &str = "That field cannot be set.";
const UNAVAILABLE: &str = "Registration is not available.";
const NOT_YOURS: &str = "That session is not one of yours.";
/// What the audit log says of a request; nothing is promised by it.
const DELETED: &str =
    "Deletion was requested. The account is disabled and the request kept.";
const EXPORT_FILE: &str = "account-export.json";
const VIA: &str = "the user portal";
const REFUSE: &str = "registration.refuse";
const UNLINK: &str = "registration.unlink";
const CONSENT: &str = "stsregistrationconsent";
/// The most of the words a consent carries as its version.
const LONGEST_VERSION: usize = 128;

/// What is in the name of an attribute that lets somebody in, besides those
/// the directory's model calls a secret.
const SECRET_PARTS: [&str; 5] = [
    "password",
    "secret",
    "privatekey",
    "verifytoken",
    "backupcode",
];
const SECRET: [&str; 9] = [
    "pwdhistory",
    "stsbackupcodes",
    "krbprincipalkey",
    "krb5key",
    "userpkcs12",
    "federationlink",
    "stshotpcredential",
    "stsyubiotpcredential",
    "stswebauthncredential",
];

/// `EDITOR_REASONS`: what the catalogs say of a value that is none.
const EDITOR_REASONS: [&str; 13] = [
    "several",
    "tooLong",
    "control",
    "unchecked",
    "policy",
    "format.country",
    "format.date",
    "format.language",
    "format.uri",
    "format.dn",
    "format.integer",
    "format.boolean",
    "format.email",
];

/// `secretName(name)`: whether an attribute stays out of the export.
// Tables: no span.
fn is_secret(name: &str) -> bool {
    let key = name.to_lowercase();
    SECRET.contains(&key.as_str())
        || DirectoryModel::get().is_secret(&key)
        || SECRET_PARTS.iter().any(|part| key.contains(part))
}

/// `marketingAccepted(lines)`: the last word is the one that counts.
fn has_accepted(lines: &[String]) -> bool {
    lines.iter().fold(false, |accepted, line| {
        let mut parts = line.split_whitespace().skip(1);
        match (parts.next(), parts.next()) {
            (Some("marketing"), version) => version.is_some_and(|v| v != "0"),
            (Some("marketing-withdrawn"), _) => false,
            _ => accepted,
        }
    })
}

/// `marketingAnswered(lines)`.
fn has_answered(lines: &[String]) -> bool {
    lines.iter().any(|line| {
        matches!(
            line.split_whitespace().nth(1),
            Some("marketing" | "marketing-withdrawn")
        )
    })
}

fn texts(value: &Json) -> Vec<String> {
    let all = value.as_array().into_iter().flatten();
    all.filter_map(|one| one.as_str().map(str::to_string))
        .collect()
}

fn key_rows(held: &Json) -> Json {
    let keys = held["keys"].as_array().into_iter().flatten();
    let row = |key: &Json| {
        let names = [&key["name"], &key["nickname"]];
        let mut names = names.iter().filter_map(|name| name.as_str());
        json!({ "id": key["credentialId"].as_str().unwrap_or(""),
                "name": names.find(|name| !name.is_empty()).unwrap_or("") })
    };
    Json::Array(keys.map(row).collect())
}

// One write of a person's registration facts, in the ambient realm.
fn in_the_realm<T>(
    dir: &LiveDir,
    f: impl FnOnce(&mut sts_directory::Directory, usize) -> Result<T, NotWritten>,
) -> Result<T, NotWritten> {
    let mut tree = dir.tree();
    let here = sts_core::realm::current_id();
    let r = LiveDir::realm_index(&tree, &here).ok_or(NotWritten::NoPerson)?;
    f(&mut tree, r)
}

impl Account {
    fn own_switches(&self) -> Switches {
        Switches::of(&self.shared.deps.settings)
    }

    fn say(&self, who: &str, key: &str, params: &[(&str, &str)]) -> String {
        self.text(who, &format!("portalSelfService.say.{key}"), params)
    }

    // One row of the audit log: `code` is none for what was done.
    fn own_note(
        &self,
        who: &str,
        action: &str,
        code: Option<ErrorCode>,
        summary: &str,
        detail: Json,
    ) {
        let outcome = if code.is_some() { "refused" } else { "success" };
        self.shared.deps.audit.audit(&json!({
            "action": action, "actor": who, "target": who,
            "errorCode": code.map_or("", |one| one.as_str()),
            "outcome": outcome, "protocol": "Registration",
            "channel": "https", "summary": summary, "detail": detail }));
    }

    // `open()`: what the realm does not let its people do is refused.
    fn lets(&self, who: &str, act: OwnAct) -> Result<(), Out> {
        if self.own_switches().lets(act) {
            return Ok(());
        }
        let code = codes::STS_SREG_0001;
        let detail = json!({ "operation": act.as_str() });
        self.own_note(who, REFUSE, Some(code), UNAVAILABLE, detail);
        let why = self.say(who, "unavailable", &[]);
        Err(refuse(403, code, why, json!({})))
    }

    fn own_wrong(&self, who: &str, key: &str, name: &str) -> Out {
        let why = self.say(who, key, &[("name", name)]);
        refuse(400, codes::STS_SREG_0005, why, json!({}))
    }

    fn own_not_stored(&self, who: &str, action: &str) -> Out {
        let code = codes::STS_SREG_0015;
        self.own_note(who, action, Some(code), NOT_STORED, json!({}));
        let why = self.say(who, "notStored", &[]);
        refuse(409, code, why, json!({}))
    }

    fn last_way(&self, who: &str) -> Out {
        let code = codes::STS_SREG_0018;
        let why = self.said(who, "portalConnectedAccounts.onlyWayIn");
        self.own_note(who, UNLINK, Some(code), &why, json!({}));
        refuse(409, code, why, json!({}))
    }

    fn own_done(&self, who: &str, key: &str) -> Out {
        let message = self.say(who, key, &[]);
        Out::ok(json!({ "ok": true, "message": message }))
    }

    /// The thirteen of them; `None` for another's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn self_service(&self, asked: &Asked<'_>) -> Option<Out> {
        let done = match asked.id {
            "getSelfService" => Ok(self.own_view(asked)),
            "postSelfServiceProfile" => self.own_profile(asked),
            "getSelfServiceMechanisms" => self.own_mechanisms(asked),
            "postSelfServiceMechanismsRemove" => self.drop_mechanism(asked),
            "postSelfServiceLinksUnlink" => self.own_unlink(asked),
            "postSelfServiceLinksStart" => self.own_link(asked),
            "postSelfServiceDeletion" => self.ask_for_deletion(asked),
            "postSelfServiceMarketingWithdraw" => self.marketing(asked, false),
            "postSelfServiceMarketingAccept" => self.marketing(asked, true),
            "getSelfServiceExport" => self.own_export(asked, false),
            "postSelfServiceExport" => self.own_export(asked, true),
            "getSelfServiceSessions" => self.own_sessions(asked),
            "postSelfServiceSessionsEnd" => self.end_own_session(asked),
            _ => return None,
        };
        Some(done.unwrap_or_else(|refused| refused))
    }

    // ----- the page ----------------------------------------------------------

    fn own_view(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        self.shared.door.refresh();
        let switches = self.own_switches();
        let may = |act: OwnAct| switches.lets(act);
        let mut view = json!({
            "ok": true, "enabled": switches.enabled,
            "profile": { "offered": false, "names": [], "values": {} },
            "mechanisms": { "offered": false, "readable": true,
                "password": false, "keys": [], "totp": false },
            "links": { "offered": false, "unlink": false, "linked": [],
                       "providers": [] },
            "sessions": { "offered": false, "readable": true, "rows": [] },
            "deletion": { "offered": may(OwnAct::Delete) },
            "exportOffered": may(OwnAct::Export),
            "marketing": { "offered": false, "accepted": false,
                           "canAccept": false } });
        if !switches.enabled {
            return Out::ok(view);
        }
        if may(OwnAct::Profile) {
            let names = registration_policy::self_editable();
            view["profile"] = json!({ "offered": true, "names": names,
                "values": self.profile_values(who, &names) });
        }
        if may(OwnAct::ListFactors) {
            let held = self.held_by(who);
            view["mechanisms"] = json!({ "offered": true, "readable": true,
                "password": held["password"], "keys": key_rows(&held),
                "totp": held["totp"] == json!(true) });
        }
        if may(OwnAct::Link) {
            let offered = self.connected_view(who);
            let providers = offered["providers"].as_array().into_iter();
            let providers: Vec<Json> = providers
                .flatten()
                .map(|one| {
                    let name = one["name"].as_str().filter(|n| !n.is_empty());
                    json!({ "id": one["id"],
                            "name": name.or(one["id"].as_str()) })
                })
                .collect();
            view["links"] = json!({ "offered": true,
                "unlink": may(OwnAct::DropLink),
                "linked": self.own_links(who), "providers": providers });
        }
        if may(OwnAct::ListSessions) {
            view["sessions"] = json!({ "offered": true, "readable": true,
                                       "rows": self.session_rows(asked) });
        }
        if may(OwnAct::WithdrawMarketing) {
            let entry = self.person_entry(who).unwrap_or(Json::Null);
            let accepted = has_accepted(&texts(&entry["attributes"][CONSENT]));
            let can = !accepted && may(OwnAct::AcceptMarketing);
            view["marketing"] = json!({ "offered": accepted || can,
                "accepted": accepted, "canAccept": can });
        }
        Out::ok(view)
    }

    // `profileValues()`.
    fn profile_values(&self, who: &str, names: &[&str]) -> Json {
        let entry = self.person_entry(who).unwrap_or(Json::Null);
        let of = |name: &&str| {
            let held = texts(&entry["attributes"][name.to_lowercase()]);
            (name.to_string(), json!(held))
        };
        Json::Object(names.iter().map(of).collect())
    }

    fn own_links(&self, who: &str) -> Json {
        let held = self.federation().map(|one| one.links_held(who));
        let rows = held.unwrap_or_default().into_iter();
        let row = |(id, value): (String, String)| {
            let subject = links::parse(&value).map(|one| one.subject);
            json!({ "relationship": id,
                    "subject": subject.unwrap_or_default() })
        };
        Json::Array(rows.map(row).collect())
    }

    // ----- the profile -------------------------------------------------------

    fn own_profile(&self, asked: &Asked<'_>) -> Result<Out, Out> {
        let who = asked.who();
        self.lets(who, OwnAct::Profile)?;
        let not_settable = |detail: Json| {
            let code = codes::STS_SREG_0010;
            self.own_note(who, REFUSE, Some(code), FIELD, detail);
            refuse(400, code, self.say(who, "field", &[]), json!({}))
        };
        let bag = asked.body.get("attributes").and_then(Json::as_object);
        let bag = bag.ok_or_else(|| not_settable(json!({})))?;
        if bag.is_empty() {
            return Err(self.own_wrong(who, "nameAttribute", ""));
        }
        let editable = registration_policy::self_editable();
        let mut wanted: Vec<(&str, Vec<String>)> = Vec::new();
        for (given, value) in bag {
            let given = given.trim();
            let mut all = editable.iter();
            let Some(name) = all.find(|n| n.eq_ignore_ascii_case(given)) else {
                let name = given.to_lowercase();
                return Err(not_settable(json!({ "attribute": name })));
            };
            if wanted.iter().any(|(held, _)| held == name) {
                let lower = name.to_lowercase();
                return Err(self.own_wrong(who, "namedTwice", &lower));
            }
            let values = self.values_given(who, name, value)?;
            wanted.push((name, values));
        }
        self.shared.door.refresh();
        self.may_change(who, &wanted)?;
        // Whole or not at all, each held to the realm's attribute policy.
        let fields: Map<String, Json> = wanted
            .into_iter()
            .map(|(name, values)| (name.to_string(), json!(values)))
            .collect();
        let body = json!({ "action": "update-fields", "user": who,
                           "fields": fields });
        let done = self.shared.people(|all| all.users(&body, VIA, who));
        if !done.as_ref().is_some_and(|done| done.is_ok()) {
            let why = done.map(|done| done.answer["errors"].clone());
            // What the directory said is for the audit log.
            let code = codes::STS_SREG_0015;
            let detail = json!({ "errors": why });
            self.own_note(who, REFUSE, Some(code), NOT_STORED, detail);
            let why = self.say(who, "notStored", &[]);
            return Err(refuse(409, code, why, json!({})));
        }
        Ok(self.own_done(who, "profileUpdated"))
    }

    // The values of one field, in the form the directory keeps them.
    fn values_given(
        &self,
        who: &str,
        name: &str,
        value: &Json,
    ) -> Result<Vec<String>, Out> {
        let lower = name.to_lowercase();
        let one = std::slice::from_ref(value);
        let mut values = Vec::new();
        for given in value.as_array().map_or(one, Vec::as_slice) {
            let Some(given) = given.as_str() else {
                return Err(self.own_wrong(who, "notText", &lower));
            };
            if !given.trim().is_empty() {
                values.push(given.to_string());
            }
        }
        let checked =
            sts_registers::persona::check_create_values(name, &values, &[]);
        let checked = checked.unwrap_or(Json::Null);
        if checked["values"].is_array() {
            return Ok(texts(&checked["values"]));
        }
        let reason = &checked["reason"];
        let key = reason["key"].as_str().unwrap_or("");
        let said = if EDITOR_REASONS.contains(&key) {
            let params = reason["params"].as_object();
            let params: Vec<(&str, &str)> = params
                .into_iter()
                .flatten()
                .map(|(name, held)| {
                    (name.as_str(), held.as_str().unwrap_or(""))
                })
                .collect();
            self.say(who, &format!("editor.{key}"), &params)
        } else {
            self.say(who, "field", &[])
        };
        let code = codes::STS_SREG_0005;
        let why = checked["error"].as_str().unwrap_or(&said);
        let detail = json!({ "attribute": lower });
        self.own_note(who, REFUSE, Some(code), why, detail);
        Err(refuse(400, code, said, json!({})))
    }

    // A protected field is an administrator's to change (#2971), said before
    // the directory says it of the whole request.
    fn may_change(
        &self,
        who: &str,
        wanted: &[(&str, Vec<String>)],
    ) -> Result<(), Out> {
        if self.holds_admin_write(who) {
            return Ok(());
        }
        let held = self.shared.door.read(|tree, r| {
            let entry = tree.existing_user_entry(r, who)?;
            Some((entry.dn.clone(), entry.attributes.clone()))
        });
        let Some((dn, before)) = held.flatten() else {
            return Err(self.own_not_stored(who, REFUSE));
        };
        let mut after: Attributes = before.clone();
        for (name, values) in wanted {
            after.insert(name.to_lowercase(), values.clone());
        }
        let touched = ProtectedFields::changed(&dn, &before, &after);
        if touched.is_empty() {
            return Ok(());
        }
        let why = format!(
            "Your {} cannot be changed here: {}, which only an administrator \
             may change. Ask one.",
            touched.join(", "),
            if touched.len() > 1 {
                "they are protected fields"
            } else {
                "it is a protected field"
            }
        );
        let code = codes::STS_SREG_0048;
        let detail = json!({ "attribute": touched.join(",") });
        self.own_note(who, REFUSE, Some(code), &why, detail);
        Err(refuse(403, code, why, json!({})))
    }

    // ----- the ways they sign in ---------------------------------------------

    fn own_mechanisms(&self, asked: &Asked<'_>) -> Result<Out, Out> {
        let who = asked.who();
        self.lets(who, OwnAct::ListFactors)?;
        let held = self.held_by(who);
        Ok(Out::ok(json!({ "ok": true, "password": held["password"],
            "keys": key_rows(&held), "totp": held["totp"] == json!(true),
            "links": self.own_links(who) })))
    }

    // Whether one is left without the one that goes (`keepsWay()`).
    fn keeps_way(&self, who: &str, kind: &str, id: &str) -> bool {
        let held = self.held_by(who);
        let mut keys = held["primaryKeys"].as_i64().unwrap_or(0);
        if kind == "passkey" {
            let mut all = held["keys"].as_array().into_iter().flatten();
            let going = all.find(|key| key["credentialId"] == json!(id));
            let counts = going.is_some_and(|key| {
                !sts_registers::js::truthy(&key["possiblyReplacedBy"])
            });
            keys -= i64::from(counts);
        }
        (kind != "password" && held["password"] == json!(true))
            || keys > 0
            || self.federation().is_some_and(|one| one.has_way_in(who))
    }

    fn drop_mechanism(&self, asked: &Asked<'_>) -> Result<Out, Out> {
        let who = asked.who();
        self.lets(who, OwnAct::DropFactor)?;
        let (kind, id) = (asked.said("kind"), asked.said("id"));
        let kind = kind.as_str();
        if !matches!(kind, "password" | "passkey" | "totp") {
            return Err(self.own_wrong(who, "nameMechanism", ""));
        }
        let not_stored = || self.own_not_stored(who, UNLINK);
        // Two requests that each take the other's way in: the second counts
        // what the first left, at whichever node it is.
        let rt = Handle::current();
        let kept = |why: String| {
            tracing::warn!("account-api: {who} keeps it: {why}");
            not_stored()
        };
        let dropped = || {
            let _turn = self.shared.door.turn();
            if let Some(one) = self.federation() {
                one.ways_in_of(&rt, who).map_err(kept)?;
            }
            let is_named = kind != "passkey" || !id.is_empty();
            if kind != "totp" && !(is_named && self.keeps_way(who, kind, &id)) {
                return Err(self.last_way(who));
            }
            let credentials = &self.shared.deps.credentials;
            let held = credentials.keys_of(who).into_iter();
            let mut held = held.filter(|key| key["credentialId"] == json!(id));
            let going = held.next().unwrap_or(Json::Null);
            let gone = match kind {
                "password" => credentials.remove_password(who),
                "passkey" => credentials.remove_key(who, &id, false),
                _ => self.remove_totp(who),
            };
            if gone.code == Some(codes::STS_AUTHN_0070) {
                return Err(self.last_way(who));
            }
            if !gone.ok() {
                return Err(not_stored());
            }
            Ok(going)
        };
        // A refusal is recorded, and what records it is kept.
        let what = "a mechanism removed";
        let not = |refusal: unit::Refusal| kept(refusal.to_string());
        let going = self.shared.stored(&rt, what, dropped, |_| true, not)?;
        self.mechanism_gone(who, kind, &going);
        Ok(self.own_done(who, "mechanismRemoved"))
    }

    // The person is told, whoever listens is told, and the sessions that a
    // second factor or a passkey signed in end, as on the page of each.
    fn mechanism_gone(&self, who: &str, kind: &str, key: &Json) {
        let (credential, called, factor) = match kind {
            "password" => ("password".to_string(), "password", Json::Null),
            "passkey" => (
                key_credential_type(key).to_string(),
                "passkey",
                json!({ "kind": "webauthn",
                        "credentialId": key["credentialId"] }),
            ),
            _ => (
                "app".to_string(),
                "authenticator app",
                json!({ "kind": "totp" }),
            ),
        };
        self.changed(
            who,
            json!({ "credentialType": credential, "changeType": "delete",
                "fido2Aaguid": key["aaguid"].as_str().unwrap_or(""),
                "friendlyName": key["label"].as_str().unwrap_or(""),
                "reasonAdmin": format!("{who} removed their {called}."),
                "reasonUser": format!("You removed your {called}.") }),
        );
        if !factor.is_null() {
            self.end_factor_sessions(who, &factor, &format!("the {called}"));
        }
        let detail = json!({ "kind": kind });
        self.own_note(who, UNLINK, None, "A mechanism was removed.", detail);
    }

    // ----- the providers -----------------------------------------------------

    fn own_unlink(&self, asked: &Asked<'_>) -> Result<Out, Out> {
        let who = asked.who();
        self.lets(who, OwnAct::Unlink)?;
        self.lets(who, OwnAct::DropLink)?;
        let id = asked.said("relationship").trim().to_string();
        let subject = asked.said("subject").trim().to_string();
        if id.is_empty() {
            return Err(self.own_wrong(who, "nameDisconnect", ""));
        }
        let other = || {
            let held = self.held_by(who);
            held["password"] == json!(true)
                || held["primaryKeys"].as_i64().unwrap_or(0) > 0
        };
        let done = match self.federation() {
            Some(one) => {
                let meant = (id.as_str(), subject.as_str());
                one.drop_links(&Handle::current(), who, meant, &other)
            }
            None => Err(Kept::NotConnected),
        };
        let detail = json!({ "relationship": id });
        match done {
            Ok(()) => {
                let said = "A provider was disconnected.";
                self.own_note(who, UNLINK, None, said, detail);
                Ok(self.own_done(who, "disconnected"))
            }
            Err(Kept::OnlyWayIn) => Err(self.last_way(who)),
            Err(Kept::NotConnected) => Err(self.own_not_stored(who, UNLINK)),
            Err(Kept::Failed(code, _)) if code == codes::STS_FED_0108 => {
                let said = "That provider is not connected.";
                self.own_note(who, UNLINK, Some(code), said, detail);
                let why = self.say(who, "notConnected", &[]);
                Err(refuse(409, code, why, json!({})))
            }
            Err(Kept::Failed(_, why)) => {
                tracing::warn!("account-api: {who} keeps a provider: {why}");
                Err(self.own_not_stored(who, UNLINK))
            }
        }
    }

    fn own_link(&self, asked: &Asked<'_>) -> Result<Out, Out> {
        let who = asked.who();
        self.lets(who, OwnAct::Link)?;
        let id = asked.said("relationship").trim().to_string();
        if id.is_empty() {
            return Err(self.own_wrong(who, "nameConnect", ""));
        }
        let caller = asked.caller.filter(|one| !one.session_id.is_empty());
        let caller = caller.and_then(|one| Some((one, one.sign_on.as_ref()?)));
        let Some((caller, sign_on)) = caller else {
            let why = self.say(who, "signInAgainName", &[]);
            return Err(refuse(400, codes::STS_PORTAL_0610, why, json!({})));
        };
        let level = risk_of(sign_on);
        if matches!(level, "MEDIUM" | "HIGH") {
            let code = codes::STS_PORTAL_0611;
            let said = "A provider connection was refused for the session's \
                        risk.";
            let detail = json!({ "relationship": id, "risk": level });
            self.own_note(who, REFUSE, Some(code), said, detail);
            let why = self.say(who, "signInAgainConnect", &[]);
            return Err(refuse(403, code, why, json!({})));
        }
        let minutes = self.shared.deps.settings.value_of(RECENT).as_int();
        let at = self.last_authenticated_at(Some(sign_on));
        let now = chrono::Utc::now().timestamp_millis();
        if !recent_enough(at, minutes, now) {
            return Ok(Out::ok(json!({ "ok": false, "stepUp": {
                "prompt": "login", "maxAge": minutes * 60 } })));
        }
        let back = asked.said("back").trim().to_string();
        let is_ours = back.starts_with('/')
            && !back.starts_with("//")
            && !back.contains("://")
            && !back.contains('\\')
            && !back.chars().any(char::is_control);
        if !back.is_empty() && !is_ours {
            return Err(self.own_wrong(who, "returnAddress", ""));
        }
        let wanted = Wanted {
            username: who,
            relationship: &id,
            session: &caller.session_id,
            base: asked.base,
            back: if back.is_empty() { PAGE } else { &back },
            purpose: "self-service-link",
        };
        let begun = self
            .federation()
            .and_then(|one| one.connect(&Handle::current(), &wanted));
        let Some(begun) = begun else {
            let code = codes::STS_SREG_0016;
            let detail = json!({ "relationship": id });
            self.own_note(who, REFUSE, Some(code), UNAVAILABLE, detail);
            let why = self.say(who, "unavailable", &[]);
            return Err(refuse(403, code, why, json!({})));
        };
        let mut body = json!({ "ok": true, "location": begun.location });
        let browser = crate::browser_sso::BrowserSso::new(self.shared.clone());
        if browser.asks_before(asked.base, &begun.location) {
            body["leaving"] = json!(true);
        }
        let mut out = Out::ok(body);
        out.headers.push(("set-cookie", begun.cookie));
        Ok(out)
    }

    // ----- deletion ----------------------------------------------------------

    fn ask_for_deletion(&self, asked: &Asked<'_>) -> Result<Out, Out> {
        let who = asked.who();
        self.lets(who, OwnAct::Delete)?;
        if asked.body.get("confirm") != Some(&json!(true)) {
            return Err(self.own_wrong(who, "confirmDeletion", ""));
        }
        let action = "registration.delete-request";
        let change = AccountChange {
            actor: who.to_string(),
            via: "api".into(),
            door: "/account-api/self-service/deletion".into(),
            reason: "self-service deletion".into(),
            initiating_entity: "user".into(),
            ..AccountChange::default()
        };
        let disabled = self
            .shared
            .people(|all| all.accounts().set_disabled(who, true, &change));
        if !disabled.is_ok() {
            return Err(self.own_not_stored(who, action));
        }
        let now = sts_core::time::now_ms_f64();
        let facts = Facts {
            deletion_requested_at: Some(ConsentRegister::generalized_time(now)),
            ..Facts::default()
        };
        let written = self.shared.door.act(
            |dir| {
                in_the_realm(dir, |tree, r| write_facts(tree, r, who, &facts))
            },
            || NotWritten::Refused,
        );
        if written.is_err() {
            return Err(self.own_not_stored(who, action));
        }
        self.shared.deps.audit.audit(&json!({
            "action": action, "actor": who, "target": who,
            "errorCode": codes::STS_SREG_0020.as_str(),
            "outcome": "success", "protocol": "Registration",
            "channel": "https", "summary": DELETED, "detail": {} }));
        Ok(Out::ok(json!({ "ok": true, "signedOut": true,
                           "message": self.say(who, "deleted", &[]) })))
    }

    // ----- marketing ---------------------------------------------------------

    fn marketing(
        &self,
        asked: &Asked<'_>,
        is_accepted: bool,
    ) -> Result<Out, Out> {
        let who = asked.who();
        let (act, kind, key, said) = if is_accepted {
            (
                OwnAct::AcceptMarketing,
                "marketing",
                "marketingAccepted",
                "Marketing consent was given.",
            )
        } else {
            (
                OwnAct::WithdrawMarketing,
                "marketing-withdrawn",
                "marketingWithdrawn",
                "Marketing consent was withdrawn.",
            )
        };
        self.lets(who, act)?;
        let given = asked.said("version");
        let or = if is_accepted { "1" } else { "withdrawn" };
        let version: String = match given.trim() {
            "" => or.to_string(),
            some => some
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n'))
                .take(LONGEST_VERSION)
                .collect(),
        };
        let now = sts_core::time::now_ms_f64();
        let at = ConsentRegister::generalized_time(now);
        let facts = Facts {
            consent: vec![format!("{at} {kind} {version}")],
            ..Facts::default()
        };
        // Read and written in one act, so what is said twice is kept once.
        let written = self.shared.door.act(
            |dir| {
                in_the_realm(dir, |tree, r| {
                    let entry = tree.existing_user_entry(r, who);
                    let entry = entry.ok_or(NotWritten::NoPerson)?;
                    let lines = entry.values(CONSENT);
                    if has_accepted(lines) == is_accepted
                        && (is_accepted || has_answered(lines))
                    {
                        return Ok(false);
                    }
                    write_facts(tree, r, who, &facts).map(|_| true)
                })
            },
            || NotWritten::Refused,
        );
        let action = "registration.consent";
        match written {
            Err(_) => return Err(self.own_not_stored(who, action)),
            Ok(true) => {
                let detail = json!({ "kind": kind, "version": version });
                self.own_note(who, action, None, said, detail);
            }
            Ok(false) => {}
        }
        Ok(self.own_done(who, key))
    }

    // ----- the export --------------------------------------------------------

    fn own_export(&self, asked: &Asked<'_>, is_file: bool) -> Result<Out, Out> {
        let who = asked.who();
        self.lets(who, OwnAct::Export)?;
        let action = "registration.export";
        self.shared.door.refresh();
        let read = self.shared.door.read(|tree, r| {
            let entry = tree.existing_user_entry(r, who)?;
            Some((entry.attributes.clone(), entry.origin.clone()))
        });
        let Some((held, origin)) = read.flatten() else {
            return Err(self.own_not_stored(who, action));
        };
        let first = |name: &str| {
            let all = held.get(name).and_then(|all| all.first());
            all.cloned().unwrap_or_default()
        };
        let open: Map<String, Json> = held
            .iter()
            .filter(|(name, _)| !is_secret(name))
            .map(|(name, values)| (name.clone(), json!(values)))
            .collect();
        let consent = held.get(CONSENT).cloned().unwrap_or_default();
        let mut record = json!({
            "attributes": open, "status": first("stsregistrationstatus"),
            "provenance": { "provisionedBy": first("stsprovisionedby"),
                            "origin": origin },
            "consent": consent, "links": self.own_links(who) });
        let said = "The account was exported.";
        self.own_note(who, action, None, said, json!({}));
        if !is_file {
            record["ok"] = json!(true);
            return Ok(Out::ok(record));
        }
        record["username"] = json!(who);
        let file = STANDARD.encode(format!("{record:#}\n"));
        Ok(Out::ok(json!({ "ok": true,
            "message": self.say(who, "exported", &[]),
            "files": [{ "name": EXPORT_FILE, "mime": "application/json",
                        "base64": file }] })))
    }

    // ----- the sessions ------------------------------------------------------

    fn session_rows(&self, asked: &Asked<'_>) -> Vec<Json> {
        let current = asked.caller.map_or("", |one| one.session_id.as_str());
        let sessions = &self.shared.deps.sessions;
        let number = |value: &Json| value.as_f64().filter(|n| *n != 0.0);
        sessions
            .sessions_held_under(asked.who(), "")
            .iter()
            .map(|one| {
                let id = one["id"].as_str().unwrap_or("");
                let began = number(&one["startedAt"]);
                let began = began.or_else(|| number(&one["authTime"]));
                let seen = number(&one["lastSeenAt"]);
                json!({ "id": id,
                    "started": began.unwrap_or(0.0) as i64,
                    "lastSeen": seen.unwrap_or(0.0) as i64,
                    "current": !id.is_empty() && id == current })
            })
            .collect()
    }

    fn own_sessions(&self, asked: &Asked<'_>) -> Result<Out, Out> {
        self.lets(asked.who(), OwnAct::ListSessions)?;
        let rows = self.session_rows(asked);
        Ok(Out::ok(json!({ "ok": true, "sessions": rows })))
    }

    fn end_own_session(&self, asked: &Asked<'_>) -> Result<Out, Out> {
        let who = asked.who();
        self.lets(who, OwnAct::EndSession)?;
        let id = asked.said("id").trim().to_string();
        let rows = self.session_rows(asked);
        let is_mine =
            !id.is_empty() && rows.iter().any(|one| one["id"] == json!(id));
        let sessions = &self.shared.deps.sessions;
        let ended = is_mine
            && sessions
                .end_session_by_id(&id, "self-service", "user")
                .is_some();
        if ended {
            return Ok(self.own_done(who, "sessionEnded"));
        }
        let code = codes::STS_SREG_0023;
        self.own_note(who, REFUSE, Some(code), NOT_YOURS, json!({}));
        let why = self.say(who, "notYours", &[]);
        Err(refuse(403, code, why, json!({})))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests
    use super::*;

    fn lines(all: &[&str]) -> Vec<String> {
        all.iter().map(|one| one.to_string()).collect()
    }

    #[test]
    fn the_last_word_on_marketing_counts() {
        let none = lines(&["20260101000000Z terms 1"]);
        assert!(!has_accepted(&none) && !has_answered(&none));
        let yes = lines(&["20260101000000Z marketing 1"]);
        assert!(has_accepted(&yes) && has_answered(&yes));
        let no = lines(&[
            "20260101000000Z marketing 1",
            "20260102000000Z marketing-withdrawn withdrawn",
        ]);
        assert!(!has_accepted(&no) && has_answered(&no));
        assert!(!has_accepted(&lines(&["20260101000000Z marketing 0"])));
        assert!(!has_accepted(&lines(&["", "marketing"])));
    }

    #[test]
    fn what_lets_somebody_in_is_in_no_export() {
        for name in [
            "userPassword",
            "stsPasswordResetToken",
            "stsActivationToken",
            "stsTotpCredential",
            "stsHotpCredential",
            "stsYubiOtpCredential",
            "stsWebauthnCredential",
            "stsBackupCodes",
            "stsAppPassword",
            "stsMailVerifyToken",
            "federationLink",
        ] {
            assert!(is_secret(name), "{name}");
        }
        for name in ["givenName", "mail", "stsRegistrationConsent"] {
            assert!(!is_secret(name), "{name}");
        }
    }
}
