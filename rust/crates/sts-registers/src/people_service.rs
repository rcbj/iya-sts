// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ADMINISTRATOR'S ACTS ON A SERVICE ACCOUNT (`credentialAdminAction()`):
//! a person made one, its owners, and where its password is pushed.
//!
//! THE FLAG IS NEVER CLEARED: the register refuses it, and the refusal is
//! audited here like any other.

use serde_json::{json, Value};
use sts_core::errors::codes;

use super::{form_truthy, refused, refused_by, People};
use crate::js;
use crate::outcome::Outcome;
use crate::port::Marked;

/// The most UTF-16 code units of an administrator's evidence that is kept.
const MOST_EVIDENCE: usize = 500;

/// Who is asking, and about whom.
struct Asked<'a> {
    who: String,
    body: &'a Value,
    via: &'a str,
    actor: &'a str,
}

impl Asked<'_> {
    fn said(&self, member: &str) -> String {
        js::trim(&js::unless_null(self.body.get(member))).to_string()
    }
}

fn is_ok(said: &Marked) -> bool {
    said.value.get("ok").is_some_and(js::truthy)
}

// "make …" as the audit row says it, done or refused.
fn could(ok: bool, what: &str) -> String {
    format!("{}{what}", if ok { "" } else { "could not " })
}

fn owners_of(account: &Value) -> Vec<String> {
    let owners = account["owners"].as_array().into_iter().flatten();
    owners.map(|one| js::unless_null(one.get("dn"))).collect()
}

impl People {
    /// The act a word names, or None where it is not one of these.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn service_account_act(
        &self,
        action: &str,
        body: &Value,
        via: &str,
        actor: &str,
    ) -> Option<Outcome> {
        let act = match action {
            "set-service-account" => Self::set_service_account,
            "set-service-account-destination" => Self::set_destination,
            "add-service-account-owner" => Self::add_owner,
            "remove-service-account-owner" => Self::remove_owner,
            _ => return None,
        };
        let named = match js::or_empty(body.get("user")) {
            user if user.is_empty() => js::or_empty(body.get("username")),
            user => user,
        };
        let who = js::trim(&named).to_string();
        if who.is_empty() {
            return Some(refused(
                codes::STS_ADMIN_0518,
                vec!["Name the person in `user`.".to_string()],
            ));
        }
        Some(act(
            self,
            &Asked {
                who,
                body,
                via,
                actor,
            },
        ))
    }

    // The row of one act: its own facts, and the refusal where it was one.
    fn service_row(
        &self,
        asked: &Asked,
        action: &str,
        summary: String,
        mut detail: Value,
        done: &Marked,
    ) {
        detail["username"] = json!(asked.who);
        detail["via"] = json!(asked.via);
        let evidence = js::slice_utf16(&asked.said("evidence"), MOST_EVIDENCE);
        if !evidence.is_empty() {
            detail["evidence"] = json!(evidence);
        }
        let ok = is_ok(done);
        if !ok {
            detail["errors"] = done.value["errors"].clone();
        }
        self.deps.audit.record(&json!({
            "category": "admin", "action": action, "actor": asked.actor,
            "target": asked.who,
            "outcome": if ok { "success" } else { "failure" },
            "summary": summary, "detail": detail}));
    }

    fn set_service_account(&self, asked: &Asked) -> Outcome {
        let d = &self.deps;
        let who = &asked.who;
        let wanted = asked
            .body
            .get("serviceAccount")
            .is_none_or(|said| form_truthy(Some(said)));
        let mut change = json!({ "serviceAccount": wanted });
        for member in ["owners", "destination", "secretName"] {
            if let Some(given) = asked.body.get(member) {
                change[member] = given.clone();
            }
        }
        let done = d.service_accounts.set_by(who, &change, asked.actor);
        let ok = is_ok(&done);
        let account = &done.value["account"];
        let username = match js::or_empty(done.value.get("username")) {
            name if name.is_empty() => who.clone(),
            name => name,
        };
        let owners = if ok {
            owners_of(account)
        } else {
            js::strings(asked.body.get("owners"))
        };
        let mut detail = json!({ "owners": owners,
            "destination": js::or_empty(asked.body.get("destination")),
            "secretName": js::or_empty(asked.body.get("secretName")) });
        // A PROGRAM HAS NO SCREEN to change a temporary password at, so the
        // change it owed as a person goes with its becoming one (#2236).
        if wanted && ok && d.credentials.password_reset_required(&username) {
            let said =
                d.credentials.set_password_reset_required(&username, false);
            let cleared = js::truthy(&said);
            tracing::info!(
                "admin: {username} became a service account, so the change \
                 of password it owed was {}.",
                if cleared { "cleared" } else { "NOT cleared" }
            );
            detail["passwordResetCleared"] = json!(cleared);
        }
        let (action, what) = if wanted {
            (
                "admin.service-account.set",
                format!("make {who} a service account"),
            )
        } else {
            (
                "admin.service-account.cleared",
                format!("make {who} an ordinary person again"),
            )
        };
        self.service_row(asked, action, could(ok, &what), detail, &done);
        if !ok {
            return refused_by(codes::STS_SVCACCT_0027, done);
        }
        let changed = js::truthy(&done.value["changed"]);
        let ended = (wanted
            && changed
            && d.service_accounts.refuses_browser(&username))
        .then(|| {
            self.sent_away(
                &asked.who,
                asked.actor,
                asked.via,
                "becoming a service account",
            )
        });
        let message = if wanted {
            let mut said = format!(
                "{who} is {} a service account",
                if changed { "now" } else { "still" }
            );
            let owners = owners_of(account);
            if !owners.is_empty() {
                said += &format!(", owned by {}", owners.join("; "));
            }
            said.push('.');
            if ended.is_some() {
                said += " This realm refuses a service account every browser \
                         sign-in, so their sessions were ended.";
            }
            said
        } else {
            format!(
                "{who} is an ordinary person{}; the owner, the push \
                 destination and the rotation state are gone from the entry.",
                if changed { " again" } else { "" }
            )
        };
        Outcome::ok(json!({ "ok": true, "username": username,
            "serviceAccount": wanted, "account": account,
            "signedOut": ended, "message": message }))
    }

    fn set_destination(&self, asked: &Asked) -> Outcome {
        let who = &asked.who;
        let destination = asked.said("destination");
        let secret = asked.said("secretName");
        let done = self.deps.service_accounts.set_destination(
            who,
            &destination,
            &secret,
        );
        let ok = is_ok(&done);
        let what = if destination.is_empty() {
            format!("clear {who}'s push destination")
        } else {
            format!("set {who}'s push destination to {destination}")
        };
        self.service_row(
            asked,
            "admin.service-account.destination-set",
            could(ok, &what),
            json!({ "destination": destination, "secretName": secret }),
            &done,
        );
        if !ok {
            return refused_by(codes::STS_SVCACCT_0027, done);
        }
        let message = if destination.is_empty() {
            format!(
                "{who} has no push destination now; its password is not \
                 rotated."
            )
        } else {
            format!(
                "{who}'s rotated password is pushed to {destination}, secret \
                 \"{secret}\"."
            )
        };
        Self::account_said(who, &done, message)
    }

    fn account_said(who: &str, done: &Marked, message: String) -> Outcome {
        Outcome::ok(json!({ "ok": true, "username": who,
            "account": done.value["account"],
            "changed": js::truthy(&done.value["changed"]),
            "message": message }))
    }

    fn add_owner(&self, asked: &Asked) -> Outcome {
        self.owner_changed(asked, true)
    }

    fn remove_owner(&self, asked: &Asked) -> Outcome {
        self.owner_changed(asked, false)
    }

    fn owner_changed(&self, asked: &Asked, adding: bool) -> Outcome {
        let who = &asked.who;
        let owner = asked.said("owner");
        let done = self.deps.service_accounts.change_owner(
            who,
            &owner,
            adding,
            asked.actor,
        );
        let ok = is_ok(&done);
        let (action, what) = if adding {
            (
                "admin.service-account.owner-added",
                format!("add {owner} to {who}'s owners"),
            )
        } else {
            (
                "admin.service-account.owner-removed",
                format!("take {owner} off {who}'s owners"),
            )
        };
        self.service_row(
            asked,
            action,
            could(ok, &what),
            json!({ "owner": owner }),
            &done,
        );
        if !ok {
            return refused_by(codes::STS_SVCACCT_0027, done);
        }
        if !adding {
            let said = format!("{owner} is no longer an owner of {who}.");
            return Self::account_said(who, &done, said);
        }
        let held = done.value["account"]["owners"].as_array();
        let shown = held
            .into_iter()
            .flatten()
            .find(|one| {
                ["dn", "name"].iter().any(|member| {
                    let said = js::unless_null(one.get(*member));
                    said.to_lowercase() == owner.to_lowercase()
                })
            })
            .map(|one| match js::or_empty(one.get("name")) {
                name if name.is_empty() => js::unless_null(one.get("dn")),
                name => name,
            })
            .unwrap_or_else(|| owner.clone());
        let how = if js::truthy(&done.value["changed"]) {
            "is now"
        } else {
            "was already"
        };
        let said = format!("{shown} {how} an owner of {who}.");
        Self::account_said(who, &done, said)
    }
}
