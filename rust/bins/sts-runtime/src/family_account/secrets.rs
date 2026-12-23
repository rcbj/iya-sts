// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERSON'S PASSWORD AND APP PASSWORDS (`portal/account_password.ts`,
//! `portal/portal_app_passwords.ts`).

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::app_passwords::{AppPasswords, DOORS, MAX_NAME};
use sts_credentials::credentials::VerifyOptions;
use sts_credentials::Verdict;
use sts_mgmt_api::account::{refuse, Asked, Out};

use super::Account;
use crate::family_policy::PersonAttributes;

/// The first sentence of a refusal, or `or`.
// A hot path, a member's reading: no span.
pub(super) fn why(verdict: &Json, or: &str) -> String {
    verdict["errors"][0].as_str().unwrap_or(or).to_string()
}

/// `credentials.passwordRules(name)`: whether they are enforced, and each.
#[derive(Debug)]
pub(super) struct Rules {
    pub enforced: bool,
    pub rules: Vec<String>,
}

impl Account {
    /// `credentials.passwordRules(name)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn password_rules(&self, name: &str) -> Rules {
        let deps = &self.shared.deps;
        let policies = PersonAttributes::new(
            self.shared.door.dir().clone(),
            deps.settings.clone(),
            deps.mode.clone(),
        );
        let profile = policies.password_profile(name);
        let number = |key: &str| profile[key].as_i64().unwrap_or(0);
        let mut rules =
            vec![format!("at least {} characters", number("minLength"))];
        if number("history") > 0 {
            rules.push(format!(
                "not your current password or any of the {} before it",
                number("history")
            ));
        }
        Rules {
            enforced: deps.mode.verifies_credentials(),
            rules,
        }
    }

    /// `AccountPassword.view()`.
    fn password_view(&self, name: &str) -> Json {
        let said = self.password_rules(name);
        let has = self.shared.deps.credentials.has_password(name);
        json!({ "hasPassword": has,
                "rules": { "enforced": said.enforced,
                           "rules": said.rules } })
    }

    /// `GET /account-api/password`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn password(&self, asked: &Asked<'_>) -> Out {
        Out::ok(self.password_view(asked.who()))
    }

    /// `POST /account-api/password`: the current password first, and then
    /// the new one, held to the realm's policy.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_password(&self, asked: &Asked<'_>) -> Out {
        const DOOR: &str = "password-change";
        let who = asked.who();
        let credentials = &self.shared.deps.credentials;
        let refused = |status, code, why| {
            refuse(
                status,
                code,
                why,
                json!({ "view": self.password_view(who) }),
            )
        };
        let allowed = self.attempt(DOOR, asked);
        if !allowed.ok() {
            let code = allowed.code.unwrap_or(codes::STS_PORTAL_0019);
            return refused(429, code, detail(&allowed));
        }
        let options = VerifyOptions {
            via: Some("the portal password change".into()),
            second_factor: Some("session-held".into()),
            ..VerifyOptions::default()
        };
        let checked = credentials.verify(who, &asked.said("current"), &options);
        if !checked.ok() {
            let code = checked.code.unwrap_or(codes::STS_PORTAL_0031);
            tracing::info!(
                "portal: a password change for {who} was refused ({}).",
                checked.reason()
            );
            self.record(
                asked,
                json!({
                    "action": "portal.password.refused", "outcome": "failure",
                    "errorCode": code.as_str(),
                    "summary": "a password change was refused",
                    "detail": { "reason": checked.reason() },
                }),
            );
            let why = "Your current password is not right.".into();
            return refused(400, code, why);
        }
        let next = asked.said("next");
        if next.is_empty() || next != asked.said("confirm") {
            let why = if next.is_empty() {
                "Give a new password."
            } else {
                "The two new passwords do not match."
            };
            return refused(400, codes::STS_PORTAL_0032, why.into());
        }
        // `breachedPasswords().screen(next)` is the credential store's own
        // question here (`Policies::breach_verdict`).
        let own = json!({ "initiatingEntity": "user" });
        let set = match credentials.set_password(who, &next, &own) {
            Ok(set) => set,
            Err(e) => Verdict::of(json!({ "ok": false, "errors": [e] })),
        };
        if !set.ok() {
            return refused(
                400,
                set.code.unwrap_or(codes::STS_PORTAL_0008),
                why(&set.value, "The password could not be changed."),
            );
        }
        self.succeeded(DOOR, asked);
        self.record(
            asked,
            json!({
                "action": "portal.password.changed",
                "summary": format!("{who} changed their own password"),
            }),
        );
        tracing::info!("portal: {who} changed their own password.");
        self.changed(
            who,
            json!({
                "credentialType": "password", "changeType": "update",
                "reasonAdmin": format!("{who} changed their own password."),
                "reasonUser": "You changed your password.",
            }),
        );
        self.done(who, "portal.done.password")
    }

    /// `PortalAppPasswords.view()`.
    fn app_passwords_view(&self, who: &str) -> Json {
        let credentials = &self.shared.deps.credentials;
        let doors = credentials.password_only_doors(who);
        let held = credentials.app_passwords_of(who);
        let labels: serde_json::Map<String, Json> = DOORS
            .iter()
            .map(|(id, _, _)| {
                (id.to_string(), json!(AppPasswords::door_label(id)))
            })
            .collect();
        let table: Vec<Json> = DOORS
            .iter()
            .map(|(id, label, what)| {
                json!({ "id": id, "label": label, "what": what })
            })
            .collect();
        let passwords: Vec<Json> = held["passwords"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|one| {
                json!({ "id": one["id"], "name": one["name"],
                        "doors": or(&one["doors"], json!([])),
                        "createdAt": or(&one["createdAt"], json!(0)),
                        "lastUsedAt": or(&one["lastUsedAt"], json!(0)),
                        "lastUsedDoor": or(&one["lastUsedDoor"], json!("")) })
            })
            .collect();
        let settings = credentials.app_passwords().settings();
        json!({
            "username": who,
            "doors": { "refused": or(&doors["refused"], json!([])),
                       "secondFactor": doors["secondFactor"] == json!(true),
                       "applies": doors["applies"] == json!(true) },
            "doorTable": table,
            "doorLabels": labels,
            "unreadable": held["unreadable"] == json!(true),
            "passwords": passwords,
            "enabled": settings["enabled"] == json!(true),
            "maxName": MAX_NAME,
        })
    }

    /// `GET /account-api/app-passwords`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn app_passwords(&self, asked: &Asked<'_>) -> Out {
        Out::ok(self.app_passwords_view(asked.who()))
    }

    /// `POST /account-api/app-passwords`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_app_passwords(&self, asked: &Asked<'_>) -> Out {
        match asked.said("action").as_str() {
            "create" => self.create_app_password(asked),
            "revoke" => self.revoke_app_password(asked),
            _ => refuse(
                400,
                codes::STS_PORTAL_0079,
                "That is not something this page does.".into(),
                json!({ "view": self.app_passwords_view(asked.who()) }),
            ),
        }
    }

    fn create_app_password(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let refused = |status, code, why| {
            let view = json!({ "view": self.app_passwords_view(who) });
            refuse(status, code, why, view)
        };
        let allowed = self.attempt("portal-app-password", asked);
        if !allowed.ok() {
            let code = allowed.code.unwrap_or(codes::STS_PORTAL_0020);
            return refused(429, code, detail(&allowed));
        }
        let doors: Vec<&str> = DOORS
            .iter()
            .map(|(id, _, _)| *id)
            .filter(|id| {
                let said = asked.said(&format!("door_{id}"));
                ["on", "true", "1", "yes"].contains(&said.as_str())
            })
            .collect();
        let name = asked.said("name");
        let credentials = &self.shared.deps.credentials;
        let made = credentials.create_app_password(
            who,
            &json!({ "name": name, "doors": doors, "createdBy": who }),
        );
        let row = &made.value;
        if !made.ok() {
            let code = made.code.unwrap_or(codes::STS_PORTAL_0077);
            self.record(
                asked,
                json!({
                    "action": "portal.app-password.created", "target": who,
                    "outcome": "failure", "errorCode": code.as_str(),
                    "summary": "could not make an app password on \
                                /portal/app-passwords",
                    "detail": { "name": name, "errors": row["errors"] },
                }),
            );
            let why = why(row, "Not made.");
            return refused(400, codes::STS_PORTAL_0077, why);
        }
        self.record(
            asked,
            json!({
                "action": "portal.app-password.created", "target": who,
                "summary": "made an app password on /portal/app-passwords",
                "detail": { "id": row["id"], "name": row["name"],
                            "doors": row["doors"] },
            }),
        );
        let called = row["name"].as_str().unwrap_or("");
        let named: Vec<&str> = row["doors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .collect();
        self.changed(
            who,
            json!({
                "credentialType": "password", "changeType": "create",
                "friendlyName": called,
                "reasonAdmin": format!(
                    "{who} made the app password \"{called}\" for {}.",
                    named.join(", ")),
                "reasonUser": format!(
                    "You made an app password called \"{called}\"."),
            }),
        );
        tracing::info!(
            "portal: {who} made themselves the app password \"{called}\" \
             ({}). It was shown once.",
            row["id"].as_str().unwrap_or("")
        );
        let mut view = self.app_passwords_view(who);
        view["fresh"] = json!({ "id": row["id"], "name": row["name"],
                                "doors": row["doors"],
                                "password": row["password"] });
        Out::ok(json!({ "ok": true, "view": view }))
    }

    fn revoke_app_password(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let id = asked.said("id").to_uppercase();
        let credentials = &self.shared.deps.credentials;
        // Asked of THIS person's before anything is revoked: another's is
        // answered as not found.
        let held = credentials.app_passwords_of(who);
        let mine = held["passwords"]
            .as_array()
            .is_some_and(|l| l.iter().any(|one| one["id"] == json!(id)));
        let gone = mine.then(|| credentials.revoke_app_password(who, &id));
        let done = gone.as_ref().is_some_and(Verdict::ok);
        let mut row = json!({
            "action": "portal.app-password.revoked", "target": who,
            "outcome": if done { "success" } else { "failure" },
            "summary": format!(
                "{} an app password on /portal/app-passwords",
                if done { "revoked" } else { "could not revoke" }),
            "detail": { "id": id },
        });
        if !done {
            let code = gone.as_ref().and_then(|g| g.code);
            let code = code.unwrap_or(codes::STS_PORTAL_0078);
            row["errorCode"] = json!(code.as_str());
        }
        self.record(asked, row);
        let gone = match gone {
            Some(gone) if done => gone.value,
            other => {
                let view = json!({ "view": self.app_passwords_view(who) });
                return match other {
                    Some(g) => refuse(
                        400,
                        codes::STS_PORTAL_0077,
                        why(&g.value, "Not revoked."),
                        view,
                    ),
                    None => refuse(
                        404,
                        codes::STS_PORTAL_0078,
                        "You hold no app password with that id.".into(),
                        view,
                    ),
                };
            }
        };
        let called = gone["revoked"]["name"].as_str().unwrap_or("");
        self.changed(
            who,
            json!({
                "credentialType": "password", "changeType": "revoke",
                "friendlyName": called,
                "reasonAdmin": format!(
                    "{who} revoked the app password \"{called}\"."),
                "reasonUser": format!(
                    "You revoked the app password called \"{called}\"."),
            }),
        );
        let said = self.said(who, "portalAppPasswords.done.revoked");
        Out::ok(json!({ "ok": true, "message": said }))
    }
}

/// `value || or`, for a member that may not be there.
// A hot path, a member's reading: no span.
pub(super) fn or(value: &Json, or: Json) -> Json {
    match value {
        Json::Null => or,
        some => some.clone(),
    }
}

/// A limit's sentence.
// A hot path, a member's reading: no span.
pub(super) fn detail(refused: &Verdict) -> String {
    refused.value["detail"].as_str().unwrap_or("").to_string()
}
