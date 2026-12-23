// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ADMINISTRATOR AND A PERSON'S SECOND FACTORS (`usersAction()`'s
//! `disable-primary-keys`, `disable-mfa`, `require-mfa`,
//! `stop-requiring-mfa`, `create-app-password` and `revoke-app-password`):
//! every passkey or every factor taken away at once, one required of the
//! person, and the password a client that cannot do one uses.

use serde_json::{json, Value};
use sts_core::errors::codes;

use super::factors::{ended_sentence, named};
use super::{refused, refused_by, People};
use crate::js;
use crate::outcome::Outcome;
use crate::port::Marked;

/// The doors an app password may be for, as the console's form names them:
/// `door_<name>`, one box each.
const FORM_DOORS: [&str; 6] =
    ["ldap", "wstrust", "scim", "ssf", "est", "xacml-pep"];

/// One request: the person, and who asks by which door.
struct Asked<'a> {
    who: String,
    body: &'a Value,
    via: &'a str,
    actor: &'a str,
}

fn is_ok(said: &Marked) -> bool {
    said.value.get("ok").is_some_and(js::truthy)
}

fn rows(list: &Value) -> &[Value] {
    list.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn yes_or_no(value: &Value) -> &'static str {
    if js::truthy(value) {
        "yes"
    } else {
        "no"
    }
}

fn joined(list: &Value) -> String {
    let all: Vec<String> = rows(list).iter().map(js::string).collect();
    all.join(", ")
}

impl People {
    /// The act a word names, or None where it is not one of these.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn second_factor_act(
        &self,
        action: &str,
        body: &Value,
        via: &str,
        actor: &str,
    ) -> Option<Outcome> {
        let act = match action {
            "disable-primary-keys" => People::disable_keys,
            "disable-mfa" => People::disable_second_factors,
            "require-mfa" => People::require_second_factor,
            "stop-requiring-mfa" => People::stop_requiring_second_factor,
            "create-app-password" => People::create_app_password,
            "revoke-app-password" => People::revoke_app_password,
            _ => return None,
        };
        let who = named(body);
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

    // `audited(name, summary, detail, outcome)`.
    fn factors_row(
        &self,
        asked: &Asked<'_>,
        action: &str,
        summary: String,
        ok: bool,
        detail: Value,
    ) {
        let mut held = json!({"username": asked.who, "via": asked.via});
        let evidence = self.evidence_of(asked.body);
        if !evidence.is_empty() {
            held["evidence"] = json!(evidence);
        }
        for (name, value) in detail.as_object().into_iter().flatten() {
            // A member with nothing to say is left out.
            if !value.is_null() {
                held[name.as_str()] = value.clone();
            }
        }
        self.deps.audit.record(&json!({
            "category": "admin", "action": action, "actor": asked.actor,
            "target": asked.who, "summary": summary, "detail": held,
            "outcome": if ok { "success" } else { "failure" }}));
    }

    // `sumFactorSessions()`: one ending for each factor; none held is asked
    // once with no factor, which matches nothing.
    fn factor_sessions_ended(
        &self,
        asked: &Asked<'_>,
        factors: &[Value],
        what: &str,
    ) -> (u64, u64) {
        let door = if asked.via == "api" {
            "/admin-api/users"
        } else {
            "the admin console"
        };
        let actor = match asked.actor {
            "" => asked.who.as_str(),
            actor => actor,
        };
        let options = json!({"actor": actor, "channel": asked.via,
            "initiatingEntity": "admin",
            "by": format!("an administrator removing {what} ({door})")});
        let none = [Value::Null];
        let factors = if factors.is_empty() {
            &none[..]
        } else {
            factors
        };
        factors.iter().fold((0, 0), |(ended, failed), factor| {
            let said = self
                .accounts
                .end_factor_sessions(&asked.who, factor, &options);
            let count = |name: &str| said[name].as_u64().unwrap_or(0);
            (ended + count("sessionsEnded"), failed + count("failed"))
        })
    }

    fn tell_keys_gone(&self, asked: &Asked<'_>, keys: &[Value], why: &str) {
        for one in keys {
            // Node tells it from the summary of a key, which says neither
            // the model nor how it is attached.
            self.deps.signals.credential_changed(&json!({
                "username": asked.who,
                "credentialType": "fido2-roaming", "fido2Aaguid": "",
                "changeType": "delete",
                "friendlyName": js::or_empty(one.get("label")),
                "via": asked.via, "reasonAdmin": why,
                "reasonUser": "A passkey was removed from your account."}));
        }
    }

    fn disable_keys(&self, asked: &Asked<'_>) -> Outcome {
        const ACT: &str = "admin.mfa.primary-keys.removed";
        if let Some(unproved) = self.evidence_refusal(asked.body) {
            return unproved;
        }
        let who = &asked.who;
        let result = self.deps.credentials.remove_primary_keys(who);
        let removed = rows(&result.value["removed"]).to_vec();
        if !is_ok(&result) {
            self.factors_row(
                asked,
                ACT,
                format!("could not remove the passkeys of {who}"),
                false,
                json!({"removed": removed.len(),
                       "errors": rows(&result.value["errors"])}),
            );
            return refused_by(codes::STS_ADMIN_0783, result);
        }
        let why = format!("An administrator removed every passkey of {who}.");
        self.tell_keys_gone(asked, &removed, &why);
        let (ended, failed) = self.factor_sessions_ended(
            asked,
            &keys_as_factors(&removed),
            "a security key",
        );
        self.factors_row(
            asked,
            ACT,
            format!("removed the passkeys of {who}"),
            true,
            json!({"removed": removed.len(), "sessionsEnded": ended,
                   "failed": failed}),
        );
        let counts = json!({"sessionsEnded": ended, "failed": failed});
        Outcome::ok(json!({
        "ok": true, "username": who, "removed": removed,
        "sessionsEnded": ended, "failed": failed,
        "message": format!(
            "{} passkey(s) of {who} removed. They sign in with their \
             password now.{}",
            removed.len(),
            ended_sentence(&counts)
        )}))
    }

    // What went is told and counted even where the removal stopped part
    // way: those credentials are gone. The sessions wait for one that
    // finished.
    fn disable_second_factors(&self, asked: &Asked<'_>) -> Outcome {
        const ACT: &str = "admin.mfa.disabled";
        if let Some(unproved) = self.evidence_refusal(asked.body) {
            return unproved;
        }
        let (who, d) = (&asked.who, &self.deps);
        let result = d.credentials.remove_second_factors(who);
        let removed = match &result.value["removed"] {
            Value::Null => {
                json!({"totp": false, "keys": [], "backupCodes": false})
            }
            removed => removed.clone(),
        };
        let keys = rows(&removed["keys"]);
        let every =
            format!("An administrator disabled every second factor of {who}");
        if js::truthy(&removed["totp"]) {
            d.signals.credential_changed(&json!({
                "username": who, "credentialType": "app",
                "changeType": "delete", "via": asked.via,
                "reasonAdmin": format!("{every}."),
                "reasonUser":
                    "Your authenticator app was removed from your account."}));
        }
        self.tell_keys_gone(asked, keys, &format!("{every}."));
        if js::truthy(&removed["backupCodes"]) {
            d.signals.recovery_information_changed(&json!({
                "username": who, "changeType": "delete",
                "initiatingEntity": "admin", "via": asked.via,
                "reasonAdmin": format!("{every}, recovery codes included.")}));
        }
        let mut detail = json!({
            "totp": removed["totp"], "keys": keys.len(),
            "backupCodes": removed["backupCodes"]});
        if !is_ok(&result) {
            detail["errors"] = json!(rows(&result.value["errors"]));
            self.factors_row(
                asked,
                ACT,
                format!("could not disable every second factor of {who}"),
                false,
                detail,
            );
            return refused_by(codes::STS_ADMIN_0784, result);
        }
        let mut ended = vec![self.factor_sessions_ended(
            asked,
            &keys_as_factors(keys),
            "a security key",
        )];
        for (held, kind, what) in [
            ("totp", "totp", "the authenticator app"),
            ("backupCodes", "backup-code", "the recovery codes"),
        ] {
            if js::truthy(&removed[held]) {
                ended.push(self.factor_sessions_ended(
                    asked,
                    &[json!({"kind": kind})],
                    what,
                ));
            }
        }
        let failed: u64 = ended.iter().map(|one| one.1).sum();
        let ended: u64 = ended.iter().map(|one| one.0).sum();
        detail["sessionsEnded"] = json!(ended);
        detail["failed"] = json!(failed);
        self.factors_row(
            asked,
            ACT,
            format!("disabled every second factor of {who}"),
            true,
            detail,
        );
        let requirement = d.credentials.mfa_requirement_for(who);
        let next = if js::truthy(&requirement["required"]) {
            format!(
                "A second factor is still REQUIRED of them ({}), so their \
                 next sign-in asks them to enrol a new one.",
                if js::truthy(&requirement["byUser"]) {
                    "on their account"
                } else {
                    "by the realm"
                }
            )
        } else {
            "A password alone signs them in now.".to_string()
        };
        let counts = json!({"sessionsEnded": ended, "failed": failed});
        Outcome::ok(json!({
        "ok": true, "username": who, "removed": removed,
        "requirement": requirement, "sessionsEnded": ended,
        "failed": failed,
        "message": format!(
            "Every second factor of {who} was removed (authenticator \
             app: {}, passkeys: {}, recovery codes: {}). {next}{}",
            yes_or_no(&removed["totp"]),
            keys.len(),
            yes_or_no(&removed["backupCodes"]),
            ended_sentence(&counts)
        )}))
    }

    fn require_second_factor(&self, asked: &Asked<'_>) -> Outcome {
        self.second_factor_required(asked, true)
    }

    fn stop_requiring_second_factor(&self, asked: &Asked<'_>) -> Outcome {
        self.second_factor_required(asked, false)
    }

    fn second_factor_required(
        &self,
        asked: &Asked<'_>,
        wanted: bool,
    ) -> Outcome {
        let (who, d) = (&asked.who, &self.deps);
        let result = d.credentials.set_mfa_required(who, wanted);
        let ok = is_ok(&result);
        let (action, did) = if wanted {
            ("admin.mfa.required", "required a second factor of ")
        } else {
            (
                "admin.mfa.unrequired",
                "stopped requiring a second factor of ",
            )
        };
        let could = if ok { "" } else { "could not " };
        let errors = if ok {
            Value::Null
        } else {
            json!(rows(&result.value["errors"]))
        };
        self.factors_row(
            asked,
            action,
            format!("{could}{did}{who}"),
            ok,
            json!({ "errors": errors }),
        );
        if !ok {
            return refused_by(codes::STS_ADMIN_0785, result);
        }
        let held = d.credentials.mechanisms_for(who);
        let requirement = &held["mfaRequirement"];
        let message = if wanted {
            let next = if js::truthy(&held["mfaRequired"]) {
                "They already hold one, so nothing changes at their next \
                 sign-in."
            } else {
                "They hold none, so their next sign-in at the sign-in \
                 screen asks them to enrol an authenticator app or a \
                 security key before it continues."
            };
            format!("A second factor is now required of {who}. {next}")
        } else {
            let realm = if js::truthy(&requirement["byRealm"]) {
                " The REALM still requires one (the authentication policy)."
            } else {
                ""
            };
            format!(
                "A second factor is no longer required of {who} on their \
                 account.{realm}"
            )
        };
        Outcome::ok(json!({
            "ok": true, "username": who, "required": wanted,
            "requirement": requirement, "message": message}))
    }

    fn create_app_password(&self, asked: &Asked<'_>) -> Outcome {
        let (who, d, body) = (&asked.who, &self.deps, asked.body);
        let mut doors = match body.get("doors") {
            None => Vec::new(),
            Some(Value::Array(all)) => all.clone(),
            Some(one) => vec![one.clone()],
        };
        doors.extend(
            FORM_DOORS
                .iter()
                .filter(|door| {
                    let said = js::or_empty(body.get(format!("door_{door}")));
                    ["on", "true", "1", "yes"].contains(&said.as_str())
                })
                .map(|door| json!(door)),
        );
        let by = match asked.actor {
            "" => asked.via,
            actor => actor,
        };
        let mut wanted = json!({"doors": doors, "createdBy": by});
        if let Some(name) = body.get("name") {
            wanted["name"] = name.clone();
        }
        let mut made = d.credentials.create_app_password(who, &wanted);
        let ok = is_ok(&made);
        // THE PASSWORD IS IN `made` AND GOES NOWHERE BUT THE ANSWER.
        let detail = if ok {
            json!({"id": made.value["id"], "name": made.value["name"],
                   "doors": made.value["doors"]})
        } else {
            json!({"name": js::or_empty(body.get("name")),
                   "errors": rows(&made.value["errors"])})
        };
        let did = if ok { "made" } else { "could not make" };
        self.factors_row(
            asked,
            "admin.app-password.created",
            format!("{did} an app password for {who}"),
            ok,
            detail,
        );
        if !ok {
            return refused_by(codes::STS_ADMIN_0800, made);
        }
        let name = js::or_empty(made.value.get("name"));
        let doors = joined(&made.value["doors"]);
        d.signals.credential_changed(&json!({
            "username": who, "credentialType": "password",
            "changeType": "create", "friendlyName": name,
            "via": asked.via,
            "reasonAdmin": format!(
                "An administrator made the app password \"{name}\" for \
                 {who}, for {doors}."),
            "reasonUser": format!(
                "An app password called \"{name}\" was added to your \
                 account.")}));
        // `appPassword` and not `password`: this answer is not a reset.
        if let Some(answer) = made.value.as_object_mut() {
            let password = answer.remove("password").unwrap_or(Value::Null);
            answer.insert("appPassword".into(), password);
            answer.insert(
                "message".into(),
                json!(format!(
                    "The app password \"{name}\" for {who} is made, for \
                     {doors}. IT IS SHOWN ONCE — this service stores only \
                     a hash. Give it to them by a channel you trust; it \
                     works at those doors only, never at the sign-in \
                     screen."
                )),
            );
        }
        Outcome::ok(made.value)
    }

    fn revoke_app_password(&self, asked: &Asked<'_>) -> Outcome {
        let (who, d) = (&asked.who, &self.deps);
        let id = js::or_empty(asked.body.get("id"));
        let gone = d.credentials.revoke_app_password(who, &id);
        let ok = is_ok(&gone);
        let revoked = gone.value["revoked"].clone();
        let (did, detail) = if ok {
            ("revoked", json!({"id": id, "name": revoked["name"]}))
        } else {
            (
                "could not revoke",
                json!({"id": id, "errors": rows(&gone.value["errors"])}),
            )
        };
        self.factors_row(
            asked,
            "admin.app-password.revoked",
            format!("{did} an app password of {who}"),
            ok,
            detail,
        );
        if !ok {
            return refused_by(codes::STS_ADMIN_0801, gone);
        }
        let name = js::or_empty(revoked.get("name"));
        d.signals.credential_changed(&json!({
            "username": who, "credentialType": "password",
            "changeType": "revoke", "friendlyName": name, "via": asked.via,
            "reasonAdmin": format!(
                "An administrator revoked the app password \"{name}\" of \
                 {who}."),
            "reasonUser":
                format!("The app password called \"{name}\" was revoked.")}));
        Outcome::ok(json!({
        "ok": true, "username": who, "revoked": revoked,
        "message": format!(
            "The app password \"{name}\" of {who} is revoked. A client \
             still sending it is refused at its next authentication."
        )}))
    }
}

fn keys_as_factors(keys: &[Value]) -> Vec<Value> {
    keys.iter()
        .map(|one| {
            json!({"kind": "webauthn",
                   "credentialId": js::or_empty(one.get("credentialId"))})
        })
        .collect()
}
