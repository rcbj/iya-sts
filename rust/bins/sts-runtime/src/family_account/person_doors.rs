// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Acts of `/admin-api/users` that are done to a person over what
//! their own page is made of: `begin-passkey-enrolment` and
//! `finish-passkey-enrolment` (#945), `import-u2f-key` (#1955 P7,
//! `importU2fKeyAction()`), `require-mfa` and `stop-requiring-mfa`
//! (`credentials.setMfaRequired()`), and `answer-ciba-request`, the test
//! control that answers a sign-in request as the person would
//! (`beginPasskeyEnrolmentAction()`, `finishPasskeyEnrolmentAction()`,
//! `adminKeyEnrolled()` and the CIBA arm of `credentialAdminAction()` in
//! `admin-core/admin_actions.ts`).

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_credentials::credentials::Credentials;
use sts_credentials::evidence::key_lane;
use sts_credentials::webauthn::enrolment::{
    enrolled_by_of, key_credential_type, lane_user,
};
use sts_credentials::Verdict;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;

use super::Account;

/// The longest reason an administrator's act keeps, `evidenceOf()`.
const MOST_EVIDENCE: usize = 500;

fn text(value: &Json) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn refused(code: ErrorCode, body: Json) -> Answered {
    Answered {
        status: 400,
        body,
        code: Some(code),
    }
}

fn refusal(code: ErrorCode, why: impl Into<String>) -> Answered {
    let why: String = why.into();
    refused(code, json!({ "ok": false, "errors": [why] }))
}

fn done(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

/// `callerPersonOf(res)`: who asks, where the token's subject is a person.
fn person_asking(asked: &Asked<'_>) -> Json {
    match asked.caller {
        Some(by) if by.kind == "person" && !by.name.is_empty() => {
            json!({ "username": by.name, "sub": by.sub, "realm": by.realm })
        }
        _ => Json::Null,
    }
}

impl Account {
    /// The acts; `None` for one that is not among them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn done_to_a_person(
        &self,
        asked: &Asked<'_>,
    ) -> Option<Answered> {
        let who = [&asked.body["user"], &asked.body["username"]]
            .into_iter()
            .map(|named| text(named).trim().to_string())
            .find(|named| !named.is_empty())
            .unwrap_or_default();
        match asked.action {
            "answer-ciba-request" => Some(self.answer_for(asked, &who)),
            "require-mfa" | "stop-requiring-mfa" => {
                Some(self.require_factor(asked, &who))
            }
            "import-u2f-key" => Some(self.import_for(asked, &who)),
            "begin-passkey-enrolment" | "finish-passkey-enrolment" => {
                if let Some(refusal) = self.nobody(&who) {
                    return Some(refusal);
                }
                let _chosen = self.chosen(&who);
                Some(if asked.action.starts_with("begin") {
                    self.begin_for(asked, &who)
                } else {
                    self.finish_for(asked, &who)
                })
            }
            _ => None,
        }
    }

    // A name no person can have is refused before the pending record, whose
    // key is the administrator's name and this one joined by a newline.
    fn nobody(&self, who: &str) -> Option<Answered> {
        if who.is_empty() {
            return Some(refusal(
                codes::STS_ADMIN_0518,
                "Name the person the passkey is for, in `user`.",
            ));
        }
        let control = who.chars().any(|c| c < ' ' || c == '\u{7f}');
        (control || sts_core::settings::unstorable_text(&json!(who))).then(
            || {
                refusal(
                    codes::STS_AUTHN_0556,
                    "The person's name holds a control character or text that \
                     cannot be stored, so no person has it. Nothing was \
                     started or spent.",
                )
            },
        )
    }

    fn note(&self, act: &str, who: &str, outcome: &str, rest: Json) {
        let mut row = json!({
            "category": "authentication", "action": act,
            "actor": "admin-api", "target": who, "outcome": outcome,
        });
        for (key, value) in rest.as_object().into_iter().flatten() {
            row[key.as_str()] = value.clone();
        }
        row["detail"]["username"] = json!(who);
        row["detail"]["via"] = json!("api");
        self.shared.deps.audit.audit(&row);
    }

    fn begin_for(&self, asked: &Asked<'_>, who: &str) -> Answered {
        let signin = &self.shared.deps.signin;
        let elsewhere = signin.rp_id_problem(asked.base);
        if !elsewhere.is_empty() {
            return refusal(codes::STS_AUTHN_0446, elsewhere.to_string());
        }
        // The policy's switch is asked before the administrator is, so a
        // call while it is off says so whoever calls.
        let begun = if signin.webauthn.admin_enrolment_allowed() {
            signin.keys.begin_admin_key_enrolment(
                who,
                &person_asking(asked),
                &json!({ "kind": text(&asked.body["kind"]),
                         "lane": text(&asked.body["lane"]) }),
            )
        } else {
            Verdict::coded(
                codes::STS_AUTHN_0440,
                json!({ "ok": false, "reason": "admin-enrolment",
                    "errors": [
                        sts_credentials::webauthn::enrolment
                            ::ADMIN_ENROLMENT_OFF] }),
            )
        };
        let row = &begun.value;
        if !begun.ok() {
            let code = begun.code.unwrap_or(codes::STS_AUTHN_0440);
            self.note(
                "admin.passkey.enrolment-refused",
                who,
                "failure",
                json!({
                    "errorCode": code.as_str(),
                    "summary": format!(
                        "could not start enrolling a passkey for {who}"),
                    "detail": { "stage": "begin", "reason": begun.reason(),
                                "errors": row["errors"] },
                }),
            );
            return refused(code, begun.value.clone());
        }
        let rp_id = signin.rp_id_of(asked.base);
        let (kind, lane) = (text(&row["kind"]), text(&row["lane"]));
        let policy = &signin.webauthn;
        let mut options = policy.creation_options(&rp_id, &kind, &lane, false);
        // The list the finish is held to.
        options["algorithms"] = row["algorithms"].clone();
        let display = policy.display_name_for(who, who);
        let user = lane_user(who, &display, &lane);
        self.note(
            "admin.passkey.enrolment-started",
            who,
            "success",
            json!({
                "summary": format!("started enrolling a passkey for {who}"),
                "detail": {
                    "lane": lane,
                    "kind": if kind.is_empty() { "any" } else { &kind },
                    "excluded": row["exclude"].as_array().map_or(0, Vec::len),
                },
            }),
        );
        tracing::info!(
            "admin: admin-api (api) started enrolling a passkey for \
             \"{who}\"."
        );
        let expires = text(&row["expiresAt"]);
        done(json!({
            "ok": true, "username": who, "enrolmentId": row["enrolmentId"],
            "lane": lane, "kind": kind, "expiresAt": expires,
            "ceremony": {
                "challenge": row["challenge"], "rpId": rp_id,
                "user": { "id": row["userHandle"], "name": user["name"],
                          "displayName": user["displayName"] },
                "exclude": row["exclude"], "options": options,
            },
            "message": format!(
                "A passkey enrolment for {who} is waiting for your \
                 authenticator until {expires}."),
        }))
    }

    fn finish_for(&self, asked: &Asked<'_>, who: &str) -> Answered {
        let signin = &self.shared.deps.signin;
        let admin = person_asking(asked);
        // Spent all the same: a finish is single use whatever it carries.
        let spend = || {
            if let Some(by) = enrolled_by_of(&admin) {
                let by = text(&by["username"]);
                signin.keys.abandon_admin_key_enrolment(&by, who);
            }
        };
        let posted = match &asked.body["credential"] {
            Json::String(sent) => serde_json::from_str::<Json>(sent)
                .map_err(|e| {
                    tracing::debug!(
                        "admin: a passkey's answer is not JSON: {e}"
                    );
                })
                .ok(),
            sent => Some(sent.clone()),
        };
        let Some(posted) = posted.filter(|p| p.is_object() || p.is_array())
        else {
            spend();
            return refusal(
                codes::STS_AUTHN_0448,
                "No ceremony result was sent: `credential` is the browser's \
                 registration as JSON. A passkey is created by a browser, and \
                 there is no form that can do it. Start again.",
            );
        };
        let elsewhere = signin.rp_id_problem(asked.base);
        if !elsewhere.is_empty() {
            spend();
            return refusal(codes::STS_AUTHN_0446, elsewhere.to_string());
        }
        let made = signin.keys.confirm_admin_key_enrolment(
            who,
            &admin,
            &text(&asked.body["enrolmentId"]),
            &posted,
            &json!({ "origin": signin.expected_origin_for(asked.base, &posted),
                     "rpId": signin.rp_id_of(asked.base) }),
        );
        self.key_enrolled_for(who, &made)
    }

    /// `adminKeyEnrolled(who, done, ctx)`.
    fn key_enrolled_for(&self, who: &str, made: &Verdict) -> Answered {
        let row = &made.value;
        if !made.ok() {
            let code = made.code.unwrap_or(codes::STS_AUTHN_0447);
            self.note(
                "admin.passkey.enrolment-refused",
                who,
                "failure",
                json!({
                    "errorCode": code.as_str(),
                    "summary": format!(
                        "a passkey enrolment for {who} was not completed"),
                    "detail": { "stage": "finish", "reason": made.reason(),
                                "errors": row["errors"] },
                }),
            );
            return refused(code, row.clone());
        }
        let key = self
            .shared
            .deps
            .credentials
            .keys_of(who)
            .into_iter()
            .find(|key| key["credentialId"] == row["credentialId"])
            .unwrap_or_default();
        let algorithm = Credentials::key_algorithm(&key);
        let aaguid = text(&key["aaguid"]);
        self.note(
            "admin.passkey.enrolled",
            who,
            "success",
            json!({
                "summary": format!("enrolled a passkey for {who}"),
                "detail": {
                    "lane": key_lane(&key), "algorithm": algorithm["text"],
                    "credentialId": row["credentialId"], "aaguid": aaguid,
                    "enrolledBy": row["enrolledBy"]["username"],
                    "held": row["held"],
                },
            }),
        );
        let change = json!({
            "username": who, "credentialType": key_credential_type(&key),
            "fido2Aaguid": aaguid, "friendlyName": text(&key["label"]),
            "changeType": "create", "initiatingEntity": "admin",
            "via": "api",
            "reasonAdmin": format!(
                "An administrator (admin-api) enrolled a passkey for {who}."),
            "reasonUser":
                "An administrator enrolled a passkey on your account.",
        });
        self.shared.deps.signin.facts.credential_changed(&change);
        tracing::info!(
            "admin: admin-api (api) enrolled a passkey for \"{who}\", who \
             now holds {}.",
            row["held"]
        );
        done(json!({
            "ok": true, "username": who, "lane": row["lane"],
            "credentialId": row["credentialId"], "held": row["held"],
            "enrolledBy": row["enrolledBy"],
            "message": format!(
                "A passkey is enrolled for {who}, marked as enrolled by an \
                 administrator. They have been told; hand the authenticator \
                 over."),
        }))
    }

    /// `require-mfa` and `stop-requiring-mfa`: whether a second factor is
    /// required of a person, on their own entry. What the realm requires is
    /// not touched, and the answer says so where it still requires one.
    fn require_factor(&self, asked: &Asked<'_>, who: &str) -> Answered {
        if who.is_empty() {
            return refusal(
                codes::STS_ADMIN_0518,
                "Name the person in `user`.",
            );
        }
        let wanted = asked.action == "require-mfa";
        let set = self.set_required(who, wanted);
        let act = match wanted {
            true => "required a second factor of",
            false => "stopped requiring a second factor of",
        };
        let mut detail = json!({ "username": who, "via": "api" });
        let evidence = text(&asked.body["evidence"]);
        let evidence: String =
            evidence.trim().chars().take(MOST_EVIDENCE).collect();
        if !evidence.is_empty() {
            detail["evidence"] = json!(evidence);
        }
        let mut row = json!({
            "category": "admin",
            "action": match wanted {
                true => "admin.mfa.required",
                false => "admin.mfa.unrequired",
            },
            "actor": asked.caller.map_or("admin-api", |c| c.name.as_str()),
            "target": who, "outcome": "success",
            "summary": format!("{act} {who}"),
        });
        if let Err((code, why)) = &set {
            row["outcome"] = json!("failure");
            row["errorCode"] = json!(code.as_str());
            row["summary"] = json!(format!("could not {act} {who}"));
            detail["errors"] = json!([why]);
        }
        row["detail"] = detail;
        let deps = &self.shared.deps;
        deps.audit.audit(&row);
        if let Err((code, why)) = set {
            return refusal(code, why);
        }
        let held = deps.credentials.mechanisms_for(who);
        let requirement = &held["mfaRequirement"];
        let message = match wanted {
            true => {
                let next = match held["mfaRequired"] == json!(true) {
                    true => {
                        "They already hold one, so nothing changes at their \
                         next sign-in."
                    }
                    false => {
                        "They hold none, so their next sign-in at the \
                         sign-in screen asks them to enrol an authenticator \
                         app or a security key before it continues."
                    }
                };
                format!("A second factor is now required of {who}. {next}")
            }
            false => {
                let still = match requirement["byRealm"] == json!(true) {
                    true => {
                        " The REALM still requires one (the authentication \
                         policy)."
                    }
                    false => "",
                };
                format!(
                    "A second factor is no longer required of {who} on \
                     their account.{still}"
                )
            }
        };
        done(json!({ "ok": true, "username": who, "required": wanted,
                        "requirement": requirement, "message": message }))
    }

    // `credentials.setMfaRequired(username, required)`.
    fn set_required(
        &self,
        who: &str,
        required: bool,
    ) -> Result<(), (ErrorCode, String)> {
        let deps = &self.shared.deps;
        if !deps.credentials.entry_exists(who) {
            return Err((
                codes::STS_AUTHN_0061,
                format!(
                    "There is nobody called \"{who}\" in this realm's \
                     directory."
                ),
            ));
        }
        let value = required.then(|| vec!["TRUE".to_string()]);
        let written = deps
            .people
            .write_attributes(who, &[("stsMfaRequired", value)]);
        if !matches!(written, Ok(true)) {
            tracing::error!(
                "{}credentials: stsMfaRequired for {who} could not be \
                 written: {written:?}",
                tag(codes::STS_AUTHN_0170)
            );
            return Err((
                codes::STS_AUTHN_0170,
                format!(
                    "The second-factor requirement could not be written \
                     onto {who}'s entry."
                ),
            ));
        }
        tracing::info!(
            "credentials: a second factor is {} {who}.",
            match required {
                true => "now REQUIRED of",
                false => "no longer required of",
            }
        );
        Ok(())
    }

    /// `import-u2f-key`: a security key a U2F service registered, onto a
    /// person. No ceremony ran, so nothing about the key is attested; who
    /// imported it is recorded on it, and the person is told.
    fn import_for(&self, asked: &Asked<'_>, who: &str) -> Answered {
        if who.is_empty() {
            return refusal(
                codes::STS_ADMIN_0951,
                "Name the person the U2F security key is imported for, in \
                 `user`.",
            );
        }
        if let Some(refusal) = self.nobody(who) {
            return refusal;
        }
        let _chosen = self.chosen(who);
        let signin = &self.shared.deps.signin;
        let mut by = person_asking(asked);
        if by.is_null() {
            by = json!({ "username": "admin-api", "sub": "" });
        }
        by["at"] = json!(sts_core::time::now_ms_f64().floor() as i64);
        let result = signin.keys.import_u2f_key(
            who,
            asked.body,
            &signin.webauthn.legacy_app_ids(),
            by,
        );
        let app_id = text(&asked.body["appId"]);
        let named: String = app_id.chars().take(200).collect();
        let (outcome, could) = match result.ok() {
            true => ("success", "imported"),
            false => ("failure", "could not import"),
        };
        self.note(
            "admin.mfa.key.imported",
            who,
            outcome,
            json!({
                "summary": format!("{could} a U2F security key for {who}"),
                "detail": { "appId": named,
                            "credentialId": result.value["credentialId"],
                            "errors": result.value["errors"] },
            }),
        );
        if !result.ok() {
            let code = result.code.unwrap_or(codes::STS_ADMIN_0952);
            let errors = &result.value["errors"];
            return refused(code, json!({ "ok": false, "errors": errors }));
        }
        signin.facts.credential_changed(&json!({
            "username": who, "credentialType": "fido-u2f",
            "changeType": "create",
            "friendlyName": text(&asked.body["label"]),
            "via": "api", "initiatingEntity": "admin",
            "reasonAdmin": format!(
                "An administrator imported a U2F security key for {who}."),
            "reasonUser": "A security key was added to your account by an \
                           administrator.",
        }));
        done(json!({
            "ok": true,
            "message": format!(
                "A U2F security key registered under {app_id} is imported \
                 for {who}. It answers a second-factor step only."),
        }))
    }

    /// `answer-ciba-request`: only where test controls are open.
    fn answer_for(&self, asked: &Asked<'_>, who: &str) -> Answered {
        let deps = &self.shared.deps;
        if !deps.mode.opens_test_controls() {
            return refusal(
                codes::STS_ADMIN_0812,
                "answer-ciba-request is a development-only test control and \
                 is refused in product mode: only the person answers a \
                 sign-in request, on /portal/ciba.",
            );
        }
        let approve = match &asked.body["approve"] {
            Json::Bool(yes) => *yes,
            other => other.as_str() == Some("true"),
        };
        let Some(ciba) = deps.oauth.tokens.ciba.as_deref() else {
            return refusal(
                codes::STS_ADMIN_0813,
                "This service has no sign-in requests to answer.",
            );
        };
        let facts = json!({
            "acr": text(&asked.body["acr"]), "amr": ["user"],
            "authTime": (sts_core::time::now_ms_f64() / 1000.0).floor() as i64,
        });
        let id = text(&asked.body["id"]);
        let answering = ciba.answer(&id, who, approve, &facts);
        let answered = crate::admin_families::finish(answering);
        let (outcome, could) = match &answered {
            Ok(_) => ("success", ""),
            Err(_) => ("failure", "could not "),
        };
        let verb = if approve { "approve" } else { "deny" };
        let errors = answered.as_ref().err().map(|no| json!([no.why]));
        self.note(
            "admin.ciba.answered",
            who,
            outcome,
            json!({
                "summary": format!(
                    "{could}{verb} a CIBA request for {who} (test control)"),
                "detail": { "errors": errors },
            }),
        );
        match answered {
            Ok(record) => {
                let state = text(&record["state"]);
                done(json!({
                    "ok": true, "username": who, "state": state,
                    "message": format!("The request is {state}."),
                }))
            }
            Err(no) => {
                let code = no.code.unwrap_or(codes::STS_ADMIN_0813);
                tracing::info!(
                    "{}admin: a sign-in request of \"{who}\" was not \
                     answered: {}",
                    tag(code),
                    no.why
                );
                refusal(code, no.why)
            }
        }
    }
}
