// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ADMINISTRATOR'S TWO PASSWORD RESETS (`credentialAdminAction()`): a
//! password made up and shown once, and a link that lets the person choose.
//! Either signs the person out of everything.
//!
//! NO PASSWORD AND NO TOKEN is in an audit row or a log line; the answer is
//! the one place either is shown.

use serde_json::{json, Value};
use sts_core::errors::codes;

use super::{encode_uri_component, refused, People};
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
    fn compromised(&self) -> bool {
        // Node reads `true`, "true" and "on", and no other word.
        match self.body.get("compromised") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s == "true" || s == "on",
            _ => false,
        }
    }

    fn row(&self, action: &str, summary: &str, detail: Value) -> Value {
        let mut facts = json!({"username": self.who, "via": self.via});
        let evidence = js::slice_utf16(
            js::trim(&js::or_empty(self.body.get("evidence"))),
            MOST_EVIDENCE,
        );
        if !evidence.is_empty() {
            facts["evidence"] = json!(evidence);
        }
        for (key, value) in detail.as_object().into_iter().flatten() {
            facts[key] = value.clone();
        }
        json!({"category": "admin", "action": action, "actor": self.actor,
               "target": self.who, "outcome": "success", "summary": summary,
               "detail": facts})
    }
}

// The store's own refusal, under its own code where it gave one.
fn said_no(code: sts_core::errors::ErrorCode, said: Marked) -> Outcome {
    Outcome {
        code: Some(said.code.unwrap_or(code)),
        answer: said.value,
    }
}

fn went(said: &Marked) -> bool {
    said.value.get("ok").is_some_and(js::truthy)
}

impl People {
    /// `issueActivationAction()`: a link that sets an account up, shown
    /// once. For somebody who exists already it is a recovery, and RISC is
    /// told so.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn issue_activation(
        &self,
        body: &Value,
        actor: &str,
    ) -> Outcome {
        let d = &self.deps;
        let named = match js::or_empty(body.get("user")) {
            u if u.is_empty() => js::or_empty(body.get("username")),
            u => u,
        };
        let who = js::trim(&named).to_string();
        if who.is_empty() {
            return refused(
                codes::STS_ADMIN_0518,
                vec!["Name the person to issue an activation link for."
                    .to_string()],
            );
        }
        let issued = d.credentials.issue_activation(&who);
        if !went(&issued) {
            return said_no(codes::STS_ADMIN_0519, issued);
        }
        let until = js::or_empty(issued.value.get("expiresAt"));
        let token = js::or_empty(issued.value.get("token"));
        d.audit.record(&json!({
            "category": "authentication", "action": "activation.issued",
            "actor": actor, "target": who, "outcome": "success",
            "summary": format!("an activation link was issued for {who}"),
            "detail": {"expiresAt": until},
        }));
        let mailed = d.mailer.mailed_link(
            "activation",
            &who,
            &token,
            body,
            actor,
            "the users page",
        );
        let sent = mailed.get("ok").is_some_and(js::truthy);
        d.signals.credential_change_required(&json!({
            "username": who,
            "reasonAdmin": format!(
                "An administrator issued an activation link for {who}."),
        }));
        d.signals.recovery_activated(&json!({
            "username": who, "mailed": sent,
            "reasonAdmin": format!(
                "An administrator started account recovery for {who} with \
                 an activation link."),
        }));
        let mut answer = json!({"ok": true, "username": who,
                                "expiresAt": until});
        if sent {
            let to = js::unless_null(mailed.get("mailedTo"));
            answer["mailedTo"] = json!(to);
            answer["message"] = json!(format!(
                "An activation link for {who}, valid until {until}, was \
                 MAILED to {to} and is not shown here. Issuing another \
                 invalidates it."
            ));
            return Outcome::ok(answer);
        }
        if js::truthy(&mailed) {
            let errors = js::strings(mailed.get("errors")).join(" ");
            answer["mailError"] = json!(errors);
        }
        answer["activationUrl"] = json!(format!(
            "/portal/activate?user={}#token={}",
            encode_uri_component(&who),
            encode_uri_component(&token)
        ));
        answer["message"] = json!(format!(
            "An activation link for {who} is valid until {until}. IT IS \
             SHOWN ONCE — this service stores only a hash and cannot \
             produce it again. Send it to them by whatever channel you \
             already use; anybody who has it can complete the account \
             setup, so treat it as the credential it is. Issuing another \
             invalidates this one."
        ));
        Outcome::ok(answer)
    }

    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn reset(
        &self,
        body: &Value,
        link: bool,
        via: &str,
        actor: &str,
    ) -> Outcome {
        let named = match js::or_empty(body.get("user")) {
            u if u.is_empty() => js::or_empty(body.get("username")),
            u => u,
        };
        let who = js::trim(&named).to_string();
        if who.is_empty() {
            return refused(
                codes::STS_ADMIN_0518,
                vec!["Name the person in `user`.".to_string()],
            );
        }
        let asked = Asked {
            who,
            body,
            via,
            actor,
        };
        if link {
            self.reset_by_link(&asked)
        } else {
            self.reset_password(&asked)
        }
    }

    fn signed_out(&self, asked: &Asked<'_>, why: &str) -> Value {
        self.sent_away(&asked.who, asked.actor, asked.via, why)
    }

    /// `signOutEverywhere(who, ctx, why)`: `{ended, terminated, message}`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn sent_away(
        &self,
        who: &str,
        actor: &str,
        via: &str,
        why: &str,
    ) -> Value {
        let door = if via == "api" {
            "/admin-api/users"
        } else {
            "the admin console"
        };
        let actor = if actor.is_empty() { who } else { actor };
        let ended = self.accounts.end_everything(
            who,
            &json!({"actor": actor, "channel": via,
                    "initiatingEntity": "admin",
                    "by": format!("{why} ({door})")}),
        );
        json!({"ended": ended["ended"], "terminated": ended["terminated"],
               "message": ended["message"]})
    }

    fn tell_compromised(&self, asked: &Asked<'_>, done: &str) {
        if asked.compromised() {
            let who = &asked.who;
            self.deps.signals.credential_compromised(&json!({
                "username": who, "credentialType": "password",
                "reasonAdmin": format!(
                    "An administrator {done} the password of {who} because \
                     it was compromised."),
                "reasonUser": format!(
                    "Your password was compromised and has been {done}."),
            }));
        }
    }

    fn reset_password(&self, asked: &Asked<'_>) -> Outcome {
        let d = &self.deps;
        let who = &asked.who;
        let password = match d.credentials.generate_password(who) {
            Ok(made) => made,
            Err(why) => return refused(codes::STS_ADMIN_0780, vec![why]),
        };
        let set = d.credentials.set_password(
            who,
            &password,
            &json!({"generated": true}),
        );
        if !went(&set) {
            return said_no(codes::STS_ADMIN_0780, set);
        }
        // THE RECOVERY BEFORE THE RESET IS FINISHED (#962): a password that
        // would sign in past a hold that was not written is taken off
        // again, and nobody is told it.
        let hold = d.credentials.recovery_hold_required(who);
        let noted = d.credentials.note_recovery(who, "admin-password");
        if hold && !noted {
            let removed = d.credentials.remove_password(who);
            tracing::error!(
                "{}admin: the password of \"{}\" was not kept and the reset \
                 is not complete.{}",
                sts_core::log::tag(codes::STS_AUTHN_0382),
                who,
                if went(&removed) {
                    ""
                } else {
                    " Removing the password that was just stored also failed."
                }
            );
            let mut row = asked.row(
                "admin.password.reset",
                &format!(
                    "an administrator's password reset of {who} was not \
                     completed: the recovery could not be recorded"
                ),
                json!({"removed": went(&removed)
                    && removed.value["removed"] == json!(true)}),
            );
            row["outcome"] = json!("failure");
            row["errorCode"] = json!(codes::STS_AUTHN_0382.as_str());
            d.audit.record(&row);
            return refused(
                codes::STS_AUTHN_0382,
                vec!["The password was not kept and the reset is not \
                      complete."
                    .to_string()],
            );
        }
        let forced =
            js::truthy(&d.credentials.set_password_reset_required(who, true));
        // A link outstanding would let whoever holds it replace what the
        // administrator has just decided.
        d.credentials.consume_password_reset(who);
        let signed_out = self.signed_out(asked, "a password reset");
        d.audit.record(&asked.row(
            "admin.password.reset",
            &format!("an administrator reset the password of {who}"),
            json!({"forcedChange": forced,
                   "sessionsEnded": signed_out["terminated"]}),
        ));
        let why = format!("An administrator reset the password of {who}.");
        d.signals.credential_changed(&json!({
            "username": who, "credentialType": "password",
            "changeType": "update", "via": asked.via, "reasonAdmin": why,
            "reasonUser": "Your password was reset by an administrator and \
                must be changed when you next sign in.",
        }));
        d.signals.credential_change_required(
            &json!({"username": who, "reasonAdmin": why}),
        );
        self.tell_compromised(asked, "reset");
        let message = format!(
            "The password of {who} was reset. IT IS SHOWN ONCE — this \
             service stores a scrypt hash and cannot produce it again. Give \
             it to them by a channel you trust. {}They were signed out of \
             everything: {}",
            if forced {
                "They must choose their own at their next sign-in. "
            } else {
                "The forced change could NOT be recorded, so they will not \
                 be asked to choose their own. "
            },
            js::or_empty(signed_out.get("message"))
        );
        Outcome::ok(json!({"ok": true, "username": who,
            "password": password, "forcedChange": forced,
            "signedOut": signed_out, "message": message}))
    }

    fn reset_by_link(&self, asked: &Asked<'_>) -> Outcome {
        let d = &self.deps;
        let who = &asked.who;
        let issued = d.credentials.issue_password_reset(who);
        if !went(&issued) {
            return said_no(codes::STS_ADMIN_0781, issued);
        }
        let removed = d.credentials.remove_password(who);
        if !went(&removed) {
            // A link beside a password that is still there is not what was
            // asked for, so it is withdrawn again.
            d.credentials.consume_password_reset(who);
            return said_no(codes::STS_ADMIN_0782, removed);
        }
        let revoked = removed.value["removed"] == json!(true);
        // A password they no longer hold cannot be one they must change.
        d.credentials.set_password_reset_required(who, false);
        let signed_out = self.signed_out(asked, "a password reset link");
        let token = js::or_empty(issued.value.get("token"));
        let until = js::or_empty(issued.value.get("expiresAt"));
        d.audit.record(&asked.row(
            "admin.password.reset-link",
            &format!("an administrator issued a password reset link for {who}"),
            json!({"expiresAt": until, "passwordRemoved": revoked,
                   "sessionsEnded": signed_out["terminated"]}),
        ));
        if revoked {
            d.signals.credential_changed(&json!({
                "username": who, "credentialType": "password",
                "changeType": "revoke", "via": asked.via,
                "reasonAdmin": format!(
                    "An administrator revoked the password of {who} and \
                     issued a reset link."),
                "reasonUser": "Your password was revoked. Use the reset \
                    link you were sent to choose a new one.",
            }));
        }
        d.signals.credential_change_required(&json!({
            "username": who,
            "reasonAdmin": format!(
                "An administrator issued a password reset link for {who}."),
        }));
        let door = if asked.via == "api" {
            "/admin-api/users"
        } else {
            "the admin console"
        };
        // Mailed to the person where asked, and then not shown here: an
        // administrator who never sees a link cannot be who used it.
        let mailed = d.mailer.mailed_link(
            "reset",
            who,
            &token,
            asked.body,
            asked.actor,
            door,
        );
        let sent = mailed.get("ok").is_some_and(js::truthy);
        d.signals.recovery_activated(&json!({
            "username": who, "mailed": sent,
            "reasonAdmin": format!(
                "An administrator started account recovery for {who} with a \
                 password reset link."),
        }));
        self.tell_compromised(asked, "revoked");
        let gone = if revoked {
            "Their old password was removed, so until the link is used they \
             cannot sign in with a password. "
        } else {
            ""
        };
        let ended = format!(
            "They were signed out of everything: {}",
            js::or_empty(signed_out.get("message"))
        );
        let mut answer = json!({"ok": true, "username": who});
        let message = if sent {
            let to = js::unless_null(mailed.get("mailedTo"));
            answer["mailedTo"] = json!(to);
            format!(
                "A password reset link for {who}, valid until {until}, was \
                 MAILED to {to} and is not shown here. {gone}{ended}"
            )
        } else {
            answer["resetUrl"] = json!(format!(
                "/portal/reset-password?user={}#token={}",
                encode_uri_component(who),
                encode_uri_component(&token)
            ));
            let mut lead = String::new();
            if js::truthy(&mailed) {
                let errors = js::strings(mailed.get("errors")).join(" ");
                lead = format!("THE LINK WAS NOT MAILED: {errors} ");
                answer["mailError"] = json!(errors);
            }
            format!(
                "{lead}A password reset link for {who} is valid until \
                 {until}. IT IS SHOWN ONCE — this service stores only a \
                 hash. Send it to them by a channel you trust: anybody \
                 holding it can set their password. {gone}{ended}"
            )
        };
        answer["expiresAt"] = json!(until);
        answer["passwordRevoked"] = json!(revoked);
        answer["signedOut"] = signed_out;
        answer["message"] = json!(message);
        Outcome::ok(answer)
    }
}
