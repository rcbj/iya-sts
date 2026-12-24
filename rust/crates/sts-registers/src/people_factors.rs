// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ADMINISTRATOR TAKING A FACTOR AWAY (`usersAction()`'s `clear-totp`,
//! `clear-hotp`, `clear-yubi`, `clear-backup-codes`, `clear-key`), and
//! renaming a passkey. The sessions the factor signed in end with it, and
//! product asks how the person's identity was verified.

use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};

use super::{refused, refused_by, People};
use crate::js;
use crate::outcome::Outcome;

/// The fewest UTF-16 code units of evidence product takes.
const MIN_EVIDENCE: usize = 8;
/// And the most that are kept.
const MOST_EVIDENCE: usize = 500;

/// One factor an administrator clears.
struct Factor {
    /// What `Credentials::remove_factor()` and a session's factor call it.
    kind: &'static str,
    code: ErrorCode,
    act: &'static str,
    /// "Name the person whose … is being …".
    asked: &'static str,
    /// "cleared … of eve": the audit row's words.
    row: (&'static str, &'static str),
    /// "an administrator removing …".
    ending: &'static str,
    /// The answer's first sentence, `{who}` for the person.
    done: &'static str,
    /// The signal's credential type, and what it tells the administrator
    /// and the person; none for the recovery codes.
    told: Option<(&'static str, &'static str, &'static str)>,
}

const TOTP: Factor = Factor {
    kind: "totp",
    code: codes::STS_ADMIN_0520,
    act: "admin.mfa.totp.cleared",
    asked: "authenticator app is being cleared",
    row: ("clear", "the authenticator app enrolment for"),
    ending: "the authenticator app",
    done: "The authenticator app of {who} is cleared.",
    told: Some((
        "app",
        "An administrator cleared the authenticator app of",
        "Your authenticator app was removed from your account.",
    )),
};

const HOTP: Factor = Factor {
    kind: "hotp",
    code: codes::STS_ADMIN_0520,
    act: "admin.mfa.hotp.cleared",
    asked: "one-time code token is being cleared",
    row: ("clear", "the one-time code token of"),
    ending: "the one-time code token",
    done: "The one-time code token of {who} is cleared.",
    told: Some((
        "urn:iya:sts:credential-type:hotp-token",
        "An administrator cleared the one-time code token of",
        "Your one-time code token was removed from your account.",
    )),
};

const YUBI: Factor = Factor {
    kind: "yubiotp",
    code: codes::STS_YUBIOTP_0010,
    act: "admin.mfa.yubiotp.cleared",
    asked: "YubiKey OTP is being cleared",
    row: ("clear", "the YubiKey OTP of"),
    ending: "the YubiKey OTP",
    done: "The YubiKey OTP of {who} is cleared.",
    told: Some((
        "urn:iya:sts:credential-type:yubikey-otp",
        "An administrator cleared the YubiKey OTP of",
        "Your YubiKey OTP was removed from your account.",
    )),
};

const CODES: Factor = Factor {
    kind: "backup-code",
    code: codes::STS_ADMIN_0521,
    act: "admin.mfa.backup-codes.cleared",
    asked: "recovery codes are being cleared",
    row: ("clear", "the recovery codes for"),
    ending: "the recovery codes",
    done: "The recovery codes of {who} are cleared.",
    told: None,
};

const KEY: Factor = Factor {
    kind: "webauthn",
    code: codes::STS_ADMIN_0522,
    act: "admin.mfa.key.cleared",
    asked: "security key is being removed",
    row: ("remove", "a security key for"),
    ending: "a security key",
    done: "The security key is removed from {who}.",
    told: Some((
        "",
        "An administrator removed a passkey of",
        "A security key was removed from your account.",
    )),
};

/// The person named, trimmed, or empty.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn named(body: &Value) -> String {
    let named = match js::or_empty(body.get("user")) {
        u if u.is_empty() => js::or_empty(body.get("username")),
        u => u,
    };
    js::trim(&named).to_string()
}

/// `sessionsEndedSentence(ended)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn ended_sentence(ended: &Value) -> String {
    let count = |k: &str| ended[k].as_u64().unwrap_or(0);
    let mut out = match count("sessionsEnded") {
        1 => " 1 session it signed in was ended.".to_string(),
        n => format!(" {n} sessions it signed in were ended."),
    };
    if count("failed") > 0 {
        out += &format!(" {} could not be ended.", count("failed"));
    }
    out
}

impl People {
    /// The act a word names, or None where it is not one of these.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn factor_act(
        &self,
        action: &str,
        body: &Value,
        via: &str,
        actor: &str,
    ) -> Option<Outcome> {
        let factor = match action {
            "clear-totp" => &TOTP,
            "clear-hotp" => &HOTP,
            "clear-yubi" => &YUBI,
            "clear-backup-codes" => &CODES,
            "clear-key" => &KEY,
            "rename-key" => return Some(self.rename_key(body, via, actor)),
            _ => return None,
        };
        Some(self.clear_factor(factor, body, via, actor))
    }

    /// `evidenceOf(body)`: how the person's identity was verified.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn evidence_of(&self, body: &Value) -> String {
        let evidence = js::or_empty(body.get("evidence"));
        js::slice_utf16(js::trim(&evidence), MOST_EVIDENCE)
    }

    /// `evidenceRefusal(body)`: product takes no factor away without it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn evidence_refusal(&self, body: &Value) -> Option<Outcome> {
        let said = self.evidence_of(body).encode_utf16().count();
        let short = self.deps.mode.requires_evidence_to_clear_factor()
            && said < MIN_EVIDENCE;
        short.then(|| {
            refused(
                codes::STS_ADMIN_0916,
                vec![format!(
                    "Say in `evidence` how this person's identity was \
                     verified, in at least {MIN_EVIDENCE} characters. It is \
                     recorded in the audit log."
                )],
            )
        })
    }

    /// `endFactorSessions()` as a removal at the console asks for it.
    /// `ending` is the factor in words.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn end_factor_sessions(
        &self,
        who: &str,
        factor: &Value,
        via: &str,
        actor: &str,
        ending: &str,
    ) -> Value {
        let door = if via == "api" {
            "/admin-api/users"
        } else {
            "the admin console"
        };
        let actor = if actor.is_empty() { who } else { actor };
        self.accounts.end_factor_sessions(
            who,
            factor,
            &json!({"actor": actor, "channel": via,
                "initiatingEntity": "admin",
                "by": format!("an administrator removing {ending} ({door})")}),
        )
    }

    fn clear_factor(
        &self,
        factor: &Factor,
        body: &Value,
        via: &str,
        actor: &str,
    ) -> Outcome {
        let d = &self.deps;
        let who = named(body);
        if who.is_empty() {
            return refused(
                codes::STS_ADMIN_0518,
                vec![format!("Name the person whose {}.", factor.asked)],
            );
        }
        if let Some(unproved) = self.evidence_refusal(body) {
            return unproved;
        }
        let evidence = self.evidence_of(body);
        let is_key = factor.kind == "webauthn";
        let id = js::or_empty(body.get("credentialId"));
        let removed = d.credentials.remove_factor(&who, factor.kind, &id);
        let mut result = removed.said;
        let ok = result.value.get("ok").is_some_and(js::truthy);
        let mut what = json!({"kind": factor.kind});
        if is_key {
            what["credentialId"] = json!(id);
        }
        let ended = ok.then(|| {
            self.end_factor_sessions(&who, &what, via, actor, factor.ending)
        });
        let (verb, thing) = factor.row;
        let mut detail =
            json!({"username": who, "via": via, "evidence": evidence});
        if is_key {
            detail["credentialId"] = json!(id);
        }
        match &ended {
            Some(ended) => {
                detail["sessionsEnded"] = ended["sessionsEnded"].clone();
            }
            None => detail["errors"] = result.value["errors"].clone(),
        }
        let did = if ok {
            format!("{}ed", verb.trim_end_matches('e'))
        } else {
            format!("could not {verb}")
        };
        d.audit.record(&json!({
            "category": "authentication", "action": factor.act,
            "actor": actor, "target": who,
            "outcome": if ok { "success" } else { "failure" },
            "summary": format!("{did} {thing} {who}"), "detail": detail}));
        let Some(ended) = ended else {
            return refused_by(factor.code, result);
        };
        if let Some((kind, admin, own)) = factor.told {
            let gone = &removed.gone;
            let mut change = json!({
                "username": who, "changeType": "delete", "via": via,
                "credentialType": kind,
                "reasonAdmin": format!("{admin} {who}."), "reasonUser": own});
            if is_key {
                change["credentialType"] = gone["credentialType"].clone();
                change["fido2Aaguid"] = json!(js::or_empty(gone.get("aaguid")));
                change["friendlyName"] = json!(js::or_empty(gone.get("label")));
            }
            d.signals.credential_changed(&change);
        } else {
            d.signals.recovery_information_changed(&json!({
            "username": who, "changeType": "delete",
            "initiatingEntity": "admin", "via": via,
            "reasonAdmin": format!(
                "An administrator cleared the recovery codes of {who}."
            )}));
        }
        result.value["sessionsEnded"] = ended["sessionsEnded"].clone();
        result.value["message"] =
            json!(factor.done.replace("{who}", &who) + &ended_sentence(&ended));
        Outcome::ok(result.value)
    }

    fn rename_key(&self, body: &Value, via: &str, actor: &str) -> Outcome {
        let d = &self.deps;
        let who = named(body);
        if who.is_empty() {
            return refused(
                codes::STS_ADMIN_0849,
                vec!["Name the person whose passkey is being renamed."
                    .to_string()],
            );
        }
        let text = |k: &str| js::or_empty(body.get(k));
        let id = text("credentialId");
        let result = d.credentials.rename_key(&who, &id, &text("label"));
        let said = &result.value;
        let ok = said.get("ok").is_some_and(js::truthy);
        let mut detail =
            json!({"username": who, "via": via, "credentialId": id});
        let did = if ok {
            detail["from"] = said["previous"].clone();
            detail["to"] = said["label"].clone();
            "renamed"
        } else {
            detail["errors"] = said["errors"].clone();
            "could not rename"
        };
        d.audit.record(&json!({
            "category": "authentication", "action": "admin.mfa.key.renamed",
            "actor": actor, "target": who,
            "outcome": if ok { "success" } else { "failure" },
            "summary": format!("{did} a passkey of {who}"),
            "detail": detail}));
        if !ok {
            return refused_by(codes::STS_ADMIN_0850, result);
        }
        let label = js::or_empty(said.get("label"));
        Outcome::ok(json!({"ok": true, "label": label,
            "message":
                format!("The passkey of {who} is now called \"{label}\".")}))
    }
}
