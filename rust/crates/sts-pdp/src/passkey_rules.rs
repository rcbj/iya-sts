// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `common/passkey_rules.js`: the code each passkey refusal carries, and
//! what the rules say read straight off the facts, for when no policy, not
//! even the built-in one, gave a verdict.

use serde_json::Value;
use sts_core::errors::{codes, ErrorCode};

use crate::js::{self, get, is_true, strings, text, truthy};
use crate::verdicts::{DecidedBy, PasskeyVerdict};
use crate::vocabulary::passkey as pk;

/// `codeFor(reason, action)`: the code at a registration, and the one at
/// every other act.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn code_for(reason: &str, action: &str) -> Option<ErrorCode> {
    let (register, other) = match reason {
        "backup-eligible" => {
            (Some(codes::STS_AUTHN_0312), Some(codes::STS_AUTHN_0313))
        }
        "pin-length" => {
            (Some(codes::STS_AUTHN_0314), Some(codes::STS_AUTHN_0315))
        }
        "serial-missing" => (Some(codes::STS_AUTHN_0321), None),
        "serial-not-held" => (Some(codes::STS_AUTHN_0320), None),
        "attestation-unchecked" => (None, Some(codes::STS_AUTHN_0317)),
        "attestation-compromised"
        | "attestation-untrusted"
        | "attestation-aaguid"
        | "attestation-unlisted"
        | "attestation-level"
        | "attestation-fips" => (None, Some(codes::STS_AUTHN_0316)),
        "post-quantum" => {
            (Some(codes::STS_AUTHN_0355), Some(codes::STS_AUTHN_0356))
        }
        "attestation-algorithm" => {
            (Some(codes::STS_AUTHN_0411), Some(codes::STS_AUTHN_0412))
        }
        "profile-algorithm" => (Some(codes::STS_AUTHN_0432), None),
        "cred-protect" => (Some(codes::STS_AUTHN_0559), None),
        "recovery-self-service" => (None, Some(codes::STS_AUTHN_0380)),
        "recovery-enrol-first" => (None, Some(codes::STS_AUTHN_0381)),
        _ => (None, None),
    };
    if action == pk::REGISTER_ACTION {
        register
    } else {
        other
    }
}

/// The question, with what Node reads off it.
struct Facts<'a> {
    question: &'a Value,
    groups: Vec<String>,
    policy: &'a Value,
    settings: &'a Value,
}

static NOTHING: Value = Value::Null;

fn part<'a>(of: &'a Value, name: &str) -> &'a Value {
    get(of, name).unwrap_or(&NOTHING)
}

impl Facts<'_> {
    fn carries(&self, group: &str) -> bool {
        self.groups.iter().any(|one| one == group)
    }

    fn policy_says(&self, name: &str) -> bool {
        is_true(get(self.policy, name))
    }

    fn policy_text(&self, name: &str) -> String {
        text(get(self.policy, name))
    }

    /// `recoveryReason()`.
    fn recovery(&self) -> &'static str {
        let r = part(self.question, "recovery");
        let row = self.policy_text("recoveryAssurance");
        if !self.carries("recovery") || !is_true(get(r, "covered")) {
            return "";
        }
        if is_true(get(r, "selfService")) && row == "operator-only" {
            return "recovery-self-service";
        }
        let recovering =
            is_true(get(r, "pending")) || !text(get(r, "door")).is_empty();
        let held = row == "not-weaker" || row == "operator-only";
        if text(get(r, "at")) == "session"
            && recovering
            && text(get(r, "credential")) != "webauthn"
            && held
        {
            return "recovery-enrol-first";
        }
        ""
    }

    fn pin_length_refused(&self) -> bool {
        if !self.carries("pin-length") || !self.policy_says("enforcePinLength")
        {
            return false;
        }
        let said = js::integer(get(self.question, "minPinLength"));
        let asked = js::integer(get(self.policy, "minPinLength"));
        match (said, asked) {
            (None, _) => !self.policy_says("pinLengthOnlyIfSupported"),
            (Some(said), Some(asked)) => said < asked,
            (Some(_), None) => false,
        }
    }

    /// The serial number an enterprise binds its keys by.
    fn serial(&self) -> &'static str {
        let bound = !self.policy_text("enterpriseSerialAttribute").is_empty();
        if !self.carries("serial") || !bound {
            return "";
        }
        if js::defined(get(self.question, "serial")).is_empty() {
            "serial-missing"
        } else if !truthy(get(self.question, "serialHeld")) {
            "serial-not-held"
        } else {
            ""
        }
    }

    /// The authenticator's model, where the policy holds it at sign-in.
    fn attestation(&self) -> &'static str {
        let att = part(self.question, "attestation");
        let policy = get(self.settings, "attestationPolicy");
        let policy = policy.and_then(Value::as_str).unwrap_or("");
        let aaguids = strings(get(self.settings, "allowedAaguids"));
        let rank =
            js::number(get(self.settings, "requiredRank")).filter(|n| *n > 0.0);
        let fips = is_true(get(self.settings, "requireFips"));
        let serial_bound =
            !self.policy_text("enterpriseSerialAttribute").is_empty();
        let demands_trust = policy == "require-trusted"
            || !aaguids.is_empty()
            || rank.is_some()
            || fips
            || serial_bound;
        let held = self.carries("attestation")
            && self.policy_says("enforceAttestationAtSignIn")
            && (policy != "off" || demands_trust);
        if !held {
            return "";
        }
        let yes = |name: &str| is_true(get(att, name));
        let listed = yes("listed");
        let low = js::integer(get(att, "rank"))
            .zip(rank)
            .is_some_and(|(has, needs)| has < needs);
        if yes("unchecked") {
            "attestation-unchecked"
        } else if yes("compromised") {
            "attestation-compromised"
        } else if demands_trust && !yes("trusted") {
            "attestation-untrusted"
        } else if !aaguids.is_empty()
            && !aaguids.contains(&text(get(att, "aaguid")))
        {
            "attestation-aaguid"
        } else if (rank.is_some() || fips) && !listed {
            "attestation-unlisted"
        } else if low {
            "attestation-level"
        } else if fips && listed && !yes("fips") {
            "attestation-fips"
        } else {
            ""
        }
    }

    /// The rules that are asked only where none above refused.
    fn algorithms(&self, action: &str) -> &'static str {
        let q = self.question;
        let register = action == pk::REGISTER_ACTION;
        let required = self.policy_text("postQuantumRequired");
        let quantum = required == "registration-and-sign-in"
            || (!register && required == "sign-in");
        if self.carries("algorithm")
            && !is_true(get(q, "postQuantum"))
            && quantum
        {
            return "post-quantum";
        }
        let listed = get(self.policy, "attestationAlgorithms")
            .and_then(Value::as_array)
            .is_some_and(|list| !list.is_empty());
        if action != pk::RECOVER_ACTION
            && self.carries("attestation-algorithm")
            && listed
            && (register || self.policy_says("enforceAttestationAtSignIn"))
            && !is_true(get(q, "attestationAlgorithmAllowed"))
        {
            return "attestation-algorithm";
        }
        if !register {
            return "";
        }
        if self.carries("profile-algorithm")
            && self.policy_text("registrationAlgorithmsFrom") == "profile"
            && !is_true(get(q, "profileAlgorithmOffered"))
        {
            return "profile-algorithm";
        }
        let weaker = js::integer(get(q, "credProtect"))
            .zip(js::integer(get(self.policy, "credProtectLevel")))
            .is_some_and(|(has, needs)| has < needs);
        if self.carries("cred-protect")
            && self.policy_says("enforceCredProtect")
            && weaker
        {
            return "cred-protect";
        }
        ""
    }
}

/// `strictReading(question)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn strict_reading(question: &Value) -> PasskeyVerdict {
    let facts = Facts {
        question,
        groups: strings(get(question, "groups")),
        policy: part(question, "policy"),
        settings: part(question, "settings"),
    };
    let action = text(get(question, "action"));
    let synced = is_true(get(question, "backupEligible"))
        && facts.policy_text("backupEligibility") == "disallow";
    let first = if action == pk::RECOVER_ACTION {
        facts.recovery()
    } else if facts.carries("backup-eligible") && synced {
        "backup-eligible"
    } else if facts.pin_length_refused() {
        "pin-length"
    } else if action == pk::REGISTER_ACTION {
        facts.serial()
    } else {
        facts.attestation()
    };
    let reason = if first.is_empty() {
        facts.algorithms(&action)
    } else {
        first
    };
    let code = code_for(reason, &action);
    PasskeyVerdict {
        verdict: if reason.is_empty() { "allow" } else { "refuse" }.into(),
        code: code.map(|c| c.to_string()).unwrap_or_default(),
        reason: reason.to_string(),
        decided_by: DecidedBy::Nothing,
    }
}
