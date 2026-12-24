// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PROFILE MEANS, IN SENTENCES (each kind's `describe()`), as a save
//! or a reset answers it and the console draws it.
//!
//! The sentences are Node's templates (`SENTENCES` of each kind, #543), kept
//! in `generated/policy_sentences.json` by
//! `tests/tools/export-policy-sentences.js`: `server_prose.ts` translates a
//! view by exact match, so a sentence reworded here would never be found.

use std::sync::LazyLock;

use serde_json::Value;

use crate::js;
use crate::kinds::attributes::AttributePolicy;
use crate::kinds::authn::AuthnPolicy;
use crate::kinds::passkey::hint_list;
use crate::kinds::post_login::PostLoginPolicy;
use crate::kinds::service_account::ServiceAccountPolicy;
use crate::ports::Ports;

const SOURCE: &str = include_str!("generated/policy_sentences.json");

/// Everything the export holds: `sentences`, `view`, `nistWarning`,
/// `mechanisms`, `syntaxes` and `offered`.
pub(crate) static PROSE: LazyLock<Value> =
    LazyLock::new(|| match serde_json::from_str(SOURCE) {
        Ok(held) => held,
        Err(e) => {
            tracing::error!("the policies' sentences do not read: {e}");
            Value::Null
        }
    });

/// `ServerProse.fill()`: `{{name}}` by its value.
#[tracing::instrument(level = "debug", skip_all)]
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let (mut out, mut rest) = (String::new(), template);
    while let Some((before, after)) = rest.split_once("{{") {
        out.push_str(before);
        let Some((name, after)) = after.split_once("}}") else {
            out.push_str("{{");
            rest = after;
            continue;
        };
        match values.iter().find(|(held, _)| *held == name) {
            Some((_, value)) => out.push_str(value),
            None => out.push_str(&format!("{{{{{name}}}}}")),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// One kind's sentences, filled as they are added.
struct Said<'a> {
    kind: &'static str,
    rules: &'a Value,
    out: Vec<String>,
}

impl Said<'_> {
    fn sentence(&self, key: &str) -> &'static str {
        PROSE["sentences"][self.kind][key].as_str().unwrap_or("")
    }
    fn say(&mut self, key: &str) {
        self.fill(key, &[]);
    }
    fn fill(&mut self, key: &str, values: &[(&str, &str)]) {
        let one = fill(self.sentence(key), values);
        self.out.push(one);
    }
    fn on(&self, row: &str) -> bool {
        self.rules[row] == Value::Bool(true)
    }
    fn text(&self, row: &str) -> String {
        js::or_empty(self.rules.get(row))
    }
    /// `String(rules[row])` of a number.
    fn number(&self, row: &str) -> String {
        js::string_or_empty(self.rules.get(row))
    }
    fn above_zero(&self, row: &str) -> bool {
        self.rules[row].as_f64().is_some_and(|n| n > 0.0)
    }
    fn grace(&mut self, row: &str) {
        if self.above_zero(row) {
            let days = self.number(row);
            self.fill("grace", &[("days", &days)]);
        } else {
            self.say("noGrace");
        }
    }
    fn snooze(&mut self, row: &str) {
        let days = self.number(row);
        self.fill("snooze", &[("days", &days)]);
    }
    fn is_default(&self) -> bool {
        self.rules["name"] == "default"
    }
}

/// Said first of a post-login policy where nobody is asked for what it asks.
pub const NOT_ASKED: &str = "NOT APPLIED YET: this service asks nobody for an \
    activity that this policy turns on, not even where it is required.";

/// Whether a profile asks for an activity that nobody is asked for.
#[tracing::instrument(level = "debug", skip(ports, profile))]
pub fn is_unasked(ports: Ports, kind: &str, profile: &Value) -> bool {
    kind == "postLogin"
        && PostLoginPolicy::asks(profile)
            .any(|row| !ports.env.asks_after_sign_in(row))
}

/// `describe(profile)` of the kind with this id, in the realm asked about.
#[tracing::instrument(level = "debug", skip(ports, profile))]
pub fn describe(
    ports: Ports,
    realm: &str,
    kind: &'static str,
    profile: &Value,
) -> Vec<String> {
    let mut said = Said {
        kind,
        rules: profile,
        out: Vec::new(),
    };
    match kind {
        "password" => {
            let n = said.number("minLength");
            said.fill("minLength", &[("n", &n)]);
            if said.above_zero("history") {
                let n = said.number("history");
                said.fill("history", &[("n", &n)]);
            }
        }
        "authn" => authn(ports, realm, &mut said),
        "serviceAccount" => service_account(&mut said),
        "passkey" => passkey(&mut said),
        "locale" => {
            let tag = said.number("defaultLocale");
            let tag = [("tag", tag.as_str())];
            said.fill(
                if ports.env.draws_locale(tag[0].1) {
                    "drawnIn"
                } else {
                    "drawnInUncatalogued"
                },
                &tag,
            );
            if said.on("populatePreferredLanguage") {
                said.fill("populated", &tag);
            } else {
                said.say("notPopulated");
            }
            said.fill("mail", &tag);
        }
        "attributes" => attributes(ports, realm, &mut said),
        _ => {
            if is_unasked(ports, kind, profile) {
                said.out.push(NOT_ASKED.to_string());
            }
            post_login(&mut said);
        }
    }
    said.out
}

fn authn(ports: Ports, realm: &str, said: &mut Said) {
    let policy = AuthnPolicy::new(ports);
    let rules = said.rules;
    let on = |id: &str, primary| policy.allows(realm, id, primary, Some(rules));
    for (key, primary) in [("firstFactors", true), ("secondFactors", false)] {
        let names: Vec<&str> = AuthnPolicy::mechanisms()
            .iter()
            .filter(|m| on(&m.id, primary))
            .map(|m| m.label.as_str())
            .collect();
        let list = if names.is_empty() {
            said.sentence("param.none").to_string()
        } else {
            names.join(", ")
        };
        said.fill(key, &[("list", &list)]);
    }
    said.say(match said.text("requireSecondFactor").as_str() {
        "always" => "secondAlways",
        _ => "secondIfHeld",
    });
    let administrators = said.text("requireSecondFactorForAdministrators");
    said.say(match administrators.as_str() {
        "always" => "adminAlways",
        "offer" => "adminOffer",
        _ => "adminAsked",
    });
    if said.text("requireAttestedHardware") == "always" {
        said.say("attestedAlways");
    }
    let email = AuthnPolicy::mechanisms()
        .iter()
        .any(|m| m.email && (on(&m.id, true) || on(&m.id, false)));
    if email {
        // `emailSettings()`'s bounds.
        let ttl = rules["emailCodeTtlS"].as_f64().unwrap_or(60.0);
        let ttl = Value::from(ttl.clamp(60.0, 600.0) as i64).to_string();
        let key = if ports.env.mail_available(realm) {
            "emailTtl"
        } else {
            "emailTtlInactive"
        };
        said.fill(key, &[("n", &ttl)]);
    }
}

fn service_account(said: &mut Said) {
    let either = |said: &mut Said, row: &str, yes: &str, no: &str| {
        let key = if said.on(row) { yes } else { no };
        said.say(key);
    };
    either(said, "exemptFromSecondFactor", "exempt", "notExempt");
    either(said, "allowBrowserSignIn", "browser", "noBrowser");
    let doors: Vec<&str> = ServiceAccountPolicy::doors()
        .iter()
        .filter(|door| said.on(&door.key))
        .map(|door| door.label.as_str())
        .collect();
    let list = if doors.is_empty() {
        said.sentence("param.none").to_string()
    } else {
        doors.join(", ")
    };
    said.fill("doors", &[("list", &list)]);
    let days = said.number("rotationIntervalDays");
    let minutes = said.number("rotationOverlapMinutes");
    let key = if said.on("rotationEnabled") {
        "rotation"
    } else {
        "noRotation"
    };
    said.fill(key, &[("days", &days), ("minutes", &minutes)]);
    either(said, "requireOwner", "owner", "noOwner");
}

/// A stored list, `none` standing for an empty one.
fn listed(text: &str, none: &str) -> Vec<String> {
    if text.is_empty() || text == none {
        return Vec::new();
    }
    text.split(',').map(str::to_string).collect()
}

fn passkey(said: &mut Said) {
    let usernameless = said.on("allowUsernameless");
    said.say(if usernameless {
        "usernameless"
    } else {
        "noUsernameless"
    });
    if usernameless && said.on("requireUsernameless") {
        said.say("requireUsernameless");
    }
    said.say("createPasskey");
    // `securityKeyResidentKey()`.
    let resident = match said.text("securityKeyResidentKey") {
        asked if usernameless && !asked.is_empty() => asked,
        _ => "required".to_string(),
    };
    let key = if resident == "required" {
        "securityKeyRequired"
    } else {
        "securityKeyOther"
    };
    said.fill(key, &[("value", &resident)]);
    said.say(match said.text("backupEligibility").as_str() {
        "disallow" => "deviceBound",
        _ => "synced",
    });
    if said.on("enforcePinLength") {
        let n = said.number("minPinLength");
        let key = if said.on("pinLengthOnlyIfSupported") {
            "pinLengthAccepted"
        } else {
            "pinLengthRefused"
        };
        said.fill(key, &[("n", &n)]);
    } else {
        said.say("noPinLength");
    }
    said.say(if said.on("enforceAttestationAtSignIn") {
        "attestationAtSignIn"
    } else {
        "attestationAtRegistration"
    });
    let [passkey, security_key, sign_in] =
        ["passkeyHints", "securityKeyHints", "signInHints"].map(|row| {
            let list = hint_list(&said.rules[row]);
            if list.is_empty() {
                said.sentence("param.nothing").to_string()
            } else {
                list.join(", ")
            }
        });
    said.fill(
        "hints",
        &[
            ("passkey", &passkey),
            ("securityKey", &security_key),
            ("signIn", &sign_in),
        ],
    );
    let serial = said.text("enterpriseSerialAttribute");
    if serial.is_empty() {
        said.say("noEnterpriseSerial");
    } else {
        said.fill("enterpriseSerial", &[("attribute", &serial)]);
    }
    let extras = match said.text("rpNameExtras") {
        none if none == "none" => String::new(),
        some => some,
    };
    let attribute = said.text("userDisplayName");
    let key = match (attribute.is_empty(), extras.is_empty()) {
        (false, false) => "promptAttributeExtras",
        (false, true) => "promptAttribute",
        (true, false) => "promptNameExtras",
        (true, true) => "promptName",
    };
    said.fill(key, &[("attribute", &attribute), ("extras", &extras)]);
    let apart = said.rules["aggregateDevices"] == Value::Bool(false);
    said.say(if apart { "chooseOne" } else { "aggregate" });
    said.say(match said.text("postQuantumRequired").as_str() {
        "registration-and-sign-in" => "postQuantumEverywhere",
        "sign-in" => "postQuantumSignIn",
        _ => "postQuantumOff",
    });
    said.say(match said.text("recoveryAssurance").as_str() {
        "operator-only" => "recoveryOperatorOnly",
        "not-weaker" => "recoveryNotWeaker",
        _ => "recoveryAny",
    });
    let attested = listed(&said.text("attestationAlgorithms"), "none");
    if !attested.is_empty() {
        let list = attested.join(", ");
        said.fill("attestationAlgorithms", &[("algorithms", &list)]);
    }
    // `registrationSentences()`.
    let allowed = listed(&said.text("registrationAlgorithms"), "realm");
    let algorithms = if allowed.is_empty() {
        said.sentence("param.realmAlgorithms").to_string()
    } else {
        allowed.join(", ")
    };
    let key = match said.text("registrationMode").as_str() {
        "pq-only" => "registrationPqOnly",
        "pq-first" => "registrationPqFirst",
        "classical-only" => "registrationClassicalOnly",
        _ if !allowed.is_empty() => "registrationList",
        _ => "",
    };
    if !key.is_empty() {
        said.fill(key, &[("algorithms", &algorithms)]);
    }
    match said.text("lanes").as_str() {
        "both" => said.say("lanesBoth"),
        "one" => said.say("lanesOne"),
        _ => {}
    }
    if said.text("adminEnrolment") == "on" {
        said.say("adminEnrolment");
    }
    let clients = said.text("clientRules");
    if !clients.is_empty() {
        said.fill("clientRules", &[("rules", &clients)]);
    }
}

fn attributes(ports: Ports, realm: &str, said: &mut Said) {
    let required = js::string_of(said.rules.get("required"));
    let required = match said.rules["required"].as_array() {
        Some(list) => {
            let names: Vec<String> = list.iter().map(js::text).collect();
            names.join(", ")
        }
        None => required,
    };
    said.fill("required", &[("list", &required)]);
    if !said.is_default() {
        let precedence = said.number("precedence");
        said.fill("named", &[("precedence", &precedence)]);
    }
    said.say(if said.on("enforced") {
        "enforced"
    } else {
        "notEnforced"
    });
    let custom = AttributePolicy::new(ports).definitions(realm);
    if custom.is_empty() {
        said.say("noCustom");
        return;
    }
    let names: Vec<&str> = custom.iter().map(|d| d.name.as_str()).collect();
    let (n, list) = (custom.len().to_string(), names.join(", "));
    said.fill("custom", &[("n", &n), ("list", &list)]);
}

fn post_login(said: &mut Said) {
    if !said.is_default() {
        let precedence = said.number("precedence");
        said.fill("appliesTo", &[("precedence", &precedence)]);
    }
    if !said.on("enabled") {
        said.say("off");
    } else {
        said.say("pqcMigration");
        said.say(match said.text("method").as_str() {
            "upgrade" => "methodUpgrade",
            "alongside" => "methodAlongside",
            _ => "methodAutomatic",
        });
        said.say(match said.text("attestation").as_str() {
            "post-quantum" => "attestationPq",
            _ => "attestationAny",
        });
        said.snooze("snoozeDays");
        said.grace("graceDays");
        said.say(match said.text("noPasskey").as_str() {
            "invite" => "noPasskeyInvite",
            "require" => "noPasskeyRequire",
            _ => "noPasskeyLeave",
        });
        if said.text("noPasskey") != "leave"
            && said.text("noPasskeyFallback") == "classical"
        {
            said.say("fallbackClassical");
        }
    }
    if said.on("mailEnabled") {
        said.say("mailMigration");
        said.say(match said.text("mailPrefer").as_str() {
            "openpgp" => "mailOfferOpenpgp",
            "smime" => "mailOfferSmime",
            _ => "mailOfferEither",
        });
        said.snooze("mailSnoozeDays");
        said.grace("mailGraceDays");
        said.say(match said.text("mailNoKey").as_str() {
            "invite" => "mailNoKeyInvite",
            "require" => "mailNoKeyRequire",
            _ => "mailNoKeyLeave",
        });
        if said.above_zero("mailKeepClassical") {
            let days = said.number("mailKeepClassical");
            said.fill("mailKeep", &[("days", &days)]);
        } else {
            said.say("mailKeepNone");
        }
    }
    if said.on("pivEnabled") {
        let slots = said.text("pivSlots");
        said.fill("pivReissue", &[("slots", &slots)]);
        let days = said.number("pivRenewDays");
        let key = match said.text("pivTrigger").as_str() {
            "classical-issuer" => "pivTriggerClassical",
            "expiring" => "pivTriggerExpiring",
            _ => "pivTriggerBoth",
        };
        said.fill(key, &[("days", &days)]);
        said.snooze("pivSnoozeDays");
        said.grace("pivGraceDays");
        said.say(match said.text("pivTarget").as_str() {
            "rekey" => "pivTargetRekey",
            _ => "pivSuperseded",
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_template_is_filled_and_what_nobody_gave_is_left() {
        let filled = fill("{{a}} and {{b}} {{", &[("a", "one")]);
        assert_eq!(filled, "one and {{b}} {{");
        for kind in crate::registry::KINDS.iter() {
            let held = &PROSE["sentences"][kind.id];
            assert!(held.is_object(), "{}", kind.id);
        }
    }
}
