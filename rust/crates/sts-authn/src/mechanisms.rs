// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH MECHANISMS ONE AUTHENTICATION USED: `common/authn_mechanisms.ts`'s
//! and `common/mfa_mechanisms.ts`'s `ofEvent()`, and the default issuance
//! policy's two rules over them (#457, #475).
//!
//! WHAT REPLACED WHAT. Node hands these facts to the PDP, whose default
//! policy denies a sign-in that used none of the mechanisms the named
//! authentication policy allows, and a second factor that is not among the
//! ones it allows. The session core has no PDP here, so [`refusal`] applies
//! those two rules directly, in that order. An administrator's own issuance
//! policy is not asked.
//!
//! No hardware token register is kept in this runtime, so nothing satisfies
//! `attested-hardware`: a policy that lists it alone refuses everybody.

use serde_json::{json, Value};

/// A sentence for the person refused: its key and its parameters.
pub type Why<'a> = &'a dyn Fn(&str, &str, &str) -> Value;

fn words(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(l)) => l
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn text<'a>(event: &'a Value, path: &str) -> &'a str {
    event.pointer(path).and_then(Value::as_str).unwrap_or("")
}

/// The sign-in mechanisms one authentication event satisfies.
#[tracing::instrument(level = "debug", skip_all)]
pub fn of_event(event: &Value) -> Vec<&'static str> {
    if event.get("authenticated") == Some(&json!(false)) {
        return Vec::new();
    }
    match text(event, "/authority/kind") {
        "federation" => return vec!["federation"],
        "kerberos" => return vec!["spnego"],
        "local" => {}
        _ => return Vec::new(),
    }
    let amr = words(event.get("amr"));
    let holds = |one: &str| amr.iter().any(|a| a == one);
    let mut out = Vec::new();
    if holds("pwd") {
        out.push("password");
        if text(event, "/acr") == "mfa" {
            out.push("password-mfa");
        }
    }
    if text(event, "/context/credential/kind") == "webauthn" {
        out.push("webauthn");
    }
    if holds("pop") {
        out.push("wallet");
    }
    out
}

/// The second factor one authentication event gave, if any. A partner's or
/// a KDC's is theirs, and gives none here.
#[tracing::instrument(level = "debug", skip_all)]
pub fn second_factor_of_event(event: &Value) -> Option<&'static str> {
    if event.get("authenticated") == Some(&json!(false))
        || text(event, "/authority/kind") != "local"
        || text(event, "/acr") != "mfa"
    {
        return None;
    }
    let amr = words(event.get("amr"));
    match text(event, "/context/credential/kind") {
        "totp" => Some("totp"),
        "hotp" => Some("hotp"),
        "yubiotp" => Some("yubico-otp"),
        "backup-code" => Some("recoveryCode"),
        "email-code" => Some("emailCode"),
        "email-link" => Some("emailLink"),
        "password" => Some("password"),
        "wallet" => Some("wallet"),
        // A passkey alone is a first factor.
        "webauthn" => amr
            .iter()
            .any(|a| a == "pwd" || a == "pop")
            .then_some("securityKey"),
        _ => None,
    }
}

/// What the gate answers of a sign-in that the named authentication policy
/// does not allow, or `None` where it allows it. An empty list allows every
/// mechanism.
#[tracing::instrument(level = "debug", skip(event, say))]
pub fn refusal(
    event: &Value,
    mechanisms: &[String],
    second_factors: &[String],
    say: Why<'_>,
) -> Option<Value> {
    let used = of_event(event);
    if !mechanisms.is_empty()
        && !used.iter().any(|u| mechanisms.iter().any(|m| m == u))
    {
        return Some(json!({
            "allowed": false,
            "why": say("refusals.policy.mechanismRequired", "mechanisms",
                       &mechanisms.join(" or ")),
            "mechanism": { "allowed": mechanisms, "satisfied": used },
        }));
    }
    // A second factor is held to the list only where one was given.
    let gave = second_factor_of_event(event)?;
    if second_factors.is_empty() || second_factors.iter().any(|f| f == gave) {
        return None;
    }
    Some(json!({
        "allowed": false,
        "why": say("refusals.policy.secondFactorRequired", "factors",
                   &second_factors.join(" or ")),
        "mechanism": { "allowed": second_factors, "satisfied": [gave],
                       "secondFactor": true },
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn event(kind: &str, amr: &[&str], acr: &str, held: &str) -> Value {
        json!({ "authority": { "kind": kind }, "amr": amr, "acr": acr,
                "authenticated": true,
                "context": { "credential": { "kind": held } } })
    }

    fn ask(event: &Value, first: &[&str], second: &[&str]) -> Option<Value> {
        let own = |l: &[&str]| -> Vec<String> {
            l.iter().map(|s| s.to_string()).collect()
        };
        refusal(event, &own(first), &own(second), &|key, name, value| {
            json!(format!("{key} {name}={value}"))
        })
    }

    #[test]
    fn a_mechanism_the_policy_does_not_list_is_refused() {
        let password = event("local", &["pwd"], "pwd", "password");
        assert!(ask(&password, &[], &[]).is_none());
        assert!(ask(&password, &["password"], &[]).is_none());
        let said = ask(&password, &["webauthn", "wallet"], &[]).unwrap();
        assert_eq!(said["allowed"], json!(false));
        assert_eq!(said["mechanism"]["satisfied"], json!(["password"]));
        assert_eq!(
            said["why"],
            "refusals.policy.mechanismRequired mechanisms=webauthn or wallet"
        );
        // A partner's password is not this service's.
        let partner = event("federation", &["pwd"], "mfa", "");
        assert_eq!(of_event(&partner), ["federation"]);
        assert!(ask(&partner, &["password"], &[]).is_some());
    }

    #[test]
    fn a_missing_policy_and_attested_hardware_allow_nobody() {
        let key = event("local", &["hwk", "user"], "mfa", "webauthn");
        assert!(ask(&key, &["(no such authentication policy)"], &[]).is_some());
        assert!(ask(&key, &["attested-hardware"], &[]).is_some());
        assert!(ask(&key, &["webauthn"], &[]).is_none());
    }

    #[test]
    fn a_second_factor_is_held_to_the_list_only_where_one_was_given() {
        let alone = event("local", &["pwd"], "pwd", "password");
        assert!(ask(&alone, &[], &["securityKey"]).is_none());
        let code = event("local", &["pwd", "otp"], "mfa", "totp");
        assert_eq!(of_event(&code), ["password", "password-mfa"]);
        let said = ask(&code, &[], &["securityKey"]).unwrap();
        assert_eq!(said["mechanism"]["secondFactor"], json!(true));
        assert!(ask(&code, &[], &["securityKey", "totp"]).is_none());
        // A passkey alone gives no second factor; after a password it does.
        let passkey = event("local", &["hwk"], "mfa", "webauthn");
        assert_eq!(second_factor_of_event(&passkey), None);
        let both = event("local", &["pwd", "hwk"], "mfa", "webauthn");
        assert_eq!(second_factor_of_event(&both), Some("securityKey"));
    }
}
