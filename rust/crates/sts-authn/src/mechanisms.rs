// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH MECHANISMS ONE AUTHENTICATION USED: `common/authn_mechanisms.ts`'s
//! and `common/mfa_mechanisms.ts`'s `ofEvent()` (#457, #475). The issuance
//! policy holds them to the named authentication policy's lists.
//!
//! `attested-hardware` is asked of the hardware token register again each
//! time: a token reported lost since the sign-in proves nothing of it now.

use serde_json::{json, Value};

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
pub fn of_event(
    event: &Value,
    token_is_active: impl Fn(&str) -> bool,
) -> Vec<&'static str> {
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
    let token = text(event, "/context/credential/hardwareToken/key");
    if !token.is_empty() && token_is_active(token) {
        out.push("attested-hardware");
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

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: &str, amr: &[&str], acr: &str, held: &str) -> Value {
        json!({ "authority": { "kind": kind }, "amr": amr, "acr": acr,
                "authenticated": true,
                "context": { "credential": { "kind": held } } })
    }

    #[test]
    fn a_partners_password_is_not_this_services() {
        let password = event("local", &["pwd"], "pwd", "password");
        assert_eq!(of_event(&password, |_| true), ["password"]);
        assert_eq!(second_factor_of_event(&password), None);
        let partner = event("federation", &["pwd"], "mfa", "");
        assert_eq!(of_event(&partner, |_| true), ["federation"]);
    }

    #[test]
    fn a_password_with_a_code_is_two_mechanisms_and_one_second_factor() {
        let code = event("local", &["pwd", "otp"], "mfa", "totp");
        assert_eq!(of_event(&code, |_| true), ["password", "password-mfa"]);
        assert_eq!(second_factor_of_event(&code), Some("totp"));
    }

    #[test]
    fn a_passkey_is_a_second_factor_only_after_another() {
        let alone = event("local", &["hwk"], "mfa", "webauthn");
        assert_eq!(of_event(&alone, |_| true), ["webauthn"]);
        assert_eq!(second_factor_of_event(&alone), None);
        let both = event("local", &["pwd", "hwk"], "mfa", "webauthn");
        assert_eq!(second_factor_of_event(&both), Some("securityKey"));
    }

    #[test]
    fn a_key_on_a_token_is_attested_hardware_while_the_token_is_active() {
        let mut key = event("local", &["hwk"], "mfa", "webauthn");
        key["context"]["credential"]["hardwareToken"] =
            json!({ "key": "yubico/1" });
        let active = |one: &str| one == "yubico/1";
        assert_eq!(of_event(&key, active), ["webauthn", "attested-hardware"]);
        assert_eq!(of_event(&key, |_| false), ["webauthn"]);
    }

    #[test]
    fn what_authenticated_nobody_satisfies_nothing() {
        let mut none = event("local", &["pwd"], "mfa", "password");
        none["authenticated"] = json!(false);
        assert!(of_event(&none, |_| true).is_empty());
        assert_eq!(second_factor_of_event(&none), None);
    }
}
