// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A certificate reaches the checks of its registration as the bytes it is,
//! by every way an attribute is written, and text that is no certificate is
//! refused rather than checked as an empty one.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_directory::Directory;
use sts_registers::applications::actions::NoActionPorts;
use sts_registers::applications::env::{CoreEnv, NoEffects};
use sts_registers::applications::{AppEffects, ApplicationRegistry};

/// Whose base64 has a `+` and a `/`, as nearly every certificate's.
const WEAK: &[u8] = &[0x30, 0xfb, 0xef, 0xbe, 0xff, 0xff, 0xff, 0x01];
const WEAK_BASE64: &str = "MPvvvv///wE=";

/// A floor that one certificate is under, and what the other check was given.
#[derive(Default)]
struct Checks(Mutex<Vec<Vec<u8>>>);

impl AppEffects for Checks {
    fn audit(&self, _: &Value) {}
    fn failure(&self, _: ErrorCode, _: &Value) {}
    fn credential_changed(&self, _: &Value) {}
    fn certificate_changed(&self, _: &Value) {}
    fn application_removed(&self, _: &str, _: &str, _: &str) {}
    fn end_gnap_grants(&self, _: &str, _: bool, _: &Value) -> i64 {
        0
    }
    fn claims_fan_out(&self, _: &str, _: &str, _: &str, _: &str) {}
    fn scope_kept(&self, _: &str, _: &str) -> bool {
        true
    }
    fn certificate_registration_problem(
        &self,
        usage: &str,
        der: &[u8],
    ) -> Option<(String, ErrorCode)> {
        self.0.lock().unwrap().push(der.to_vec());
        NoEffects.certificate_registration_problem(usage, der)
    }
    fn xml_rsa_floor_problem(&self, der: &[u8]) -> Option<String> {
        (der == WEAK).then(|| "its RSA key is short".to_string())
    }
    fn dial_problem(&self, url: &str) -> String {
        NoEffects.dial_problem(url)
    }
    fn ssf_event_known(&self, _: &str) -> bool {
        false
    }
    fn kerberos_accepts_realm(&self, _: &str) -> bool {
        false
    }
}

fn register(checks: &Arc<Checks>) -> ApplicationRegistry {
    let settings = Arc::new(Settings::new(json!({}), HashMap::new()));
    let register = ApplicationRegistry::new(
        Some(Arc::new(Mutex::new(Directory::new("dc=example,dc=com")))),
        Arc::new(CoreEnv {
            settings: settings.clone(),
            mode: Mode::shared(settings),
        }),
        checks.clone(),
    );
    let named = [("appIdentifier".to_string(), vec!["rp".to_string()])];
    assert!(register.write_application("rp", &named, &[]));
    register
}

#[test]
fn a_signers_certificate_under_the_floor_is_written_by_no_door() {
    let checks = Arc::new(Checks::default());
    let register = register(&checks);
    let ask = |body: Value| {
        register.applications_action(&body, None, "", &NoActionPorts)
    };
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{WEAK_BASE64}\n-----END CERTIFICATE-----"
    );
    for attribute in [
        "samlSigningCertificate",
        "samlSpMetadataSigningCertificate",
        "oauthSamlAssertionSigningCertificate",
    ] {
        for value in [WEAK_BASE64, pem.as_str()] {
            let created = ask(json!({ "action": "create", "identifier": "new",
                "name": "new", "protocols": ["saml2"],
                "fields": { attribute: [value] } }));
            assert_eq!(created.answer["ok"], false, "{attribute}");
            assert!(!register.load("new").known);
            for action in ["set", "add"] {
                let got = ask(json!({ "action": action, "application": "rp",
                    "attribute": attribute, "value": value }));
                if got.code == Some(codes::STS_KEYS_0256) {
                    continue;
                }
                // One value is set and several are added: never written.
                assert_eq!(got.answer["ok"], false, "{action} {attribute}");
            }
            let direct = register.update_application(
                "rp",
                &json!({ "attribute": attribute, "value": value,
                         "mode": "add" }),
            );
            assert_eq!(direct.code, Some(codes::STS_KEYS_0256), "{attribute}");
            let fields = register.load("rp").record.fields;
            assert!(!fields.contains_key(attribute));
        }
    }
    let seen = checks.0.lock().unwrap();
    assert!(!seen.is_empty() && seen.iter().all(|der| der == WEAK));
}

#[test]
fn text_that_is_no_certificate_is_not_checked_as_an_empty_one() {
    let checks = Arc::new(Checks::default());
    let register = register(&checks);
    for attribute in ["samlSigningCertificate", "samlEncryptionCertificate"] {
        for text in ["not a certificate!", "MPv-_w", "===="] {
            let created = register.create_application(&json!({
                "identifier": "new", "name": "new",
                "fields": { attribute: [text] } }));
            assert_eq!(created.code, Some(codes::STS_PKI_0238), "{text}");
            let updated = register.update_application(
                "rp",
                &json!({ "attribute": attribute, "value": text,
                         "mode": "set" }),
            );
            assert_eq!(updated.answer["ok"], false, "{attribute} {text}");
        }
    }
    assert!(checks.0.lock().unwrap().is_empty());
}
