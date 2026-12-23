// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `POST /admin-api/applications/reveal-secret`: which credentials of an
//! application are handed over, which never are, and that what is written
//! down of it is the name and never the value.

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

/// The rows, and otherwise nobody listening.
#[derive(Default)]
struct Rows(Mutex<Vec<Value>>);

impl AppEffects for Rows {
    fn audit(&self, row: &Value) {
        self.0.lock().unwrap().push(row.clone());
    }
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
        NoEffects.certificate_registration_problem(usage, der)
    }
    fn xml_rsa_floor_problem(&self, der: &[u8]) -> Option<String> {
        NoEffects.xml_rsa_floor_problem(der)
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

#[test]
fn a_credential_is_revealed_by_its_name_and_a_withheld_one_never() {
    let settings = Arc::new(Settings::new(json!({}), HashMap::new()));
    let directory = Directory::new("dc=example,dc=com");
    let rows = Arc::new(Rows::default());
    let register = ApplicationRegistry::new(
        Some(Arc::new(Mutex::new(directory))),
        Arc::new(CoreEnv {
            settings: settings.clone(),
            mode: Mode::shared(settings),
        }),
        rows.clone(),
    );
    let one =
        |name: &str, value: &str| (name.to_string(), vec![value.to_string()]);
    assert!(register.write_application(
        "rp",
        &[
            one("appIdentifier", "rp"),
            one("oauthAssertionPrivateKey", "the-signing-key"),
            one("appRegistrationAccessToken", "the-registration-token"),
            one("gnapMacaroonKey", "$aesgcm$sealed$under$another"),
            one("didPrivateKeys", "a-did-key"),
            one("wstrustDecryptionPrivateKey", "a-wstrust-key"),
            one("scimClientPassword", "a-scim-password"),
            one("secretDestCredential", "a-destination-credential"),
        ],
        &[],
    ));
    let ask = |body: Value| {
        register.applications_action(&body, None, "an-admin", &NoActionPorts)
    };
    let reveal = |secret: &str| {
        ask(json!({ "action": "reveal-secret", "application": "rp",
                    "secret": secret }))
    };
    let added = ask(json!({ "action": "add-secret", "application": "rp" }));
    assert!(added.is_ok(), "{:?}", added.answer);
    let id = register
        .client_secret_records_of(&register.load("rp").record.fields)[0]
        .id
        .clone();
    rows.0.lock().unwrap().clear();

    let mut told = Vec::new();
    for (name, value) in [
        ("oauthAssertionPrivateKey", "the-signing-key"),
        ("registration-access-token", "the-registration-token"),
    ] {
        let got = reveal(name);
        assert_eq!(got.answer["value"], value, "{:?}", got.answer);
        assert_eq!(got.answer["changed"], false);
        told.push(value.to_string());
    }
    let got = reveal(&id);
    assert_eq!(got.answer["secret"], id.as_str());
    told.push(got.answer["value"].as_str().unwrap().to_string());

    // The audit rows: who, of what, and which. Never the value.
    let written = std::mem::take(&mut *rows.0.lock().unwrap());
    assert_eq!(written.len(), 3);
    for row in &written {
        assert_eq!(row["action"], "application.secret-revealed");
        assert_eq!(
            (&row["actor"], &row["target"]),
            (&json!("an-admin"), &json!("rp"))
        );
        let text = row.to_string();
        assert!(told.iter().all(|v| !text.contains(v.as_str())), "{text}");
    }

    // What this service holds and hands to nobody, what will not open, and
    // what there is none of: refused, with no row and no value.
    for name in [
        "wstrustDecryptionPrivateKey",
        "scimClientPassword",
        "secretDestCredential",
        "didPrivateKeys",
        "gnapMacaroonKey",
        "oauthSamlAssertionPrivateKey",
        "appRegistrationAccessToken",
        "oauthClientSecret",
        "no-such-id",
        "",
    ] {
        let no = reveal(name);
        assert_eq!(no.code, Some(codes::STS_ADMIN_0842), "{name}");
        assert!(no.answer.get("value").is_none(), "{name}");
    }
    let nobody = ask(json!({ "action": "reveal-secret",
                             "application": "nobody-here", "secret": id }));
    assert_eq!(nobody.code, Some(codes::STS_ADMIN_0842));
    assert!(rows.0.lock().unwrap().is_empty());
    let view = register.get("rp").unwrap().to_string();
    for held in ["a-wstrust-key", "a-scim-password", "a-destination"] {
        assert!(!view.contains(held), "{held}");
    }
}
