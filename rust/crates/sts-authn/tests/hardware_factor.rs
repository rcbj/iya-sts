// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Hardware asked of everybody, at every door a session starts at: by the
//! realm's policy (`requireAttestedHardware`), and by product mode where
//! `authn.allowOptionalAttestedHardware` is off.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

mod plain;

use plain::{Jar, Plain};
use serde_json::{json, Value};
use sts_authn::ports::Response;
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm_store::StoreHandles;

/// What a sign-in with this came to: no code for a session.
fn refused(
    p: &std::sync::Arc<Plain>,
    who: &str,
    amr: &[&str],
    credential: Value,
) -> Option<String> {
    let (sessions, _life) = plain::service(p, &StoreHandles::new(), None);
    let mut detail = json!({ "credential": credential });
    let detail = detail.as_object_mut().unwrap();
    let amr: Vec<String> = amr.iter().map(ToString::to_string).collect();
    let session = sessions.start_session(
        &mut Response::default(),
        who,
        &amr,
        "1",
        "OAuth 2.0 / OIDC",
        detail,
        Some(&Jar::default().request()),
    );
    let code = detail.get("refusedWith").and_then(Value::as_str);
    assert_eq!(session.is_none(), code.is_some());
    code.map(str::to_string)
}

fn asking(what: &str) -> std::sync::Arc<Plain> {
    let p = Plain::new(1_766_000_000_000.0, false);
    p.settings.lock().unwrap().insert(what.into(), json!(true));
    p
}

fn code(of: ErrorCode) -> Option<String> {
    Some(of.as_str().to_string())
}

#[test]
fn the_policys_always_is_met_by_nobody_but_the_built_in_administrator() {
    let p = asking("test.policy-always");
    let no = code(codes::STS_AUTHN_0592);
    let password = json!({ "kind": "password" });
    assert_eq!(refused(&p, "dora", &["pwd"], password.clone()), no);
    let key = json!({ "kind": "webauthn", "id": "a-key" });
    assert_eq!(refused(&p, "dora", &["hwk"], key), no);
    assert_eq!(refused(&p, "gil", &["pwd"], password), None);
    // A door that names no credential is not asked.
    assert_eq!(refused(&p, "dora", &["pwd"], json!({})), None);
}

#[test]
fn product_mode_asks_for_a_hardware_factor_of_every_door() {
    let p = asking("test.product-asks");
    let no = code(codes::STS_AUTHN_0594);
    for (amr, credential, answer) in [
        (vec!["pwd"], json!({ "kind": "password" }), no.clone()),
        (vec!["pwd", "otp"], json!({ "kind": "totp" }), no.clone()),
        (vec!["pwd", "hwk"], json!({ "kind": "webauthn" }), None),
        (vec!["hwk", "pwd"], json!({ "kind": "password" }), None),
        (vec!["hwk", "pop"], json!({ "kind": "wallet" }), no.clone()),
        (vec!["swk"], json!({ "kind": "certificate" }), no.clone()),
        (
            vec!["hwk"],
            json!({ "kind": "certificate", "smartCard": true }),
            None,
        ),
        (vec!["pwd"], json!({ "kind": "kerberos" }), no),
        (vec!["sc"], json!({ "kind": "kerberos" }), None),
        (vec!["pwd"], json!({ "kind": "federation" }), None),
    ] {
        assert_eq!(refused(&p, "dora", &amr, credential), answer, "{amr:?}");
    }
    // The built-in administrator, and a service account the policy exempts.
    for who in ["gil", "fay"] {
        let password = json!({ "kind": "password" });
        assert_eq!(refused(&p, who, &["pwd"], password), None, "{who}");
    }
}
