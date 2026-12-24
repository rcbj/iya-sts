// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The tokens certificate enrolment records, in the register of the
//! assembled runtime.

#![allow(clippy::unwrap_used)] // tests

use axum::extract::Request;
use serde_json::{json, Value as Json};
use sts_core::unit::Ended;
use tower::ServiceExt;

use crate::admin_api::first_start::tests::started;
use crate::stack::Stack;

/// `of` is a certificate's thumbprint, two digits told again and again.
fn card(who: &str, of: &str) -> Json {
    let thumbprint = of.repeat(32);
    json!({
        "username": who, "vendor": "yubico", "serial": "1234",
        "model": "YubiKey", "firmware": "5.7.1", "formFactor": "usb-a",
        "fips": false,
        "credential": {
            "kind": "x509", "ref": format!("sha256:{thumbprint}"),
            "serial": "0a", "thumbprint": thumbprint, "family": "est",
            "label": "piv-auth (slot 9a)",
        },
        "evidence": {
            "source": "piv-attestation", "smartCard": true,
            "format": "yubico-piv", "pinPolicy": "once",
            "touchPolicy": "never", "slot": "9a", "detail": "slot 9a",
        },
        "actor": who, "via": "est",
    })
}

/// The register as `GET /admin-api/hardware-tokens` shows it.
async fn tokens(stack: &Stack) -> Vec<Json> {
    let asked = Request::get("/admin-api/hardware-tokens")
        .header("host", "sts.example")
        .body(axum::body::Body::empty())
        .unwrap();
    let answer = stack.router().oneshot(asked).await.unwrap();
    assert_eq!(answer.status(), 200);
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX);
    let seen: Json = serde_json::from_slice(&body.await.unwrap()).unwrap();
    seen["tokens"].as_array().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_card_is_one_token_whoever_enrols_on_it_and_however_often() {
    let settings = json!({ "persistence": { "mode": "memory",
                                            "atomicUnits": true },
                           "adminApi": { "authRequired": false } });
    let stack = started(settings).await;
    for name in ["dora", "emil"] {
        let _turn = stack.admin.a_turn();
        stack.admin.dir.reload();
        let base = stack.admin.dir.with(|t| t.realms()[0].base.clone());
        stack.admin.act(|tree| {
            let held = [("uid".to_string(), vec![name.to_string()])];
            let dn = format!("uid={name},ou=users,{base}");
            tree.put_entry(0, &dn, &held, Some("test"), None).unwrap();
        });
        stack.admin.dir.write_back();
    }
    let record = stack.hardware_tokens.recorder().unwrap().clone();

    // An issuance that is undone leaves no token.
    let undone = stack.units.run(
        "an issuance",
        async { record(&card("dora", "aa")).unwrap() },
        |()| false,
    );
    assert!(matches!(undone.await, Ended::RolledBack(())));
    assert_eq!(tokens(&stack).await, Vec::<Json>::new());

    // The certificate, its renewal, and a second person's on the same card.
    for (who, thumbprint) in [("dora", "aa"), ("dora", "bb"), ("emil", "cc")] {
        let kept = stack.units.run(
            "an issuance",
            async { record(&card(who, thumbprint)).unwrap() },
            |()| true,
        );
        assert!(matches!(kept.await, Ended::Committed(())));
    }
    let held = tokens(&stack).await;
    assert_eq!(held.len(), 1, "{held:?}");
    let token = &held[0];
    assert_eq!(token["holder"], "dora", "whoever was first: {token}");
    assert_eq!(token["evidenceSources"], json!(["piv-attestation"]));
    let on = token["credentials"].as_array().unwrap();
    assert_eq!(on.len(), 3, "{token}");
    assert!(on.iter().all(|one| one["smartCard"] == true), "{token}");

    // Both signed in with the card. It counts as the first one's alone.
    let shared = stack.risk.shared().unwrap();
    let matches = |who: &str| {
        let asked = json!({
            "kind": sts_core::issuance::kind::SESSION,
            "subject": { "kind": "user", "name": who },
            "authenticationEvent": { "context": { "credential": {
                "hardwareToken": { "key": "yubico/1234" } } } },
        });
        let facts =
            shared.issuance.gate.hardware_token_facts("default", &asked);
        assert_eq!(facts["attested"], true, "{facts}");
        facts["holderMatches"].clone()
    };
    assert_eq!(matches("dora"), true);
    assert_eq!(matches("emil"), false);
    let rows = stack.audit.list();
    let of = |action: &str| {
        let rows = rows.iter().filter(|row| row.action == action);
        rows.map(|row| row.target.clone()).collect::<Vec<_>>()
    };
    assert_eq!(of("hardware-token.holder-change").len(), 1);
    assert_eq!(of("hardware-token.credential-add").len(), 2);

    // Somebody with no entry holds nothing.
    assert!(record(&card("nobody", "dd")).is_err());
    assert_eq!(tokens(&stack).await.len(), 1);
    stack.stop().await;
}
