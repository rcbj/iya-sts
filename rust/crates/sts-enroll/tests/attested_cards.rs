// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A certificate on an attested card and the card's token are given out
//! together or not at all.

#![allow(clippy::unwrap_used, clippy::expect_used)] // tests

mod support;
use std::sync::atomic::Ordering::SeqCst;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_enroll::core::issue::IssueSpec;
use sts_enroll::core::{Entry, Principal};
use support::*;

/// A slot's key, and the two certificates that say where it was made.
struct Slot {
    public: String,
    form: (String, String),
}

fn slot() -> Slot {
    let alg = sts_pki::authority::catalog::key_alg("ec-p256").unwrap();
    let (above, above_public) = alg.generate().unwrap();
    let (_, public) = alg.generate().unwrap();
    let signed = |name: &str, key: &str, said: Json| {
        let issued = sts_pki::x509::issue::issue_certificate(&json!({
            "subject": [{ "name": "CN", "value": name }],
            "subjectPublicKey": key, "issuerPrivateKey": above,
            "signatureAlg": "sha256-ecdsa", "serial": "01",
            "notBefore": "2020-01-01T00:00:00.000Z",
            "notAfter": "2045-01-01T00:00:00.000Z",
            "extensions": { "custom": said },
        }));
        issued.unwrap().pem
    };
    // Serial 1234, an INTEGER.
    let serial = json!([{ "oid": "1.3.6.1.4.1.41482.3.7",
                          "value": "AgIE0g==" }]);
    Slot {
        form: (
            signed("YubiKey PIV Attestation 9a", &public, serial),
            signed("Yubico PIV Attestation", &above_public, json!([])),
        ),
        public,
    }
}

fn asked(slot: &Slot, replaces: &str) -> IssueSpec {
    let person = Entry::new("person", "alicew");
    IssueSpec {
        family: "est".into(),
        profile: "piv-auth".into(),
        principal: Some(Principal {
            kind: "person".into(),
            id: "alicew".into(),
            has_entry: true,
            ..Principal::default()
        }),
        target: Some(person),
        public_key_pem: slot.public.clone(),
        key_source: "client".into(),
        key_alg: "ec-p256".into(),
        replaces: replaces.into(),
        piv_form: Some(slot.form.clone()),
        ..IssueSpec::default()
    }
}

fn standing(w: &World) -> usize {
    let all = w.core.enrolled_of(&Entry::new("person", "alicew"));
    let revoked = |one: &&Json| one["revoked"].is_object();
    all.len() - all.iter().filter(revoked).count()
}

#[tokio::test]
async fn a_card_nobody_could_record_gets_no_certificate() {
    let est = json!({ "allowedProfiles": "piv-auth" });
    let w = world_with(json!({ "est": est }));
    w.cards.trusted.store(true, SeqCst);
    w.cards.unread.store(true, SeqCst);
    let slot = slot();
    let refused = w.core.issue(&asked(&slot, "")).await.err().unwrap();
    assert_eq!(refused.code, codes::STS_ENROLL_0041, "{}", refused.sentence);
    assert_eq!(refused.status, 503);
    assert_eq!(standing(&w), 0);

    // The same request once the register is there.
    w.cards.unread.store(false, SeqCst);
    let first = w.core.issue(&asked(&slot, "")).await.unwrap();
    assert_eq!(standing(&w), 1);
    let serial = first.record["serialHex"].as_str().unwrap().to_string();
    // A request that is refused leaves no token.
    let other = Slot {
        public: self::slot().public,
        form: slot.form.clone(),
    };
    let refused = w.core.issue(&asked(&other, "")).await.err().unwrap();
    assert_eq!(refused.code, codes::STS_PIV_0005);
    let again = w.core.issue(&asked(&slot, &serial)).await.unwrap();
    assert_eq!(standing(&w), 1, "the renewed one is superseded");

    let told = w.cards.tokens.lock().unwrap().clone();
    assert_eq!(told.len(), 2, "one for each certificate given out");
    for (token, issued) in told.iter().zip([&first, &again]) {
        assert_eq!(token["serial"], "1234");
        assert_eq!(token["username"], "alicew");
        assert_eq!(token["credential"]["serial"], issued.record["serialHex"]);
        assert_eq!(token["evidence"]["slot"], "9a");
    }
}
