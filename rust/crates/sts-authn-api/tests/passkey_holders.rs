// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SIGN-IN SCREEN DOES NOT SAY WHO HOLDS A PASSKEY, OR WHO EXISTS
//! (#2136, ASVS 5.0.0 6.3.8), in product: a person holding a passkey, a
//! person holding none and a name nobody has are walked through the same
//! passwordless sign-in, and every answer is compared. The code recorded
//! differs, and only the operator sees that.

#![allow(clippy::unwrap_used, clippy::expect_used)] // tests

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use sts_authn_api::flow::{Answer, Call, Fields, Outcome};
use sts_authn_api::wiring::{RuntimeParts, SignInStack};
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_credentials::credentials::VerifyOptions;
use sts_store::model::StoredEntry;
use sts_store::persistence::{MemoryDirectory, Persistence, StoreMode};

/// Holds a passkey and no password; holds a password and no passkey; is
/// nobody.
const HOLDER: &str = "holly";
const PLAIN: &str = "peter";
const NOBODY: &str = "no-such-person";

const HOLDERS_KEY: &str = "AAECAwQFBgcICQoLDA0ODw";

fn stack() -> SignInStack {
    stack_where(true)
}

/// `one_factor`: `authn.allowOptionalSecondFactor`, off by default, where a
/// passkey alone may sign somebody in.
fn stack_where(one_factor: bool) -> SignInStack {
    stack_with(one_factor, &[])
}

/// `policy`: the realm's stored authentication policy, by attribute.
fn stack_with(one_factor: bool, policy: &[(&str, &str)]) -> SignInStack {
    stack_holding(one_factor, policy, &[])
}

/// An entry below the realm's base: its container, name and attributes.
type Held<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

fn stack_holding(
    one_factor: bool,
    policy: &[(&str, &str)],
    more: &[Held<'_>],
) -> SignInStack {
    let settings = Arc::new(Settings::new(
        json!({ "persistence": { "mode": "memory" },
                "mode": "product",
                "authn": { "allowOptionalSecondFactor": one_factor } }),
        HashMap::new(),
    ));
    let mode = Mode::shared(settings.clone());
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let lifecycle =
        RealmLifecycle::new(registry.clone(), settings.clone(), mode.clone());
    let directory = Arc::new(MemoryDirectory::default());
    let persistence = Persistence::new(
        StoreMode::Memory,
        None,
        settings.clone(),
        lifecycle.clone(),
        directory.clone(),
    );
    let base = registry.base_dn_of(&registry.default_realm());
    let put = |uid: &str, name: &str, value: String| {
        let mut e = StoredEntry {
            dn: format!("uid={uid},ou=users,{base}"),
            ..StoredEntry::default()
        };
        e.attributes.insert("uid".into(), vec![uid.into()]);
        e.attributes.insert(name.into(), vec![value]);
        // Without one there is no subject to give a session.
        e.attributes.insert(
            "entryuuid".into(),
            vec![sts_directory::uuid::backfilled_entry_uuid("default", uid)],
        );
        e.attributes
            .insert("preferredlanguage".into(), vec!["pt".into()]);
        directory.put("default", e);
    };
    put(
        HOLDER,
        "stswebauthncredential",
        json!({ "credentialId": HOLDERS_KEY,
            "publicKeyJwk": { "kty": "EC", "crv": "P-256",
                              "x": "AA", "y": "AA" },
            "signCount": 0, "label": "Passkey", "algorithm": "ES256",
            "coseAlg": -7, "discoverable": true })
        .to_string(),
    );
    put(
        PLAIN,
        "userpassword",
        sts_crypto::secrets::hash_password(
            "a password nobody guesses",
            &Default::default(),
        )
        .unwrap(),
    );
    if !policy.is_empty() {
        let mut e = StoredEntry {
            dn: format!("cn=default,ou=authnPolicies,{base}"),
            ..StoredEntry::default()
        };
        e.attributes.insert("cn".into(), vec!["default".into()]);
        for (name, value) in policy {
            e.attributes
                .insert(name.to_lowercase(), vec![value.to_string()]);
        }
        directory.put("default", e);
    }
    for (ou, name, attributes) in more {
        let mut e = StoredEntry {
            dn: format!("cn={name},ou={ou},{base}"),
            ..StoredEntry::default()
        };
        e.attributes.insert("cn".into(), vec![name.to_string()]);
        for (key, value) in *attributes {
            e.attributes
                .entry(key.to_lowercase())
                .or_default()
                .push(value.to_string());
        }
        directory.put("default", e);
    }
    SignInStack::declare(RuntimeParts {
        signals: Arc::new(sts_credentials::ports::NoSignals),
        transactions: sts_transactions::Transactions::new(
            sts_transactions::Parts::alone(settings.clone()),
        ),
        crypto: sts_threads::crypto::CryptoPool::start(1, 16).unwrap(),
        settings,
        mode,
        registry,
        lifecycle,
        handles: StoreHandles::new(),
        index: sts_directory::LiveIndex::new(directory.clone()),
        directory,
        persistence,
        records: None,
        audit: None,
        version: "0.0.0".into(),
    })
}

fn call() -> Call {
    Call {
        request: Default::default(),
        base: "https://sts.example.com".into(),
        prefix: String::new(),
    }
}

fn answered(o: Outcome) -> Answer {
    match o {
        Outcome::Answered(a) => a,
        Outcome::Unported(what) => panic!("unported: {what}"),
    }
}

/// A passwordless sign-in begun for this name: its answer and step.
async fn begun(s: &SignInStack, who: &str) -> (Answer, String) {
    let id = format!("pending-{who}");
    let record = json!({ "id": id, "returnTo": "/after", "protocol": "test",
        "application": "",
        "expires": sts_core::time::now_ms_f64() + 600_000.0 });
    s.signin.stores.pending.set(&id, record.clone());
    let fields = Fields {
        action: "login".into(),
        username: who.into(),
        webauthn_only: "1".into(),
        ..Fields::default()
    };
    let a = answered(s.signin.screen_act(&call(), record, &fields).await);
    let step = s
        .signin
        .stores
        .mfa
        .entries()
        .into_iter()
        .find(|(_, v)| v["username"] == json!(who))
        .map(|(k, _)| k)
        .unwrap_or_default();
    (a, step)
}

/// What a browser can compare: the name, the step and the ids it was
/// offered are put aside, their number and presence kept.
fn seen(value: &Json, who: &str, step: &str) -> Json {
    let mut v: Json = serde_json::from_str(
        &value
            .to_string()
            .replace(step, "{step}")
            .replace(who, "{who}"),
    )
    .unwrap();
    for at in ["", "/view/webauthn"] {
        if let Some(c) = v.pointer_mut(&format!("{at}/challenge")) {
            *c = json!("{challenge}");
        }
    }
    if let Some(l) = v.pointer_mut("/allow").and_then(Json::as_array_mut) {
        assert!(!l.is_empty(), "no passkey was offered");
        *l = vec![json!("{key}")];
    }
    v
}

#[tokio::test]
async fn every_name_is_answered_as_a_holder_is() {
    let s = stack();
    let mut told: Vec<Vec<Json>> = Vec::new();
    for who in [HOLDER, PLAIN, NOBODY] {
        let (a, step) = begun(&s, who).await;
        assert_eq!(a.status, 200, "{who}: {}", a.body);
        assert!(!step.is_empty(), "{who}: no step");
        let mut said = vec![seen(&a.body, who, &step)];
        let view = s.signin.mfa_view(&call(), "webauthn", &step, "");
        said.push(seen(&view.unwrap().unwrap(), who, &step));
        let codes_page = s.signin.mfa_view(&call(), "backup-code", &step, "");
        said.push(seen(&codes_page.unwrap().unwrap(), who, &step));
        let options =
            answered(s.signin.mfa_webauthn_options(&call(), &step, "", "", ""));
        let offered = options.body["allow"][0].as_str().unwrap().to_string();
        said.push(seen(&options.body, who, &step));
        for posted in [
            // The browser found no such passkey.
            json!({ "error": "NotAllowedError" }),
            // An assertion naming the key offered, and one naming another.
            assertion(&offered),
            assertion("c29tZXRoaW5nLWVsc2U"),
        ] {
            let a = answered(s.signin.mfa_webauthn_act(
                &call(),
                &step,
                &posted.to_string(),
            ));
            said.push(json!([a.status, seen(&a.body, who, &step)]));
        }
        for code in ["ABCDEFGHJK", "not a code!"] {
            let a = answered(
                s.signin.mfa_backup_code_act(&call(), &step, code).await,
            );
            said.push(json!([a.status, seen(&a.body, who, &step)]));
        }
        told.push(said);
    }
    for (n, one) in told[0].iter().enumerate() {
        assert_eq!(one, &told[1][n], "a person with no passkey, answer {n}");
        assert_eq!(one, &told[2][n], "a name nobody has, answer {n}");
    }
}

fn assertion(id: &str) -> Json {
    json!({ "id": id, "rawId": id, "type": "public-key",
        "response": { "authenticatorData": "AAAA", "clientDataJSON": "e30",
                      "signature": "AAAA", "userHandle": "" } })
}

#[tokio::test]
async fn a_decoy_is_the_same_every_time_and_signs_nobody_in() {
    let s = stack();
    let mut offered = Vec::new();
    for _ in 0..2 {
        let (_, step) = begun(&s, NOBODY).await;
        let options =
            answered(s.signin.mfa_webauthn_options(&call(), &step, "", "", ""));
        offered.push(options.body["allow"].clone());
        let id = options.body["allow"][0].as_str().unwrap().to_string();
        let a = answered(s.signin.mfa_webauthn_act(
            &call(),
            &step,
            &assertion(&id).to_string(),
        ));
        assert_eq!(a.code, Some(codes::STS_AUTHN_0206));
        s.signin.stores.mfa.delete(&step);
    }
    assert_eq!(offered[0], offered[1]);
}

/// Product's default: a passkey alone is not enough in the realm, which is
/// said to every name alike.
#[tokio::test]
async fn a_realm_wide_second_factor_is_said_to_every_name() {
    let s = stack_where(false);
    let mut told = Vec::new();
    for who in [HOLDER, PLAIN, NOBODY] {
        let (a, step) = begun(&s, who).await;
        assert_eq!(a.code, Some(codes::STS_AUTHN_0171), "{who}");
        assert!(step.is_empty());
        told.push(a.body);
    }
    assert_eq!(told[0], told[1]);
    assert_eq!(told[0], told[2]);
}

/// A one-time code posted against a passkey's step signed the person in on
/// the code alone, with an `amr` claiming a password nobody typed.
#[tokio::test]
async fn a_one_time_code_does_not_stand_in_for_a_passkey() {
    let s = stack();
    let (_, step) = begun(&s, HOLDER).await;
    let a = answered(s.signin.mfa_totp_act(&call(), &step, "000000", "").await);
    assert_eq!(a.code, Some(codes::STS_AUTHN_0638));
    assert!(s
        .signin
        .mfa_view(&call(), "totp", &step, "")
        .unwrap()
        .is_err());
}

/// A name nobody has costs what a wrong password for a real person does.
/// The best of several runs of each, so a busy machine does not decide it:
/// without the decoy the ratio is in the thousands.
#[test]
fn an_unknown_name_costs_what_a_known_one_does() {
    let s = stack();
    let best = |who: &str| -> Duration {
        (0..4)
            .map(|_| {
                let from = Instant::now();
                let v = s.signin.credentials.verify(
                    who,
                    "a wrong password",
                    &VerifyOptions::from_json(&json!({ "via": "a test",
                        "secondFactor": "asked-next" })),
                );
                assert!(!v.ok());
                from.elapsed()
            })
            .min()
            .unwrap()
    };
    let known = best(PLAIN);
    let unknown = best(NOBODY);
    assert!(
        unknown * 4 > known,
        "a wrong password took {known:?} and an unknown name {unknown:?}"
    );
}

/// A realm's own authentication policy decides what its doors accept, and
/// what a policy says nothing of is the built-in value: HOTP and the
/// YubiKey OTP are off until a realm turns them on, and the smart card
/// follows the certificate row that was turned off.
#[test]
fn a_realms_own_authentication_policy_is_in_force() {
    let s = stack();
    let allows = |s: &SignInStack, mechanism: &str, primary: bool| {
        s.signin.facts.authn_allows(
            mechanism,
            if primary { "primary" } else { "second-factor" },
        )
    };
    assert!(allows(&s, "password", true));
    assert!(allows(&s, "certificate", true));
    assert!(allows(&s, "totp", false));
    assert!(!allows(&s, "hotp", false));
    assert!(!allows(&s, "yubico-otp", false));
    assert!(!allows(&s, "emailCode", false));

    let s = stack_with(
        true,
        &[
            ("stsAuthnPasswordPrimary", "FALSE"),
            ("stsAuthnCertificatePrimary", "FALSE"),
            ("stsAuthnHotpSecondFactor", "TRUE"),
            ("stsAuthnRequireSecondFactor", "always"),
        ],
    );
    assert!(!allows(&s, "password", true));
    assert!(!allows(&s, "certificate", true));
    assert!(!allows(&s, "smartCard", true), "it follows the certificate");
    assert!(allows(&s, "hotp", false));
    let demand = s.signin.credentials.second_factor_demand(PLAIN);
    assert_eq!(demand["needed"], json!(true), "{demand}");
}

/// A password typed for a sign-in to an application.
async fn typed(s: &SignInStack, application: &str) -> Answer {
    let id = format!("pending-{application}");
    let record = json!({ "id": id, "returnTo": "/after", "protocol": "test",
        "application": application,
        "expires": sts_core::time::now_ms_f64() + 600_000.0 });
    s.signin.stores.pending.set(&id, record.clone());
    let fields = Fields {
        action: "login".into(),
        username: PLAIN.into(),
        password: "a password nobody guesses".into(),
        ..Fields::default()
    };
    answered(s.signin.screen_act(&call(), record, &fields).await)
}

/// The named authentication policy an application or a group names decides
/// what may sign in, the lowest precedence first, and one that does not
/// exist allows nobody.
#[tokio::test]
async fn a_named_authentication_policy_is_held_at_the_sign_in() {
    let held: &[Held<'_>] = &[
        (
            "authnPolicies",
            "keys",
            &[
                ("stsAuthnPolicyMechanism", "webauthn"),
                ("stsAuthnPolicyPrecedence", "10"),
            ],
        ),
        (
            "authnPolicies",
            "words",
            &[
                ("stsAuthnPolicyMechanism", "password"),
                ("stsAuthnPolicyPrecedence", "5"),
            ],
        ),
        ("applications", "free-app", &[("appIdentifier", "free-app")]),
        (
            "applications",
            "keys-app",
            &[("appIdentifier", "keys-app"), ("appAuthnPolicy", "keys")],
        ),
        (
            "applications",
            "lost-app",
            &[("appIdentifier", "lost-app"), ("appAuthnPolicy", "nowhere")],
        ),
    ];
    let s = stack_holding(true, &[], held);
    let base = s
        .profiles
        .registry
        .base_dn_of(&s.profiles.registry.default_realm());
    assert_eq!(typed(&s, "free-app").await.code, None);
    assert_eq!(
        typed(&s, "keys-app").await.code,
        Some(codes::STS_AUTHN_0298)
    );
    assert_eq!(
        typed(&s, "lost-app").await.code,
        Some(codes::STS_AUTHN_0298)
    );
    let lost = s.profiles.mechanisms_for("lost-app", "");
    assert_eq!(lost.missing.as_deref(), Some("nowhere"));

    // A group of theirs names the policy with the lower precedence.
    let mut e = StoredEntry {
        dn: format!("cn=typists,ou=groups,{base}"),
        ..StoredEntry::default()
    };
    for (key, value) in [
        ("cn", "typists".to_string()),
        ("stsauthnpolicy", "words".to_string()),
        ("member", format!("uid={PLAIN},ou=users,{base}")),
    ] {
        e.attributes.insert(key.into(), vec![value]);
    }
    s.profiles.directory.put("default", e);
    assert_eq!(typed(&s, "keys-app").await.code, None);
}
