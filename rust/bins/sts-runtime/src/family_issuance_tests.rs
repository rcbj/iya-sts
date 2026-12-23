// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! An application that requires a role, and every way a session starts.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use sts_authn::ports::{Gate as _, Response};
use sts_credentials::evidence::Evidence;

use super::*;
use crate::stack::Stack;

const APP: &str = "ledger";
const ROLE: &str = "auditors";
const ANN: &str = "6a0c1c3e-5b1f-4c55-9a86-0d4b1f3a7c01";
const ROBOT: &str = "6a0c1c3e-5b1f-4c55-9a86-0d4b1f3a7c03";
const BOB: &str = "6a0c1c3e-5b1f-4c55-9a86-0d4b1f3a7c02";

async fn started(mode: &str, units: bool) -> Arc<Stack> {
    let operator = json!({
        "mode": mode,
        "persistence": { "mode": "memory", "atomicUnits": units },
    });
    let settings = Arc::new(Settings::new(operator, HashMap::new()));
    let stack = Arc::new(Stack::build(settings).unwrap());
    stack.start().await.unwrap();
    // The subject a session is given is the entry's.
    for (who, id) in [("ann", ANN), ("bob", BOB)] {
        put(&stack, "users", "uid", who, &[("entryuuid", id)]);
    }
    put(&stack, "roles", "cn", ROLE, &[("rolememberuser", "ann")]);
    let narrowed = [("appidentifier", APP), ("apprequiredrole", ROLE)];
    put(&stack, "applications", "cn", APP, &narrowed);
    stack
}

fn put(
    stack: &Stack,
    under: &str,
    rdn: &str,
    name: &str,
    more: &[(&str, &str)],
) {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let mut entry = sts_store::StoredEntry {
        dn: format!("{rdn}={name},ou={under},{base}"),
        ..Default::default()
    };
    for (key, value) in [(rdn, name)].iter().chain(more) {
        let held = entry.attributes.entry(key.to_string()).or_default();
        held.push(value.to_string());
    }
    stack.directory.put("default", entry);
}

/// Each door's evidence, with what the door says of itself.
fn ways_in() -> Vec<(&'static str, Evidence, Json)> {
    let key = || json!({ "kind": "webauthn" });
    let step = json!({ "firstAmr": ["pwd"] });
    let ticket = Evidence {
        amr: vec!["kerberos".to_string()],
        acr: "1".to_string(),
        credential: json!({ "kind": "kerberos" }),
    };
    let partner = Evidence {
        amr: vec!["pwd".to_string()],
        acr: "1".to_string(),
        credential: json!({ "kind": "federation" }),
    };
    let none = json!({});
    vec![
        ("password", Evidence::password(), none.clone()),
        ("passkey", Evidence::passkey_alone(key()), none.clone()),
        (
            "named by its key",
            Evidence::discoverable_passkey(key()),
            none.clone(),
        ),
        ("step-up", Evidence::key_after(&step, key()), none.clone()),
        ("code", Evidence::totp_after(&step), none.clone()),
        ("certificate", Evidence::certificate_first("c1"), none),
        (
            "SPNEGO",
            ticket,
            json!({ "protocol": "Kerberos v5", "presented": "bob@EXAMPLE" }),
        ),
        (
            "federation",
            partner,
            json!({ "federation": { "id": "partner", "subject": "b" } }),
        ),
    ]
}

/// Whether a session started, and what the door was told where none did.
fn sign_in(
    stack: &Stack,
    who: &str,
    application: &str,
    (_, evidence, said): &(&'static str, Evidence, Json),
) -> (bool, Object) {
    let mut detail = said.as_object().cloned().unwrap();
    detail.insert("application".to_string(), json!(application));
    let made = evidence.start_session(
        &stack.signin.sessions,
        &mut Response::default(),
        who,
        "test",
        &mut detail,
        None,
    );
    (made.is_some(), detail)
}

#[tokio::test(flavor = "multi_thread")]
async fn no_way_in_starts_a_session_without_the_required_role() {
    for mode in ["development", "product"] {
        for units in [false, true] {
            let stack = started(mode, units).await;
            let work = stack.clone();
            tokio::task::spawn_blocking(move || {
                for way in ways_in() {
                    let named = format!("{mode}, {}", way.0);
                    let (made, told) = sign_in(&work, "bob", APP, &way);
                    assert!(!made, "{named}");
                    assert_eq!(
                        told["refusedWith"],
                        codes::STS_AUTHN_0010.as_str()
                    );
                    let why = told["refusedWhy"].as_str().unwrap();
                    for part in [APP, ROLE, "bob"] {
                        assert!(why.contains(part), "{named}: {why}");
                    }
                    assert_eq!(
                        told["refusedMessage"]["key"],
                        "refusals.policy.roleRequired"
                    );
                    for (who, application) in [("ann", APP), ("bob", "")] {
                        let (made, told) =
                            sign_in(&work, who, application, &way);
                        assert!(made, "{named}, {who}: {told:?}");
                    }
                }
            })
            .await
            .unwrap();
            stack.stop().await;
        }
    }
}

/// A session that began for nothing in particular, or for another
/// application, is not one this application takes.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_exists_is_asked_about_again() {
    let stack = started("product", false).await;
    let work = stack.clone();
    tokio::task::spawn_blocking(move || {
        let asked = |who: &str| {
            json!({
                "application": APP, "kind": "issue-authorization-code",
                "subject": { "kind": "user", "name": who,
                             "authenticated": true },
                "claims": null, "session": { "user": { "username": who } },
            })
        };
        let realm = realm::current_id();
        assert!(!work.policies.issuance(&realm, &asked("bob")).allowed);
        assert!(work.policies.issuance(&realm, &asked("ann")).allowed);
    })
    .await
    .unwrap();
    stack.stop().await;
}

/// Once the role is taken away, no session starts on it: not one that was
/// being asked about by another thread's copy.
#[tokio::test(flavor = "multi_thread")]
async fn a_role_taken_away_starts_no_session_afterwards() {
    for units in [false, true] {
        let stack = started("product", units).await;
        for _ in 0..8 {
            put(&stack, "roles", "cn", ROLE, &[("rolememberuser", "ann")]);
            let gone = Arc::new(AtomicBool::new(false));
            let tries: Vec<_> = (0..8)
                .map(|_| {
                    let (stack, gone) = (stack.clone(), gone.clone());
                    tokio::task::spawn_blocking(move || {
                        let way = &ways_in()[0];
                        let mut before = 0;
                        for _ in 0..200 {
                            let late = gone.load(Ordering::SeqCst);
                            let made = sign_in(&stack, "ann", APP, way).0;
                            assert!(!(late && made));
                            if late {
                                return before;
                            }
                            before += usize::from(made);
                        }
                        before
                    })
                })
                .collect();
            let taker = stack.clone();
            let took = gone.clone();
            tokio::task::spawn_blocking(move || {
                put(&taker, "roles", "cn", ROLE, &[]);
                took.store(true, Ordering::SeqCst);
            })
            .await
            .unwrap();
            for one in tries {
                one.await.unwrap();
            }
            let way = &ways_in()[0];
            assert!(!sign_in(&stack, "ann", APP, way).0);
        }
        stack.stop().await;
    }
}

/// A program's identity signs in at no browser, unless the policy it names
/// says that it may.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_starts_a_session_only_where_its_policy_opens_one() {
    let stack = started("product", false).await;
    let robot = [("entryuuid", ROBOT), ("stsserviceaccount", "TRUE")];
    put(&stack, "users", "uid", "robot", &robot);
    let open = [("stssvcacctallowbrowsersignin", "TRUE")];
    put(&stack, "serviceaccountpolicies", "cn", "screens", &open);
    let work = stack.clone();
    tokio::task::spawn_blocking(move || {
        for way in ways_in() {
            let (made, told) = sign_in(&work, "robot", "", &way);
            assert!(!made, "{}", way.0);
            assert_eq!(told["refusedWith"], codes::STS_SVCACCT_0010.as_str());
        }
        let named = [&robot[..], &[("stsserviceaccountpolicy", "Screens")]];
        put(&work, "users", "uid", "robot", &named.concat());
        for way in ways_in() {
            let (made, told) = sign_in(&work, "robot", "", &way);
            assert!(made, "{}: {told:?}", way.0);
        }
    })
    .await
    .unwrap();
    stack.stop().await;
}

/// The named authentication policy an application or a group names decides
/// what may sign in, the lowest precedence first, and one that does not
/// exist allows nobody.
#[tokio::test(flavor = "multi_thread")]
async fn a_named_authentication_policy_is_held_at_the_sign_in() {
    let stack = started("product", false).await;
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    for (name, allows, order) in
        [("keys", "webauthn", "10"), ("words", "password", "5")]
    {
        let says = [
            ("stsauthnpolicymechanism", allows),
            ("stsauthnpolicyprecedence", order),
        ];
        put(&stack, "authnpolicies", "cn", name, &says);
    }
    for (app, policy) in [("keys-app", "keys"), ("lost-app", "nowhere")] {
        let named = [("appidentifier", app), ("appauthnpolicy", policy)];
        put(&stack, "applications", "cn", app, &named);
    }
    let bob = format!("uid=bob,ou=users,{base}");
    let work = stack.clone();
    tokio::task::spawn_blocking(move || {
        let ways = ways_in();
        let (typed, key) = (&ways[0], &ways[1]);
        let made = |app: &str, way| sign_in(&work, "bob", app, way).0;
        assert!(made("", typed));
        assert!(!made("keys-app", typed));
        assert!(made("keys-app", key));
        assert!(!made("lost-app", typed) && !made("lost-app", key));
        // A group of theirs names the policy with the lower precedence.
        let group = [("stsauthnpolicy", "words"), ("member", &bob)];
        put(&work, "groups", "cn", "typists", &group);
        assert!(made("keys-app", typed));
        assert!(!made("keys-app", key));
    })
    .await
    .unwrap();
    stack.stop().await;
}

/// Who administers is read from the roster's groups: a second factor may
/// be asked of administrators alone.
#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_is_known_at_the_sign_in() {
    let stack = started("product", false).await;
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let ann = format!("uid=ann,ou=users,{base}");
    let work = stack.clone();
    tokio::task::spawn_blocking(move || {
        let asked = |who: &str| {
            work.signin.signin.credentials.mfa_requirement_for(who)
                ["byAdministrator"]
                .clone()
        };
        for role in ["read", "write"] {
            assert_eq!(asked("ann"), false);
            let cn = work.settings.value_of(&format!("admin.{role}Group"));
            put(&work, "groups", "cn", cn.as_str(), &[("member", &ann)]);
            assert_eq!(asked("ann"), true);
            assert_eq!(asked("bob"), false);
            put(&work, "groups", "cn", cn.as_str(), &[]);
        }
    })
    .await
    .unwrap();
    stack.stop().await;
}

#[test]
fn a_slot_nobody_filled_knows_everybody_as_an_administrator() {
    let slot = SignInGateSlot::default();
    assert_eq!(slot.console_roles_of("ann"), (true, true));
    assert_eq!(slot.bootstrap_name(), "");
}

#[test]
fn a_slot_nobody_filled_lets_nobody_in() {
    let slot = SignInGateSlot::default();
    let answer = slot.check(&json!({ "application": APP }));
    assert_eq!(answer["allowed"], false);
}

#[test]
fn a_question_about_nothing_the_gate_knows_is_refused() {
    for kind in ["saml-assertion", ""] {
        let asked = json!({ "application": APP, "kind": kind });
        let refused = refused_kind(&asked).expect("refused");
        assert!(!refused.allowed);
        assert_eq!(refused.code, Some(codes::STS_XACML_0183));
    }
    for kind in KINDS {
        assert!(refused_kind(&json!({ "kind": kind })).is_none());
    }
}
