// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The account API's door over a built stack, and a passkey in words.

#![allow(clippy::unwrap_used)]

use axum::body::Body;
use sts_core::settings::Settings;
use sts_store::shadow::EntryLookup as _;
use tower::ServiceExt;

use super::lacking::{key_upgrades, lane_signal_user, without_username};
use super::*;
use crate::stack::Stack;

async fn started() -> Stack {
    let operator = json!({ "persistence": { "mode": "memory" } });
    let settings = Arc::new(Settings::new(
        operator,
        crate::test_environment::dials_nobody(),
    ));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    stack
}

async fn asked(stack: &Stack, method: &str, path: &str) -> (Response, String) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "sts.example")
        .body(Body::empty())
        .unwrap();
    let answer = stack.router().oneshot(request).await.unwrap();
    let (parts, body) = answer.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let text = String::from_utf8_lossy(&body).into_owned();
    (Response::from_parts(parts, Body::empty()), text)
}

#[tokio::test]
async fn the_table_is_public_and_a_person_is_not() {
    let stack = started().await;
    let (answer, text) = asked(&stack, "GET", "/account-api/").await;
    assert_eq!(answer.status(), 200);
    let index: Json = serde_json::from_str(&text).unwrap();
    let rows = index["operations"].as_array().unwrap().clone();
    assert!(rows.len() > 40);
    // What redeems a transaction identifier says so, and of what kind.
    let kind = |id: &str| {
        let row = rows.iter().find(|row| row["operationId"] == id);
        row.unwrap()["transaction"].clone()
    };
    assert_eq!(kind("getMe"), Json::Null);
    assert_eq!(kind("changePassword"), json!({ "type": "api" }));
    let probe = kind("postTransactionsProbeNavigation");
    assert_eq!(probe, json!({ "type": "navigation" }));
    // Every operation of a person's is refused without their token, ported
    // or not, before a word of its body is read.
    for row in rows.iter().filter(|r| r["access"] == "person") {
        let (method, path) = (
            row["method"].as_str().unwrap(),
            row["path"].as_str().unwrap(),
        );
        let (answer, text) = asked(&stack, method, path).await;
        assert_eq!(answer.status(), 401, "{method} {path}: {text}");
        let challenge = answer.headers()["www-authenticate"].to_str().unwrap();
        assert!(challenge.starts_with("DPoP "), "{challenge}");
        assert!(!text.contains("STS-"), "{text}");
    }
    let (answer, _) = asked(&stack, "GET", "/account-api/nothing").await;
    assert_eq!(answer.status(), 404);
}

#[test]
fn a_replaced_key_says_what_it_replaced() {
    assert!(key_upgrades(&json!({ "label": "one" })).is_null());
    let row = json!({ "upgradedAt": 7, "previousCredentialId": "a",
                      "previousAlgorithm": "ES256" });
    assert_eq!(key_upgrades(&row)["mode"], "replace");
    let row = json!({ "upgradedTo": "b" });
    assert_eq!(key_upgrades(&row)["mode"], "");
}

#[test]
fn the_browser_is_told_the_lanes_one_algorithm() {
    let key = |name: &str| {
        json!({ "algorithm": name, "coseAlg": -49,
                                   "lane": "pqc" })
    };
    let one = [key("ML-DSA-65"), key("ML-DSA-65")];
    let user = lane_signal_user("ann", "Ann", "pqc", &one);
    assert_eq!(user["name"], "ann+ml-dsa-65");
    assert_eq!(user["displayName"], "Ann (ML-DSA-65)");
    let long = "é".repeat(80);
    let user = lane_signal_user("ann", &long, "pqc", &one);
    let shown = user["displayName"].as_str().unwrap();
    assert_eq!(shown.chars().count(), 64);
    let two = [key("ML-DSA-65"), key("ML-DSA-87")];
    let user = lane_signal_user("ann", "Ann", "pqc", &two);
    assert_ne!(user["name"], "ann+ml-dsa-65");
    assert_eq!(
        lane_signal_user("ann", "Ann", "primary", &one)["name"],
        "ann"
    );
}

#[test]
fn a_key_with_no_handle_signs_nobody_in_by_itself() {
    let said = without_username(&json!({ "discoverable": true }));
    assert!(said.starts_with("no — it was created before"), "{said}");
}

#[test]
fn a_session_that_types_wrong_codes_waits_and_no_other_does() {
    let codes = super::grants::WrongCodes::default();
    for at in 0..4 {
        codes.note("session:a", at);
        assert!(!codes.locked("session:a", at));
    }
    codes.note("session:a", 5);
    assert!(codes.locked("session:a", 6));
    assert!(!codes.locked("session:b", 6));
    // Ten minutes from the first of them.
    assert!(codes.locked("session:a", 600_000));
    assert!(!codes.locked("session:a", 600_001));
    assert!(!codes.locked("session:a", 0));
}

async fn said(
    router: &axum::Router,
    method: &str,
    path: &str,
    token: &str,
    body: Json,
) -> (u16, Json) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "sts.example");
    // Declared of the page's read alone: a step carries it in its body.
    let request = if method == "GET" {
        request.header("x-link-token", token).body(Body::empty())
    } else {
        request
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
    };
    let answer = router.clone().oneshot(request.unwrap()).await.unwrap();
    let status = answer.status().as_u16();
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX);
    (
        status,
        serde_json::from_slice(&body.await.unwrap()).unwrap(),
    )
}

/// AN ACTIVATION LINK IS SPENT ONCE. A step that is refused leaves it as it
/// was; of several that arrive together one sets the password, and the link
/// is no longer one afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_activation_link_sets_an_account_up_once() {
    const LINK: &str = "/account-api/activation";
    let operator = json!({ "persistence": { "mode": "memory" },
                           "adminApi": { "authRequired": false },
                           "security": { "rateLimitPerIdentity": 100 } });
    let settings = Arc::new(Settings::new(
        operator,
        crate::test_environment::dials_nobody(),
    ));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    let router = stack.router();
    let (status, made) = said(
        &router,
        "POST",
        "/admin-api/users/create",
        "",
        json!({ "username": "dora", "credential": "activation" }),
    )
    .await;
    assert_eq!(status, 200, "{made}");
    let of = |answer: &Json| {
        let url = answer["activationUrl"].as_str().unwrap();
        url.split_once("#token=").unwrap().1.to_string()
    };
    let first = of(&made);
    // Another takes its place.
    let path = "/admin-api/users/issue-activation";
    let (status, again) =
        said(&router, "POST", path, "", json!({ "user": "dora" })).await;
    assert_eq!(status, 200, "{again}");
    let token = of(&again);
    let (status, _) =
        said(&router, "POST", path, "", json!({ "user": "nobody" })).await;
    assert_eq!(status, 400);

    let open = format!("{LINK}?user=dora");
    let (status, old) = said(&router, "GET", &open, &first, json!({})).await;
    assert_eq!((status, &old["view"]["step"]), (400, &json!("refused")));
    let (status, view) = said(&router, "GET", &open, &token, json!({})).await;
    assert_eq!((status, &view["step"]), (200, &json!("setup")), "{view}");

    let body = |confirm: &str| {
        json!({ "user": "dora", "token": token,
                "password": "Correct-Horse-Battery-7!", "confirm": confirm })
    };
    let (status, no) =
        said(&router, "POST", LINK, "", body("something else")).await;
    assert_eq!(
        (status, &no["view"]["step"]),
        (400, &json!("setup")),
        "{no}"
    );

    let all = (0..6).map(|_| {
        let (router, body) = (router.clone(), body("Correct-Horse-Battery-7!"));
        tokio::spawn(async move { said(&router, "POST", LINK, "", body).await })
    });
    let mut ready = 0;
    for one in all.collect::<Vec<_>>() {
        let (status, answer) = one.await.unwrap();
        if status == 200 {
            assert_eq!(answer["view"]["step"], "ready", "{answer}");
            assert_eq!(answer["view"]["password"], true);
            ready += 1;
        } else {
            assert_eq!(answer["view"]["step"], "refused", "{answer}");
        }
    }
    assert_eq!(ready, 1);
    let (status, _) = said(&router, "GET", &open, &token, json!({})).await;
    assert_eq!(status, 400);
    stack.stop().await;
}

/// THE LINK THAT MAKES A MAILED NAME ONE TO SIGN IN WITH. Looking at it
/// spends nothing; one that is wrong, ended, somebody else's or for a name
/// another person has is refused; of several that arrive together one adds
/// the name, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_names_link_is_spent_once() {
    const LINK: &str = "/account-api/verify-pseudonym";
    let operator = json!({ "persistence": { "mode": "memory" },
                           "adminApi": { "authRequired": false },
                           "security": { "rateLimitPerIdentity": 100 } });
    let settings = Arc::new(Settings::new(
        operator,
        crate::test_environment::dials_nobody(),
    ));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    let router = stack.router();
    for who in ["dora", "emil"] {
        let body = json!({ "username": who, "credential": "none",
                           "invent": false });
        let (status, made) =
            said(&router, "POST", "/admin-api/users/create", "", body).await;
        assert_eq!(status, 200, "{made}");
    }
    let live = &stack.directory;
    let base = stack.settings.value_of("global.domain");
    let base = base.as_str().to_string();
    let suffix = base.split('.').map(|one| format!("dc={one}"));
    let suffix = suffix.collect::<Vec<_>>().join(",");
    let key = |who: &str| format!("uid={who},ou=users,{suffix}");
    // What the mailing of a link leaves on the entry.
    let waits = |who: &str, address: &str, token: &str, ends: f64| {
        let mut entry = live.entry_at("default", &key(who)).unwrap();
        let hash = sts_crypto::secrets::hash_secret(
            &format!("{token}\n{}", address.to_lowercase()),
            sts_crypto::secrets::ScryptCost::default(),
        );
        for (name, value) in [
            ("stspseudonymverifytoken", hash.unwrap()),
            ("stspseudonymverifyexpires", ends.to_string()),
            ("stspseudonymverifyaddress", address.to_string()),
        ] {
            entry.attributes.insert(name.into(), vec![value]);
        }
        live.put("default", entry);
    };
    let names = |who: &str| {
        let held = live.entry_at("default", &key(who)).unwrap();
        let of =
            |name: &str| held.attributes.get(name).cloned().unwrap_or_default();
        (of("stspseudonym"), of("stspseudonymverifytoken").len())
    };
    let soon = sts_core::time::now_ms_f64() + 600_000.0;
    let body = |who: &str, token: &str| json!({ "user": who, "token": token });
    let post = |sent: Json| {
        let router = router.clone();
        async move { said(&router, "POST", LINK, "", sent).await }
    };

    waits("dora", "Dora@Mail.example", "right", soon);
    let open = format!("{LINK}?user=dora");
    let (status, seen) = said(&router, "GET", &open, "right", json!({})).await;
    assert_eq!(
        (status, &seen["address"]),
        (200, &json!("Dora@Mail.example")),
        "{seen}"
    );
    assert_eq!(names("dora"), (vec![], 1));
    let (status, _) = said(&router, "GET", &open, "wrong", json!({})).await;
    assert_eq!(status, 400);
    for (who, token) in [
        ("dora", "wrong"),
        ("dora", ""),
        ("emil", "right"),
        ("no", "right"),
    ] {
        let (status, no) = post(body(who, token)).await;
        assert_eq!(status, 400, "{who} {token}: {no}");
        assert!(no["view"]["refused"].is_string(), "{no}");
    }
    assert_eq!(names("dora"), (vec![], 1));

    let all: Vec<_> = (0..6)
        .map(|_| tokio::spawn(post(body("dora", "right"))))
        .collect();
    let mut done = 0;
    for one in all {
        let (status, answer) = one.await.unwrap();
        if status == 200 {
            assert_eq!(answer["view"]["verified"], true, "{answer}");
            done += 1;
        } else {
            assert_eq!(status, 400, "{answer}");
        }
    }
    assert_eq!(done, 1);
    assert_eq!(names("dora"), (vec!["Dora@Mail.example".to_string()], 0));

    // Somebody else has that name now, however it is written.
    waits("emil", "dora@mail.EXAMPLE", "theirs", soon);
    let (status, no) = post(body("emil", "theirs")).await;
    assert_eq!(status, 400, "{no}");
    assert!(names("emil").0.is_empty());
    waits("emil", "emil@mail.example", "late", 1.0);
    let (status, no) = post(body("emil", "late")).await;
    assert_eq!(status, 400, "{no}");
    assert!(names("emil").0.is_empty());
    stack.stop().await;
}

/// A NAME IS ONE PERSON'S, WHICHEVER NODE GIVES IT. While another node makes
/// it somebody's, an administrator here does not give it to anybody; once
/// that node is done they do, and give the claim back in their turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_another_node_is_making_is_not_given() {
    for units in [false, true] {
        let operator = json!({
            "persistence": { "mode": "memory", "atomicUnits": units },
            "adminApi": { "authRequired": false } });
        let settings = Arc::new(Settings::new(
            operator,
            crate::test_environment::dials_nobody(),
        ));
        let stack = Stack::build(settings).unwrap();
        stack.start().await.unwrap();
        let router = stack.router();
        let post = |path: &'static str, body: Json| {
            let router = router.clone();
            async move { said(&router, "POST", path, "", body).await }
        };
        let body = json!({ "username": "dora", "credential": "none",
                           "invent": false });
        let (status, made) = post("/admin-api/users/create", body).await;
        assert_eq!(status, 200, "{made}");
        const NAMES: &str = "/admin-api/users/set-pseudonyms";
        let give = json!({ "user": "dora", "add": "The.Captain" });
        let asked = || {
            let claims = stack.claims.clone();
            async move {
                let scope = "directory.username";
                claims
                    .claim(scope, "the.captain", "default", 60_000.0)
                    .await
            }
        };
        let theirs = asked().await.ok().unwrap();
        let (status, no) = post(NAMES, give.clone()).await;
        assert_eq!(status, 400, "{no}");
        stack.claims.release(&theirs.handle).await;
        let (status, done) = post(NAMES, give).await;
        assert_eq!(status, 200, "{done}");
        assert_eq!(done["pseudonyms"], json!(["The.Captain"]));
        // It is given back once the name is stored.
        let within = std::time::Duration::from_secs(5);
        let free = tokio::time::timeout(within, async {
            while asked().await.is_err() {
                tokio::task::yield_now().await;
            }
        });
        assert!(free.await.is_ok(), "units {units}");
        stack.stop().await;
    }
}
