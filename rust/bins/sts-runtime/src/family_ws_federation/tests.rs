// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-Federation over a built stack.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;

use axum::body::Body;
use axum::extract::Request as HttpRequest;
use sts_core::settings::Settings;
use tower::ServiceExt;

use super::*;
use crate::stack::Stack;

type Fields<'a> = &'a [(&'a str, &'a str)];

const RP: &str = "https://rp.example/app";
const REPLY: &str = "https://rp.example/signed-in";
const PARTY: Fields = &[
    ("appallowedprotocol", "wsfed"),
    ("appregisteredby", "console"),
    ("wsfedrealm", RP),
    ("wsfedreplyurl", REPLY),
];
const ASKED: &str = "/wsfed?wa=wsignin1.0&wtrealm=https%3A%2F%2Frp.example%2F\
                     app&wctx=a%26b%3D%221%22";

async fn started(units: bool, more: Json) -> Stack {
    let mut operator = json!({
        "persistence": { "mode": "memory", "atomicUnits": units },
        "security": { "protocolLeavingNotice": false },
    });
    for (group, held) in more.as_object().into_iter().flatten() {
        operator[group] = held.clone();
    }
    let settings = Arc::new(Settings::new(operator, HashMap::new()));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    stack
}

fn application(stack: &Stack, id: &str, fields: Fields) {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let mut entry = sts_store::StoredEntry {
        dn: format!("cn={},ou=applications,{base}", id.replace(',', "")),
        ..Default::default()
    };
    for (name, value) in
        [("cn", id), ("appidentifier", id)].iter().chain(fields)
    {
        let held = entry.attributes.entry(name.to_string()).or_default();
        held.push(value.to_string());
    }
    stack.directory.put("default", entry);
}

struct Got {
    status: u16,
    to: String,
    policy: String,
    body: String,
}

async fn asked(stack: &Stack, path: &str, cookie: &str) -> Got {
    let request = HttpRequest::get(path)
        .header("host", "sts.example")
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    let answer = stack.router().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    assert_eq!(answer.headers()["cache-control"], "no-store", "{path}");
    let of = |name: &str| {
        let held = answer.headers().get(name);
        held.map_or("", |v| v.to_str().unwrap()).to_string()
    };
    let (to, policy) = (of("location"), of("content-security-policy"));
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX);
    let body = String::from_utf8_lossy(&body.await.unwrap()).into_owned();
    Got {
        status,
        to,
        policy,
        body,
    }
}

/// The cookie of a session of alice's.
async fn session(stack: &Stack) -> String {
    let sessions = stack.signin.sessions.clone();
    tokio::task::spawn_blocking(move || {
        let mut response = sts_authn::ports::Response::default();
        let made = sessions.start_session(
            &mut response,
            "alice",
            &["pwd".to_string()],
            "1",
            "test",
            &mut serde_json::Map::new(),
            None,
        );
        assert!(made.is_some());
        let pair = |line: &String| line.split(';').next().unwrap().to_string();
        let cookies: Vec<_> = response.cookies.iter().map(pair).collect();
        cookies.join("; ")
    })
    .await
    .unwrap()
}

fn row_of(stack: &Stack, cookie: &str) -> Option<Json> {
    let request = sts_authn::ports::Request {
        cookie: cookie.to_string(),
        ..Default::default()
    };
    stack.signin.sessions.session_of(&request, false)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_with_no_session_is_sent_to_sign_in() {
    let stack = started(false, json!({})).await;
    application(&stack, RP, PARTY);
    let got = asked(&stack, ASKED, "").await;
    assert_eq!(got.status, 303, "{}", got.body);
    let id = got.to.split_once("/authn/login?authn=").unwrap().1;
    let row = stack.signin.signin.pending_for(id).unwrap();
    assert_eq!(row["application"], RP);
    assert_eq!(row["protocol"], PROTOCOL);
    let back = row["returnTo"].as_str().unwrap();
    assert!(back.starts_with("/wsfed?wa=wsignin1.0&wtrealm="), "{back}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_is_posted_to_the_relying_party_and_signed_out_of_it() {
    for units in [false, true] {
        let stack = started(units, json!({})).await;
        application(&stack, RP, PARTY);
        let cookie = session(&stack).await;
        let got = asked(&stack, ASKED, &cookie).await;
        assert_eq!(got.status, 200, "{}", got.body);
        for said in [
            &format!("action=\"{REPLY}\"")[..],
            "name=\"wa\" value=\"wsignin1.0\"",
            "name=\"wctx\" value=\"a&amp;b=&quot;1&quot;\"",
            "&lt;ds:SignatureValue&gt;",
            "src=\"/wsfed/autopost.js\"",
        ] {
            assert!(got.body.contains(said), "{said}: {}", got.body);
        }
        assert!(got.policy.contains("script-src 'nonce-"), "{}", got.policy);
        let row = row_of(&stack, &cookie).unwrap();
        assert_eq!(row["wsfedRealms"][RP], REPLY);

        // What `/logout` sends is what a sign-out here does.
        let told = stack
            .oauth
            .logout
            .logout
            .deps
            .wsfed
            .cleanup_targets_for(&row);
        let url = format!("{REPLY}?wa=wsignoutcleanup1.0");
        assert_eq!(told[0]["url"], url, "{told:?}");
        let got = asked(&stack, "/wsfed?wa=wsignout1.0", &cookie).await;
        assert!(got.body.contains(&format!("<img src=\"{url}\"")));
        assert!(got.policy.contains("img-src *"), "{}", got.policy);
        assert!(row_of(&stack, &cookie).is_none());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_signs_in_only_where_the_application_opted_in() {
    let stack = started(false, json!({})).await;
    application(&stack, "closed", PARTY);
    let open = [PARTY, &[("wsfedidpinitiatedsso", "TRUE")]].concat();
    application(&stack, "open", &open);
    let cookie = session(&stack).await;
    for (path, status, code) in [
        ("/wsfed/initiate", 400, "wtrealm is required"),
        ("/wsfed/initiate/none", 404, "is not registered"),
        ("/wsfed/initiate/closed", 403, "may not start a sign-in"),
        (
            "/wsfed/initiate/open?wreply=https://evil.example/",
            400,
            "wreply is not accepted",
        ),
        (
            "/wsfed/initiate/open?wctx=a&wctx=b",
            400,
            "given more than once",
        ),
    ] {
        let got = asked(&stack, path, &cookie).await;
        assert_eq!(got.status, status, "{path}: {}", got.body);
        assert!(got.body.contains(code), "{path}: {}", got.body);
        assert!(!got.body.contains("evil.example"), "{path}");
    }
    let got = asked(&stack, "/wsfed/initiate/open?wctx=x", &cookie).await;
    assert_eq!(got.status, 200, "{}", got.body);
    assert!(got.body.contains(&format!("action=\"{REPLY}\"")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_that_refuses_the_person_refuses_the_token() {
    let stack = started(false, json!({})).await;
    let narrowed = [PARTY, &[("apprequiredrole", "auditors")]].concat();
    application(&stack, RP, &narrowed);
    let cookie = session(&stack).await;
    let got = asked(&stack, ASKED, &cookie).await;
    assert!(!got.body.contains("wresult"), "{}", got.body);
    assert_ne!(got.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_metadata_carries_both_roles_and_is_signed() {
    let stack = started(false, json!({})).await;
    application(&stack, "party", PARTY);
    let got = asked(&stack, FEDERATION_METADATA_PATH, "").await;
    assert_eq!(got.status, 200, "{}", got.body);
    for said in [
        "fed:SecurityTokenServiceType",
        "<md:IDPSSODescriptor",
        "<ds:SignatureValue>",
        "/wsfed</wsa:Address>",
    ] {
        assert!(got.body.contains(said), "{said}: {}", got.body);
    }
    let own = asked(&stack, "/wsfed/metadata/party", "").await;
    assert_eq!(own.status, 200);
    let none = asked(&stack, "/wsfed/metadata/nobody", "").await;
    assert_eq!(none.status, 404);
}
