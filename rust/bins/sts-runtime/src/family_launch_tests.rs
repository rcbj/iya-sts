// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/launch/{app}` over a built stack.

#![allow(clippy::unwrap_used)]

use axum::body::Body;
use sts_core::settings::Settings;
use tower::ServiceExt;

use super::*;
use crate::stack::Stack;

type Fields<'a> = &'a [(&'a str, &'a str)];

const CLIENT: Fields = &[
    ("appallowedprotocol", "oidc"),
    (
        "oauthinitiateloginuri",
        "https://rp.example/start?iss=old&x=1",
    ),
    ("oauthredirecturi", "https://rp.example/cb"),
    ("oauththirdpartyinitiatedlogin", "TRUE"),
];

async fn started(units: bool, notice: bool) -> Stack {
    let operator = json!({
        "persistence": { "mode": "memory", "atomicUnits": units },
        "security": { "protocolLeavingNotice": notice },
    });
    let settings = Arc::new(Settings::new(
        operator,
        crate::test_environment::dials_nobody(),
    ));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    stack
}

fn application(stack: &Stack, id: &str, fields: Fields) {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let mut entry = sts_store::StoredEntry {
        dn: format!("cn={id},ou=applications,{base}"),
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
    body: String,
}

async fn asked(stack: &Stack, path: &str, headers: Fields<'_>) -> Got {
    let mut request = HttpRequest::get(path).header("host", "sts.example");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(Body::empty()).unwrap();
    let answer = stack.router().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    assert_eq!(answer.headers()["cache-control"], "no-store");
    let to = answer.headers().get("location");
    let to = to.map_or("", |to| to.to_str().unwrap()).to_string();
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX);
    let body = String::from_utf8_lossy(&body.await.unwrap()).into_owned();
    Got { status, to, body }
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

#[tokio::test(flavor = "multi_thread")]
async fn each_refusal_is_a_page_that_says_why() {
    let stack = started(false, false).await;
    application(&stack, "rp", CLIENT);
    application(&stack, "off", &CLIENT[..3]);
    let two = [
        CLIENT[0],
        CLIENT[1],
        CLIENT[3],
        ("appallowedprotocol", "wsfed"),
    ];
    let both = [&two[..], &[("wsfedidpinitiatedsso", "TRUE")]].concat();
    application(&stack, "both", &both);
    application(&stack, "nowhere", &[CLIENT[0], CLIENT[3]]);
    for (path, status, said) in [
        ("/launch/none", 404, "There is no application"),
        ("/launch/rp?protocol=ldap", 400, "a launch starts saml2"),
        (
            "/launch/rp?protocol=saml2",
            404,
            "not declared for SAML 2.0",
        ),
        (
            "/launch/both",
            409,
            "is on for this application in wsfed, oidc",
        ),
        ("/launch/off", 403, "sign-in is off for this application."),
        ("/launch/off?protocol=oidc", 403, "in OpenID Connect ("),
        (
            "/launch/nowhere",
            409,
            "no registered oauthInitiateLoginUri",
        ),
        (
            "/launch/rp?target=https://evil.example/",
            400,
            "named another",
        ),
    ] {
        let got = asked(&stack, path, &[]).await;
        assert_eq!(got.status, status, "{path}: {}", got.body);
        assert!(got.body.contains(said), "{path}: {}", got.body);
        assert_eq!(got.to, "");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn saml_and_ws_federation_go_on_to_their_own_endpoint() {
    let stack = started(false, false).await;
    for (id, switch) in [
        ("saml2", "saml2idpinitiatedsso"),
        ("saml11", "saml11idpinitiatedsso"),
    ] {
        let party = format!("https://{id}.example/a b");
        let fields = [
            ("appallowedprotocol", id),
            (switch, "TRUE"),
            ("samlentityid", party.as_str()),
            ("samlassertionconsumerservice", "https://sp.example/acs"),
        ];
        application(&stack, &party, &fields);
    }
    let fields = [
        ("appallowedprotocol", "wsfed"),
        ("appregisteredby", "console"),
        ("wsfedidpinitiatedsso", "TRUE"),
        ("wsfedrealm", "urn:rp:ws"),
        ("wsfedreplyurl", "https://ws.example/in"),
    ];
    application(&stack, "urn:rp:ws", &fields);
    for (path, to) in [
        (
            "/launch/urn%3Arp%3Aws?target=x%26y",
            "/wsfed/initiate/urn%3Arp%3Aws?wctx=x%26y",
        ),
        (
            "/launch/https%3A%2F%2Fsaml2.example%2Fa%20b\
             ?target=x%26y&reauthenticate=1",
            "/saml2/unsolicited/https%3A%2F%2Fsaml2.example%2Fa%20b\
             ?target=x%26y&forceAuthn=true",
        ),
        (
            "/launch/https%3A%2F%2Fsaml11.example%2Fa%20b",
            "/saml11/sso/https%3A%2F%2Fsaml11.example%2Fa%20b\
             ?providerId=https%3A%2F%2Fsaml11.example%2Fa%20b",
        ),
    ] {
        let got = asked(&stack, path, &[]).await;
        assert_eq!(got.status, 303, "{}", got.body);
        assert!(got.to.ends_with(to), "{}", got.to);
        // It is a route of this runtime's.
        let at = got.to.find("/saml").or(got.to.find("/wsfed")).unwrap();
        let there = asked(&stack, &got.to[at..], &[]).await;
        assert_eq!(there.status, 303, "{}", there.body);
        assert!(there.to.contains("/authn/login?authn="), "{}", there.to);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_is_signed_in_and_comes_back() {
    let stack = started(false, false).await;
    application(&stack, "rp", CLIENT);
    let path = "/launch/rp?reauthenticate=1&protocol=oidc";
    let got = asked(&stack, path, &[]).await;
    assert_eq!(got.status, 303, "{}", got.body);
    let id = got.to.split_once("/authn/login?authn=").unwrap().1;
    let row = stack.signin.signin.pending_for(id).unwrap();
    assert_eq!(row["returnTo"], "/launch/rp?protocol=oidc");
    assert_eq!(row["application"], "rp");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_client_is_sent_the_person_and_no_token() {
    for units in [false, true] {
        let stack = started(units, false).await;
        application(&stack, "rp", CLIENT);
        let cookie = session(&stack).await;
        let path = "/launch/rp?target=https://RP.example/cb&reauthenticate=1";
        let got = asked(&stack, path, &[("cookie", &cookie)]).await;
        assert_eq!(got.status, 303, "{}", got.body);
        let to = url::Url::parse(&got.to).unwrap();
        let sent: Vec<_> = to.query_pairs().into_owned().collect();
        let names: Vec<_> = sent.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "iss",
                "x",
                "login_hint",
                "tenant",
                "domain_hint",
                "target_link_uri",
                "prompt"
            ]
        );
        assert!(sent[0].1.ends_with("sts.example"), "{sent:?}");
        assert_eq!(sent[2].1, "alice");
        assert_eq!(sent[5].1, "https://rp.example/cb");
        let request = sts_authn::ports::Request {
            cookie,
            ..Default::default()
        };
        let row = stack.signin.sessions.session_of(&request, false).unwrap();
        assert!(row["launches"]["rp"].as_i64().unwrap() > 0, "{row}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_is_asked_before_it_leaves() {
    let stack = started(false, true).await;
    application(&stack, "rp", CLIENT);
    let cookie = session(&stack).await;
    let browser = [
        ("cookie", cookie.as_str()),
        ("sec-fetch-dest", "document"),
        ("sec-fetch-mode", "navigate"),
    ];
    let got = asked(&stack, "/launch/rp", &browser).await;
    assert_eq!((got.status, got.to.as_str()), (200, ""));
    assert!(got.body.contains("<a href=\"https://rp.example/start?iss="));
    // A program is not a person, and is sent on.
    let got = asked(&stack, "/launch/rp", &browser[..1]).await;
    assert_eq!(got.status, 303);
}

#[test]
fn a_launch_in_the_second_one_was_taken_is_a_new_one() {
    let mut row = json!({ "launchesTaken": { "rp": 100 } });
    let row = row.as_object_mut().unwrap();
    for (now, noted) in [(100, 101), (98, 101), (97, 97), (102, 102)] {
        note_launch(row, "rp", now);
        assert_eq!(row["launches"]["rp"], noted, "{now}");
    }
}
