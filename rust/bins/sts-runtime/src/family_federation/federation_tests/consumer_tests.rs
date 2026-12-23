// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! The consumer providers that are asked in their own way, over HTTP.

use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value as Json};

use super::{Answer, Browser, Run, FED};

async fn started(more: Json) -> Run {
    let on = json!({ "federation": { "consumerProviders": true,
                                     "outboundAllowHttp": true } });
    let run = Run::start(false, on).await;
    let mut all = json!({ "fedProtocol": "oauth2", "fedCategory": "consumer",
                          "fedJwksUri": "" });
    for (name, value) in more.as_object().unwrap() {
        all[name] = match value.as_str().and_then(|v| v.strip_prefix('/')) {
            Some(path) => format!("{}/{path}", run.peer).into(),
            None => value.clone(),
        };
    }
    run.relationship("default", all);
    run
}

async fn back(
    run: &Run,
    browser: &mut Browser,
    handle: &str,
    all: &[(&str, &str)],
) -> Answer {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("state", handle)
        .extend_pairs(all)
        .finish();
    let to = format!("/federation/acs/{FED}?{query}");
    browser.ask(run, "GET", &to).await
}

fn state_of(address: &str) -> String {
    let at = url::Url::parse(address).unwrap();
    let found = at.query_pairs().find(|(name, _)| name == "state");
    found.unwrap().1.into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn steam_signs_somebody_in_where_it_says_the_assertion_is_its_own() {
    let run = started(json!({
        "fedProvider": "steam", "fedTokenUrl": "/openid",
        "fedClientId": "steam-openid2", "fedClientSecret": "",
        "fedUserinfoUrl": "/userinfo",
    }))
    .await;
    let id = "https://steamcommunity.com/openid/id/76561197960287930";
    let signed = "op_endpoint,return_to,response_nonce,assoc_handle,\
                  claimed_id,identity";
    let endpoint = format!("{}/openid", run.peer);
    let mut nonce = 0;
    for (sig, once, status) in
        [("bad", "a", 401), ("good", "a", 303), ("good", "a", 401)]
    {
        nonce += 1;
        let mut browser = Browser::default();
        let sent = run.begun(&mut browser, "").await;
        let to = sent["openid.return_to"].as_str();
        let all = [
            ("openid.ns", "http://specs.openid.net/auth/2.0"),
            ("openid.mode", "id_res"),
            ("openid.op_endpoint", endpoint.as_str()),
            ("openid.return_to", to),
            ("openid.response_nonce", once),
            ("openid.assoc_handle", "1"),
            ("openid.claimed_id", id),
            ("openid.identity", id),
            ("openid.signed", signed),
            ("openid.sig", sig),
        ];
        let done = back(&run, &mut browser, &state_of(to), &all).await;
        assert_eq!(done.status, status, "{nonce}: {}", done.text);
        assert_eq!(done.session().is_some(), status == 303);
    }
    assert_eq!(run.linked("default").len(), 1);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discourse_signs_somebody_in_with_the_secret_both_hold() {
    let run = started(json!({
        "fedProvider": "discourse", "fedClientSecret": "a shared secret",
        "fedTokenUrl": "", "fedClientId": "discourse",
    }))
    .await;
    for (secret, status) in [("another", 401), ("a shared secret", 303)] {
        let mut browser = Browser::default();
        let sent = run.begun(&mut browser, "").await;
        let asked = STANDARD.decode(&sent["sso"]).unwrap();
        let asked: HashMap<String, String> =
            url::form_urlencoded::parse(&asked).into_owned().collect();
        let sso = STANDARD.encode(format!(
            "nonce={}&external_id=7&email=ann%40x.example&name=Ann",
            asked["nonce"]
        ));
        let made =
            sts_crypto::raw_sig::hmac_sha256(secret.as_bytes(), sso.as_bytes());
        let sig: String =
            made.unwrap().iter().map(|b| format!("{b:02x}")).collect();
        let handle = state_of(&asked["return_sso_url"]);
        let all = [("sso", sso.as_str()), ("sig", sig.as_str())];
        let done = back(&run, &mut browser, &handle, &all).await;
        assert_eq!(done.status, status, "{}", done.text);
    }
    assert_eq!(run.linked("default").len(), 1);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_profile_is_asked_for_with_the_token_in_its_address() {
    let run = started(json!({
        "fedProvider": "stackoverflow", "fedUserinfoUrl": "/packed?site=x",
    }))
    .await;
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    run.code(
        "c",
        json!({ "access_token": "a&b", "token_type": "bearer" }),
    );
    let done = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let people = run.linked("default");
    let link = &people[0].attributes["federationlink"][0];
    assert!(link.ends_with(" 77"), "{link}");
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apple_is_sent_a_secret_this_service_signs() {
    let key = sts_crypto::raw_sig::ephemeral_key_pair(Some("prime256v1"));
    let key = key.unwrap().private_key_to_pem_pkcs8().unwrap();
    let run = started(json!({
        "fedProvider": "apple", "fedProtocol": "oidc", "fedTeamId": "TEAM",
        "fedKeyId": "KEY", "fedClientSecret": "", "fedJwksUri": "/jwks",
        "fedClientSigningKey": String::from_utf8(key).unwrap(),
    }))
    .await;
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let more = json!({ "given_name": null, "email_verified": true });
    let token = run.id_token(&sent, &more).await;
    run.code("c", json!({ "id_token": token }));
    let user = r#"{"name":{"firstName":"Ann","lastName":"Ng"}}"#;
    let all = [("code", "c"), ("user", user)];
    let done = back(&run, &mut browser, &sent["state"], &all).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let ann = &run.linked("default")[0].attributes;
    assert_eq!(
        (&ann["givenname"][0], &ann["sn"][0]),
        (&"Ann".into(), &"Ng".into())
    );
    let (_, form) = run.partner.asked.lock().unwrap().clone();
    let form: HashMap<String, String> =
        url::form_urlencoded::parse(form.as_bytes())
            .into_owned()
            .collect();
    let claims = form["client_secret"].split('.').nth(1).unwrap();
    let claims = sts_crypto::b64::decode_loose(claims).unwrap();
    let claims: Json = serde_json::from_slice(&claims).unwrap();
    assert_eq!(
        (&claims["iss"], &claims["sub"]),
        (&json!("TEAM"), &json!("us"))
    );
    run.stop().await;
}
