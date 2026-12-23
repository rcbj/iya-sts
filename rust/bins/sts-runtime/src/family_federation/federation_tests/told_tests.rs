// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A sign-in through the AT Protocol, and what Apple says of an account.

use super::*;

/// A server of the AT Protocol, the directory of DIDs and somebody's data
/// server, on one port.
#[derive(Default)]
struct Bluesky {
    at: Mutex<String>,
    /// Whom the data server names as its authorization server.
    names: Mutex<String>,
    /// The forms and the proofs it was sent.
    seen: Mutex<Vec<(String, Json)>>,
    listed: Mutex<Option<Json>>,
    /// What replaces a member of the token response.
    answer: Mutex<Json>,
}

const DID: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";

type Serving = tokio::task::JoinHandle<()>;
type Sky = State<Arc<Bluesky>>;

/// The claims of a proof that verifies under the key it carries.
fn proven(headers: &HeaderMap) -> Json {
    let proof = headers["dpop"].to_str().unwrap();
    let part = |n: usize| {
        let text = proof.split('.').nth(n).unwrap();
        serde_json::from_slice::<Json>(&sts_crypto::b64::decode_as_node(text))
            .unwrap()
    };
    let head = part(0);
    assert_eq!(head["typ"], "dpop+jwt");
    assert!(head["jwk"].get("d").is_none());
    let key = sts_crypto::keys::JwsKey::from_jwk(&head["jwk"]).unwrap();
    let checks = sts_crypto::jws::ClaimChecks {
        issuer: None,
        audience: Vec::new(),
        clock_tolerance: 5,
        now: None,
    };
    let strict = sts_crypto::keys::KeyPolicy::STRICT;
    sts_crypto::jws::verify_jws(proof, &key, Some(&["ES256"]), &checks, strict)
        .unwrap();
    part(1)
}

fn asks_again(
    sky: &Bluesky,
    headers: &HeaderMap,
    form: String,
) -> Option<Told> {
    let proof = proven(headers);
    let again = proof["nonce"] != "n-1";
    sky.seen.lock().unwrap().push((form, proof));
    again.then(|| {
        let no = json!({ "error": "use_dpop_nonce" });
        (axum::http::StatusCode::BAD_REQUEST, Body(no))
    })
}

const NONCE: [(&str, &str); 1] = [("dpop-nonce", "n-1")];

async fn bluesky(at: TcpListener) -> (Arc<Bluesky>, String, Serving) {
    let sky = Arc::new(Bluesky::default());
    let metadata = |State(sky): Sky| async move {
        let at = sky.at.lock().unwrap().clone();
        let mut out = json!({
            "issuer": at,
            "pushed_authorization_request_endpoint": format!("{at}/par"),
            "authorization_endpoint": format!("{at}/authorize"),
            "token_endpoint": format!("{at}/token"),
        });
        if let Some(listed) = sky.listed.lock().unwrap().clone() {
            out["dpop_signing_alg_values_supported"] = listed;
        }
        Body(out)
    };
    let par = |State(sky): Sky, headers: HeaderMap, form: String| async move {
        let no = asks_again(&sky, &headers, form);
        let ok = json!({ "request_uri": "urn:r:1" });
        let ok = (axum::http::StatusCode::CREATED, Body(ok));
        (NONCE, no.unwrap_or(ok))
    };
    let tokens = |State(sky): Sky, headers: HeaderMap, form: String| async move {
        let no = asks_again(&sky, &headers, form);
        let mut ok = json!({ "sub": DID, "scope": "atproto",
                             "token_type": "DPoP", "access_token": "a" });
        for (name, value) in sky.answer.lock().unwrap().as_object().unwrap() {
            ok[name] = value.clone();
        }
        (NONCE, no.unwrap_or((axum::http::StatusCode::OK, Body(ok))))
    };
    let person = |State(sky): Sky| async move {
        let at = sky.at.lock().unwrap().clone();
        Body(json!({ "id": DID, "service": [
            { "id": "#atproto_pds", "serviceEndpoint": at }] }))
    };
    let resource = |State(sky): Sky| async move {
        let named = sky.names.lock().unwrap().clone();
        Body(json!({ "authorization_servers": [named] }))
    };
    let profile = || async { Body(json!({ "displayName": "Ann of Sky" })) };
    let theirs = axum::Router::new()
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/.well-known/oauth-protected-resource", get(resource))
        .route("/par", post(par))
        .route("/token", post(tokens))
        .route("/profile", get(profile))
        .route("/plc/{did}", get(person))
        .with_state(sky.clone());
    let here = format!("http://{}", at.local_addr().unwrap());
    sky.at.lock().unwrap().clone_from(&here);
    sky.names.lock().unwrap().clone_from(&here);
    *sky.answer.lock().unwrap() = json!({});
    let serving = tokio::spawn(async move {
        axum::serve(at, theirs).await.unwrap();
    });
    (sky, here, serving)
}

async fn signs_in_through_bluesky(units: bool) {
    let at = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (sky, at, serving) = bluesky(at).await;
    let on = json!({ "federation": {
        "consumerProviders": true,
        "atprotoPlcDirectory": format!("{at}/plc/"),
    } });
    let mut run = Run::start(units, on).await;
    run.serving.push(serving);
    run.relationship(
        "default",
        json!({ "fedProtocol": "oauth2", "fedProvider": "bluesky",
                "fedCategory": "consumer", "fedJwksUri": "",
                "fedPeer": at, "fedSsoUrl": format!("{at}/authorize"),
                "fedTokenUrl": format!("{at}/token"),
                "fedUserinfoUrl": format!("{at}/profile"),
                "fedClientId": "atproto-client-metadata",
                "fedClientSecret": "", "fedScope": "atproto" }),
    );
    let client = format!("/federation/atproto/client/{FED}");
    let said = Browser::default().ask(&run, "GET", &client).await;
    assert_eq!(said.status, 200, "{}", said.text);
    let said: Json = serde_json::from_str(&said.text).unwrap();
    let us = format!("http://sts.example{client}");
    assert_eq!(said["client_id"], us.as_str());

    let login = format!("/federation/login/{FED}");
    let goes = async |iss: &str| {
        let mut browser = Browser::default();
        let went = browser.ask(&run, "GET", &login).await;
        assert_eq!(went.status, 302, "{}", went.text);
        let to = url::Url::parse(went.location()).unwrap();
        let sent: HashMap<String, String> =
            to.query_pairs().into_owned().collect();
        assert_eq!(sent["client_id"], us);
        assert_eq!(sent["request_uri"], "urn:r:1");
        assert_eq!(sent.len(), 2);
        let (form, proof) = sky.seen.lock().unwrap().last().unwrap().clone();
        assert_eq!(proof["htu"], format!("{at}/par"));
        let pushed: HashMap<String, String> =
            url::form_urlencoded::parse(form.as_bytes())
                .into_owned()
                .collect();
        assert_eq!(pushed["code_challenge_method"], "S256");
        let back = format!(
            "/federation/acs/{FED}?code=c&state={}&iss={iss}",
            pushed["state"]
        );
        browser.ask(&run, "GET", &back).await
    };
    let done = goes(&at).await;
    assert!(done.session().is_some(), "{} {}", done.status, done.text);
    let ann = &run.linked("default")[0];
    assert!(ann.attributes["federationlink"][0].ends_with(DID));

    // Who is named is believed only where their own server says so.
    let no = goes("https://evil.example").await;
    assert_eq!((no.status, no.session()), (401, None), "{}", no.text);
    for bad in [
        json!({ "sub": "did:web:evil.example" }),
        json!({ "sub": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" }),
        json!({ "scope": "other" }),
        json!({ "token_type": "Bearer" }),
    ] {
        *sky.answer.lock().unwrap() = bad.clone();
        let no = goes(&at).await;
        assert_eq!((no.status, no.session()), (401, None), "{bad}");
    }
    *sky.answer.lock().unwrap() = json!({});
    *sky.names.lock().unwrap() = "https://another.example".into();
    let no = goes(&at).await;
    assert_eq!((no.status, no.session()), (401, None), "{}", no.text);

    // A server that reads no proof of ours is not sent one.
    *sky.listed.lock().unwrap() = Some(json!(["ES384"]));
    let before = sky.seen.lock().unwrap().len();
    let no = Browser::default().ask(&run, "GET", &login).await;
    assert_eq!(no.status, 502);
    assert_eq!(sky.seen.lock().unwrap().len(), before);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bluesky_names_somebody_their_own_server_vouches_for() {
    signs_in_through_bluesky(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bluesky_names_somebody_their_own_server_vouches_for_in_units() {
    signs_in_through_bluesky(true).await;
}

async fn told_by_apple(units: bool) {
    let on = json!({ "federation": { "consumerProviders": true } });
    let run = Run::start(units, on).await;
    // The account signs in as any OpenID Connect partner's does.
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let token = run.id_token(&sent, &json!({})).await;
    run.code("c", json!({ "id_token": token }));
    let done = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let at = format!("/federation/notifications/{FED}");
    let live = || {
        let store = run.stack.signin.sessions.store().in_realm("default");
        store.pick(|_, row| !row["user"].is_null()).len()
    };
    assert_eq!(live(), 1);
    let no = Browser::default()
        .send(&run, "POST", &at, "payload=x")
        .await;
    assert_eq!(no.status, 404, "{}", no.text);
    run.relationship(
        "default",
        json!({ "fedProvider": "apple", "fedCategory": "consumer",
                "fedTeamId": "T", "fedKeyId": "K",
                "fedClientSigningKey": "not used here" }),
    );
    let told = async |kind: &str, jti: &str, more: Json| {
        let events = json!({ "type": kind, "sub": "s-1" }).to_string();
        let mut claims = json!({ "events": events, "jti": jti, "nonce": null });
        for (name, value) in more.as_object().unwrap() {
            claims[name] = value.clone();
        }
        run.id_token(&sent, &claims).await
    };
    let post = async |token: &str| {
        let form = format!("payload={token}");
        Browser::default()
            .send(&run, "POST", &at, &form)
            .await
            .status
    };
    assert_eq!(
        post(&told("email-disabled", "1", json!({})).await).await,
        200
    );
    assert_eq!(run.linked("default").len(), 1);
    for bad in [
        json!({ "aud": "another" }),
        json!({ "iss": "https://evil.example" }),
        json!({ "exp": 1000 }),
        json!({ "jti": null }),
        json!({ "events": null }),
        json!({ "exp": null, "iat": 1000 }),
    ] {
        let token = told("account-delete", "2", bad.clone()).await;
        assert_eq!(post(&token).await, 400, "{bad}");
    }
    let whole = told("account-delete", "3", json!({})).await;
    let forged = format!("{}x", &whole[..whole.len() - 5]);
    assert_eq!(post(&forged).await, 400);
    assert_eq!((run.linked("default").len(), live()), (1, 1));
    let (one, two) = tokio::join!(post(&whole), post(&whole));
    assert_eq!(one.min(two), 200);
    assert_eq!(one.max(two), 400);
    assert_eq!(run.linked("default").len(), 0);
    run.sessions_come_to(0).await;
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apple_says_once_that_an_account_is_gone() {
    told_by_apple(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apple_says_once_that_an_account_is_gone_in_units() {
    told_by_apple(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_came_only_through_a_partner_and_stays_away_is_disabled() {
    let run = Run::start(false, json!({})).await;
    let mut browser = Browser::default();
    let done = run.signs_in(&mut browser, json!({})).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let job = "federation.provision-idle";
    let seen = |at: &str, more: &[(&str, &str)]| {
        let mut ann = run.linked("default")[0].clone();
        ann.attributes
            .insert("federationlastseen".into(), vec![at.into()]);
        for (name, value) in more {
            ann.attributes
                .insert(name.to_string(), vec![value.to_string()]);
        }
        let key = ann.dn.to_lowercase();
        run.stack.directory.apply_entry("default", &key, Some(ann));
    };
    seen("20200101000000Z", &[]);
    // Nobody is, where the relationship does not say so.
    assert_eq!(run.works(job).await["disabled"], 0);
    run.relationship("default", json!({ "fedProvisionIdleMinutes": "60" }));
    let now = sts_core::time::now_ms_f64() / 1000.0;
    let now = sts_directory::ports::generalized_time_of(now as i64);
    seen(&now, &[]);
    assert_eq!(run.works(job).await["disabled"], 0);
    seen("20200101000000Z", &[("userpassword", "{X}x")]);
    assert_eq!(run.works(job).await["disabled"], 0);
    seen("20200101000000Z", &[("userpassword", "")]);
    assert_eq!(run.works(job).await["disabled"], 1);
    let ann = &run.linked("default")[0];
    assert!(ann.attributes.contains_key("pwdaccountlockedtime"));
    let live = run.stack.signin.sessions.store().in_realm("default");
    assert!(live.pick(|_, row| !row["user"].is_null()).is_empty());
    assert_eq!(run.works(job).await["disabled"], 0);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_brings_no_more_people_than_it_may() {
    let run = Run::start(false, json!({})).await;
    run.relationship("default", json!({ "fedProvisionCap": "1" }));
    let comes = async |sub: &str| {
        let mail = format!("{sub}@partner.example");
        let who = json!({ "sub": sub, "email": mail });
        run.signs_in(&mut Browser::default(), who).await.status
    };
    assert_eq!(comes("s-1").await, 303);
    assert_eq!(comes("s-2").await, 403);
    assert_eq!(run.linked("default").len(), 1);
    // Who is here already still signs in.
    assert_eq!(comes("s-1").await, 303);
    run.stop().await;
}

async fn signed_out(units: bool) {
    let run = Run::start(units, json!({})).await;
    let at = format!("/federation/backchannel-logout/{FED}");
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let token = run.id_token(&sent, &json!({ "sid": "their-1" })).await;
    run.code("c", json!({ "id_token": token }));
    let done = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let live = || {
        let store = run.stack.signin.sessions.store().in_realm("default");
        store.pick(|_, row| !row["user"].is_null()).len()
    };
    let event = "http://schemas.openid.net/event/backchannel-logout";
    let says = async |by: &str, jti: &str, more: Json| {
        let mut claims = json!({ "events": { event: {} }, "jti": jti,
                                 "sid": "their-1", "nonce": null });
        for (name, value) in more.as_object().unwrap() {
            claims[name] = value.clone();
        }
        run.signed(by, &sent, &claims).await
    };
    let post = async |token: &str| {
        let form = format!("logout_token={token}");
        Browser::default().send(&run, "POST", &at, &form).await
    };
    // The sign-in's own ID Token signs nobody out.
    assert_eq!(post(&token).await.status, 400);
    for (by, more) in [
        ("acme", json!({})),
        (THEIRS, json!({ "aud": "another" })),
        (THEIRS, json!({ "iss": "https://evil.example" })),
        (THEIRS, json!({ "iat": 1000 })),
        (THEIRS, json!({ "nonce": "n" })),
        (THEIRS, json!({ "sid": null, "sub": null })),
    ] {
        let no = post(&says(by, "1", more.clone()).await).await;
        assert_eq!(no.status, 400, "{more}");
        let said: Json = serde_json::from_str(&no.text).unwrap();
        assert_eq!(said["error"], "invalid_request");
    }
    // One that verifies and names nobody here is answered as done.
    let other = says(THEIRS, "2", json!({ "sid": "their-2" })).await;
    assert_eq!(post(&other).await.status, 200);
    let other = says(THEIRS, "3", json!({ "sub": "s-2" })).await;
    assert_eq!(post(&other).await.status, 200);
    assert_eq!(live(), 1);
    // A partner whose sign-out is not taken.
    run.relationship("default", json!({ "fedAcceptSignout": "FALSE" }));
    let whole = says(THEIRS, "4", json!({})).await;
    assert_eq!(post(&whole).await.status, 400);
    assert_eq!(live(), 1);
    run.relationship("default", json!({}));
    let (one, two) = tokio::join!(post(&whole), post(&whole));
    let both = (one.status.min(two.status), one.status.max(two.status));
    assert_eq!(both, (200, 400));
    assert_eq!(live(), 0);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_signs_its_own_session_out_once() {
    signed_out(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_signs_its_own_session_out_once_in_units() {
    signed_out(true).await;
}
