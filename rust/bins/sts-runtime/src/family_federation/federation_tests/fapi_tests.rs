// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! A partner that is asked as a FAPI client asks, and one that is sent a
//! request object.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sts_crypto::jws::verify_jws;
use sts_crypto::keys::{JwsKey, KeyPolicy};

use super::*;

/// What a FAPI partner was sent.
#[derive(Default)]
pub(super) struct Seen {
    /// The parameters of each push that was accepted.
    pushed: Mutex<Vec<HashMap<String, String>>>,
    /// The `jti` of every assertion and proof.
    used: Mutex<Vec<String>>,
    /// The key the push was proven with.
    key: Mutex<Json>,
    /// What the token endpoint calls its token.
    kind: Mutex<String>,
}

type Parameters = HashMap<String, String>;

fn parsed(form: &str) -> Parameters {
    let all = url::form_urlencoded::parse(form.as_bytes());
    all.into_owned().collect()
}

fn claims(token: &str) -> Json {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&sts_crypto::b64::decode_as_node(part)).unwrap()
}

/// A proof that verifies under the key it names, for this address; a
/// refusal where it does not carry the nonce there is.
fn proven(
    partner: &Partner,
    headers: &HeaderMap,
    to: &str,
    nonce: &str,
) -> Result<Json, Box<Response>> {
    let proof = headers.get("dpop").unwrap().to_str().unwrap();
    let header = sts_federation::relying::jwt::header_of(proof).unwrap();
    assert_eq!(header["typ"], "dpop+jwt");
    let key = JwsKey::from_jwk(&header["jwk"]).unwrap();
    let alg = header["alg"].as_str().unwrap();
    let said = verify_jws(
        proof,
        &key,
        Some(&[alg]),
        &Default::default(),
        KeyPolicy::STRICT,
    )
    .unwrap();
    assert!(said["htu"].as_str().unwrap().ends_with(to), "{said}");
    once(partner, &said);
    if said["nonce"] != nonce {
        let no = (
            StatusCode::BAD_REQUEST,
            [
                ("dpop-nonce", nonce.to_string()),
                ("www-authenticate", "DPoP error=\"use_dpop_nonce\"".into()),
            ],
            Body(json!({ "error": "use_dpop_nonce" })),
        );
        return Err(Box::new(no.into_response()));
    }
    Ok(json!({ "jwk": header["jwk"], "ath": said["ath"] }))
}

fn once(partner: &Partner, said: &Json) {
    let id = said["jti"].as_str().unwrap().to_string();
    let mut used = partner.fapi.used.lock().unwrap();
    assert!(!used.contains(&id), "sent twice: {said}");
    used.push(id);
}

fn assertion(partner: &Partner, form: &Parameters) {
    assert_eq!(
        form["client_assertion_type"],
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    );
    let said = claims(&form["client_assertion"]);
    assert_eq!((&said["iss"], &said["sub"]), (&json!("us"), &json!("us")));
    once(partner, &said);
}

async fn push(
    State(partner): State<Arc<Partner>>,
    headers: HeaderMap,
    form: String,
) -> Response {
    let form = parsed(&form);
    assertion(&partner, &form);
    let by = match proven(&partner, &headers, "/par", "n-1") {
        Ok(by) => by,
        Err(no) => return *no,
    };
    *partner.fapi.key.lock().unwrap() = by["jwk"].clone();
    partner.fapi.pushed.lock().unwrap().push(form);
    let said = json!({ "request_uri": "urn:one", "expires_in": 60 });
    (StatusCode::CREATED, Body(said)).into_response()
}

async fn redeem(
    State(partner): State<Arc<Partner>>,
    headers: HeaderMap,
    form: String,
) -> Response {
    let form = parsed(&form);
    assertion(&partner, &form);
    let by = match proven(&partner, &headers, "/fapi/token", "n-2") {
        Ok(by) => by,
        Err(no) => return *no,
    };
    assert_eq!(by["jwk"], *partner.fapi.key.lock().unwrap());
    let mut tokens = partner.tokens.lock().unwrap()[&form["code"]].clone();
    tokens["token_type"] = json!(*partner.fapi.kind.lock().unwrap());
    tokens["access_token"] = json!("at");
    Body(tokens).into_response()
}

async fn profile(
    State(partner): State<Arc<Partner>>,
    headers: HeaderMap,
) -> Response {
    assert_eq!(headers["authorization"], "DPoP at");
    let by = match proven(&partner, &headers, "/fapi/userinfo", "n-3") {
        Ok(by) => by,
        Err(no) => return *no,
    };
    let hash = sts_crypto::secrets::credential_digest("at").unwrap();
    assert_eq!(by["ath"], hash);
    Body(json!({ "sub": "s-1", "phone_number": "+15550100" })).into_response()
}

async fn document(headers: HeaderMap) -> Response {
    let host = headers["host"].to_str().unwrap();
    let at = |path: &str| format!("http://{host}{path}");
    Body(json!({
        "issuer": at(""),
        "authorization_endpoint": at("/authorize"),
        "jwks_uri": at("/jwks"),
        "token_endpoint": at("/fapi/token"),
        "userinfo_endpoint": at("/fapi/userinfo"),
        "pushed_authorization_request_endpoint": at("/par"),
    }))
    .into_response()
}

#[tracing::instrument(level = "debug")]
pub(super) fn routes() -> axum::Router<Arc<Partner>> {
    axum::Router::new()
        .route("/.well-known/openid-configuration", get(document))
        .route("/par", post(push))
        .route("/fapi/token", post(redeem))
        .route("/fapi/userinfo", get(profile))
}

impl Run {
    /// Claims this service signed, checked under the keys it publishes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn ours(&self, token: &str, alg: &str) -> Json {
        let header = sts_federation::relying::jwt::header_of(token).unwrap();
        assert_eq!(header["typ"], "oauth-authz-req+jwt");
        let keys = self.stack.persistence.key_sets().unwrap();
        let set = keys.open("default").unwrap();
        let all = sts_store::key_sets::jwks_document(&set, None).unwrap();
        let mut all = all["keys"].as_array().unwrap().iter();
        let key = all.find(|one| one["kid"] == header["kid"]).unwrap();
        verify_jws(
            token,
            &JwsKey::from_jwk(key).unwrap(),
            Some(&[alg]),
            &Default::default(),
            KeyPolicy::STRICT,
        )
        .unwrap()
    }

    /// An answer in a JWT of the partner's.
    async fn answer(&self, by: &str, more: Json) -> String {
        let now = (sts_core::time::now_ms_f64() / 1000.0) as i64;
        let mut all = json!({
            "iss": self.peer, "aud": "us", "exp": now + 60, "code": "c",
        });
        for (name, value) in more.as_object().unwrap() {
            all[name] = value.clone();
        }
        let all = all.as_object_mut().unwrap();
        all.retain(|_, v| !v.is_null());
        let keys = self.stack.persistence.key_sets().unwrap();
        let set = keys.open_or_make(by).await.unwrap();
        let (key, kid) = set.signer_for("ES256", "Ed25519").unwrap();
        let options = SignOptions {
            algorithm: Some("ES256".into()),
            keyid: Some(kid),
            ..Default::default()
        };
        sign_jws(all, &key, &options).unwrap()
    }

    /// What was pushed for the flow that was begun last.
    async fn pushes(&self, browser: &mut Browser) -> Sent {
        let went = self.begun(browser, "").await;
        assert_eq!(went["request_uri"], "urn:one");
        assert_eq!(went["client_id"], "us");
        assert_eq!(went.0.len(), 2);
        let pushed = self.partner.fapi.pushed.lock().unwrap();
        Sent(pushed.last().unwrap().clone())
    }

    async fn fapi(units: bool, profile: &str) -> Run {
        let run = Run::start(units, json!({})).await;
        run.relationship(
            "default",
            json!({ "fedFapi": profile, "fedDiscovery": "TRUE",
                    "fedScope": "email",
                    "fedAttributeMap": ["phone_number=telephoneNumber"] }),
        );
        *run.partner.fapi.kind.lock().unwrap() = "DPoP".to_string();
        run
    }
}

async fn fapi_two(units: bool) {
    let run = Run::fapi(units, "2-security").await;
    let mut browser = Browser::default();
    let sent = run.pushes(&mut browser).await;
    assert_eq!(sent["scope"], "openid email");
    assert_eq!(sent["response_type"], "code");
    assert!(!sent.0.contains_key("request"));
    let token = run.id_token(&sent, &json!({})).await;
    run.code("c", json!({ "id_token": token }));

    let bare = run.back("", &sent, "c");
    let with = |iss: &str| format!("{bare}&iss={iss}");
    let done = browser.ask(&run, "GET", &with(&run.peer)).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert!(done.session().is_some());
    let ann = &run.linked("default")[0];
    assert_eq!(ann.attributes["telephonenumber"], ["+15550100"]);

    // An answer that names no issuer, or another.
    for to in [bare.clone(), with("https%3A%2F%2Fevil.example")] {
        let mut browser = Browser::default();
        let sent = run.pushes(&mut browser).await;
        let to = to.replace(
            to.split("state=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap(),
            &sent["state"],
        );
        let no = browser.ask(&run, "GET", &to).await;
        assert_eq!(no.status, 401, "{}", no.text);
        assert!(no.session().is_none());
    }

    // A token that is bound to nothing.
    *run.partner.fapi.kind.lock().unwrap() = "Bearer".to_string();
    let mut browser = Browser::default();
    let sent = run.pushes(&mut browser).await;
    let token = run.id_token(&sent, &json!({})).await;
    run.code("c", json!({ "id_token": token }));
    let to = format!("{}&iss={}", run.back("", &sent, "c"), run.peer);
    let no = browser.ask(&run, "GET", &to).await;
    assert_eq!(no.status, 502, "{}", no.text);
    assert!(no.session().is_none());
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fapi_2_partner_is_pushed_to_and_proven_to() {
    fapi_two(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fapi_2_partner_is_pushed_to_and_proven_to_in_units() {
    fapi_two(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_signing_partner_signs_its_answer() {
    let run = Run::fapi(false, "2-message-signing").await;
    let mut browser = Browser::default();
    let sent = run.pushes(&mut browser).await;
    let asked = run.ours(&sent["request"], "PS256");
    for name in ["state", "nonce", "redirect_uri", "code_challenge"] {
        assert_eq!(asked[name], sent[name], "{name}");
    }
    assert_eq!(asked["response_mode"], "jwt");
    assert_eq!(
        (&asked["iss"], &asked["aud"]),
        (&json!("us"), &json!(run.peer))
    );
    let token = run.id_token(&sent, &json!({})).await;
    run.code("c", json!({ "id_token": token }));
    let state = json!(sent["state"]);
    let acs = format!("/federation/acs/{FED}");

    let bad = [
        ("another signer", "acme", json!({ "state": state })),
        (
            "another client",
            THEIRS,
            json!({ "state": state, "aud": "x" }),
        ),
        (
            "another issuer",
            THEIRS,
            json!({ "state": state, "iss": "x" }),
        ),
        ("no state", THEIRS, json!({})),
        ("no end", THEIRS, json!({ "state": state, "exp": null })),
        ("ended", THEIRS, json!({ "state": state, "exp": 1000 })),
        ("nothing", THEIRS, json!({ "state": state, "code": null })),
    ];
    for (what, by, more) in bad {
        let to = format!("{acs}?response={}", run.answer(by, more).await);
        let no = browser.clone().ask(&run, "GET", &to).await;
        assert_eq!(no.status, 401, "{what}: {}", no.text);
        assert!(no.session().is_none(), "{what}");
    }
    let plain = format!("{}&iss={}", run.back("", &sent, "c"), run.peer);
    let no = browser.clone().ask(&run, "GET", &plain).await;
    assert_eq!(no.status, 401, "{}", no.text);

    // None of those spent the sign-in.
    let good = run.answer(THEIRS, json!({ "state": state })).await;
    let to = format!("{acs}?response={good}");
    let done = browser.clone().ask(&run, "GET", &to).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert!(done.session().is_some());
    let again = browser.ask(&run, "GET", &to).await;
    assert_eq!(again.status, 401);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_object_is_sent_or_fetched_once() {
    let run = Run::start(false, json!({})).await;
    run.relationship("default", json!({ "fedRequestObject": "request" }));
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let asked = run.ours(&sent["request"], "RS256");
    assert_eq!(asked["state"], sent["state"]);
    assert_eq!(asked["aud"], run.peer);

    run.relationship(
        "default",
        json!({ "fedRequestObject": "request_uri",
                "fedRequestObjectSigningAlg": "ES256" }),
    );
    let sent = run.begun(&mut browser, "").await;
    let at = sent["request_uri"]
        .strip_prefix("http://sts.example")
        .unwrap();
    let anybody = || Browser::default();
    let elsewhere = at.replace(FED, "another");
    assert_eq!(anybody().ask(&run, "GET", &elsewhere).await.status, 404);
    // A sign-in's own handle is no request object, and is still good.
    let own = format!("/federation/request/{FED}/{}", sent["state"]);
    assert_eq!(anybody().ask(&run, "GET", &own).await.status, 404);
    let got = anybody().ask(&run, "GET", at).await;
    assert_eq!(got.status, 200, "{}", got.text);
    assert!(got.head.contains("application/oauth-authz-req+jwt"));
    assert!(got.head.contains("no-store"));
    let asked = run.ours(got.text.trim(), "ES256");
    assert_eq!(asked["state"], sent["state"]);
    assert_eq!(anybody().ask(&run, "GET", at).await.status, 404);

    let token = run.id_token(&sent, &json!({})).await;
    run.code("c", json!({ "id_token": token }));
    let done = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
    assert_eq!(done.status, 303, "{}", done.text);
    run.stop().await;
}
