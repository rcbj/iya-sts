// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A person's connected accounts, asked as the portal asks: the code flow
//! with PKCE, a DPoP-bound token, and `/account-api/connected-accounts`.

use sts_crypto::{b64, random, secrets};

use super::*;

const SITE: &str = "http://sts.example";
const AT: &str = "/account-api/connected-accounts";
const OTHER: &str = "other";

fn drawn() -> String {
    b64::encode(&random::random_bytes(32).unwrap())
}

fn form(all: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(all)
        .finish()
}

fn query_of(address: &str) -> HashMap<String, String> {
    let at = url::Url::parse(address).unwrap();
    at.query_pairs().into_owned().collect()
}

/// The portal in a browser that is signed in.
struct Portal {
    browser: Browser,
    token: String,
}

impl Portal {
    async fn opened(run: &Run, mut browser: Browser) -> Portal {
        let shell = browser.ask(run, "GET", "/portal").await;
        assert_eq!(shell.status, 200, "{}", shell.head);
        let verifier = format!("{}{}", drawn(), drawn());
        let challenge = secrets::credential_digest(&verifier).unwrap();
        let back = format!("{SITE}/portal/callback");
        let api = format!("{SITE}/account-api");
        let asked = form(&[
            ("response_type", "code"),
            ("client_id", "sts-user-portal"),
            ("redirect_uri", &back),
            ("scope", "openid account:manage"),
            ("state", "s1"),
            ("nonce", "n1"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("resource", &api),
        ]);
        let to = format!("/oauth2/authorize?{asked}");
        let went = browser.ask(run, "GET", &to).await;
        assert!(went.location().starts_with(&back), "{}", went.head);
        let code = query_of(went.location())["code"].clone();
        let mut portal = Portal {
            browser,
            token: String::new(),
        };
        let asked = form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &back),
            ("client_id", "sts-user-portal"),
            ("code_verifier", &verifier),
            ("resource", &api),
        ]);
        let given = portal.sent(run, "POST", "/oauth2/token", &asked).await;
        assert_eq!(given.status, 200, "{}", given.text);
        let given: Json = serde_json::from_str(&given.text).unwrap();
        portal.token = given["access_token"].as_str().unwrap().to_string();
        portal
    }

    async fn proof(
        &self,
        run: &Run,
        method: &str,
        to: &str,
        nonce: &str,
    ) -> String {
        let keys = run.stack.persistence.key_sets().unwrap();
        let set = keys.open_or_make(THEIRS).await.unwrap();
        let (key, kid) = set.signer_for("ES256", "Ed25519").unwrap();
        let known = run.partner.keys.lock().unwrap().clone();
        let mut all = known["keys"].as_array().unwrap().iter();
        let jwk = all.find(|k| k["kid"] == json!(kid)).unwrap();
        let public = json!({ "kty": jwk["kty"], "crv": jwk["crv"],
                             "x": jwk["x"], "y": jwk["y"] });
        let mut header = Map::new();
        header.insert("typ".into(), json!("dpop+jwt"));
        header.insert("jwk".into(), public);
        let mut claims = json!({ "jti": drawn(), "htm": method,
                                 "htu": format!("{SITE}{to}") });
        if !self.token.is_empty() {
            let hash = secrets::credential_digest(&self.token).unwrap();
            claims["ath"] = json!(hash);
        }
        if !nonce.is_empty() {
            claims["nonce"] = json!(nonce);
        }
        let options = SignOptions {
            algorithm: Some("ES256".into()),
            header,
            ..Default::default()
        };
        sign_jws(claims.as_object().unwrap(), &key, &options).unwrap()
    }

    /// Sent with the token and a proof, and again where a nonce is asked
    /// for.
    async fn sent(
        &mut self,
        run: &Run,
        method: &str,
        to: &str,
        body: &str,
    ) -> Answer {
        let by = format!("DPoP {}", self.token);
        let mut nonce = String::new();
        loop {
            let proof = self.proof(run, method, to, &nonce).await;
            let mut more = vec![("DPoP", proof.as_str())];
            if !self.token.is_empty() {
                more.push(("Authorization", by.as_str()));
            }
            let got =
                self.browser.send_with(run, method, to, body, &more).await;
            let fresh = got.head.lines().find_map(|line| {
                let (name, value) = line.split_once(": ")?;
                let is = name.eq_ignore_ascii_case("dpop-nonce");
                is.then(|| value.to_string())
            });
            let refused = [400, 401].contains(&got.status);
            match fresh.filter(|_| refused && nonce.is_empty()) {
                Some(fresh) => nonce = fresh,
                None => return got,
            }
        }
    }

    async fn seen(&mut self, run: &Run) -> Json {
        let got = self.sent(run, "GET", AT, "").await;
        assert_eq!(got.status, 200, "{}", got.text);
        serde_json::from_str(&got.text).unwrap()
    }

    async fn act(&mut self, run: &Run, action: &str, id: &str) -> (u16, Json) {
        let body = json!({ "action": action, "id": id }).to_string();
        let got = self.sent(run, "POST", AT, &body).await;
        assert!(!got.text.contains("STS-"), "a code was sent: {}", got.text);
        let said = serde_json::from_str(&got.text);
        (got.status, said.unwrap_or(Json::Null))
    }

    /// Begins to connect a provider: what it was sent.
    async fn begins(&mut self, run: &Run, id: &str) -> Sent {
        let (status, said) = self.act(run, "connect", id).await;
        assert_eq!(status, 200, "{said}");
        let to = said["location"].as_str().unwrap_or_else(|| {
            panic!("no address: {said}");
        });
        assert!(to.starts_with(&run.peer), "{to}");
        Sent(query_of(to))
    }
}

async fn answered(
    run: &Run,
    browser: &mut Browser,
    sent: &Sent,
    subject: &str,
) -> Answer {
    let token = run.id_token(sent, &json!({ "sub": subject })).await;
    run.code(subject, json!({ "id_token": token }));
    let state = &sent["state"];
    let to = format!("/federation/acs/{OTHER}?code={subject}&state={state}");
    browser.ask(run, "GET", &to).await
}

async fn with_two_providers(units: bool) -> Run {
    let on = json!({ "federation": { "consumerProviders": true } });
    let run = Run::start(units, on).await;
    for id in [FED, OTHER] {
        run.relationship(
            "default",
            json!({ "cn": id, "fedId": id, "fedName": id,
                    "fedProvider": "google" }),
        );
    }
    run
}

fn connected(view: &Json) -> Vec<&str> {
    let all = view["providers"].as_array().unwrap().iter();
    all.filter(|one| one["connected"] == true)
        .map(|one| one["id"].as_str().unwrap())
        .collect()
}

async fn connects_and_disconnects(units: bool) {
    let run = with_two_providers(units).await;
    let mut browser = Browser::default();
    let done = run.signs_in(&mut browser, json!({})).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let mut ann = Portal::opened(&run, browser).await;
    let seen = ann.seen(&run).await;
    assert_eq!(seen["providers"].as_array().unwrap().len(), 2, "{seen}");
    assert_eq!(connected(&seen), [FED]);

    // The one way in there is stays, and what is not theirs is not theirs.
    assert_eq!(ann.act(&run, "disconnect", FED).await.0, 409);
    assert_eq!(ann.act(&run, "disconnect", OTHER).await.0, 400);
    assert_eq!(ann.act(&run, "connect", "nobody").await.0, 400);
    assert_eq!(connected(&ann.seen(&run).await), [FED]);

    // The provider's answer in another browser connects nobody.
    let sent = ann.begins(&run, OTHER).await;
    let mut else_where = Browser::default();
    let no = answered(&run, &mut else_where, &sent, "s-9").await;
    assert!(no.location().contains("problem="), "{}", no.head);
    assert!(no.session().is_none(), "{}", no.head);
    assert_eq!(connected(&ann.seen(&run).await), [FED]);

    // An account of the provider's that is somebody else's here.
    let mut bob = Browser::default();
    let to = format!("/federation/login/{OTHER}");
    let went = bob.ask(&run, "GET", &to).await;
    let sent = Sent(query_of(went.location()));
    let done = answered(&run, &mut bob, &sent, "s-bob").await;
    assert!(done.session().is_some(), "{} {}", done.status, done.text);
    let sent = ann.begins(&run, OTHER).await;
    let no = answered(&run, &mut ann.browser, &sent, "s-bob").await;
    assert!(no.location().contains("problem="), "{}", no.head);
    assert_eq!(connected(&ann.seen(&run).await), [FED]);

    // In the browser it was begun in.
    let sent = ann.begins(&run, OTHER).await;
    let done = answered(&run, &mut ann.browser, &sent, "s-9").await;
    assert_eq!(done.status, 303, "{}", done.text);
    let to = format!("{SITE}/portal/connected-accounts?done={OTHER}");
    assert_eq!(done.location(), to);
    assert!(done.session().is_none(), "{}", done.head);
    assert_eq!(connected(&ann.seen(&run).await).len(), 2);

    // Both taken away at once: one stays, whichever it is.
    let mut same = Portal {
        browser: ann.browser.clone(),
        token: ann.token.clone(),
    };
    let (x, y) = tokio::join!(
        ann.act(&run, "disconnect", FED),
        same.act(&run, "disconnect", OTHER)
    );
    // Taking the first away ends the session it opened, which is the one
    // that asks: the other request is then nobody's rather than refused.
    let mut said = [x.0, y.0];
    said.sort_unstable();
    assert_eq!(said[0], 200, "{} {}", x.1, y.1);
    assert!([401, 409].contains(&said[1]), "{} {}", x.1, y.1);
    let who = run.linked("default");
    let hers = who
        .iter()
        .find(|one| !one.attributes["federationlink"][0].ends_with(" s-bob"));
    assert_eq!(hers.unwrap().attributes["federationlink"].len(), 1);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_connects_a_provider_and_keeps_a_way_in() {
    connects_and_disconnects(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_connects_a_provider_and_keeps_a_way_in_in_units() {
    connects_and_disconnects(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connecting_asks_for_a_sign_in_as_recent_as_the_realm_says() {
    let run = with_two_providers(true).await;
    let mut browser = Browser::default();
    let then = (sts_core::time::now_ms_f64() / 1000.0) as i64 - 1800;
    let done = run
        .signs_in(&mut browser, json!({ "auth_time": then }))
        .await;
    assert_eq!(done.status, 303, "{}", done.text);
    let mut ann = Portal::opened(&run, browser).await;
    let (status, said) = ann.act(&run, "connect", OTHER).await;
    assert_eq!(status, 200, "{said}");
    assert_eq!(said["ok"], false, "{said}");
    let step_up = json!({ "prompt": "login", "maxAge": 600 });
    assert_eq!(said["stepUp"], step_up, "{said}");

    let minutes = "federation.connectRecentAuthMinutes";
    run.stack.settings.set_override(minutes, json!(60)).unwrap();
    let sent = ann.begins(&run, OTHER).await;

    // The sign-in it was begun from has ended.
    let sessions = &run.stack.signin.sessions;
    for (sid, _) in sessions.store().in_realm("default").pick(|_, _| true) {
        sessions.store().in_realm("default").delete(&sid);
    }
    let no = answered(&run, &mut ann.browser, &sent, "s-9").await;
    assert!(no.location().contains("problem="), "{}", no.head);
    let links = &run.linked("default")[0].attributes["federationlink"];
    assert_eq!(links.len(), 1);
    run.stop().await;
}
