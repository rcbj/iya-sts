// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET` and `POST /account-api/gnap`, with the token the portal is given:
//! the code flow with PKCE, and a key of the browser's own.

use sts_core::errors::codes;

use super::*;

/// The portal in one person's browser.
pub(super) struct Portal {
    pub(super) api: String,
    key: Client,
    token: String,
}

impl Portal {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn signed_in(
        on: &Service,
        realm: &str,
        who: &str,
    ) -> Portal {
        let base = format!("{}{realm}", on.base);
        let browser = Browser::default();
        // The shell, and not the chooser of a realm: its address becomes the
        // client's.
        let shell = browser
            .get(on, &format!("{base}/portal?realm=default"))
            .await;
        assert_eq!(shell.status, 200);
        let verifier = format!("{}{}", drawn(), drawn());
        let back = format!("{base}/portal/callback");
        let at = authorization(&base, &verifier);
        browser.sign_in_as(on, realm, &at, who).await;
        let sent = browser.get(on, &at).await;
        let sent = sent.header("location");
        assert!(sent.starts_with(&back), "{sent}");
        let sent = url::Url::parse(sent).unwrap();
        let sent: HashMap<_, _> = sent.query_pairs().into_owned().collect();

        let mut portal = Portal {
            api: format!("{base}/account-api"),
            key: Client::new("dpop"),
            token: String::new(),
        };
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &sent["code"])
            .append_pair("redirect_uri", &back)
            .append_pair("client_id", "sts-user-portal")
            .append_pair("code_verifier", &verifier)
            .append_pair("resource", &portal.api)
            .finish();
        let mut ask = Ask::get(&format!("{base}/oauth2/token"));
        ask.method = "POST".into();
        ask.set("Content-Type", "application/x-www-form-urlencoded");
        ask.body = form.into_bytes();
        let given = portal.sent(on, ask).await.ok();
        assert_eq!(given["token_type"], "DPoP", "{given}");
        portal.token = token_named(&given);
        portal
    }

    fn proof(&self, ask: &Ask, nonce: &str) -> String {
        let public = json!({ "kty": "EC", "crv": "P-256",
                             "x": self.key.jwk["x"], "y": self.key.jwk["y"] });
        let header = json!({ "typ": "dpop+jwt", "alg": "ES256",
                             "jwk": public });
        let to = ask.url.split('?').next().unwrap();
        let mut claims = json!({ "jti": drawn(), "htm": ask.method,
                                 "htu": to, "iat": now() });
        if !self.token.is_empty() {
            let digest = sha256(self.token.as_bytes());
            claims["ath"] = json!(b64::encode(&digest));
        }
        if !nonce.is_empty() {
            claims["nonce"] = json!(nonce);
        }
        let part = |of: Json| b64::encode(of.to_string().as_bytes());
        let input = format!("{}.{}", part(header), part(claims));
        let made = b64::encode(&self.key.sign(input.as_bytes()));
        format!("{input}.{made}")
    }

    /// Sends it with the token and a proof, and again where a nonce is
    /// asked for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn sent(&self, on: &Service, mut ask: Ask) -> Answer {
        if !self.token.is_empty() {
            ask.set("Authorization", &format!("DPoP {}", self.token));
        }
        ask.set("DPoP", &self.proof(&ask, ""));
        let got = on.send(&ask).await;
        let nonce = got.header("dpop-nonce").to_string();
        if ![400, 401].contains(&got.status) || nonce.is_empty() {
            return got;
        }
        if !got.text.contains("nonce")
            && !got.header("www-authenticate").contains("use_dpop_nonce")
        {
            return got;
        }
        ask.set("DPoP", &self.proof(&ask, &nonce));
        on.send(&ask).await
    }

    async fn grants(&self, on: &Service) -> Json {
        let url = format!("{}/gnap", self.api);
        self.sent(on, Ask::get(&url)).await.ok()
    }

    async fn end(&self, on: &Service, grant: &str) -> Answer {
        let url = format!("{}/gnap", self.api);
        let body = json!({ "grant": grant });
        let got = self.sent(on, Ask::json("POST", &url, &body)).await;
        assert!(!got.text.contains("STS-"), "a code was sent: {}", got.text);
        got
    }
}

fn token_named(given: &Json) -> String {
    given["access_token"].as_str().unwrap().to_string()
}

/// A grant that somebody approves, and its token.
async fn approved(on: &Service, realm: &str, client: &Client) -> String {
    let finish = json!({ "method": "redirect", "uri": FINISH, "nonce": "n0" });
    let body = asking(client, &["redirect"], Some(finish));
    let ask = client.ask("POST", &on.grant(realm), &body);
    let pending = on.send(&client.proved(ask, None)).await.ok();
    let start = pending["interact"]["redirect"].as_str().unwrap();
    let owner = Browser::default();
    let page = owner.approval(on, realm, start).await;
    let yes = owner.answering(on, &page, "allow").await;
    let done = on.send(&yes).await.ok();
    let back = finished(done["location"].as_str().unwrap());
    let (uri, token) = continuing(&pending);
    let with = json!({ "interact_ref": back["interact_ref"] });
    let ask = client.ask("POST", &uri, &with);
    token_of(&on.send(&client.proved(ask, Some(&token))).await.ok())
}

/// How many requests were refused as naming no grant of the person's.
fn told_none(on: &Service, realm: &str) -> usize {
    told(on, realm, |row| {
        row.error_code == codes::STS_PORTAL_0163.as_str()
    })
}

async fn a_person_ends_their_own(atomic: bool, realm: &str) {
    let on = with_portal(atomic).await;
    let rs = on.guarded(realm).await;
    // Two clients: one that was approved is remembered, and not asked for.
    let mut tokens = Vec::new();
    for name in ["web", "tv"] {
        let client = Client::new("httpsig");
        let finish = json!({ "gnapFinishUri": [FINISH] });
        on.entry(realm, name, "gnap-client", &client, finish).await;
        tokens.push(approved(&on, realm, &client).await);
    }
    let (kept, ended) = (&tokens[0], &tokens[1]);

    let olive = Portal::signed_in(&on, realm, "olive").await;
    let otto = Portal::signed_in(&on, realm, "otto").await;
    let seen = olive.grants(&on).await;
    assert_eq!(
        (&seen["user"], &seen["total"]),
        (&"olive".into(), &2.into())
    );
    assert_eq!(seen["rows"][0]["revocable"], true, "{seen}");
    let none = otto.grants(&on).await;
    assert_eq!((&none["user"], &none["total"]), (&"otto".into(), &0.into()));

    let ids: Vec<&str> = seen["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    let before = told_none(&on, realm);
    for id in &ids {
        let got = otto.end(&on, id).await;
        assert_eq!(got.status, 400, "{}", got.text);
        assert_eq!(got.json()["view"]["total"], 0);
    }
    assert_eq!(told_none(&on, realm), before + 2);
    assert!(on.active(realm, &rs, kept).await);
    assert!(on.active(realm, &rs, ended).await);

    // Their own, once: the token of that grant goes, and no other's.
    let done = olive.end(&on, ids[0]).await.ok();
    assert_eq!(done["ok"], true, "{done}");
    let live = [
        on.active(realm, &rs, kept).await,
        on.active(realm, &rs, ended).await,
    ];
    assert_eq!(live.iter().filter(|live| **live).count(), 1);
    let got = olive.end(&on, ids[0]).await;
    assert_eq!(got.status, 400, "{}", got.text);
    assert_eq!(told_none(&on, realm), before + 3);
    let done = olive.end(&on, ids[1]).await.ok();
    assert_eq!(done["ok"], true, "{done}");
    assert!(!on.active(realm, &rs, kept).await);
    assert!(!on.active(realm, &rs, ended).await);
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_sees_and_ends_their_own_grants_and_nobody_elses() {
    for atomic in [false, true] {
        for realm in ["", "/realm/own"] {
            Box::pin(a_person_ends_their_own(atomic, realm)).await;
        }
    }
}

/// The claims an application's entry configures are in its tokens, about the
/// person who approved, and in no other application's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_applications_own_claims_are_in_its_tokens_alone() {
    let on = Service::start(plain(false)).await;
    let claims = |token: &str| -> Json {
        let part = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&b64::decode_loose(part).unwrap()).unwrap()
    };
    for realm in ["", "/realm/acme"] {
        on.guarded(realm).await;
        let (mine, other) = (Client::new("httpsig"), Client::new("httpsig"));
        for (id, client) in [("mine", &mine), ("other", &other)] {
            let back = json!({ "gnapFinishUri": [FINISH] });
            on.entry(realm, id, "gnap-client", client, back).await;
        }
        for (name, value) in [("tenant", "blue"), ("uid", "${username}")] {
            let row = json!({ "application": "mine", "name": name,
                              "set": "gnap_access_token", "value": value });
            on.manage(realm, "applications/set-custom-claim", row).await;
        }
        let of_mine = claims(&approved(&on, realm, &mine).await);
        assert_eq!(of_mine["tenant"], "blue", "{of_mine}");
        assert_eq!(of_mine["uid"], "olive", "{of_mine}");
        let of_other = claims(&approved(&on, realm, &other).await);
        assert!(of_other.get("tenant").is_none(), "{of_other}");
        assert!(of_other.get("uid").is_none(), "{of_other}");
    }
    on.stop().await;
}
