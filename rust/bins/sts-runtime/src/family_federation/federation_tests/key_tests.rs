// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The keys a relationship holds: the one a partner encrypts to, and the
//! certificate this service presents to one.

use sts_crypto::jwe;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_tls::policy::{policy_for, ClientAuth, ListenerKind};

use super::*;
use crate::listener::{build_context, TlsListener};

impl Run {
    /// An act of an administrator's, in this realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn acts(
        &self,
        realm: &str,
        action: &str,
        body: Json,
    ) -> Answered {
        let query = Default::default();
        let asked = Asked {
            operation_id: "",
            family: "federation",
            path: "/admin-api/federation/:action",
            action,
            query: &query,
            body: &body,
            caller: None,
            base: "http://sts.example",
            setup: None,
        };
        let one = self.stack.registry.get(realm).unwrap();
        let families = &self.stack.families;
        sts_core::realm::run_sync(one, || families.admin(&asked)).unwrap()
    }

    /// One run of a job of the family's, in the default realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn works(&self, id: &str) -> Json {
        let jobs = self.stack.families.jobs();
        let job = jobs.into_iter().find(|one| one.id == id).unwrap();
        let run = job.run.unwrap();
        let context = sts_cluster::schedule::RunContext {
            realm: "default".into(),
            run_id: "one".into(),
            trigger: "test".into(),
            params: Json::Null,
            still_owner: Arc::new(|| true),
            now_ms: Arc::new(sts_core::time::now_ms_f64),
        };
        run(context).await.unwrap()
    }

    async fn published(&self, path: &str) -> Answer {
        Browser::default().ask(self, "GET", path).await
    }

    async fn key(&self) -> Json {
        let said = self.published(&format!("/federation/jwks/{FED}")).await;
        assert_eq!(said.status, 200, "{}", said.text);
        let all: Json = serde_json::from_str(&said.text).unwrap();
        all["keys"].as_array().unwrap()[0].clone()
    }
}

fn encrypted(token: &str, jwk: &Json, enc: &str) -> String {
    let options = jwe::EncryptOptions {
        alg: jwk["alg"].as_str(),
        enc,
        jwk: Some(jwk),
        ..Default::default()
    };
    jwe::encrypt_compact(token.as_bytes(), &options).unwrap()
}

async fn encrypted_tokens(units: bool) {
    let run = Run::start(units, json!({})).await;
    let made = run.acts("default", "rotate-key", json!({ "id": FED }));
    assert_eq!(made.status, 200, "{}", made.body);
    assert!(!made.body.to_string().contains("PRIVATE"), "{}", made.body);
    assert!(!made.body.to_string().contains("s e:cret"), "{}", made.body);
    let old = run.key().await;
    assert_eq!(old["kid"], made.body["kid"]);
    assert_eq!(
        (&old["use"], &old["alg"]),
        (&json!("enc"), &json!("ECDH-ES"))
    );
    assert!(old.get("d").is_none(), "{old}");
    assert_eq!(old["x5c"].as_array().unwrap().len(), 3);

    let mut browser = Browser::default();
    let goes = |token: String| {
        run.code("c", json!({ "id_token": token }));
    };
    let sent = run.begun(&mut browser, "").await;
    let token = run.id_token(&sent, &json!({})).await;
    goes(encrypted(&token, &old, "A256GCM"));
    let done = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert!(done.session().is_some());

    // UserInfo may come the same way.
    run.relationship(
        "default",
        json!({
            "fedEncryptionKey": run.rows("fedEncryptionKey").iter()
                .map(Json::to_string).collect::<Vec<_>>(),
            "fedUserinfoUrl": format!("{}/signed", run.peer),
            "fedAttributeMap": ["phone_number=telephoneNumber"],
        }),
    );
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let token = run.id_token(&sent, &json!({})).await;
    let more = json!({ "phone_number": "+15550100" });
    *run.partner.signed.lock().unwrap() =
        encrypted(&run.id_token(&sent, &more).await, &old, "A256GCM");
    run.code("c", json!({ "id_token": token, "access_token": "a" }));
    let done = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let ann = &run.linked("default")[0];
    assert_eq!(ann.attributes["telephonenumber"], ["+15550100"]);

    // One that is encrypted and not signed, to an algorithm that is not the
    // relationship's, to another key, or changed on its way.
    let other = jwe::generate_kem_key_pair("ML-KEM-768", Some("k"))
        .unwrap()
        .0;
    for what in ["unsigned", "enc", "key", "changed"] {
        let mut browser = Browser::default();
        let sent = run.begun(&mut browser, "").await;
        let token = run.id_token(&sent, &json!({})).await;
        goes(match what {
            "unsigned" => encrypted("{\"sub\":\"s-1\"}", &old, "A256GCM"),
            "enc" => encrypted(&token, &old, "A128GCM"),
            "key" => encrypted(&token, &other, "A256GCM"),
            _ => {
                let whole = encrypted(&token, &old, "A256GCM");
                let at = whole.len() - 4..whole.len() - 3;
                let other = if &whole[at.clone()] == "A" { "B" } else { "A" };
                let mut changed = whole.clone();
                changed.replace_range(at, other);
                assert_ne!(changed, whole);
                changed
            }
        });
        let no = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
        assert_eq!(no.status, 401, "{what}: {}", no.text);
        assert!(no.session().is_none(), "{what}");
    }

    // A new one: the old still opens what was made for it, until its time.
    let made = run.acts("default", "rotate-key", json!({ "id": FED }));
    let new = run.key().await;
    assert_ne!(new["kid"], old["kid"]);
    assert_eq!(new["kid"], made.body["kid"]);
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let token = run.id_token(&sent, &json!({})).await;
    goes(encrypted(&token, &old, "A256GCM"));
    let done = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
    assert_eq!(done.status, 303, "{}", done.text);

    let job = "federation.encryption-key-retire";
    assert_eq!(run.works(job).await["retired"], 0);
    let ended = |mut all: Vec<Json>| {
        for one in &mut all {
            one["retiresAt"] = json!(1);
        }
        all.iter().map(Json::to_string).collect::<Vec<_>>()
    };
    let rows = run.rows("fedEncryptionKey");
    assert_eq!(rows.len(), 2);
    run.relationship("default", json!({ "fedEncryptionKey": ended(rows) }));
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    let token = run.id_token(&sent, &json!({})).await;
    goes(encrypted(&token, &old, "A256GCM"));
    let no = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
    assert!(no.session().is_none(), "{}", no.text);
    assert_eq!(run.works(job).await["retired"], 1);
    let rows = run.rows("fedEncryptionKey");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["kid"], new["kid"]);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_is_opened_with_the_key_there_is_and_the_one_before() {
    encrypted_tokens(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_is_opened_with_the_key_there_is_and_the_one_before_in_units() {
    encrypted_tokens(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relationship_is_made_changed_and_deleted_and_says_no_secret() {
    let run = Run::start(false, json!({})).await;
    let body = json!({
        "id": "saml-one", "role": "service-provider", "protocol": "saml2",
        "peer": "https://idp.example",
    });
    let made = run.acts("acme", "create", body.clone());
    assert_eq!(made.status, 200, "{}", made.body);
    let said = made.body.to_string();
    assert!(said.contains("fed") && !said.contains("PRIVATE"), "{said}");
    assert_eq!(made.body["relationship"]["fedEnabled"], "FALSE");
    let again = run.acts("acme", "create", body);
    assert_eq!(again.status, 400);
    assert_eq!(again.code, Some(sts_core::errors::codes::STS_FED_0063));

    // It is that realm's alone, and its metadata names its key.
    let at = "/federation/metadata/saml-one";
    assert_eq!(run.published(at).await.status, 404);
    let said = run.published(&format!("/realm/acme{at}")).await;
    assert_eq!(said.status, 200, "{}", said.text);
    assert!(said.head.contains("application/samlmetadata+xml"));
    assert!(said.head.to_lowercase().contains("no-store"));
    let kid = made.body["message"].as_str().unwrap();
    let kid = kid.split("fedenc-").nth(1).unwrap();
    let kid = kid.split(',').next().unwrap();
    assert!(
        said.text.contains(&format!("fedenc-{kid}")),
        "{}",
        said.text
    );
    assert!(said.text.contains("use=\"signing\""));
    assert!(said.text.contains("/realm/acme/federation/acs/saml-one"));
    assert_eq!(
        run.published("/realm/acme/federation/jwks/saml-one")
            .await
            .status,
        404
    );

    let set = |field: &str, value: &str| {
        let body = json!({ "id": "saml-one", "field": field, "value": value });
        run.acts("acme", "set", body)
    };
    let done = set("fedEncryptionKeyType", "ec-p384");
    assert_eq!(done.status, 200, "{}", done.body);
    assert_eq!(
        done.body["message"]
            .as_str()
            .unwrap()
            .matches("fedenc-")
            .count(),
        1
    );
    let no = set("fedSigningCertificate", "bm90IG9uZQ==");
    assert_eq!(no.status, 400, "{}", no.body);
    let no = set("fedUsers", "7");
    assert_eq!(no.status, 400, "{}", no.body);
    let gone = run.acts("acme", "delete", json!({ "id": "saml-one" }));
    assert_eq!(gone.status, 200, "{}", gone.body);
    assert_eq!(run.published(&format!("/realm/acme{at}")).await.status, 404);
    run.stop().await;
}

/// The partner's doors for a client that presents a certificate.
fn doors(partner: Arc<Partner>) -> axum::Router {
    use axum::extract::Request;
    fn shown(request: &Request) -> String {
        let facts = request.extensions().get::<sts_tls::ConnectionFacts>();
        let chain = &facts.unwrap().tls.as_ref().unwrap().peer_chain;
        sts_oauth::mtls::certificate_thumbprint(chain.first().unwrap())
    }
    let token = |State(p): State<Arc<Partner>>, request: Request| async move {
        let by = shown(&request);
        let body = axum::body::to_bytes(request.into_body(), 9999);
        let form = String::from_utf8(body.await.unwrap().to_vec()).unwrap();
        *p.asked.lock().unwrap() = (by, form.clone());
        let form: HashMap<String, String> =
            url::form_urlencoded::parse(form.as_bytes())
                .into_owned()
                .collect();
        Body(p.tokens.lock().unwrap()[&form["code"]].clone())
    };
    let who = |State(p): State<Arc<Partner>>, request: Request| async move {
        assert_eq!(request.headers()["authorization"], "Bearer at");
        assert_eq!(shown(&request), p.asked.lock().unwrap().0);
        Body(json!({ "sub": "s-1", "family_name": "Of Certificate" }))
    };
    axum::Router::new()
        .route("/token", post(token))
        .route("/userinfo", get(who))
        .with_state(partner)
}

/// Serves over TLS that asks for a certificate.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn over_tls(
    router: axum::Router,
) -> (u16, tokio::task::JoinHandle<()>) {
    let own = sts_pki::listener::bootstrap(
        &sts_pki::listener::ListenerIdentity {
            hostnames: vec!["localhost".into()],
            ips: vec!["127.0.0.1".into()],
            organisation: "a partner".into(),
            rsa_bits: 2048,
            self_signed_years: 1,
        },
        "rsa",
    )
    .unwrap();
    let settings = Settings::new(json!({}), HashMap::new());
    let mut policy = policy_for(&settings, &ListenerKind::Main);
    policy.client_auth = Some(ClientAuth::Optional);
    let all = std::slice::from_ref(&own);
    let applied = build_context("p", &policy, all, &[], Some(true)).unwrap();
    let listener = TlsListener::new("p", "p", 0, applied, true);
    let tcp = listener.bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let serving = tokio::spawn(async move {
        listener.serve(tcp, router).await;
    });
    (port, serving)
}

async fn fapi_one(units: bool, by: &str) {
    let more = json!({ "federation": { "outboundSkipTlsVerification": true } });
    let run = Run::start(units, more).await;
    let (port, serving) = over_tls(doors(run.partner.clone())).await;
    let at = |path: &str| format!("https://127.0.0.1:{port}{path}");
    run.relationship(
        "default",
        json!({
            "fedFapi": "1-advanced", "fedTokenAuth": by,
            "fedTokenUrl": at("/token"), "fedUserinfoUrl": at("/userinfo"),
            "fedAttributeMap": ["family_name=sn"],
        }),
    );
    let mut browser = Browser::default();
    let hash = |text: &str| {
        let whole = sts_crypto::secrets::credential_digest(text).unwrap();
        let half = sts_crypto::b64::decode_as_node(&whole);
        sts_crypto::b64::encode(&half[..16])
    };
    let goes = async |browser: &mut Browser, more: Json| {
        let sent = run.begun(browser, "").await;
        assert_eq!(sent["response_type"], "code id_token");
        let asked = run.ours(&sent["request"], "PS256");
        assert_eq!(asked["nonce"], sent["nonce"]);
        let mut front = json!({
            "c_hash": hash("c"), "s_hash": hash(&sent["state"]),
        });
        for (name, value) in more.as_object().unwrap() {
            front[name] = value.clone();
        }
        let front = run.id_token(&sent, &front).await;
        let back = run.id_token(&sent, &json!({})).await;
        run.code("c", json!({ "id_token": back, "access_token": "at" }));
        let to = format!("{}&id_token={front}", run.back("", &sent, "c"));
        browser.ask(&run, "GET", &to).await
    };
    let done = goes(&mut browser, json!({})).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert!(done.session().is_some());
    let ann = &run.linked("default")[0];
    assert_eq!(ann.attributes["sn"], ["Of Certificate"]);

    // The certificate is the relationship's own, and is used again.
    let held: Json =
        serde_json::from_str(&run.noted("fedClientCertificate")).unwrap();
    let (print, form) = run.partner.asked.lock().unwrap().clone();
    assert_eq!(held["x5tS256"], print.as_str());
    assert_eq!(
        form.contains("client_assertion="),
        by == "private_key_jwt",
        "{form}"
    );
    assert!(form.contains("client_id=us") && !form.contains("client_secret"));
    let done = goes(&mut Browser::default(), json!({})).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert_eq!(run.partner.asked.lock().unwrap().0, print);

    // The answer's own state is under the partner's signature.
    for wrong in [json!({ "s_hash": null }), json!({ "s_hash": hash("x") })] {
        let no = goes(&mut Browser::default(), wrong).await;
        assert_eq!(no.status, 401, "{}", no.text);
        assert!(no.session().is_none());
    }

    // Near its end it is replaced, by the job, for the same subject.
    let job = "federation.client-certificate-renew";
    assert_eq!(run.works(job).await["issued"], 0);
    let days = "federation.clientCertificateRenewDays";
    run.stack.settings.set_override(days, json!(3650)).unwrap();
    assert_eq!(run.works(job).await["issued"], 1);
    let now: Json =
        serde_json::from_str(&run.noted("fedClientCertificate")).unwrap();
    assert_ne!(now["x5tS256"], held["x5tS256"]);
    assert_eq!(now["subject"], held["subject"]);
    serving.abort();
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fapi_1_partner_is_shown_a_certificate() {
    fapi_one(false, "tls_client_auth").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fapi_1_partner_is_shown_a_certificate_in_units() {
    fapi_one(true, "private_key_jwt").await;
}
