// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A federation over HTTP: a stack on a loopback port, its realms three
//! levels of one, and entities of the test's own that answer it.

#![allow(clippy::unwrap_used)] // tests

use std::sync::{Arc, Mutex};

use serde_json::{json, Map, Value as Json};
use sts_core::settings::Settings;
use sts_crypto::jws::{sign_jws, SignOptions};
use sts_crypto::keys::JwsKey;
use sts_directory::EntryExt as _;
use sts_oidfed::entity_collection::CRAWL_JOB;
use sts_oidfed::federation_keys::{make, opened, ROTATE_JOB, ROTATE_NOW_JOB};
use sts_oidfed::registration::EXPIRE_JOB;
use sts_store::persistence::LiveDirectory as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::stack::Stack;

mod nodes_tests;
mod partner_tests;

const ROOT: &str = "https://sts.example";
const STATEMENT: &str = "entity-statement+jwt";
const RP: &str = "https://rp.example";

fn now_s() -> i64 {
    chrono::Utc::now().timestamp()
}

async fn pause(ms: u64) {
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
}

fn encoded(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

fn form(pairs: &[(&str, &str)]) -> String {
    let all = pairs.iter().map(|(k, v)| format!("{k}={}", encoded(v)));
    all.collect::<Vec<_>>().join("&")
}

fn claims_of(jwt: &str) -> Json {
    let part = jwt.split('.').nth(1).unwrap_or_else(|| panic!("{jwt}"));
    let read = sts_crypto::b64::decode_loose(part).unwrap();
    serde_json::from_slice(&read).unwrap()
}

/// An entity the test speaks for: its keys, and what it signs with them.
struct Party {
    id: String,
    federation: (JwsKey, Json),
    protocol: (JwsKey, Json),
}

fn key() -> (JwsKey, Json) {
    let made = make("ES256").unwrap();
    let row = json!({ "publicJwk": made.public_jwk });
    let key = opened(&row, &made.private_text).unwrap();
    (key, made.public_jwk)
}

fn jws(key: &(JwsKey, Json), header: Json, claims: &Json) -> String {
    let options = SignOptions {
        algorithm: Some("ES256".to_string()),
        header: header.as_object().unwrap().clone(),
        keyid: key.1["kid"].as_str().map(str::to_string),
        ..SignOptions::default()
    };
    sign_jws(claims.as_object().unwrap(), &key.0, &options).unwrap()
}

fn with(mut one: Json, more: Json) -> Json {
    for (name, value) in more.as_object().unwrap() {
        match value {
            Json::Null => one.as_object_mut().unwrap().shift_remove(name),
            value => {
                one[name] = value.clone();
                None
            }
        };
    }
    one
}

impl Party {
    fn new(id: &str) -> Party {
        Party {
            id: id.to_string(),
            federation: key(),
            protocol: key(),
        }
    }

    fn jwks(&self) -> Json {
        json!({ "keys": [self.federation.1] })
    }

    fn metadata(&self) -> Json {
        json!({ "redirect_uris": [format!("{}/cb", self.id)],
                "response_types": ["code"],
                "grant_types": ["authorization_code"],
                "client_name": "A relying party",
                "jwks": { "keys": [self.protocol.1] } })
    }

    /// The Entity Configuration, some claims changed.
    fn configuration(&self, superior: &str, more: Json) -> String {
        let now = now_s();
        let claims = json!({
            "iss": self.id, "sub": self.id, "iat": now, "exp": now + 3600,
            "jwks": self.jwks(), "authority_hints": [superior],
            "metadata": { "openid_relying_party": self.metadata() },
        });
        let typ = json!({ "typ": STATEMENT });
        jws(&self.federation, typ, &with(claims, more))
    }

    /// What this entity says of another.
    fn statement(&self, about: &str, jwks: Json, more: Json) -> String {
        let now = now_s();
        let claims = json!({ "iss": self.id, "sub": about, "iat": now,
                             "exp": now + 3600, "jwks": jwks });
        let typ = json!({ "typ": STATEMENT });
        jws(&self.federation, typ, &with(claims, more))
    }

    fn request_object(&self, op: &str, chain: Json, more: Json) -> String {
        let now = now_s();
        let jti = sts_crypto::random::random_uuid().unwrap();
        let claims = json!({
            "iss": self.id, "client_id": self.id, "aud": op, "jti": jti,
            "iat": now, "exp": now + 300, "response_type": "code",
            "redirect_uri": format!("{}/cb", self.id), "scope": "openid",
            "state": "s", "nonce": "n", "code_challenge_method": "S256",
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        });
        let header = with(
            json!({ "typ": "oauth-authz-req+jwt" }),
            json!({
                "trust_chain": chain }),
        );
        jws(&self.protocol, header, &with(claims, more))
    }
}

struct Answer {
    status: u16,
    head: String,
    text: String,
}

impl Answer {
    fn json(&self) -> Json {
        serde_json::from_str(&self.text)
            .unwrap_or_else(|e| panic!("{e}: {} {}", self.status, self.text))
    }
    fn error(&self) -> (u16, String) {
        let error = self.json()["error"].as_str().unwrap_or("").to_string();
        (self.status, error)
    }
    /// The claims of a signed answer of this type.
    fn signed(&self, typ: &str) -> Json {
        assert_eq!(self.status, 200, "{}", self.text);
        assert!(self.head.contains(&format!("application/{typ}")));
        assert!(self.head.contains("no-store"), "{}", self.head);
        claims_of(&self.text)
    }
}

struct Service {
    stack: Stack,
    port: u16,
    serving: tokio::task::JoinHandle<()>,
}

fn plain(units: bool) -> Json {
    json!({
        "realms": { "maxCount": 1000 },
        "persistence": { "mode": "memory", "atomicUnits": units },
        "adminApi": { "authRequired": false },
        "global": { "publicBaseUrl": ROOT },
    })
}

/// The jobs that make a realm its first key do not run beside a test that
/// says when it is made.
fn no_key_by_a_job() -> Json {
    json!({ "disabledJobs": [ROTATE_JOB, CRAWL_JOB] })
}

impl Service {
    async fn start(operator: Json) -> Service {
        let settings = Arc::new(Settings::new(
            operator,
            crate::test_environment::dials_nobody(),
        ));
        let stack = Stack::build(settings).unwrap();
        stack.start().await.unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let router = stack.router();
        let serving = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Service {
            stack,
            port,
            serving,
        }
    }

    async fn stop(self) {
        self.serving.abort();
        self.stack.stop().await;
    }

    fn realm(&self, id: &str, settings: Json) {
        let own: Map<String, Json> = settings.as_object().unwrap().clone();
        let domain = format!("{id}.example");
        let made = self
            .stack
            .lifecycle
            .create(id, "", "", &domain, &own, false);
        assert!(made.is_ok(), "{:?}", made.err());
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        kind: &str,
        body: &str,
    ) -> Answer {
        let mut tcp =
            TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let text = format!(
            "{method} {path} HTTP/1.0\r\nHost: sts.example\r\n\
             Accept: application/json\r\nContent-Type: {kind}\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        tcp.write_all(text.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        tcp.read_to_end(&mut out).await.unwrap();
        let out = String::from_utf8(out).unwrap();
        let (head, text) = out.split_once("\r\n\r\n").unwrap();
        Answer {
            status: head.split(' ').nth(1).unwrap().parse().unwrap(),
            text: text.to_string(),
            head: head.to_lowercase(),
        }
    }

    async fn get(&self, path: &str, asked: &[(&str, &str)]) -> Answer {
        let path = format!("{path}?{}", form(asked));
        self.send("GET", &path, "text/plain", "").await
    }

    async fn post(&self, path: &str, asked: &[(&str, &str)]) -> Answer {
        let kind = "application/x-www-form-urlencoded";
        self.send("POST", path, kind, &form(asked)).await
    }

    /// An act of the console, on a service that asks for no token.
    async fn act(&self, realm: &str, act: &str, body: Json) -> Answer {
        let path = format!("{realm}/admin-api/oidfed/{act}");
        let kind = "application/json";
        self.send("POST", &path, kind, &body.to_string()).await
    }

    async fn done(&self, realm: &str, act: &str, body: Json) -> Json {
        let said = self.act(realm, act, body).await;
        assert_eq!(said.status, 200, "{act}: {}", said.text);
        said.json()
    }

    async fn configuration(&self, realm: &str) -> String {
        let path = format!("{realm}/.well-known/openid-federation");
        let said = self.get(&path, &[]).await;
        said.signed(STATEMENT);
        said.text
    }

    /// An administrator's question, which may dial.
    async fn dialled(&self, sub: &str) -> Answer {
        let asked = json!({ "sub": sub, "trustAnchor": ROOT });
        self.act("", "resolve", asked).await
    }

    async fn resolved(&self, sub: &str) -> Answer {
        let asked = [("sub", sub), ("trust_anchor", ROOT)];
        self.get("/oidfed/resolve", &asked).await
    }

    fn audited(&self, action: &str) -> Vec<sts_audit::AuditRow> {
        let rows = self.stack.audit.list();
        rows.into_iter().filter(|r| r.action == action).collect()
    }

    async fn run_job(&self, id: &str, params: Json) -> Json {
        let all = self.stack.families.jobs();
        let job = all.into_iter().find(|job| job.id == id).unwrap();
        let context = sts_cluster::schedule::RunContext {
            realm: "default".into(),
            run_id: "one".into(),
            trigger: "test".into(),
            params,
            still_owner: Arc::new(|| true),
            now_ms: Arc::new(|| chrono::Utc::now().timestamp_millis() as f64),
        };
        job.run.unwrap()(context).await.unwrap()
    }

    /// The anchor's vouching for a party of the test's own.
    async fn vouched(&self, party: &Party) -> Json {
        let asked = json!({ "entityId": party.id, "jwks": party.jwks(),
                            "entityTypes": "openid_relying_party" });
        self.done("", "add-subordinate", asked).await;
        let asked = [("sub", party.id.as_str())];
        let said = self.get("/oidfed/fetch", &asked).await;
        said.signed(STATEMENT);
        json!([
            party.configuration(ROOT, json!({})),
            said.text,
            self.configuration("").await
        ])
    }
}

/// `acme` beneath the default realm, and `leaf` beneath `acme` alone.
async fn three_levels(units: bool) -> Service {
    let on = Service::start(plain(units)).await;
    let (middle, leaf) =
        (format!("{ROOT}/realm/acme"), format!("{ROOT}/realm/leaf"));
    on.realm("acme", json!({}));
    let own = json!({ "oidfed.realmsAreSubordinates": false,
                      "oidfed.authorityHints": [middle] });
    on.realm("leaf", own);
    let keys = claims_of(&on.configuration("/realm/leaf").await);
    let asked = json!({ "entityId": leaf, "jwks": keys["jwks"] });
    on.done("/realm/acme", "add-subordinate", asked).await;
    on
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_realm_is_trusted_through_another() {
    for units in [false, true] {
        trusted_through_another(units).await;
    }
}

async fn trusted_through_another(units: bool) {
    let on = three_levels(units).await;
    let middle = format!("{ROOT}/realm/acme");
    let leaf = format!("{ROOT}/realm/leaf");
    let own = claims_of(&on.configuration("/realm/leaf").await);
    assert_eq!(own["authority_hints"], json!([middle]));
    let metadata = &own["metadata"];
    assert_eq!(metadata["openid_provider"]["issuer"], json!(leaf));
    let verifier = &metadata["openid_credential_verifier"];
    assert_eq!(verifier["client_name"], "OpenID4VP Verifier");
    assert!(verifier["jwks"]["keys"][0]["kid"].is_string());

    let said = on.resolved(&leaf).await.signed("resolve-response+jwt");
    let chain = said["trust_chain"].as_array().unwrap();
    let by: Vec<_> = chain
        .iter()
        .map(|one| claims_of(one.as_str().unwrap())["iss"].clone())
        .collect();
    assert_eq!(by, [json!(leaf), json!(middle), json!(ROOT), json!(ROOT)]);
    assert_eq!(said["metadata"]["openid_provider"]["issuer"], json!(leaf));

    // The middle one suspended, nothing beneath it is trusted.
    let asked = json!({ "entityId": middle, "reason": "a test" });
    on.done("", "suspend-subordinate", asked.clone()).await;
    let gone = on.get("/oidfed/fetch", &[("sub", &middle)]).await;
    assert_eq!(gone.error(), (404, "not_found".to_string()));
    let refused = on.resolved(&leaf).await;
    assert!(refused.status >= 400, "{}", refused.text);
    on.done("", "reinstate-subordinate", asked).await;
    on.resolved(&leaf).await.signed("resolve-response+jwt");
    let events = on
        .get("/oidfed/subordinate-events", &[("sub", &middle)])
        .await
        .signed("entity-events-statement+jwt");
    let events = events.to_string();
    for told in ["registration", "suspension"] {
        assert!(events.contains(told), "{told}: {events}");
    }
    on.stop().await;
}

/// Trusted by itself, a realm whose keys have all run out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_realm_with_no_key_is_its_own_trust_anchor() {
    for units in [false, true] {
        let on = Service::start(plain(units)).await;
        on.realm("fresh", json!({ "oidfed.realmsAreSubordinates": false }));
        on.configuration("/realm/fresh").await;
        let registry = &on.stack.registry;
        let base = registry.base_dn_of(&registry.get("fresh").unwrap());
        let key = format!("cn=keys,ou=oidfed,{base}").to_lowercase();
        let ended = |row: &String| {
            let row: Json = serde_json::from_str(row).unwrap();
            let gone = json!({ "state": "retired", "publishedUntil": 1 });
            with(row, gone).to_string()
        };
        on.stack.directory.update_entry("fresh", &key, &mut |held| {
            let mut entry = held.cloned().unwrap();
            let rows = entry.attributes.get_mut("stsoidfedkeys").unwrap();
            *rows = rows.iter().map(ended).collect();
            Some(Some(entry))
        });
        on.stack.persistence.directory_changed(Some(&key));

        let id = format!("{ROOT}/realm/fresh");
        let asked = [("sub", id.as_str()), ("trust_anchor", id.as_str())];
        let said = on.get("/realm/fresh/oidfed/resolve", &asked).await;
        let said = said.signed("resolve-response+jwt");
        assert_eq!(said["sub"], json!(id));
        on.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mark_and_a_key_are_what_the_last_act_made_them() {
    for units in [false, true] {
        marks_and_keys(units).await;
    }
}

async fn marks_and_keys(units: bool) {
    let on = Service::start(plain(units)).await;
    on.realm("acme", json!({}));
    let of = format!("{ROOT}/realm/acme");
    let kind = "https://marks.example/one";
    let asked = json!({ "type": kind, "lifetimeS": 3600 });
    on.done("", "add-mark-type", asked).await;
    let asked = json!({ "type": kind, "sub": of });
    let made = on.done("", "issue-trust-mark", asked).await;
    let mark = made["trustMark"].as_str().unwrap();
    let status = || async {
        let at = "/oidfed/trust-mark-status";
        let said = on.post(at, &[("trust_mark", mark)]).await;
        let said = said.signed("trust-mark-status-response+jwt");
        said["status"].clone()
    };
    assert_eq!(status().await, "active");
    let asked = [("trust_mark_type", kind)];
    let listed = on.get("/oidfed/trust-mark-list", &asked).await;
    assert_eq!(listed.json(), json!([of]));
    let asked = json!({ "id": made["id"], "reason": "a test" });
    on.done("", "revoke-trust-mark", asked).await;
    assert_eq!(status().await, "revoked");
    let refused = on.act("", "revoke-trust-mark", json!({})).await;
    assert_eq!(refused.status, 400);

    let signs = |jwt: &str| {
        let read = sts_crypto::b64::decode_loose(jwt.split('.').next()?);
        serde_json::from_slice::<Json>(&read.ok()?).ok()
    };
    let before = signs(&on.configuration("").await).unwrap()["kid"].clone();
    let by_hand = json!({ "emergency": false, "reason": "by hand" });
    on.run_job(ROTATE_NOW_JOB, by_hand).await;
    let after = signs(&on.configuration("").await).unwrap()["kid"].clone();
    assert_ne!(after, before);
    let old = on
        .get("/oidfed/historical-keys", &[])
        .await
        .signed("jwk-set+jwt");
    assert_eq!(old["keys"][0]["kid"], before);
    let superior = on.get("/oidfed/fetch", &[("sub", &of)]).await;
    superior.signed(STATEMENT);
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relying_party_registers_with_its_first_request() {
    for units in [false, true] {
        registers_with_its_first_request(units).await;
    }
}

async fn registers_with_its_first_request(units: bool) {
    let on = Service::start(plain(units)).await;
    let rp = Party::new(RP);
    let chain = on.vouched(&rp).await;
    let ask = |object: String| {
        let on = &on;
        async move {
            let asked = [("client_id", RP), ("request", object.as_str())];
            on.get("/oauth2/authorize", &asked).await
        }
    };

    // With no proof, and with a proof that is not one, nobody registers.
    let bare = [
        ("client_id", RP),
        ("response_type", "code"),
        ("redirect_uri", "https://rp.example/cb"),
    ];
    let refused = on.get("/oauth2/authorize", &bare).await;
    assert_eq!(refused.error(), (400, "invalid_request".to_string()));
    assert!(!refused.head.contains("location:"), "{}", refused.head);
    for wrong in [
        json!({ "aud": "https://elsewhere.example" }),
        json!({ "sub": RP }),
        json!({ "jti": null }),
        json!({ "exp": now_s() - 3600 }),
        json!({ "client_id": "https://other.example" }),
    ] {
        let object = rp.request_object(ROOT, chain.clone(), wrong.clone());
        let refused = ask(object).await;
        assert_eq!(refused.status, 400, "{wrong}: {}", refused.text);
        assert!(!refused.head.contains("location:"), "{wrong}");
    }
    let mut stranger = Party::new(RP);
    stranger.federation = key();
    let object = stranger.request_object(ROOT, chain.clone(), json!({}));
    assert_eq!(ask(object).await.status, 400);
    assert!(on.audited("oidfed.registered").is_empty());
    assert_eq!(on.audited("oidfed.registration-refused").len(), 7);

    let went = ask(rp.request_object(ROOT, chain.clone(), json!({}))).await;
    assert!((302..=303).contains(&went.status), "{}", went.text);
    let to_sign_in = went.head.contains("/authn/login");
    assert!(to_sign_in, "{}", went.head);
    assert_eq!(on.audited("oidfed.registered").len(), 1);
    // Registered, and still held to what a proof says.
    let object = rp.request_object(ROOT, chain.clone(), json!({ "sub": RP }));
    let refused = ask(object).await;
    assert!(refused.status == 400 || refused.head.contains("error="));
    assert_eq!(on.audited("oidfed.registered").len(), 1);

    // The pushed request, proved by the client's assertion.
    let two = Party::new("https://two.example");
    let chain = on.vouched(&two).await;
    let object = two.request_object(ROOT, chain, json!({}));
    let now = now_s();
    let assertion = jws(
        &two.protocol,
        json!({ "typ": "JWT" }),
        &json!({
        "iss": two.id, "sub": two.id, "aud": ROOT, "jti": "once",
        "iat": now, "exp": now + 300 }),
    );
    let bearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    let pushed = on
        .post(
            "/oauth2/par",
            &[
                ("client_id", &two.id),
                ("request", &object),
                ("client_assertion_type", bearer),
                ("client_assertion", &assertion),
            ],
        )
        .await;
    assert_eq!(pushed.status, 201, "{}", pushed.text);
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relying_party_registers_itself_and_its_registration_ends() {
    for units in [false, true] {
        registers_itself(units).await;
    }
}

async fn registers_itself(units: bool) {
    let on = Service::start(plain(units)).await;
    let rp = Party::new(RP);
    let chain = on.vouched(&rp).await;
    let register = |claims: Json| {
        let mut chain = chain.clone();
        chain[0] = json!(rp.configuration(ROOT, claims));
        let on = &on;
        async move {
            let kind = "application/trust-chain+json";
            let at = "/oidfed/register";
            on.send("POST", at, kind, &chain.to_string()).await
        }
    };
    let metadata = |more: Json| json!({ "openid_relying_party": with(rp.metadata(), more) });
    // Held to all another registration is held to.
    for (wrong, error) in [
        (json!({ "redirect_uris": null }), "invalid_redirect_uri"),
        (
            json!({ "redirect_uris": ["javascript:x"] }),
            "invalid_redirect_uri",
        ),
        (
            json!({ "scope": "openid admin:write" }),
            "invalid_client_metadata",
        ),
        (
            json!({ "response_types": ["token"] }),
            "invalid_client_metadata",
        ),
        (json!({ "contacts": "one" }), "invalid_client_metadata"),
        (
            json!({ "id_token_encrypted_response_alg": "none" }),
            "invalid_client_metadata",
        ),
    ] {
        let claims = json!({ "aud": ROOT, "metadata": metadata(wrong) });
        let refused = register(claims).await;
        assert_eq!(refused.error(), (400, error.to_string()));
        assert!(!refused.text.contains("STS-"), "{}", refused.text);
    }
    assert!(on
        .audited("application.create")
        .iter()
        .all(|row| { row.target != RP }));

    let secret = json!({ "token_endpoint_auth_method": "client_secret_basic",
                         "client_name#fr": "Un client" });
    let claims = json!({ "aud": ROOT, "metadata": metadata(secret),
                         "exp": now_s() + 3 });
    let made = register(claims).await;
    let told = made.signed("explicit-registration-response+jwt");
    let client = &told["metadata"]["openid_relying_party"];
    assert_eq!(told["aud"], RP);
    assert_eq!(client["client_id"], RP);
    assert_eq!(client["client_secret_expires_at"], told["exp"]);
    let secret = client["client_secret"].as_str().unwrap().to_string();
    let known = || {
        let clients = &on.stack.oauth.authorize.clients;
        on.stack.oauth.reload_directory();
        clients.client_config_of(RP)
    };
    let held = known();
    assert_eq!(held["known"], true);
    assert_eq!(held["client_secret"], json!(secret));
    let base = on.stack.registry.default_realm();
    let base = on.stack.registry.base_dn_of(&base);
    let rows = on.stack.directory.rows_of("default");
    let entry = rows
        .iter()
        .map(|(_, entry)| entry)
        .find(|entry| entry.first("oauthclientid") == Some(RP))
        .unwrap_or_else(|| panic!("no entry under {base}"));
    let document = entry.first("appregistrationjson").unwrap();
    assert!(!document.contains(&secret));
    assert!(entry.first("oauthlocalizedclientmetadata").is_none());

    // Nothing is removed before it ends.
    let ran = on.run_job(EXPIRE_JOB, Json::Null).await;
    assert_eq!(ran, json!({ "removed": 0 }));
    while now_s() <= told["exp"].as_i64().unwrap() {
        pause(200).await;
    }
    assert_eq!(known()["known"], false);
    let ran = on.run_job(EXPIRE_JOB, Json::Null).await;
    assert_eq!(ran, json!({ "removed": 1 }));
    on.stop().await;
}

/// What was asked, for a log of what a test went through.
type Log = Arc<Mutex<Vec<String>>>;

/// The anchor's keys are read before the walk to it, which was what made the
/// first one: asked before the job had made it, a realm was refused.
async fn the_first_question_is_answered(units: bool) {
    let mut own = plain(units);
    own["scheduler"] = no_key_by_a_job();
    let on = Service::start(own).await;
    on.realm("acme", json!({}));
    assert!(nodes_tests::keys_of(&on, "default").is_empty());
    let of = format!("{ROOT}/realm/acme");
    let said = on.resolved(&of).await;
    said.signed("resolve-response+jwt");
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anchor_with_no_key_yet_is_given_one_before_it_is_trusted() {
    for units in [false, true] {
        the_first_question_is_answered(units).await;
    }
}
