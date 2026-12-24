// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! The running issuer and verifier, asked over a loopback socket by a
//! wallet written here.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_core::settings::Settings;
use sts_crypto::jws::sign_input;
use sts_crypto::keys::{JwsKey, KeyPolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::stack::Stack;

pub(super) struct Running {
    pub(super) stack: Arc<Stack>,
    pub(super) at: SocketAddr,
    server: tokio::task::JoinHandle<()>,
}

pub(super) struct Reply {
    pub(super) status: u16,
    pub(super) head: String,
    pub(super) raw: Vec<u8>,
}

impl Reply {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn text(&self) -> String {
        String::from_utf8_lossy(&self.raw).to_string()
    }
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn json(&self) -> Json {
        serde_json::from_slice(&self.raw)
            .unwrap_or_else(|e| panic!("{e}: {}", self.text()))
    }
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn error(&self) -> (u16, String) {
        let error = self.json()["error"].as_str().unwrap_or("").to_string();
        (self.status, error)
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn start(more: Json) -> Running {
    let mut operator = json!({ "persistence": { "mode": "memory" } });
    for (group, values) in more.as_object().unwrap() {
        operator[group] = values.clone();
    }
    // The whole of these tests is run with units of work on and off.
    let units = "STS_PERSISTENCE_ATOMIC_UNITS";
    let env: HashMap<String, String> = std::env::var(units)
        .map(|on| (units.to_string(), on))
        .into_iter()
        .collect();
    let settings = Arc::new(Settings::new(operator, env));
    let stack = Stack::build(settings).unwrap();
    stack.start().await.unwrap();
    let stack = Arc::new(stack);
    let made = stack.lifecycle.create(
        "acme",
        "",
        "",
        "acme.example",
        &serde_json::Map::new(),
        false,
    );
    assert!(made.is_ok(), "{:?}", made.err());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let router = stack.router();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Running { stack, at, server }
}

impl Running {
    /// The base URL of a realm, `''` for the default one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn base(&self, realm: &str) -> String {
        let prefix = match realm {
            "" => String::new(),
            id => format!("/realm/{id}"),
        };
        format!("http://{}{prefix}", self.at)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Reply {
        let path = url
            .strip_prefix(&format!("http://{}", self.at))
            .unwrap_or(url);
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\n\
             content-length: {}\r\n",
            self.at,
            body.len()
        );
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(body);
        let mut tcp = TcpStream::connect(self.at).await.unwrap();
        tcp.write_all(request.as_bytes()).await.unwrap();
        let mut all = Vec::new();
        tcp.read_to_end(&mut all).await.unwrap();
        let cut = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&all[..cut]).to_lowercase();
        Reply {
            status: head.split(' ').nth(1).unwrap().parse().unwrap(),
            raw: all[cut + 4..].to_vec(),
            head,
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn get(&self, url: &str) -> Reply {
        self.send("GET", url, &[], "").await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn post(
        &self,
        url: &str,
        token: &str,
        body: &Json,
    ) -> Reply {
        let bearer = format!("Bearer {token}");
        let mut headers = vec![("content-type", "application/json")];
        if !token.is_empty() {
            headers.push(("authorization", bearer.as_str()));
        }
        self.send("POST", url, &headers, &body.to_string()).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn nonce(&self, base: &str) -> String {
        let url = format!("{base}/oid4vci/nonce");
        let said = self.post(&url, "", &json!({})).await;
        assert_eq!(said.status, 200, "{}", said.text());
        assert!(said.head.contains("cache-control: no-store"));
        said.json()["c_nonce"].as_str().unwrap().to_string()
    }

    /// An access token this realm signs.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn token(&self, realm_id: &str, more: Json) -> String {
        let registry = &self.stack.registry;
        let one = match realm_id {
            "" => registry.default_realm(),
            id => registry.get(id).unwrap(),
        };
        let now = super::now_ms() / 1000;
        let mut claims = json!({
            "iss": self.base(realm_id), "sub": "somebody",
            "aud": format!("{}/resource", self.base(realm_id)),
            "client_id": "wallet",
            "preferred_username": "alice", "iat": now, "exp": now + 300,
            "jti": sts_crypto::random::random_uuid().unwrap(),
            "scope": "identity_credential identity_credential_jwt \
                      identity_credential_ldp identity_credential_mdoc \
                      identity_credential_did",
        });
        for (name, value) in more.as_object().unwrap() {
            claims[name] = value.clone();
        }
        let oauth = self.stack.oauth.clone();
        realm::run(one, async move {
            oauth.ensure_keys().await;
            let signer = &oauth.tokens.signer;
            let claims = claims.as_object().unwrap();
            signer.sign(claims, "at+jwt", "RS256").await.unwrap()
        })
        .await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn stop(self) {
        self.server.abort();
        self.stack.stop().await;
    }
}

pub(super) struct Wallet {
    pub(super) key: JwsKey,
    pub(super) jwk: Json,
}

impl Wallet {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn new() -> Wallet {
        let key = sts_crypto::jws::generate_key("ES256").unwrap();
        let jwk = key.public_jwk().unwrap().unwrap();
        Wallet { key, jwk }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn sign(&self, header: &Json, payload: &Json) -> String {
        let input = format!(
            "{}.{}",
            sts_crypto::b64::encode(header.to_string().as_bytes()),
            sts_crypto::b64::encode(payload.to_string().as_bytes())
        );
        let made = sign_input("ES256", &self.key, input.as_bytes()).unwrap();
        format!("{input}.{}", sts_crypto::b64::encode(&made))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn proof(&self, issuer: &str, nonce: &str) -> String {
        self.sign(
            &json!({ "alg": "ES256", "typ": "openid4vci-proof+jwt",
                     "jwk": self.jwk }),
            &json!({ "aud": issuer, "iat": super::now_ms() / 1000,
                     "nonce": nonce }),
        )
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn request(config: &str, proof: &str) -> Json {
    json!({ "credential_configuration_id": config,
            "proofs": { "jwt": [proof] } })
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn claims_of(jws: &str) -> (Json, Json) {
    let read = sts_crypto::jws::decode_jws(jws).unwrap();
    (read.header, read.payload)
}

/// Whether one of the keys published verifies a JWS.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn verified_by(jws: &str, jwk: &Json) -> bool {
    let (input, signature) = jws.rsplit_once('.').unwrap();
    let alg = claims_of(jws).0["alg"].as_str().unwrap().to_string();
    let signature = sts_crypto::b64::decode_loose(signature).unwrap();
    let key = JwsKey::from_jwk(jwk).unwrap();
    let policy = KeyPolicy::STRICT;
    sts_crypto::jws::verify_input(
        &alg,
        &key,
        input.as_bytes(),
        &signature,
        policy,
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_is_issued_each_format_in_each_realm() {
    let run = start(json!({})).await;
    for realm_id in ["", "acme"] {
        let base = run.base(realm_id);
        let at = "/.well-known/openid-credential-issuer";
        let meta = run.get(&format!("{base}{at}")).await;
        assert_eq!(meta.status, 200, "{}", meta.text());
        assert!(meta.head.contains("cache-control: no-store"));
        let meta = meta.json();
        assert_eq!(meta["credential_issuer"], json!(base));
        assert!(meta["signed_metadata"].is_string(), "{meta}");
        let endpoint = meta["credential_endpoint"].as_str().unwrap();
        let token = run.token(realm_id, json!({})).await;
        let wallet = Wallet::new();
        let did = run.get(&format!("{base}/.well-known/did.json")).await;
        let did = did.json();
        let methods = did["verificationMethod"].as_array().unwrap();
        for (config, typ) in [
            ("IdentityCredential", "dc+sd-jwt"),
            ("IdentityCredentialJwtVcJson", "JWT"),
        ] {
            let nonce = run.nonce(&base).await;
            let body = request(config, &wallet.proof(&base, &nonce));
            let said = run.post(endpoint, &token, &body).await;
            assert_eq!(said.status, 200, "{config}: {}", said.text());
            assert!(said.head.contains("cache-control: no-store"));
            let said = said.json();
            assert!(said["notification_id"].is_string());
            let whole = said["credentials"][0]["credential"].as_str();
            let jws = whole.unwrap().split('~').next().unwrap();
            let (header, payload) = claims_of(jws);
            assert_eq!(header["typ"], typ);
            assert_eq!(payload["iss"], json!(base));
            assert_eq!(payload["cnf"]["jwk"]["x"], wallet.jwk["x"]);
            // The key it was signed with is in the realm's DID document.
            let kid = header["kid"].as_str().unwrap();
            let named = methods
                .iter()
                .find(|m| m["id"].as_str().unwrap().ends_with(kid))
                .unwrap_or_else(|| panic!("{kid} is not in {did}"));
            assert!(verified_by(jws, &named["publicKeyJwk"]));
            assert!(header["x5c"].is_array(), "{header}");
            let list = &payload["status"]["status_list"]["uri"];
            let list = run.get(list.as_str().unwrap()).await;
            assert_eq!(list.status, 200, "{}", list.text());
            assert!(verified_by(&list.text(), &named["publicKeyJwk"]));
        }
        let nonce = run.nonce(&base).await;
        let config = "IdentityCredentialMdoc";
        let body = request(config, &wallet.proof(&base, &nonce));
        let said = run.post(endpoint, &token, &body).await;
        assert_eq!(said.status, 200, "{}", said.text());
        let iaca = run.get(&format!("{base}/oid4vci/mdoc-iaca")).await;
        assert!(iaca.text().contains("BEGIN CERTIFICATE"));
        let list = format!("{base}/oid4vci/status-lists/mdoc");
        assert_eq!(run.get(&list).await.status, 200);
    }
    run.stop().await;
}

/// The key is certified before it signs. In Node that is the next turn's
/// work, so no job that both run can ask for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_signature_of_a_new_realm_names_its_certificate() {
    let quantum = json!({ "signedMetadataAlgorithm": "ML-DSA-44" });
    for more in [json!({}), quantum] {
        let run = start(json!({ "oauth2": more, "oid4vci": {
            "signedMetadataCertificateHeader": "x5c" } }))
        .await;
        let at = "/.well-known/openid-credential-issuer";
        let meta = run.get(&format!("{}{at}", run.base("acme"))).await;
        let meta = meta.json();
        let (header, _) = claims_of(meta["signed_metadata"].as_str().unwrap());
        let wanted = more["signedMetadataAlgorithm"].as_str();
        assert_eq!(header["alg"], wanted.unwrap_or("ES384"));
        let chain = header["x5c"].as_array().map_or(0, Vec::len);
        assert!(chain > 1, "{header}");
        run.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_and_a_proof_are_held_to_the_rules_of_product_mode() {
    let run = start(json!({ "mode": "product" })).await;
    let base = run.base("");
    let endpoint = format!("{base}/oid4vci/credential");
    let wallet = Wallet::new();
    let good = run.token("", json!({})).await;
    let expired = run.token("", json!({ "exp": 1 })).await;
    let other_realm = run.token("acme", json!({})).await;
    let forged = format!("{}x", &good[..good.len() - 1]);
    for (token, why) in [
        ("", "none"),
        (expired.as_str(), "expired"),
        (other_realm.as_str(), "another realm's"),
        (forged.as_str(), "forged"),
        ("not-a-token", "no token"),
    ] {
        let nonce = run.nonce(&base).await;
        let proof = wallet.proof(&base, &nonce);
        let body = request("IdentityCredential", &proof);
        let said = run.post(&endpoint, token, &body).await;
        assert_eq!(said.status, 401, "{why}: {}", said.text());
        assert!(said.head.contains("www-authenticate"), "{why}");
    }
    let narrow = run.token("", json!({ "scope": "openid" })).await;
    let nonce = run.nonce(&base).await;
    let proof = wallet.proof(&base, &nonce);
    let body = request("IdentityCredential", &proof);
    let said = run.post(&endpoint, &narrow, &body).await;
    let unknown = "unknown_credential_configuration".to_string();
    assert_eq!(said.error(), (400, unknown));
    let nobody = wallet.proof("https://elsewhere.example", &nonce);
    let unsigned = format!("{}.AAAA", proof.rsplit_once('.').unwrap().0);
    let invented = wallet.proof(&base, "never-issued");
    for (proof, error) in [
        (nobody.as_str(), "invalid_proof"),
        (unsigned.as_str(), "invalid_proof"),
        ("junk", "invalid_proof"),
        (invented.as_str(), "invalid_nonce"),
    ] {
        let body = request("IdentityCredential", proof);
        let said = run.post(&endpoint, &good, &body).await;
        assert_eq!(said.error().0, 400, "{proof}: {}", said.text());
        assert_eq!(said.error().1, error, "{}", said.text());
    }
    // None of those spent it.
    let said = run.post(&endpoint, &good, &body).await;
    assert_eq!(said.status, 200, "{}", said.text());
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn of_many_requests_with_one_nonce_one_is_issued() {
    one_nonce_many_requests(false).await;
    one_nonce_many_requests(true).await;
}

/// With units of work on, a loser that wrote to the nonce's row would undo
/// the winner, and nobody would have a credential.
async fn one_nonce_many_requests(units: bool) {
    let units = json!({ "persistence": { "mode": "memory",
                                         "atomicUnits": units } });
    let run = Arc::new(start(units).await);
    let base = run.base("");
    let token = run.token("", json!({})).await;
    let wallet = Wallet::new();
    let nonce = run.nonce(&base).await;
    let body = request("IdentityCredential", &wallet.proof(&base, &nonce));
    let mut all = Vec::new();
    for _ in 0..24 {
        let (run, token) = (run.clone(), token.clone());
        let (body, base) = (body.clone(), base.clone());
        all.push(tokio::spawn(async move {
            let url = format!("{base}/oid4vci/credential");
            run.post(&url, &token, &body).await
        }));
    }
    let mut issued = 0;
    for one in all {
        let said = one.await.unwrap();
        if said.status == 200 {
            issued += 1;
        } else {
            assert_eq!(said.error(), (400, "invalid_nonce".to_string()));
        }
    }
    assert_eq!(issued, 1);
    let run = Arc::try_unwrap(run).ok().unwrap();
    run.stop().await;
}

/// The token endpoint marks a token whose credential comes later: it is
/// collected once, by however many ask at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_deferred_credential_is_collected_once() {
    one_collected(false).await;
    one_collected(true).await;
}

async fn one_collected(units: bool) {
    let more = json!({ "oid4vci": { "deferredReadyMs": 300 },
                       "persistence": { "mode": "memory",
                                        "atomicUnits": units } });
    let run = start(more).await;
    let run = Arc::new(run);
    let base = run.base("");
    let token = run.token("", json!({})).await;
    let digest = sts_oid4vc::offers::key_of(&token).unwrap();
    let store = "vc_offers.deferredAccessTokens";
    let store = run.stack.handles.handle_for(store).unwrap();
    let realm_id = run.stack.registry.default_realm().id.clone();
    let at = super::now_ms();
    store
        .access
        .restore(&realm_id, &digest, json!({ "at": at }));
    let wallet = Wallet::new();
    let nonce = run.nonce(&base).await;
    let body = request("IdentityCredential", &wallet.proof(&base, &nonce));
    let url = format!("{base}/oid4vci/credential");
    let said = run.post(&url, &token, &body).await;
    assert_eq!(said.status, 202, "{}", said.text());
    let id = said.json()["transaction_id"].clone();
    let ask = json!({ "transaction_id": id });
    let url = format!("{base}/oid4vci/deferred_credential");
    assert_eq!(run.post(&url, &token, &ask).await.status, 202);
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let mut all = Vec::new();
    for _ in 0..16 {
        let (run, token) = (run.clone(), token.clone());
        let (ask, url) = (ask.clone(), url.clone());
        all.push(tokio::spawn(async move {
            run.post(&url, &token, &ask).await.status
        }));
    }
    let mut statuses = Vec::new();
    for one in all {
        statuses.push(one.await.unwrap());
    }
    assert_eq!(statuses.iter().filter(|s| **s == 200).count(), 1);
    assert_eq!(statuses.iter().filter(|s| **s == 400).count(), 15);
    let run = Arc::try_unwrap(run).ok().unwrap();
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_is_encrypted_and_a_notification_is_taken() {
    let run = start(json!({})).await;
    let base = run.base("acme");
    let token = run.token("acme", json!({})).await;
    let wallet = Wallet::new();
    let nonce = run.nonce(&base).await;
    let mut body = request("IdentityCredential", &wallet.proof(&base, &nonce));
    body["credential_response_encryption"] =
        json!({ "jwk": wallet.jwk, "enc": "A256GCM", "zip": "DEF" });
    let url = format!("{base}/oid4vci/credential");
    let said = run.post(&url, &token, &body).await;
    assert_eq!(said.status, 200, "{}", said.text());
    assert!(said.head.contains("application/jwt"), "{}", said.head);
    assert_eq!(said.text().split('.').count(), 5);
    let nonce = run.nonce(&base).await;
    let body = request("IdentityCredential", &wallet.proof(&base, &nonce));
    let said = run.post(&url, &token, &body).await.json();
    let url = format!("{base}/oid4vci/notification");
    let mut event = json!({ "notification_id": said["notification_id"],
                            "event": "credential_accepted" });
    let taken = run.post(&url, &token, &event).await;
    assert_eq!((taken.status, taken.raw.len()), (204, 0));
    // Another realm issued no such id.
    let other = format!("{}/oid4vci/notification", run.base(""));
    let elsewhere = run.token("", json!({})).await;
    let said = run.post(&other, &elsewhere, &event).await;
    assert_eq!(said.error(), (400, "invalid_notification_id".to_string()));
    event["event"] = json!("credential_lost");
    let said = run.post(&url, &token, &event).await;
    let invalid = "invalid_notification_request".to_string();
    assert_eq!(said.error(), (400, invalid));
    run.stop().await;
}

/// First credentials asked for at once are all signed with one key.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_realm_makes_one_signer_however_many_ask_first() {
    let run = Arc::new(start(json!({})).await);
    let base = run.base("acme");
    let token = run.token("acme", json!({})).await;
    let mut all = Vec::new();
    for _ in 0..12 {
        let (run, token) = (run.clone(), token.clone());
        let base = base.clone();
        all.push(tokio::spawn(async move {
            let wallet = Wallet::new();
            let nonce = run.nonce(&base).await;
            let proof = wallet.proof(&base, &nonce);
            let body = request("IdentityCredential", &proof);
            let url = format!("{base}/oid4vci/credential");
            let said = run.post(&url, &token, &body).await;
            assert_eq!(said.status, 200, "{}", said.text());
            let whole = said.json()["credentials"][0]["credential"].clone();
            let jws = whole.as_str().unwrap().split('~').next().unwrap();
            let (header, payload) = claims_of(jws);
            let idx = &payload["status"]["status_list"]["idx"];
            (header["kid"].to_string(), idx.to_string())
        }));
    }
    let (mut kids, mut places) = (HashSet::new(), HashSet::new());
    for one in all {
        let (kid, place) = one.await.unwrap();
        kids.insert(kid);
        places.insert(place);
    }
    assert_eq!((kids.len(), places.len()), (1, 12));
    let run = Arc::try_unwrap(run).ok().unwrap();
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_not_there_is_said_as_node_says_it() {
    let run = start(json!({})).await;
    let base = run.base("");
    let inserted = "/.well-known/openid-credential-issuer/realm/acme";
    let said = run.get(&format!("{base}{inserted}")).await;
    assert_eq!(said.json()["credential_issuer"], json!(run.base("acme")));
    for (path, status) in [
        ("/.well-known/openid-credential-issuer/nowhere", 404),
        ("/did.json", 404),
        ("/realm/acme/did.json", 200),
        ("/.well-known/did-configuration.json", 200),
        ("/applications/none/did.json", 404),
        ("/oid4vci/credential-offer/none", 404),
        ("/oid4vci/status-lists/bitstring/revocation", 200),
        ("/oid4vci/status-lists/bitstring/other", 404),
        ("/oid4vci/status-lists/1?time=1", 501),
        ("/oid4vci/status-lists", 200),
        ("/bbs/keys/1", 200),
        ("/realm/acme/bbs/keys/1", 200),
    ] {
        let said = run.get(&format!("{base}{path}")).await;
        assert_eq!(said.status, status, "{path}: {}", said.text());
    }
    run.stop().await;
}
