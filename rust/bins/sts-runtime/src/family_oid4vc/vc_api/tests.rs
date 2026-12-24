// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! The VC API of the running service, as a client of it calls it.

use serde_json::{json, Value as Json};

use super::super::verifier_tests::open;
use super::super::wire_tests::{Reply, Running};

const V2: &str = "https://www.w3.org/ns/credentials/v2";
const BOTH: &str = "vc-api:issue vc-api:verify";

struct Caller<'a> {
    run: &'a Running,
    base: String,
    token: String,
}

impl<'a> Caller<'a> {
    /// A client of a realm that declares both scopes, with a token of them.
    async fn new(run: &'a Running, realm: &str) -> Caller<'a> {
        let base = run.base(realm);
        let made = run
            .post(
                &format!("{base}/admin-api/applications/create"),
                "",
                &json!({
                    "identifier": "vc-client", "kind": "oauth2-client",
                    "name": "vc-client", "protocols": ["oauth2"],
                    "fields": {
                        "oauthClientId": ["vc-client"],
                        "oauthClientSecret": "a secret of this test's",
                        "oauthGrantType": ["client_credentials"],
                        "oauthAllowedScope":
                            ["vc-api:issue", "vc-api:verify"],
                    }
                }),
            )
            .await;
        assert_eq!(made.status, 200, "{}", made.text());
        let claims = json!({ "client_id": "vc-client", "scope": BOTH });
        let token = run.token(realm, claims).await;
        Caller { run, base, token }
    }

    async fn post(&self, path: &str, body: Json) -> Reply {
        let url = format!("{}/vc-api/{path}", self.base);
        self.run.post(&url, &self.token, &body).await
    }

    async fn get(&self, path: &str) -> Reply {
        let url = format!("{}/vc-api/{path}", self.base);
        let bearer = format!("Bearer {}", self.token);
        self.run
            .send("GET", &url, &[("authorization", &bearer)], "")
            .await
    }

    async fn issuers(&self) -> Vec<Json> {
        let said = self.get("issuers").await;
        assert_eq!(said.status, 200, "{}", said.text());
        said.json()["issuers"].as_array().unwrap().clone()
    }

    async fn id_of(&self, name: &str) -> Json {
        let all = self.issuers().await;
        let one = all.iter().find(|one| one["name"] == name);
        one.unwrap_or_else(|| panic!("no {name}"))["id"].clone()
    }

    async fn issue(&self, name: &str, credential: Json, more: Json) -> Reply {
        let path = format!("issuers/{name}/credentials/issue");
        let body = json!({ "credential": credential, "options": more });
        self.post(&path, body).await
    }

    async fn verdict(&self, credential: &Json) -> Json {
        let body = json!({ "verifiableCredential": credential });
        let said = self.post("credentials/verify", body).await;
        let status = said.status;
        let said = said.json();
        assert_eq!(status == 200, said["verified"] == true, "{said}");
        said
    }
}

fn credential(issuer: &Json) -> Json {
    json!({
        "@context": [V2], "type": ["VerifiableCredential"],
        "issuer": issuer, "validFrom": "2026-01-01T00:00:00Z",
        "credentialSubject": { "id": "did:example:holder" },
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_issuer_signs_what_the_api_verifies() {
    let run = open(json!({ "vcApi": { "enabled": true } })).await;
    let me = Caller::new(&run, "").await;
    let all = me.issuers().await;
    let named = |name: &str| all.iter().any(|one| one["name"] == name);
    // A realm's COSE list is tested from outside: in this program a policy
    // is the thread's that built the stack.
    assert!(!named("cose-ml-dsa-87"), "it is not on the realm's list");
    assert!(named("jose-ml-dsa-87-ed448"));
    let jwks = run.get(&format!("{}/oauth2/jwks", me.base)).await.text();
    for one in &all {
        let name = one["name"].as_str().unwrap();
        let said = me.issue(name, credential(&one["id"]), json!({})).await;
        assert_eq!(said.status, 201, "{name}: {}", said.text());
        let made = said.json()["verifiableCredential"].clone();
        let verdict = me.verdict(&made).await;
        // A base proof is its holder's, to derive one from.
        let base = name == "ecdsa-sd-2023-p256";
        assert_eq!(verdict["verified"], !base, "{name}: {verdict}");
        // Changed, it does not.
        let mut changed = made.clone();
        if let Some(id) = made["id"].as_str().filter(|_| one["kind"] == "jose")
        {
            let (head, tail) = id.split_at(id.len() / 2);
            let flip = if tail.starts_with('A') { "B" } else { "A" };
            changed["id"] = json!(format!("{head}{flip}{}", &tail[1..]));
        } else {
            changed["validFrom"] = json!("2025-01-01T00:00:00Z");
        }
        let verdict = me.verdict(&changed).await;
        assert_eq!(verdict["verified"], false, "{name}");
        // Its key is no key of the realm's tokens.
        let kid = one["id"].as_str().unwrap();
        assert!(!jwks.contains(kid.rsplit(':').next().unwrap()));
    }
    let unlisted = me
        .issue("cose-ml-dsa-87", credential(&json!("x")), json!({}))
        .await;
    assert_eq!(unlisted.status, 400);
    let unknown = me.issue("none", json!({}), json!({})).await;
    assert_eq!(unknown.status, 404, "{}", unknown.text());
    run.stop().await;
}

#[test]
fn the_issuers_are_nodes_in_nodes_order() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: nothing is checked");
        return;
    };
    let path = std::path::Path::new(&dir).join("vc-api-node.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("no {}: run tests/tools/crypto-vectors.js", path.display());
        return;
    };
    let read: Json = serde_json::from_str(&text).unwrap();
    let ours: Vec<Json> =
        super::issuers().iter().map(|one| json!(one.name)).collect();
    assert_eq!(read["issuers"], Json::Array(ours));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_status_is_changed_for_the_credential_that_carries_it() {
    let run = open(json!({ "vcApi": { "enabled": true } })).await;
    for realm in ["", "acme"] {
        let me = Caller::new(&run, realm).await;
        let name = "eddsa-rdfc-2022";
        let issuer = me.id_of(name).await;
        let status = json!({ "credentialStatus":
            { "type": "BitstringStatusListEntry" } });
        let said = me.issue(name, credential(&issuer), status).await;
        assert_eq!(said.status, 201, "{}", said.text());
        let made = said.json()["verifiableCredential"].clone();
        assert_eq!(made["credentialStatus"].as_array().unwrap().len(), 2);
        let change = |purpose: &str, on: bool| {
            json!({ "credentialId": made["id"], "status": on,
                    "credentialStatus": {
                        "type": "BitstringStatusListEntry",
                        "statusPurpose": purpose } })
        };
        for (purpose, on, status, stands) in [
            ("suspension", true, 200, false),
            ("suspension", true, 200, false),
            ("suspension", false, 200, true),
            ("other", true, 400, true),
            ("revocation", true, 200, false),
            ("revocation", true, 200, false),
            ("revocation", false, 400, false),
            ("suspension", true, 400, false),
        ] {
            let said = me.post("credentials/status", change(purpose, on)).await;
            assert_eq!(said.status, status, "{purpose}: {}", said.text());
            let verdict = me.verdict(&made).await;
            assert_eq!(verdict["verified"], stands, "{purpose}: {verdict}");
        }
        // Another realm issued no such credential.
        let elsewhere = if realm.is_empty() { "acme" } else { "" };
        let other = Caller {
            run: &run,
            base: run.base(elsewhere),
            token: run.token(elsewhere, json!({ "scope": BOTH })).await,
        };
        let body = change("suspension", true);
        assert_ne!(other.post("credentials/status", body).await.status, 200);
        let none = json!({ "credentialId": "urn:none" });
        assert_eq!(me.post("credentials/status", none).await.status, 404);
    }
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_client_that_still_declares_the_scope_is_let_in() {
    let off = open(json!({})).await;
    let url = format!("{}/vc-api/issuers", off.base(""));
    assert_eq!(off.get(&url).await.status, 501);
    off.stop().await;
    let run = open(json!({ "vcApi": { "enabled": true } })).await;
    let me = Caller::new(&run, "").await;
    let url = format!("{}/vc-api/issuers", me.base);
    let anonymous = run.get(&url).await;
    assert_eq!(anonymous.status, 401);
    assert!(anonymous.head.contains("www-authenticate"));
    for (claims, status) in [
        (json!({ "client_id": "vc-client", "scope": BOTH }), 200),
        (
            json!({ "client_id": "vc-client", "scope": "vc-api:verify" }),
            403,
        ),
        (json!({ "client_id": "vc-client", "scope": "openid" }), 403),
        // A client that declares nothing, and one nobody registered.
        (json!({ "client_id": "nobody", "scope": BOTH }), 401),
        (
            json!({ "client_id": "vc-client", "scope": BOTH,
                    "typ": "Refresh" }),
            401,
        ),
    ] {
        let token = run.token("", claims.clone()).await;
        let bearer = format!("Bearer {token}");
        let said = run
            .send("GET", &url, &[("authorization", &bearer)], "")
            .await;
        assert_eq!(said.status, status, "{claims}: {}", said.text());
        assert!(said.head.contains("cache-control: no-store"));
    }
    // Another realm's token is not this realm's.
    let theirs = run.token("acme", json!({ "scope": BOTH })).await;
    let bearer = format!("Bearer {theirs}");
    let said = run
        .send("GET", &url, &[("authorization", &bearer)], "")
        .await;
    assert_eq!(said.status, 401, "{}", said.text());
    run.stop().await;
    let run =
        open(json!({ "vcApi": { "enabled": true, "maxPerWindow": 2 } })).await;
    let me = Caller::new(&run, "").await;
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(me.get("issuers").await);
    }
    let last = seen.pop().unwrap();
    assert_eq!(last.status, 429, "{}", last.text());
    assert!(last.head.contains("retry-after: "));
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_presentation_answers_its_challenge() {
    let run = open(json!({ "vcApi": { "enabled": true } })).await;
    let me = Caller::new(&run, "").await;
    for name in ["ecdsa-jcs-2019-p256", "eddsa-rdfc-2022"] {
        let id = me.id_of(name).await;
        let held = me.issue(name, credential(&id), json!({})).await;
        let held = held.json()["verifiableCredential"].clone();
        let presentation = json!({
            "@context": [V2], "type": ["VerifiablePresentation"],
            "holder": id, "verifiableCredential": [held],
        });
        let said = me
            .post(
                &format!("holders/{name}/presentations/prove"),
                json!({ "presentation": presentation, "options":
                        { "challenge": "c1", "domain": "example.org" } }),
            )
            .await;
        assert_eq!(said.status, 201, "{name}: {}", said.text());
        let made = said.json()["verifiablePresentation"].clone();
        for (challenge, domain, status) in [
            ("c1", "example.org", 200),
            ("c2", "example.org", 400),
            ("c1", "example.com", 400),
        ] {
            let body = json!({ "verifiablePresentation": made, "options":
                { "challenge": challenge, "domain": domain } });
            let said = me.post("presentations/verify", body).await;
            assert_eq!(said.status, status, "{name}: {}", said.text());
        }
        let stolen = json!({
            "@context": [V2], "type": ["VerifiablePresentation"],
            "holder": "did:example:other",
        });
        let path = format!("holders/{name}/presentations/prove");
        let said = me.post(&path, json!({ "presentation": stolen })).await;
        assert_eq!(said.status, 400);
    }
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enveloped_presentation_is_for_its_domain() {
    let run = open(json!({ "vcApi": { "enabled": true } })).await;
    let me = Caller::new(&run, "").await;
    for name in ["jose-p256", "sd-jwt-p256", "cose-p256"] {
        let id = me.id_of(name).await;
        let said = me
            .post(
                &format!("holders/{name}/presentations/prove"),
                json!({ "options": { "domain": "https://a.example" },
                        "presentation": { "@context": [V2],
                            "type": ["VerifiablePresentation"],
                            "holder": id } }),
            )
            .await;
        assert_eq!(said.status, 201, "{name}: {}", said.text());
        let made = said.json()["verifiablePresentation"].clone();
        for (asked, status) in [
            (json!({ "domain": "https://a.example" }), 200),
            (json!({ "domain": "https://b.example" }), 400),
            (json!({ "challenge": "never given" }), 400),
        ] {
            let body =
                json!({ "verifiablePresentation": made, "options": asked });
            let said = me.post("presentations/verify", body).await;
            assert_eq!(said.status, status, "{name}: {}", said.text());
        }
    }
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enveloped_presentation_answers_its_challenge() {
    let run = open(json!({ "vcApi": { "enabled": true } })).await;
    let me = Caller::new(&run, "").await;
    for name in ["jose-p256", "sd-jwt-p256", "cose-p256"] {
        let id = me.id_of(name).await;
        let presented = json!({ "@context": [V2],
            "type": ["VerifiablePresentation"], "holder": id });
        let path = format!("holders/{name}/presentations/prove");
        let mut made = Vec::new();
        for options in [
            json!({ "challenge": "c1", "domain": "https://a.example" }),
            json!({ "domain": "https://a.example" }),
        ] {
            let body = json!({ "options": options, "presentation": presented });
            let said = me.post(&path, body).await;
            assert_eq!(said.status, 201, "{name}: {}", said.text());
            made.push(said.json()["verifiablePresentation"].clone());
        }
        let (answering, silent) = (&made[0], &made[1]);
        for (shown, asked, status) in [
            (answering, json!({ "challenge": "c1" }), 200),
            (
                answering,
                json!({ "challenge": "c1", "domain": "https://a.example" }),
                200,
            ),
            (answering, json!({ "challenge": "c2" }), 400),
            (
                answering,
                json!({ "challenge": "c1", "domain": "https://b.example" }),
                400,
            ),
            (silent, json!({ "challenge": "c1" }), 400),
        ] {
            let body =
                json!({ "verifiablePresentation": shown, "options": asked });
            let said = me.post("presentations/verify", body).await;
            assert_eq!(said.status, status, "{name} {asked}: {}", said.text());
        }
    }
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_shows_less_of_a_selective_credential() {
    let run = open(json!({ "vcApi": { "enabled": true } })).await;
    let me = Caller::new(&run, "").await;
    let name = "ecdsa-sd-2023-p256";
    let mut wide = credential(&me.id_of(name).await);
    wide["name"] = json!("shown");
    wide["description"] = json!("hidden");
    let base = me.issue(name, wide, json!({})).await;
    assert_eq!(base.status, 201, "{}", base.text());
    let base = base.json()["verifiableCredential"].clone();
    let said = me
        .post(
            "credentials/derive",
            json!({ "verifiableCredential": base,
                    "options": { "selectivePointers": ["/name", "/credentialSubject"] } }),
        )
        .await;
    assert_eq!(said.status, 201, "{}", said.text());
    let derived = said.json()["verifiableCredential"].clone();
    assert_eq!(derived["name"], "shown");
    assert!(derived.get("description").is_none());
    let verdict = me.verdict(&derived).await;
    assert_eq!(verdict["verified"], true, "{verdict}");
    let nothing = me.post("credentials/derive", json!({})).await;
    assert_eq!(nothing.status, 400);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_did_is_resolved_from_itself_or_from_this_realm() {
    let run = open(json!({ "vcApi": { "enabled": true } })).await;
    for realm in ["", "acme"] {
        let me = Caller::new(&run, realm).await;
        let key = me.id_of("eddsa-jcs-2022").await;
        let key = key.as_str().unwrap();
        let own = run
            .get(&format!("{}/.well-known/did.json", me.base))
            .await
            .json();
        let own = own["id"].as_str().unwrap();
        for (path, status, error) in [
            (format!("resolve?did={key}"), 200, ""),
            (format!("resolve?did={}", own.replace('%', "%25")), 200, ""),
            ("resolve?did=did:web:example.com".into(), 404, "notFound"),
            ("resolve?did=did:ion:x".into(), 501, "methodNotSupported"),
            ("resolve".into(), 400, "invalidDid"),
            (
                format!("resolve?did={key}&accept=application/did%2Bjson"),
                400,
                "invalidOptions",
            ),
            (
                format!(
                    "resolve?function=resolveRepresentation&did={key}\
                     &accept=text/html"
                ),
                501,
                "representationNotSupported",
            ),
        ] {
            let said = me.get(&path).await;
            assert_eq!(said.status, status, "{path}: {}", said.text());
            let said = said.json();
            let why = &said["didResolutionMetadata"]["error"];
            assert_eq!(why.as_str().unwrap_or(""), error, "{path}");
        }
        let method = key.strip_prefix("did:key:").unwrap();
        for (path, status) in [
            (format!("dereference?didUrl={key}%23{method}"), 200),
            (format!("dereference?didUrl={key}%23other"), 404),
            ("dereference?didUrl=x".into(), 400),
            // Named twice, or a function there is not.
            (format!("dereference?didUrl={key}&didUrl={key}"), 400),
            (format!("resolve?did={key}&function=other"), 400),
        ] {
            let said = me.get(&path).await;
            assert_eq!(said.status, status, "{path}: {}", said.text());
        }
    }
    run.stop().await;
}
