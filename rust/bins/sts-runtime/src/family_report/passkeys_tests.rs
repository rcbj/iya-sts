// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The passkey report of two nodes over one store: what each notes of its
//! own writes is counted at both, and a recount asked of either replaces
//! it at both. And its files, as a running service sends them.

#![allow(clippy::unwrap_used)] // tests

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request as HttpRequest};
use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_guards::databases::Database;
use sts_store::model::StoredEntry;
use sts_store::persistence::LiveDirectory as _;
use tower::ServiceExt as _;

use crate::stack::Stack;

const PEOPLE: usize = 12;
const PATIENCE: Duration = Duration::from_secs(240);

struct Node {
    stack: Arc<Stack>,
    realm: String,
}

impl Node {
    async fn start(settings: Json, realm: &str) -> Node {
        let settings = Arc::new(Settings::new(
            settings,
            crate::test_environment::dials_nobody(),
        ));
        let stack = Stack::build(settings).unwrap();
        stack.start().await.unwrap();
        Node {
            stack: Arc::new(stack),
            realm: realm.to_string(),
        }
    }

    async fn asked(&self, path: &str, body: Option<Json>) -> (u16, Json) {
        let method = if body.is_some() { "POST" } else { "GET" };
        let body = body.map_or_else(String::new, |body| body.to_string());
        let request = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("host", "sts.example")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let answer = self.stack.router().oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX);
        let body = body.await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Json::Null))
    }

    /// A download: its status, its headers and its text.
    async fn file(&self, path: &str) -> (u16, HeaderMap, String) {
        let request = HttpRequest::builder()
            .uri(path)
            .header("host", "sts.example")
            .body(Body::empty())
            .unwrap();
        let answer = self.stack.router().oneshot(request).await.unwrap();
        let (parts, body) = answer.into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        (parts.status.as_u16(), parts.headers, text)
    }

    async fn report(&self) -> Json {
        let path = format!("/realm/{}/admin-api/passkey-report", self.realm);
        let (status, report) = self.asked(&path, None).await;
        assert_eq!(status, 200, "{report}");
        report
    }

    /// The report once it says what is waited for.
    async fn says(&self, what: &str, so: impl Fn(&Json) -> bool) -> Json {
        let started = tokio::time::Instant::now();
        loop {
            let report = self.report().await;
            if so(&report) {
                return report;
            }
            let last =
                format!("{what}: {} {}", report["counted"], report["people"]);
            assert!(started.elapsed() < PATIENCE, "{last}");
            tokio::task::yield_now().await;
        }
    }

    async fn recount(&self) {
        let path =
            format!("/realm/{}/admin-api/passkey-report/recount", self.realm);
        let (status, said) = self.asked(&path, Some(json!({}))).await;
        assert_eq!(status, 200, "{said}");
    }

    /// Writes a person of the realm, with a passkey or with none, under the
    /// names the directory files attributes by.
    fn person(&self, n: usize, has_passkey: bool) {
        let passkey = json!({
            "credentialId": format!("c{n}"),
            "publicKeyJwk": { "kty": "EC", "crv": "P-256", "alg": "ES256" },
        });
        self.written(n, has_passkey.then_some(&passkey));
    }

    fn written(&self, n: usize, passkey: Option<&Json>) {
        let realm = self.stack.registry.get(&self.realm).unwrap();
        let base = self.stack.registry.base_dn_of(&realm);
        let dn = format!("uid=p{n},ou=users,{base}");
        let key = dn.to_lowercase();
        self.stack
            .directory
            .update_entry(&self.realm, &key, &mut |held| {
                let mut entry = held.cloned().unwrap_or_else(|| StoredEntry {
                    dn: dn.clone(),
                    ..Default::default()
                });
                let mut set = |name: &str, values| {
                    entry.attributes.insert(name.into(), values);
                };
                set("objectclass", vec!["inetOrgPerson".to_string()]);
                set("uid", vec![format!("p{n}")]);
                let keys = passkey.map(Json::to_string);
                set("stswebauthncredential", keys.into_iter().collect());
                Some(Some(entry))
            });
        self.stack.persistence.directory_changed(Some(&key));
    }
}

/// Every operation whose answer is a file, asked of a running service: the
/// evidence is Node's to the byte, under Node's name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_is_sent_whole_and_under_its_name() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: the files not compared");
        return;
    };
    let text = std::fs::read_to_string(format!("{dir}/report-node.json"));
    let vectors: Json = serde_json::from_str(&text.unwrap()).unwrap();
    let kept = vectors["sources"]["evidenceFiles"].as_array().unwrap();
    assert!(!kept.is_empty());
    let open = json!({ "adminApi": { "authRequired": false } });
    let node = Node::start(open, "default").await;
    let encoded = |text: &str| -> String {
        text.bytes().map(|b| format!("%{b:02X}")).collect()
    };
    for one in kept {
        let id = one["credentialId"].as_str().unwrap();
        let passkey = json!({
            "credentialId": id,
            "publicKeyJwk": { "kty": "EC", "crv": "P-256", "alg": "ES256" },
            "attestation": { "evidence": one["evidence"] },
        });
        node.written(0, Some(&passkey));
        let path = format!(
            "/admin-api/passkey-report/evidence?username=p0&credentialId={}",
            encoded(id)
        );
        let (status, headers, body) = node.file(&path).await;
        let wanted = &one["answer"];
        assert_eq!(json!(status), wanted["status"], "{body}");
        for (name, value) in wanted["headers"].as_object().unwrap() {
            let sent = headers.get(name).unwrap().to_str().unwrap();
            assert_eq!(json!(sent), *value, "{name}");
        }
        assert_eq!(json!(body), wanted["body"]);
    }
    // The walk: none of them answers an empty file.
    for operation in sts_mgmt_api::router::FILES {
        let row = operation.row();
        let id = kept.last().unwrap()["credentialId"].as_str().unwrap();
        let id = encoded(id);
        let query = format!("username=p0&credentialId={id}");
        let path = match row.id {
            "exportPasskeyReport" => row.path.to_string(),
            _ => format!("{}?{query}", row.path),
        };
        let (status, headers, body) = node.file(&path).await;
        assert_eq!(status, 200, "{}: {body}", row.id);
        assert!(body.contains("p0"), "{}: {body}", row.id);
        let named = headers["content-disposition"].to_str().unwrap();
        assert!(named.starts_with("attachment; filename=\""), "{named}");
        assert!(headers.contains_key("content-type"), "{}", row.id);
    }
    node.stack.stop().await;
}

fn holding(report: &Json) -> i64 {
    report["people"]["holding"].as_i64().unwrap_or(-1)
}

async fn counted_at_both(mode: &str, database: Database, units: bool) {
    let Some(url) = database.address() else {
        return;
    };
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("rep-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let realm = format!("rep-{}", &run[..8]);
    let settings = |name: &str| {
        json!({
            "persistence": {
                "mode": mode, "atomicUnits": units, "databaseUrl": url,
                "databaseTlsRejectUnauthorized": false,
            },
            "cluster": { "mode": "active-active",
                         "nodeName": format!("{name}-{run}") },
            "keys": { "source": "persisted", "kekProvider": "file",
                      "kekFile": kek.to_str().unwrap() },
            "global": { "publicBaseUrl": "http://sts.example" },
            "adminApi": { "authRequired": false },
            // The store keeps what every run before this one made.
            "realms": { "maxCount": 100_000 },
            "ldap": { "maxEntries": 1_000_000 },
        })
    };
    let one = Node::start(settings("one"), &realm).await;
    let two = Node::start(settings("two"), &realm).await;
    let made = json!({ "id": realm, "name": realm });
    let (status, said) =
        one.asked("/admin-api/realms/create", Some(made)).await;
    assert_eq!(status, 200, "{said}");
    let started = tokio::time::Instant::now();
    while two.stack.registry.get(&realm).is_none() {
        assert!(started.elapsed() < PATIENCE, "the other node has the realm");
        tokio::task::yield_now().await;
    }

    // The daily count of a new realm is due at once, and is due no more
    // while this runs; under load it is held for up to 158 seconds.
    let first = one
        .says("a first count", |r| r["counted"]["from"] == "baseline")
        .await;
    assert_eq!(holding(&first), 0, "{first}");
    let epoch = first["counted"]["at"].clone();
    two.says("the other's count", |r| r["counted"]["at"] == epoch)
        .await;

    // Half of the people at each node, at once.
    std::thread::scope(|scope| {
        for n in 0..PEOPLE {
            let node = if n % 2 == 0 { &one } else { &two };
            let runtime = tokio::runtime::Handle::current();
            scope.spawn(move || {
                let _in = runtime.enter();
                node.person(n, true);
            });
        }
    });
    let all = i64::try_from(PEOPLE).unwrap();
    for node in [&one, &two] {
        let report = node
            .says("every write noted once", |r| holding(r) == all)
            .await;
        assert_eq!(report["counted"]["changesSince"], json!(PEOPLE));
        assert_eq!(report["counted"]["at"], epoch, "nobody recounted");
    }

    two.recount().await;
    for node in [&one, &two] {
        let report = node
            .says("a second count", |r| r["counted"]["at"] != epoch)
            .await;
        assert_eq!(holding(&report), all, "{report}");
        assert_eq!(report["counted"]["changesSince"], 0, "{report}");
    }

    one.person(1, false);
    for node in [&one, &two] {
        node.says("one fewer", |r| holding(r) == all - 1).await;
    }
    one.stack.stop().await;
    two.stack.stop().await;
    std::fs::remove_file(&kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passkeys_are_counted_at_both_nodes_on_postgres() {
    for units in [false, true] {
        counted_at_both("postgres", Database::Services, units).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passkeys_are_counted_at_both_nodes_on_mariadb() {
    for units in [false, true] {
        counted_at_both("mariadb", Database::ServicesMariadb, units).await;
    }
}
