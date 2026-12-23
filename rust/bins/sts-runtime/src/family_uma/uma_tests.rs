// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! The running family, asked over HTTP: a resource server, a client and the
//! people who own and ask.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_guards::databases::Database;

use crate::family_ssf::ssf_tests::claim_tests::Browser;
use crate::family_ssf::ssf_tests::{Answer, Service as Node};

mod grant_tests;
mod sharing_tests;

const UMA: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";
const ID_TOKEN: &str =
    "http://openid.net/specs/openid-connect-core-1_0.html#IDToken";
const SECRET: &str = "a-secret-of-the-test-only-0123456789abcdef";
const PASSWORD: &str = "Correct-horse-battery-7";
const FORM: &str = "application/x-www-form-urlencoded";

trait Said {
    /// Its body, where it is of this status.
    #[track_caller]
    fn is(self, status: u16) -> Json;
    #[track_caller]
    fn is_refused(&self, status: u16, error: &str);
}

impl Said for Answer {
    fn is(self, status: u16) -> Json {
        assert_eq!(self.status, status, "{}", self.text);
        match self.text.as_str() {
            "" => Json::Null,
            _ => self.json(),
        }
    }

    fn is_refused(&self, status: u16, error: &str) {
        let said: Json = serde_json::from_str(&self.text).unwrap_or_default();
        let got = (self.status, said["error"].as_str().unwrap_or(""));
        assert_eq!(got, (status, error), "{}", self.text);
    }
}

/// A node, answering on a port of its own.
struct Service {
    on: Node,
}

fn settings(uma: Json) -> Json {
    let mut out = json!({
        "persistence": { "mode": "memory" },
        "adminApi": { "authRequired": false },
        "global": { "publicBaseUrl": "http://sts.example" },
        "risk": { "assessSignIns": false },
        "uma": { "enabled": true },
    });
    for (name, value) in uma.as_object().unwrap() {
        out["uma"][name] = value.clone();
    }
    out
}

impl Service {
    async fn start(operator: Json) -> Service {
        let on = Node::start(operator).await;
        Service { on }
    }

    async fn stop(self) {
        self.on.stop().await;
    }

    /// A realm as an administrator makes one, with its own applications.
    async fn realm(&self, id: &str) {
        let body = json!({ "id": id, "domain": format!("{id}.example") });
        self.manage("", "realms/create", body).await;
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Answer {
        self.on.send(method, path, headers, body).await
    }

    async fn get(&self, path: &str) -> Answer {
        self.send("GET", path, &[], "").await
    }

    async fn manage(&self, realm: &str, path: &str, body: Json) -> Json {
        let at = format!("{realm}/admin-api/{path}");
        let json = [("Content-Type", "application/json")];
        let done = self.send("POST", &at, &json, &body.to_string()).await;
        assert!(done.status < 300, "{path}: {} {}", done.status, done.text);
        done.json()
    }

    async fn person(&self, realm: &str, name: &str) {
        let body = json!({ "username": name, "invent": false,
            "credential": "password", "password": PASSWORD,
            "attributes": { "cn": name, "sn": name,
                            "mail": format!("{name}@people.example") } });
        self.manage(realm, "users/create", body).await;
    }

    async fn application(
        &self,
        realm: &str,
        id: &str,
        protocols: Json,
        more: Json,
    ) {
        let mut fields = json!({ "oauthClientId": id,
            "oauthTokenEndpointAuthMethod": ["client_secret_basic"] });
        for (name, value) in more.as_object().unwrap() {
            fields[name] = value.clone();
        }
        let body = json!({ "identifier": id, "name": id,
                           "protocols": protocols, "fields": fields });
        self.manage(realm, "applications/create", body).await;
        let secret = json!({ "application": id, "value": SECRET,
                             "attribute": "oauthClientSecret" });
        self.manage(realm, "applications/set", secret).await;
    }

    /// A resource server that owns what it registers.
    async fn server(&self, realm: &str, id: &str) {
        let fields = json!({
            "oauthGrantType": ["client_credentials", "password"],
            "oauthDelegatedPermission": [sts_uma::properties::API_GRANT],
            "umaOwnsResources": "TRUE",
        });
        let protocols = json!(["oauth2", "uma"]);
        self.application(realm, id, protocols, fields).await;
    }

    async fn token(
        &self,
        realm: &str,
        client: &str,
        form: &[(&str, &str)],
    ) -> Answer {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let basic = STANDARD.encode(format!("{client}:{SECRET}"));
        let headers = [
            ("Authorization", format!("Basic {basic}")),
            ("Content-Type", FORM.to_string()),
        ];
        let headers = headers.each_ref().map(|(n, v)| (*n, v.as_str()));
        let at = format!("{realm}/oauth2/token");
        self.send("POST", &at, &headers, &body).await
    }

    async fn pat(&self, realm: &str, server: &str) -> String {
        let resource = format!("http://sts.example{realm}/uma");
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "uma_protection"),
            ("resource", resource.as_str()),
        ];
        let said = self.token(realm, server, &form).await.is(200);
        said["access_token"].as_str().unwrap().to_string()
    }

    /// The token by which a person lets a server register for them.
    async fn pat_of(&self, realm: &str, server: &str, who: &str) -> String {
        let resource = format!("http://sts.example{realm}/uma");
        let form = [
            ("grant_type", "password"),
            ("username", who),
            ("password", PASSWORD),
            ("scope", "uma_protection"),
            ("resource", resource.as_str()),
        ];
        let said = self.token(realm, server, &form).await.is(200);
        said["access_token"].as_str().unwrap().to_string()
    }

    async fn api(
        &self,
        pat: &str,
        method: &str,
        path: &str,
        body: Json,
    ) -> Answer {
        let bearer = format!("Bearer {pat}");
        let headers = [
            ("Authorization", bearer.as_str()),
            ("Content-Type", "application/json"),
        ];
        let body = match body {
            Json::Null => String::new(),
            body => body.to_string(),
        };
        self.send(method, path, &headers, &body).await
    }

    async fn register(&self, pat: &str, realm: &str, name: &str) -> String {
        let at = format!("{realm}/uma/rreg");
        let body =
            json!({ "name": name, "resource_scopes": ["view", "print"] });
        let made = self.api(pat, "POST", &at, body).await.is(201);
        made["_id"].as_str().unwrap().to_string()
    }

    /// Every row of a realm's, as it is stored.
    fn rows(&self, realm: &str) -> String {
        let mut out = String::new();
        for name in ["uma.tickets", "uma.pcts", "uma.rpts", "uma.pending"] {
            let held = self.on.stack.handles.handle_for(name).unwrap();
            for (key, row) in held.access.dump(realm) {
                out.push_str(&format!("{key} {row}\n"));
            }
        }
        out
    }
}

fn many() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn a_resource_server_registers_what_it_guards() {
    many().block_on(async {
        let at = Service::start(settings(json!({}))).await;
        at.server("", "rs").await;
        at.server("", "rs-two").await;
        let (pat, other) = (at.pat("", "rs").await, at.pat("", "rs-two").await);
        let id = at.register(&pat, "", "photo").await;
        let one = format!("/uma/rreg/{id}");
        let none = Json::Null;

        let read = at.api(&pat, "GET", &one, none.clone()).await;
        assert_eq!(read.header("cache-control"), "no-store");
        assert_eq!(read.is(200)["name"], "photo");
        let list = at.api(&pat, "GET", "/uma/rreg", none.clone()).await;
        assert_eq!(list.is(200), json!([id]));
        // Another server's is not there, whatever is asked of it.
        for method in ["GET", "PUT", "DELETE"] {
            let body = match method {
                "PUT" => json!({ "resource_scopes": ["view"] }),
                _ => none.clone(),
            };
            at.api(&other, method, &one, body)
                .await
                .is_refused(404, "not_found");
        }
        let new = json!({ "name": "album", "resource_scopes": ["view"] });
        assert_eq!(at.api(&pat, "PUT", &one, new).await.is(200)["_id"], id);
        let bad = at.api(&pat, "POST", "/uma/rreg", json!({ "name": 1 })).await;
        bad.is_refused(400, "invalid_request");
        let ask = |scope: &str| {
            json!({ "resource_id": id, "resource_scopes": [scope] })
        };
        let said = at.api(&pat, "POST", "/uma/perm", ask("view")).await.is(201);
        let ticket = said["ticket"].as_str().unwrap();
        assert!(!at.rows("default").contains(ticket));
        at.api(&pat, "POST", "/uma/perm", ask("print"))
            .await
            .is_refused(400, "invalid_scope");
        at.api(&other, "POST", "/uma/perm", ask("view"))
            .await
            .is_refused(400, "invalid_resource_id");
        at.api(&pat, "DELETE", &one, none.clone()).await.is(204);
        at.api(&pat, "GET", &one, none.clone())
            .await
            .is_refused(404, "not_found");
        at.api(&pat, "PATCH", "/uma/rreg", none)
            .await
            .is_refused(405, "unsupported_method_type");
        at.stop().await;
    });
}

#[test]
fn only_a_protection_token_of_this_realm_is_admitted() {
    many().block_on(async {
        let at = Service::start(settings(json!({}))).await;
        at.server("", "rs").await;
        at.application(
            "",
            "plain",
            json!(["oauth2"]),
            json!({ "oauthGrantType": ["client_credentials"] }),
        )
        .await;
        let nobody = at.get("/uma/rreg").await;
        assert_eq!(nobody.status, 401);
        let challenge = nobody.header("www-authenticate");
        assert!(challenge.starts_with("Bearer realm="), "{challenge}");
        let mangled = at.api("a.b.c", "GET", "/uma/rreg", Json::Null).await;
        mangled.is_refused(401, "invalid_token");
        let form = [("grant_type", "client_credentials")];
        let other = at.token("", "plain", &form).await.is(200);
        let other = other["access_token"].as_str().unwrap();
        let other = at.api(other, "GET", "/uma/rreg", Json::Null).await;
        other.is_refused(401, "invalid_token");
        let pat = at.pat("", "rs").await;
        let there = at
            .api(&pat, "GET", "/realm/acme/uma/rreg", Json::Null)
            .await;
        assert_ne!(there.status, 200, "{}", there.text);
        at.stop().await;
    });
}

#[test]
fn the_discovery_document_names_the_realm_it_is_of() {
    many().block_on(async {
        let at = Service::start(settings(json!({}))).await;
        let path = "/.well-known/uma2-configuration";
        let own = at.get(path).await.is(200);
        at.realm("beta").await;
        let base = "http://sts.example";
        assert_eq!(own["permission_endpoint"], format!("{base}/uma/perm"));
        let grants = own["grant_types_supported"].as_array().unwrap();
        assert!(grants.contains(&json!(UMA)));
        for of in [format!("/realm/beta{path}"), format!("{path}/realm/beta")] {
            let said = at.get(&of).await.is(200);
            let wanted = format!("{base}/realm/beta/uma/rreg");
            assert_eq!(said["resource_registration_endpoint"], wanted, "{of}");
        }
        assert_eq!(at.get(&format!("{path}/realm/none")).await.status, 404);
        assert_eq!(at.get("/uma").await.status, 200);
        at.stop().await;
    });
}

#[test]
fn off_nothing_of_it_is_offered() {
    many().block_on(async {
        let at = Service::start(settings(json!({ "enabled": false }))).await;
        assert_eq!(at.get("/uma/rreg").await.status, 501);
        assert_eq!(at.get("/uma/claims").await.status, 501);
        let known = at.get("/.well-known/openid-configuration").await.is(200);
        let grants = known["grant_types_supported"].as_array().unwrap();
        assert!(!grants.contains(&json!(UMA)));
        at.stop().await;
    });
}

#[test]
fn an_owner_holds_no_more_than_the_realm_lets_one() {
    many().block_on(async {
        let most = json!({ "maxResourcesPerOwner": 2 });
        let at = Service::start(settings(most)).await;
        at.server("", "rs").await;
        let pat = at.pat("", "rs").await;
        let body = json!({ "name": "one", "resource_scopes": ["view"] });
        let ask = || at.api(&pat, "POST", "/uma/rreg", body.clone());
        // All at once: what each counts, no other changes meanwhile.
        let all = tokio::join!(ask(), ask(), ask(), ask(), ask());
        let all = [all.0, all.1, all.2, all.3, all.4].map(|one| one.status);
        let made = all.iter().filter(|status| **status == 201).count();
        assert_eq!(made, 2, "{all:?}");
        at.stop().await;
    });
}

#[test]
fn what_an_owner_shared_ends_with_their_account() {
    many().block_on(async {
        let at = Service::start(settings(json!({}))).await;
        at.server("", "rs").await;
        at.person("", "olive").await;
        let pat = at.pat_of("", "rs", "olive").await;
        at.register(&pat, "", "photo").await;
        let held = at.on.stack.handles.handle_for("uma.resources").unwrap();
        assert_eq!(held.access.dump("default").len(), 1);
        let basic = STANDARD.encode(format!("rs:{SECRET}"));
        let basic = format!("Basic {basic}");
        let by = [("Authorization", basic.as_str())];
        let users = "/scim/v2/Users";
        let find = format!("{users}?filter=userName%20eq%20%22olive%22");
        let found = at.send("GET", &find, &by, "").await.is(200);
        let id = found["Resources"][0]["id"].as_str().unwrap();
        let gone = at.send("DELETE", &format!("{users}/{id}"), &by, "").await;
        gone.is(204);
        assert_eq!(held.access.dump("default").len(), 0);
        at.stop().await;
    });
}
