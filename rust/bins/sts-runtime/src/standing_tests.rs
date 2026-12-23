// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO MAY ACT, while somebody takes it from them: a lock, a role or a
//! sign-out that is committed while an operation runs, at every kind of
//! door. The operation is held open at one of two moments:
//!
//! * **before it asks**, having written to the caller's own entry: the
//!   question is answered with what is committed, not with the operation's
//!   own version of the entry;
//! * **after it asked** and was let in: nothing of it is kept.
//!
//! Without units of work an operation has no end to be refused at, so the
//! second is as it is in Node: whoever was let in first has acted.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Map, Value as Json};
use sts_core::realm;
use sts_core::settings::Settings;
use sts_core::unit::Ended;
use sts_crypto::jws::{sign_jws, SignOptions};
use sts_directory::EntryExt;
use sts_store::shadow::EntryLookup;
use sts_store::StoredEntry;
use tower::ServiceExt;

use crate::stack::Stack;

const REALM: &str = "default";
const HOST: &str = "sts.example";
const DOORS: [&str; 4] = ["sign-in", "token", "act", "scim"];
const LOCK: &str = "pwdaccountlockedtime";

struct World {
    stack: Arc<Stack>,
    router: axum::Router,
    base: String,
}

#[derive(Debug)]
struct Answer {
    status: u16,
    body: Json,
    cookies: Vec<String>,
    location: String,
}

async fn world(atomic: bool) -> World {
    let settings = Settings::new(
        json!({ "persistence": { "mode": "memory", "atomicUnits": atomic },
                "spiffe": { "enabled": false },
                "admin": { "openWhenEmpty": false },
                "global": { "publicBaseUrl": format!("https://{HOST}") } }),
        HashMap::new(),
    );
    let stack = Arc::new(Stack::build(Arc::new(settings)).unwrap());
    stack.start().await.unwrap();
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let world = World {
        router: stack.router(),
        stack,
        base,
    };
    for name in ["ann", "bob"] {
        world.put(
            &format!("uid={name},ou=users"),
            &[
                ("objectclass", "inetOrgPerson"),
                ("uid", name),
                ("cn", name),
                ("sn", name),
                ("entryuuid", &uuid_of(name)),
            ],
        );
    }
    let group = world.stack.settings.value_of("admin.writeGroup");
    world.put(
        &format!("cn={},ou=groups", group.as_str()),
        &[
            ("objectclass", "groupOfNames"),
            ("cn", group.as_str()),
            ("entryuuid", "of-the-group"),
            ("member", &format!("uid=ann,ou=users,{}", world.base)),
        ],
    );
    world
}

fn uuid_of(name: &str) -> String {
    let digit = if name == "ann" { "1" } else { "2" };
    format!("00000000-0000-4000-8000-00000000000{digit}")
}

impl World {
    /// An entry as somebody else commits it, outside every operation.
    fn put(&self, rdn: &str, attributes: &[(&str, &str)]) {
        let mut entry = StoredEntry {
            dn: format!("{rdn},{}", self.base),
            ..Default::default()
        };
        for (name, value) in attributes {
            let all = entry.attributes.entry(name.to_string()).or_default();
            all.push(value.to_string());
        }
        self.stack.directory.put(REALM, entry);
    }

    fn entry(&self, rdn: &str) -> StoredEntry {
        let key = format!("{rdn},{}", self.base).to_lowercase();
        self.stack.directory.entry_at(REALM, &key).unwrap()
    }

    /// Changes an entry as another request does: in a task that is no part
    /// of the operation that waits for it here.
    async fn change(&self, rdn: &str, f: fn(&mut StoredEntry)) {
        let (stack, key) = (self.stack.clone(), self.entry(rdn));
        let done = tokio::spawn(async move {
            let mut entry = stack
                .directory
                .entry_at(REALM, &key.dn.to_lowercase())
                .unwrap();
            f(&mut entry);
            stack.directory.put(REALM, entry);
        });
        done.await.unwrap();
    }

    async fn send(&self, request: Request<Body>) -> Answer {
        let answer = self.router.clone().oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let cookies = answer
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().into())
            .collect();
        let to = answer.headers().get("location");
        let to = to.map_or("", |v| v.to_str().unwrap()).to_string();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 22).await;
        let body = body.unwrap();
        Answer {
            location: to,
            status,
            body: serde_json::from_slice(&body).unwrap_or_else(|_| {
                json!(String::from_utf8_lossy(&body).to_string())
            }),
            cookies,
        }
    }

    /// A sign-in at the screen: the screen's own record, then the password.
    async fn sign_in(&self, name: &str) -> Answer {
        let path = "/oauth2/authorize?client_id=standing&response_type=code\
                    &scope=openid&redirect_uri=https%3A%2F%2Frp.example%2Fcb";
        let mut jar = Vec::new();
        let ask = Request::get(path).header("host", HOST);
        let to = self.send(ask.body(Body::empty()).unwrap()).await;
        jar.extend(to.cookies);
        let id = to.location.split("authn=").nth(1).unwrap();
        let id = id.split('&').next().unwrap();
        let page = format!("/authn/login?authn={id}");
        let at = format!("/authn-api/pending/{id}");
        let mut view = Json::Null;
        for path in [&page, &at] {
            let ask = Request::get(path)
                .header("host", HOST)
                .header("cookie", jar.join("; "));
            let said = self.send(ask.body(Body::empty()).unwrap()).await;
            jar.extend(said.cookies);
            view = said.body;
        }
        let csrf = view["csrf"].as_str().unwrap().to_string();
        let form = json!({ "username": name, "password": "any" });
        let ask = Request::post(format!("{at}/password"))
            .header("host", HOST)
            .header("origin", format!("https://{HOST}"))
            .header("content-type", "application/json")
            .header("content-length", form.to_string().len())
            .header("x-csrf-token", csrf)
            .header("cookie", jar.join("; "));
        self.send(ask.body(Body::from(form.to_string())).unwrap())
            .await
    }

    async fn token(&self, name: &str) -> Answer {
        let form = format!(
            "grant_type=password&client_id=standing&scope=openid&username=\
             {name}&password=any"
        );
        let kind = "application/x-www-form-urlencoded";
        let ask = Request::post("/oauth2/token")
            .header("host", HOST)
            .header("content-type", kind)
            .header("content-length", form.len());
        self.send(ask.body(Body::from(form)).unwrap()).await
    }

    /// An access token for the management API, as the realm signs one.
    async fn admin_token(&self, name: &str) -> String {
        let keys = self.stack.persistence.key_sets().unwrap();
        let set = keys.open_or_make(REALM).await.unwrap();
        let (key, kid) = set.signer_for("ES256", "Ed25519").unwrap();
        let mut header = Map::new();
        header.insert("typ".into(), json!("at+jwt"));
        let options = SignOptions {
            algorithm: Some("ES256".into()),
            header,
            keyid: Some(kid),
            ..Default::default()
        };
        let now = chrono::Utc::now().timestamp();
        let claims = json!({
            "iss": format!("https://{HOST}"),
            "aud": format!("https://{HOST}/admin-api"),
            "sub": format!("urn:uuid:{}", uuid_of(name)),
            "username": name, "client_id": "sts-api-client",
            "jti": format!("of-{name}"), "iat": now, "exp": now + 600,
            "scope": "admin:read admin:write admin:security",
        });
        sign_jws(claims.as_object().unwrap(), &key, &options).unwrap()
    }

    /// An act of the management API: somebody's account is locked.
    async fn act(&self, token: &str, whose: &str) -> Answer {
        let body = json!({ "user": whose }).to_string();
        let ask = Request::post("/admin-api/users/disable")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("content-length", body.len())
            .header("authorization", format!("Bearer {token}"));
        self.send(ask.body(Body::from(body)).unwrap()).await
    }

    /// The same act over SCIM, by HTTP Basic, which signs the caller in and
    /// so writes to the caller's entry itself.
    async fn scim(&self, name: &str) -> Answer {
        let body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                { "op": "replace", "path": "active", "value": false }
            ],
        });
        let body = body.to_string();
        let who = sts_crypto::b64::encode(format!("{name}:any").as_bytes());
        let ask = Request::patch(format!("/scim/v2/Users/{}", uuid_of("bob")))
            .header("host", HOST)
            .header("content-type", "application/scim+json")
            .header("content-length", body.len())
            .header("authorization", format!("Basic {who}"));
        self.send(ask.body(Body::from(body)).unwrap()).await
    }

    /// Whether the session a sign-in answered with is there.
    fn has_session(&self, said: &Answer) -> bool {
        let named =
            |c: &String| c.strip_prefix("sts_session=").map(str::to_string);
        let cookie = said.cookies.iter().find_map(named).unwrap();
        let sid = cookie.split('.').next().unwrap();
        let one = self.stack.registry.default_realm();
        realm::run_sync(one, || {
            self.stack.signin.sessions.session_by_id(sid).is_some()
        })
    }

    /// `first`, then somebody else's change, then `second`, in one unit of
    /// work: whether it was kept, and what each answered.
    async fn one<A, B, F, G>(
        &self,
        first: F,
        rdn: &str,
        change: fn(&mut StoredEntry),
        second: G,
    ) -> (bool, A, B)
    where
        F: std::future::Future<Output = A>,
        G: std::future::Future<Output = B>,
    {
        let work = async {
            let a = first.await;
            self.change(rdn, change).await;
            (a, second.await)
        };
        match self.stack.units.run("one", work, |_| true).await {
            Ended::Committed((a, b)) | Ended::RolledBack((a, b)) => {
                (true, a, b)
            }
            Ended::Refused((a, b), refusal) => {
                assert!(refusal.conflict.is_some(), "{refusal}");
                (false, a, b)
            }
        }
    }
}

fn lock(entry: &mut StoredEntry) {
    let since = vec!["000001010000Z".to_string()];
    entry.attributes.insert(LOCK.into(), since);
}

/// A change that stops nobody.
fn no_lock(entry: &mut StoredEntry) {
    entry.attributes.insert("title".into(), vec!["Dr".into()]);
}

fn no_role(entry: &mut StoredEntry) {
    entry.attributes.shift_remove("member");
}

fn locked(world: &World, name: &str) -> bool {
    let entry = world.entry(&format!("uid={name},ou=users"));
    entry.first(LOCK).is_some()
}

/// THE OPERATION HAS WRITTEN TO THE CALLER'S OWN ENTRY and asks again after
/// somebody else has locked them, at each door. Its own version of the entry
/// had no lock in it, and every door let the caller in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lock_is_seen_over_what_the_operation_wrote_itself() {
    for atomic in [false, true] {
        for (door, stops) in
            DOORS.iter().flat_map(|d| [(*d, true), (*d, false)])
        {
            let w = world(atomic).await;
            let bearer = w.admin_token("ann").await;
            let own = async {
                let mut mine = w.entry("uid=ann,ou=users");
                let when = vec!["20260101000000Z".to_string()];
                mine.attributes.insert("authntimestamp".into(), when);
                w.stack.directory.put(REALM, mine);
            };
            let asked = async {
                match door {
                    "sign-in" => w.sign_in("ann").await,
                    "token" => w.token("ann").await,
                    "act" => w.act(&bearer, "bob").await,
                    _ => w.scim("ann").await,
                }
            };
            let change = if stops { lock } else { no_lock };
            let (_, (), said) =
                w.one(own, "uid=ann,ou=users", change, asked).await;
            if !stops {
                assert_eq!(
                    said.status, 200,
                    "units {atomic}, {door}: {said:?}"
                );
                w.stack.stop().await;
                continue;
            }
            assert!(
                (400..500).contains(&said.status),
                "units {atomic}, {door}: {said:?}"
            );
            assert!(locked(&w, "ann"), "{door}: the lock was written over");
            assert!(!locked(&w, "bob"), "{door}: a locked account acted");
            w.stack.stop().await;
        }
    }
}

/// THE OPERATION WAS LET IN, and the caller is locked before it commits:
/// with units on nothing of it is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_kept_of_who_was_locked_before_the_end() {
    for atomic in [false, true] {
        for door in DOORS {
            let w = world(atomic).await;
            let bearer = w.admin_token("ann").await;
            let asked = async {
                match door {
                    "sign-in" => w.sign_in("ann").await,
                    "token" => w.token("ann").await,
                    "act" => w.act(&bearer, "bob").await,
                    _ => w.scim("ann").await,
                }
            };
            let nothing = async {};
            let (kept, said, ()) =
                w.one(asked, "uid=ann,ou=users", lock, nothing).await;
            assert_eq!(said.status, 200, "units {atomic}, {door}: {said:?}");
            assert_eq!(kept, !atomic, "units {atomic}, {door}");
            assert!(locked(&w, "ann"));
            if ["act", "scim"].contains(&door) {
                assert_eq!(locked(&w, "bob"), !atomic);
            }
            if door == "sign-in" {
                assert_eq!(w.has_session(&said), !atomic);
            }
            if door == "token" {
                let jti = said.body["access_token"].as_str().unwrap();
                let part = jti.split('.').nth(1).unwrap();
                let part = sts_crypto::b64::decode_as_node(part);
                let claims: Json = serde_json::from_slice(&part).unwrap();
                let jti = claims["jti"].as_str().unwrap();
                let held = w.stack.oauth.tokens.register.get(REALM, jti);
                assert_eq!(held.is_some(), !atomic, "{door}");
            }
            w.stack.stop().await;
        }
    }
}

/// The same of a role taken from an administrator between the question and
/// the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_kept_of_who_lost_the_role_before_the_end() {
    for atomic in [false, true] {
        let w = world(atomic).await;
        let bearer = w.admin_token("ann").await;
        let group = w.stack.settings.value_of("admin.writeGroup");
        let group = format!("cn={},ou=groups", group.as_str());
        let (kept, said, ()) = w
            .one(w.act(&bearer, "bob"), &group, no_role, async {})
            .await;
        assert_eq!(said.status, 200, "units {atomic}: {said:?}");
        assert_eq!(kept, !atomic);
        // It was the role that let the caller in.
        let said = w.act(&bearer, "bob").await;
        assert_eq!(said.status, 403, "units {atomic}: {said:?}");
        assert_eq!(locked(&w, "bob"), !atomic);
        w.stack.stop().await;
    }
}

/// An administrator may lock their own account, and an operation that
/// changes what does not stop the caller is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operation_is_not_refused_over_anything_else() {
    let w = world(true).await;
    let bearer = w.admin_token("ann").await;
    let (kept, said, ()) = w
        .one(w.act(&bearer, "bob"), "uid=ann,ou=users", no_lock, async {})
        .await;
    assert_eq!((kept, said.status), (true, 200));
    assert!(locked(&w, "bob"));
    let ann = w.entry("uid=ann,ou=users");
    assert_eq!(ann.first("title"), Some("Dr"));
    let own = w.act(&bearer, "ann");
    let (kept, said, ()) =
        w.one(own, "uid=bob,ou=users", no_lock, async {}).await;
    assert_eq!((kept, said.status), (true, 200), "{said:?}");
    assert!(locked(&w, "ann"));
    w.stack.stop().await;
}
