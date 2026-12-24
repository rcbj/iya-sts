// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The first administrator's sign-in to the console, over HTTP: it claims
//! the console once, and what is taken from them afterwards stays taken.

use std::time::Duration;

use sts_core::realm;
use sts_crypto::jws::{generate_key, sign_jws, SignOptions};
use sts_crypto::keys::JwsKey;
use sts_guards::databases::Database;
use sts_oauth::authorize::GatedScopes;

use super::role_tests::PATIENCE;
use super::*;

const VERIFIER: &str = "a-verifier-of-this-test-which-is-long-enough";
const CLAIMED: &str = "stsconsoleclaimedat";

/// A browser: its cookies, and where a redirect took it.
pub(crate) struct Browser<'a> {
    on: &'a Service,
    realm: String,
    surface: Surface,
    cookies: HashMap<String, String>,
}

/// The surface whose sign-in the browser makes.
#[derive(Clone, Copy)]
struct Surface {
    client: &'static str,
    path: &'static str,
    api: &'static str,
    scope: &'static str,
}

const CONSOLE: Surface = Surface {
    client: "sts-admin-console",
    path: "/admin",
    api: "/admin-api",
    scope: "openid admin:read admin:write",
};

const PORTAL: Surface = Surface {
    client: "sts-user-portal",
    path: "/portal",
    api: "/account-api",
    scope: "openid account:manage",
};

/// A token of the portal's, and the key it is bound to.
pub(crate) struct Portal<'a> {
    on: &'a Service,
    base: String,
    prefix: String,
    key: JwsKey,
    token: String,
}

impl Portal<'_> {
    /// One operation of `/account-api`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn ask(
        &self,
        method: &str,
        path: &str,
        body: Option<Json>,
    ) -> (u16, Json) {
        let bare = path.split('?').next().unwrap();
        let url = format!("{}/account-api{bare}", self.base);
        let proof = proof(&self.key, method, &url, Some(&self.token));
        let credential = format!("DPoP {}", self.token);
        let mut headers = vec![
            ("Authorization", credential.as_str()),
            ("DPoP", proof.as_str()),
        ];
        let body = body.map_or(String::new(), |body| body.to_string());
        if !body.is_empty() {
            headers.push(("Content-Type", "application/json"));
        }
        let path = format!("{}/account-api{path}", self.prefix);
        let said = self.on.send(method, &path, &headers, &body).await;
        assert!(!said.text.contains("Cannot "), "{path}: {}", said.text);
        (said.status, said.json())
    }

    /// The same person with the same token at another node.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn at_node<'b>(&self, on: &'b Service) -> Portal<'b> {
        Portal {
            on,
            base: self.base.clone(),
            prefix: self.prefix.clone(),
            key: self.key.clone(),
            token: self.token.clone(),
        }
    }
}

/// The value of a query's parameter.
fn parameter(url: &str, name: &str) -> String {
    let (_, query) = url.split_once('?').unwrap_or_default();
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// A DPoP proof (RFC 9449), beside a token or for the token endpoint.
fn proof(key: &JwsKey, method: &str, url: &str, token: Option<&str>) -> String {
    let jwk = key.public_jwk().unwrap().unwrap();
    let now = chrono::Utc::now().timestamp();
    let jti = sts_crypto::random::random_uuid().unwrap();
    let mut claims =
        json!({ "jti": jti, "htm": method, "htu": url, "iat": now });
    if let Some(token) = token {
        let digest = sts_crypto::jws_alg::Hash::Sha256.digest(token.as_bytes());
        claims["ath"] = json!(sts_crypto::b64::encode(&digest));
    }
    let header = json!({ "typ": "dpop+jwt", "jwk": jwk });
    let options = SignOptions {
        algorithm: Some("ES256".into()),
        header: header.as_object().unwrap().clone(),
        now: Some(now),
        ..SignOptions::default()
    };
    sign_jws(claims.as_object().unwrap(), key, &options).unwrap()
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut out = url::form_urlencoded::Serializer::new(String::new());
    out.extend_pairs(pairs);
    out.finish()
}

impl<'a> Browser<'a> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn new(on: &'a Service, realm: &str) -> Browser<'a> {
        Browser::at(on, realm, CONSOLE)
    }

    /// Somebody signed in to the portal, in development mode.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn portal(
        on: &'a Service,
        realm: &str,
        who: &str,
    ) -> Portal<'a> {
        let mut browser = Browser::at(on, realm, PORTAL);
        browser.password(who).await;
        let key = generate_key("ES256").unwrap();
        let said = browser.redeemed(&key).await.unwrap();
        Portal {
            on,
            base: browser.base(),
            prefix: browser.prefix(),
            key,
            token: said["access_token"].as_str().unwrap().to_string(),
        }
    }

    fn at(on: &'a Service, realm: &str, surface: Surface) -> Browser<'a> {
        Browser {
            on,
            surface,
            realm: realm.to_string(),
            cookies: HashMap::new(),
        }
    }

    /// Sends a request to a path in the realm. The head keeps its case.
    async fn send(
        &mut self,
        method: &str,
        path: &str,
        more: &[(&str, &str)],
        body: &str,
    ) -> Answer {
        let path = format!("{}{path}", self.prefix());
        let held: Vec<String> = self
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let cookie = held.join("; ");
        let mut headers = vec![("Cookie", cookie.as_str())];
        headers.extend(more);
        let got = self.on.send(method, &path, &headers, body).await;
        for line in got.raw_head.lines() {
            let Some((name, value)) = line.split_once(": ") else {
                continue;
            };
            if name.eq_ignore_ascii_case("set-cookie") {
                let pair = value.split(';').next().unwrap();
                let (name, value) = pair.split_once('=').unwrap();
                self.cookies.insert(name.into(), value.into());
            }
        }
        got
    }

    /// Asks the authorization endpoint as the surface does.
    async fn authorize(&mut self) -> String {
        let back = self.callback();
        let challenge = sts_crypto::b64::encode(
            &sts_crypto::jws_alg::Hash::Sha256.digest(VERIFIER.as_bytes()),
        );
        let query = form(&[
            ("client_id", self.surface.client),
            ("response_type", "code"),
            ("redirect_uri", &back),
            ("scope", self.surface.scope),
            ("resource", &format!("{}{}", self.base(), self.surface.api)),
            ("state", "s"),
            ("nonce", "n"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let path = format!("/oauth2/authorize?{query}");
        let got = self.send("GET", &path, &[], "").await;
        assert!(got.status / 100 == 3, "{} {}", got.status, got.text);
        got.header("location")
    }

    fn base(&self) -> String {
        format!("http://sts.example{}", self.prefix())
    }

    /// The default realm has none.
    fn prefix(&self) -> String {
        match self.realm.as_str() {
            "default" => String::new(),
            realm => format!("/realm/{realm}"),
        }
    }

    fn callback(&self) -> String {
        format!("{}{}/callback", self.base(), self.surface.path)
    }

    /// Posts an act of a sign-in's page, with the token the page was given.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn act(
        &mut self,
        page: &str,
        act: &str,
        body: Json,
    ) -> Json {
        let (code, done) = self.asked(page, act, body).await;
        assert_eq!(code, 200, "{done}");
        done
    }

    async fn asked(
        &mut self,
        page: &str,
        act: &str,
        body: Json,
    ) -> (u16, Json) {
        let shown = self.send("GET", page, &[], "").await;
        assert_eq!(shown.status, 200, "{}", shown.text);
        let token = shown.json()["csrf"].as_str().unwrap().to_string();
        let headers = [
            ("Content-Type", "application/json"),
            ("X-CSRF-Token", token.as_str()),
            ("Origin", "http://sts.example"),
        ];
        let path = format!("{page}{act}");
        let done = self.send("POST", &path, &headers, &body.to_string()).await;
        (done.status, done.json())
    }

    /// The password at the sign-in screen, which leaves a session and has
    /// not been back to the authorization endpoint.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn password(&mut self, who: &str) -> Json {
        let (code, done) = self.tried(who).await;
        assert_eq!(code, 200, "{done}");
        done
    }

    /// The same, whatever is answered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn tried(&mut self, who: &str) -> (u16, Json) {
        let screen = self.authorize().await;
        let id = parameter(&screen, "authn");
        assert!(!id.is_empty(), "{screen}");
        let page = format!("/authn-api/pending/{id}");
        let body = json!({ "username": who, "password": "any" });
        let (code, done) = self.asked(&page, "/password", body).await;
        // An administrator is asked to set up a second factor, and may say
        // later.
        if done["step"] != "enrol" {
            return (code, done);
        }
        let page = format!("/authn-api/mfa/{}", done["id"].as_str().unwrap());
        self.asked(&page, "/skip", json!({})).await
    }

    /// The scopes of the token a signed-in person's console gets.
    async fn token(&mut self) -> Result<Vec<String>, String> {
        let said = self.redeemed(&generate_key("ES256").unwrap()).await?;
        // Not there at all where nothing is left of what was asked for.
        let scope = said["scope"].as_str().unwrap_or_default();
        Ok(scope.split_whitespace().map(str::to_string).collect())
    }

    /// What the token endpoint gives the surface, bound to a key.
    async fn redeemed(&mut self, key: &JwsKey) -> Result<Json, String> {
        let back = self.authorize().await;
        let code = parameter(&back, "code");
        if code.is_empty() {
            return Err(parameter(&back, "error"));
        }
        let body = form(&[
            ("grant_type", "authorization_code"),
            ("client_id", self.surface.client),
            ("code", &code),
            ("redirect_uri", &self.callback()),
            ("code_verifier", VERIFIER),
        ]);
        let kind = "application/x-www-form-urlencoded";
        let url = format!("{}/oauth2/token", self.base());
        let proof = proof(key, "POST", &url, None);
        let headers = [("Content-Type", kind), ("DPoP", proof.as_str())];
        let got = self.send("POST", "/oauth2/token", &headers, &body).await;
        assert_eq!(got.status, 200, "{}", got.text);
        Ok(got.json())
    }
}

impl Service {
    /// A realm of this test's own, with its administrator.
    async fn administered(&self, id: &str) {
        let body = json!({ "id": id, "name": id });
        let path = "/admin-api/realms/create".to_string();
        let (code, said) = self.admin_act(path, body).await;
        assert_eq!(code, 200, "{said}");
        // A development realm checks no password, so there is none to
        // change either.
        self.change(id, "uid=admin,ou=users", "pwdreset", Vec::new());
    }

    fn key_in(&self, id: &str, name: &str) -> Option<String> {
        let realm = self.stack.registry.get(id)?;
        let base = self.stack.registry.base_dn_of(&realm);
        Some(format!("{name},{base}").to_lowercase())
    }

    /// Sets an attribute of an entry that is there.
    fn change(&self, id: &str, name: &str, attribute: &str, to: Vec<String>) {
        let key = self.key_in(id, name).unwrap();
        self.stack.directory.update_entry(id, &key, &mut |held| {
            let mut entry = held.unwrap().clone();
            entry.attributes.insert(attribute.into(), to.clone());
            Some(Some(entry))
        });
        self.stack.persistence.directory_changed(Some(&key));
    }

    fn values(&self, id: &str, name: &str, attribute: &str) -> Vec<String> {
        let entry = self
            .key_in(id, name)
            .and_then(|key| self.stack.directory.row(id, &key));
        entry
            .and_then(|e| e.attributes.get(attribute).cloned())
            .unwrap_or_default()
    }

    /// The claims in the realm's audit log.
    fn recorded(&self, id: &str) -> Vec<Json> {
        let realm = self.stack.registry.get(id).unwrap();
        let rows = realm::run_sync(realm, || self.stack.audit.list());
        rows.iter()
            .map(|row| serde_json::to_value(row).unwrap())
            .filter(|row| {
                row["action"] == "admin.console.bootstrap"
                    && row["detail"]["event"] == "claimed"
            })
            .collect()
    }

    fn claimed(&self, id: &str) -> Vec<String> {
        self.values(id, "uid=admin,ou=users", CLAIMED)
    }

    /// Takes both console roles from the administrator.
    fn dismiss(&self, id: &str) {
        for group in ["admin-read", "admin-write"] {
            let name = format!("cn={group},ou=groups");
            let members = self.values(id, &name, "member");
            assert!(!members.is_empty(), "{group}");
            // Somebody else keeps it: the roster is not empty.
            let other = members[0].replace("uid=admin,", "uid=ida,");
            self.change(id, &name, "member", vec![other]);
        }
    }

    fn dismissed(&self, id: &str) -> bool {
        ["admin-read", "admin-write"].iter().all(|group| {
            let name = format!("cn={group},ou=groups");
            let members = self.values(id, &name, "member");
            !members.is_empty()
                && !members.iter().any(|one| one.starts_with("uid=admin,"))
        })
    }
}

async fn until(what: &str, so: impl Fn() -> bool) {
    let wait = async {
        while !so() {
            tokio::task::yield_now().await;
        }
    };
    assert!(tokio::time::timeout(PATIENCE, wait).await.is_ok(), "{what}");
}

fn administers(scopes: &Result<Vec<String>, String>) -> bool {
    let scopes = scopes.as_ref().unwrap();
    ["admin:read", "admin:write"]
        .iter()
        .all(|one| scopes.iter().any(|held| held == one))
}

/// Nothing of the console's: refused, or without its permissions.
fn administers_nothing(scopes: &Result<Vec<String>, String>) -> bool {
    match scopes {
        Ok(all) => !all.iter().any(|one| one.starts_with("admin:")),
        Err(why) => why == "invalid_scope",
    }
}

fn a_realm() -> String {
    let id = sts_crypto::random::random_uuid().unwrap();
    format!("c{}", &id[..8])
}

/// Longer than the second a claim's time is written to.
const A_WHILE: Duration = Duration::from_millis(1100);

async fn claimed_once(units: bool) {
    let more = json!({
        "adminApi": { "authRequired": false },
        "global": { "publicBaseUrl": "http://sts.example" },
    });
    let on = Service::start(in_units(units, more)).await;
    let id = a_realm();
    on.administered(&id).await;
    assert_eq!(on.claimed(&id), Vec::<String>::new());
    // Two of them at once, each with a session of its own.
    let mut one = Browser::new(&on, &id);
    let mut two = Browser::new(&on, &id);
    one.password("admin").await;
    two.password("admin").await;
    let (first, second) = tokio::join!(one.token(), two.token());
    assert!(administers(&first), "{first:?}");
    assert!(administers(&second), "{second:?}");
    let claimed = on.claimed(&id);
    assert_eq!(claimed.len(), 1, "{claimed:?}");
    // A later sign-in claims nothing again.
    tokio::time::sleep(A_WHILE).await;
    let mut three = Browser::new(&on, &id);
    three.password("admin").await;
    assert!(administers(&three.token().await));
    assert_eq!(on.claimed(&id), claimed);
    // Nor does it give back what was taken away since.
    on.dismiss(&id);
    let mut four = Browser::new(&on, &id);
    four.password("admin").await;
    for browser in [&mut one, &mut four] {
        let now = browser.token().await;
        assert!(administers_nothing(&now), "{now:?}");
    }
    assert!(on.dismissed(&id));
    assert_eq!(on.claimed(&id), claimed);
    let recorded = on.recorded(&id);
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0]["actor"], "admin");
    assert_eq!(recorded[0]["outcome"], "success");
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_console_is_claimed_by_the_first_sign_in_alone() {
    claimed_once(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_console_is_claimed_by_the_first_sign_in_alone_in_units() {
    claimed_once(true).await;
}

/// Many sign-ins at once, asked where the endpoints ask: one of them writes
/// the claim, and the others find it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_many_sign_ins_at_once_one_writes_the_claim() {
    const MANY: usize = 16;
    let on = Service::start(without_a_token()).await;
    let id = a_realm();
    on.administered(&id).await;
    let realm = on.stack.registry.get(&id).unwrap();
    let key = on.key_in(&id, "uid=admin,ou=users").unwrap();
    let gate = on.stack.oauth.console_claim.clone();
    let start = std::sync::Barrier::new(MANY);
    let sign_in = || {
        start.wait();
        realm::run_sync(realm.clone(), || {
            let amr = ["pwd".to_string()];
            let console = "sts-admin-console";
            gate.note_console_sign_in("admin", true, console, &amr, "local");
        });
    };
    let before = on.stack.directory.changes();
    std::thread::scope(|all| {
        for _ in 0..MANY {
            all.spawn(sign_in);
        }
    });
    let mut written = on.stack.directory.changed_since(before).unwrap();
    // The start may still be writing the default realm's.
    written.retain(|(realm, _)| *realm == id);
    assert_eq!(written, [(id.clone(), key)]);
    assert_eq!(on.claimed(&id).len(), 1);
    assert_eq!(on.recorded(&id).len(), 1);
    on.stop().await;
}

/// Two operations that each claim it before either is stored: one row, and
/// none for an operation that was put back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claims_that_overlap_are_recorded_once() {
    let on = Service::start(in_units(true, without_a_token())).await;
    let id = a_realm();
    on.administered(&id).await;
    let realm = on.stack.registry.get(&id).unwrap();
    let gate = on.stack.oauth.console_claim.clone();
    let units = &on.stack.units;
    let claim = || {
        let amr = ["pwd".to_string()];
        let console = "sts-admin-console";
        gate.note_console_sign_in("admin", true, console, &amr, "local");
    };
    let undone = units.run("undone", async { claim() }, |_| false);
    realm::run(realm.clone(), undone).await;
    assert!(on.claimed(&id).is_empty() && on.recorded(&id).is_empty());
    let both = tokio::sync::Barrier::new(2);
    let one = || {
        let act = async {
            claim();
            assert_eq!(on.claimed(&id).len(), 1, "its own");
            both.wait().await;
        };
        realm::run(realm.clone(), units.run("a sign-in", act, |_| true))
    };
    tokio::join!(one(), one());
    assert_eq!(on.claimed(&id).len(), 1);
    let recorded = on.recorded(&id);
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    on.stop().await;
}

/// Two nodes of one cluster, on the store `STS_TEST_SSF_DATABASE_URL` names
/// (unset: this says so and passes).
async fn claimed_at_two_nodes(units: bool, at_once: bool) {
    let Some(url) = Database::Services.address() else {
        return;
    };
    let id = a_realm();
    let kek = std::env::temp_dir().join(format!("sts-claim-kek-{id}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let more = |name: &str| {
        // Another test's node of the same name would hold its place.
        let node = format!("{name}-{id}");
        json!({
            "persistence": {
                "mode": "postgres", "atomicUnits": units, "databaseUrl": url,
                "databaseTlsRejectUnauthorized": false,
            },
            "cluster": { "mode": "active-active", "nodeName": node },
            "keys": { "source": "persisted", "kekProvider": "file",
                      "kekFile": kek.to_str().unwrap() },
            "global": { "publicBaseUrl": "http://sts.example" },
            "adminApi": { "authRequired": false },
            // The store keeps the realms of every run before this one, and
            // their entries: over the ceiling, a realm is made without its
            // administrator.
            "realms": { "maxCount": 100_000 },
            "ldap": { "maxEntries": 1_000_000 },
        })
    };
    let here = Service::start(more("one")).await;
    let there = Service::start(more("two")).await;
    here.administered(&id).await;
    let admin = "uid=admin,ou=users";
    until("the other node has the realm", || {
        there.values(&id, admin, "uid").len() == 1
            && there.values(&id, admin, "pwdreset").is_empty()
            && !there
                .values(&id, "cn=admin-write,ou=groups", "member")
                .is_empty()
    })
    .await;
    let mut one = Browser::new(&here, &id);
    let mut two = Browser::new(&there, &id);
    one.password("admin").await;
    two.password("admin").await;
    if at_once {
        let (first, second) = tokio::join!(one.token(), two.token());
        assert!(administers(&first), "{first:?}");
        assert!(administers(&second), "{second:?}");
    } else {
        assert!(administers(&one.token().await));
        let claimed = here.claimed(&id);
        until("the claim is at both", || there.claimed(&id) == claimed).await;
        tokio::time::sleep(A_WHILE).await;
        assert!(administers(&two.token().await));
        assert_eq!(there.claimed(&id), claimed);
    }
    until("one claim, the same at both", || {
        let claimed = here.claimed(&id);
        claimed.len() == 1 && there.claimed(&id) == claimed
    })
    .await;
    tokio::time::sleep(A_WHILE).await;
    let claimed = here.claimed(&id);
    assert_eq!(there.claimed(&id), claimed);
    // Taken away at one, a sign-in at the other gives nothing back.
    here.dismiss(&id);
    until("the other node has it", || there.dismissed(&id)).await;
    let mut three = Browser::new(&there, &id);
    three.password("admin").await;
    for browser in [&mut one, &mut two, &mut three] {
        let now = browser.token().await;
        assert!(administers_nothing(&now), "{now:?}");
    }
    // Nor does a node that starts afterwards.
    let third = Service::start(more("three")).await;
    let mut four = Browser::new(&third, &id);
    four.password("admin").await;
    let now = four.token().await;
    assert!(administers_nothing(&now), "{now:?}");
    tokio::time::sleep(A_WHILE).await;
    for on in [&here, &there, &third] {
        assert!(on.dismissed(&id));
        assert_eq!(on.claimed(&id), claimed);
    }
    for on in [here, there, third] {
        on.stop().await;
    }
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_console_is_claimed_once_at_two_nodes() {
    for units in [false, true] {
        claimed_at_two_nodes(units, false).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_console_is_claimed_once_at_two_nodes_at_once() {
    for units in [false, true] {
        claimed_at_two_nodes(units, true).await;
    }
}
