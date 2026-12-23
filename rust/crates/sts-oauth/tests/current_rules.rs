// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Rules the authorization server took on after its port, each asked with
//! no recorded vector: what a client that declares no scope may be issued
//! (#1589), how long a code lives (#2402, FAPI 2.0), what UserInfo says of
//! a person who was deleted (#2402), and how a PKCE verifier is compared
//! (#2247).

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_oauth::client_auth::{
    ClientAuth, Clock, MemoryAssertionHistory, NoAssertionKeys,
};
use sts_oauth::scopes::{protected_scopes, ScopePolicy};
use sts_oauth::token_endpoint::TokenEndpoint;
use sts_oauth::userinfo::{NoDirectory, UserInfo, UserinfoAsk};

const NOW_S: i64 = 1_797_000_000;
/// `{"typ":"at+jwt","alg":"RS256"}`; the third segment is the subject.
const HEADER: &str = "eyJ0eXAiOiJhdCtqd3QiLCJhbGciOiJSUzI1NiJ9";
const DORA: &str = "urn:uuid:7d1f2f0c-9d1a-4c1e-8f0e-3b1f0a6f2d11";

struct Pinned;
impl Clock for Pinned {
    fn now_ms(&self) -> i64 {
        NOW_S * 1000
    }
}

/// `declares` lists `openid tickets`; every other client declares nothing.
struct Declared;
impl sts_oauth::clients::Clients for Declared {
    fn client_config_of(&self, _: &str) -> Json {
        sts_oauth::clients::unknown_client()
    }
    fn declared_flows_of(&self, _: &str) -> Option<Json> {
        None
    }
    fn allowed_scopes_of(&self, client_id: &str) -> Option<Vec<String>> {
        let held: &[&str] = match client_id {
            "declares" => &["openid", "tickets"],
            "manages" => &["ssf.manage"],
            "reads" => &["ssf.read"],
            _ => return None,
        };
        Some(held.iter().map(|one| one.to_string()).collect())
    }
}

/// The directory: `dora`, until they are deleted, and somebody else who
/// was given the name since.
#[derive(Default)]
struct Dora {
    deleted: AtomicBool,
}
impl sts_oauth::token_endpoint::People for Dora {
    fn user_for(&self, username: &str) -> Json {
        json!({ "username": username, "email": "dora@sts.example" })
    }
    fn name_for_subject(&self, sub: &str) -> Option<String> {
        (sub == DORA && !self.deleted.load(Ordering::SeqCst))
            .then(|| "dora".to_string())
    }
    fn has_subject_resolver(&self) -> bool {
        true
    }
}

struct NoSessions;
impl sts_oauth::token_endpoint::GrantSessions for NoSessions {
    fn ended(&self, _: &str) -> String {
        String::new()
    }
}

struct NoClaims;
impl sts_cluster::scheduler::Claims for NoClaims {
    fn claim(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: f64,
    ) -> sts_cluster::schedule::BoxFuture<
        '_,
        Result<
            sts_cluster::scheduler::Claim,
            sts_cluster::scheduler::ClaimRefused,
        >,
    > {
        Box::pin(async { Err(sts_cluster::scheduler::ClaimRefused::Held) })
    }
    fn release(&self, _: &Json) -> sts_cluster::schedule::BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Every token is an access token about the subject it names.
struct Accepts;
impl sts_oauth::token_endpoint::Signer for Accepts {
    fn sign<'a>(
        &'a self,
        _: &'a Map<String, Json>,
        _: &'a str,
        _: &'a str,
    ) -> sts_oauth::token_endpoint::Awaited<'a, Result<String, String>> {
        Box::pin(async { Err("nothing is signed here".into()) })
    }
    fn verify_own(&self, token: &str, _: i64) -> Result<Json, String> {
        let sub = token.rsplit('.').next().unwrap_or_default();
        Ok(json!({ "typ": "Bearer", "jti": "j", "sub": sub,
                   "username": "dora", "client_id": "rp",
                   "scope": "openid email", "aud": "https://sts.example/resource",
                   "iss": "https://sts.example", "exp": NOW_S + 60 }))
    }
}

struct World {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    lifecycle: Arc<RealmLifecycle>,
    handles: Arc<StoreHandles>,
}

fn world(file: Json) -> World {
    let settings = Arc::new(Settings::new(file, HashMap::new()));
    let mode = Mode::shared(settings.clone());
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    World {
        lifecycle: RealmLifecycle::new(
            registry,
            settings.clone(),
            mode.clone(),
        ),
        handles: StoreHandles::new(),
        settings,
        mode,
    }
}

fn policy(w: &World) -> ScopePolicy {
    ScopePolicy {
        settings: w.settings.clone(),
        mode: w.mode.clone(),
        clients: Arc::new(Declared),
        credential_scopes: vec!["identity_credential".to_string()],
    }
}

const ASKED: &str =
    "openid profile offline_access bound_key identity_credential tickets";

#[test]
fn a_client_that_declares_no_scope_is_issued_openid_alone() {
    let w = world(json!({ "mode": "product" }));
    let p = policy(&w);
    assert_eq!(p.narrow(ASKED, "undeclared", "refresh_token"), "openid");
    let refusal = p.refusal("openid profile", "undeclared").unwrap();
    assert_eq!(refusal.code.as_str(), "STS-OAUTH-0578");
    assert!(p.refusal("openid", "undeclared").is_none());
    // A client's own declaration is unchanged by it.
    assert_eq!(p.narrow(ASKED, "declares", "x"), "openid tickets");
}

#[test]
fn an_operator_may_widen_the_undeclared_set_and_development_has_none() {
    let with = |value: &str| {
        world(json!({ "mode": "product",
                      "oauth2": { "undeclaredClientScopes": value } }))
    };
    assert_eq!(
        policy(&with("identity")).narrow(ASKED, "undeclared", "x"),
        "openid profile bound_key"
    );
    assert_eq!(
        policy(&with("legacy")).narrow(ASKED, "undeclared", "x"),
        "openid profile offline_access bound_key identity_credential"
    );
    let dev = world(json!({}));
    assert_eq!(policy(&dev).narrow(ASKED, "undeclared", "x"), ASKED);
}

#[test]
fn every_scope_of_this_services_own_apis_needs_a_declaration() {
    let w = world(json!({}));
    let held = protected_scopes(&w.settings);
    for one in [
        "account:read",
        "report:read",
        "ssh:certificate",
        "xacml:pep",
        "xacml:pep-audit",
    ] {
        assert!(held.iter().any(|h| h == one), "{one} is not protected");
        assert_eq!(
            policy(&w)
                .refusal(one, "undeclared")
                .map(|r| r.code.as_str()),
            Some("STS-OAUTH-0577"),
            "{one}, in development"
        );
    }
}

#[test]
fn a_client_that_declares_ssf_manage_may_ask_for_ssf_read() {
    let renamed = json!({ "ssf": { "authScopeWrite": "signals:write" } });
    for file in [json!({}), json!({ "mode": "product" }), renamed] {
        let w = world(file.clone());
        let refused = |scope: &str, client: &str| {
            policy(&w).refusal(scope, client).is_some()
        };
        assert!(!refused("ssf.read ssf.manage", "manages"), "{file}");
        assert!(!refused("ssf.read", "reads"), "{file}");
        assert!(refused("ssf.manage", "reads"), "{file}");
        assert!(refused("ssf.read", "declares"), "{file}");
        // Only a Shared Signals scope is covered by another.
        assert!(refused("scim:read", "manages"), "{file}");
    }
}

fn code_ttl(file: Json) -> f64 {
    let w = world(file);
    sts_oauth::grants::GrantStores::declare(
        &w.lifecycle,
        &w.handles,
        w.settings.clone(),
    )
    .code_ttl_ms()
}

#[test]
fn a_code_lives_sixty_seconds_in_product_and_under_fapi_2() {
    assert_eq!(code_ttl(json!({ "mode": "product" })), 60_000.0);
    assert_eq!(code_ttl(json!({})), 300_000.0);
    let long = json!({ "authorizationCodeTtlS": 120 });
    assert_eq!(
        code_ttl(json!({ "mode": "product", "oauth2": long })),
        120_000.0,
        "an operator's own value is kept"
    );
    for profile in ["2-security", "2-message-signing"] {
        assert_eq!(
            code_ttl(json!({ "oauth2": {
                "authorizationCodeTtlS": 120, "fapi": profile } })),
            60_000.0,
            "{profile}"
        );
    }
}

fn userinfo(w: &World, people: Arc<Dora>) -> UserInfo {
    let clock = Arc::new(Pinned);
    let revoked = sts_oauth::revocation::RevokedTokens::new(
        &w.lifecycle,
        &w.handles,
        w.settings.clone(),
    );
    let tokens = TokenEndpoint {
        settings: w.settings.clone(),
        mode: w.mode.clone(),
        clients: Arc::new(Declared),
        auth: Arc::new(ClientAuth::new(
            w.settings.clone(),
            w.mode.clone(),
            Arc::new(MemoryAssertionHistory::default()),
            Arc::new(NoAssertionKeys),
            clock.clone(),
        )),
        register: sts_oauth::minted::TokenRegister::new(
            &w.lifecycle,
            &w.handles,
            w.settings.clone(),
            revoked,
        ),
        status: Arc::new(sts_oauth::token_endpoint::LocalStatusList::default()),
        signer: Arc::new(Accepts),
        crypto: sts_threads::crypto::CryptoPool::start(1, 16).unwrap(),
        clock,
        id_tokens: None,
        scopes: Arc::new(policy(w)),
        grants: sts_oauth::grants::GrantStores::declare(
            &w.lifecycle,
            &w.handles,
            w.settings.clone(),
        ),
        claims: Arc::new(NoClaims),
        dpop: sts_oauth::dpop_stores::DpopStores::new(
            &w.lifecycle,
            &w.handles,
            w.settings.clone(),
            Arc::new(|| NOW_S),
        ),
        gated: Arc::new(sts_oauth::authorize::NoGatedScopes),
        people,
        sessions: Arc::new(NoSessions),
        limits: None,
        passwords: None,
        used: None,
        records: None,
        requested: None,
        custom: None,
        delegation: None,
        acts: None,
        devices: None,
        ciba: None,
    };
    UserInfo {
        tokens: Arc::new(tokens),
        directory: Arc::new(NoDirectory),
        pairwise: None,
    }
}

#[tokio::test]
async fn userinfo_refuses_the_token_of_a_person_who_was_deleted() {
    let ask = |sub: &str| UserinfoAsk {
        any_audience: false,
        base: "https://sts.example".into(),
        method: "GET".into(),
        htu: "https://sts.example/oauth2/userinfo".into(),
        authorization: format!("Bearer {HEADER}.e30.{sub}"),
        ..Default::default()
    };
    let w = world(json!({ "mode": "product",
        "oauth2": { "requireDpop": false } }));
    let people = Arc::new(Dora::default());
    let endpoint = userinfo(&w, people.clone());
    let before = endpoint.answer(&ask(DORA)).await;
    assert_eq!(before.status, 200, "{before:?}");
    people.deleted.store(true, Ordering::SeqCst);
    // The name on the token may be somebody else's by now, so it is not
    // what the answer is built from.
    let after = endpoint.answer(&ask(DORA)).await;
    assert_eq!(after.status, 401, "{after:?}");
    assert_eq!(
        after
            .header("www-authenticate")
            .map(|h| h.starts_with("Bearer error=\"invalid_token\"")),
        Some(true)
    );
    // A subject no directory entry is named by is not a deleted person.
    assert_eq!(endpoint.answer(&ask("sts-user-x")).await.status, 200);
    // Development answers under the token's name, as Node does.
    let w = world(json!({}));
    let people = Arc::new(Dora::default());
    people.deleted.store(true, Ordering::SeqCst);
    let dev = userinfo(&w, people).answer(&ask(DORA)).await;
    assert_eq!(dev.status, 200);
}

/// What differs is only the time taken, which no assertion here could
/// hold steadily, so the statement itself is read: the verifier meets the
/// challenge through the constant-time comparison and by no operator.
#[test]
fn a_pkce_verifier_is_compared_in_constant_time() {
    let source = include_str!("../src/token_endpoint.rs");
    let at = source.find("let computed = if").expect("the PKCE check");
    let end = at + source[at..].find("STS_OAUTH_0203").unwrap();
    let check = &source[at..end];
    assert!(check.contains("constant_time_equals("), "{check}");
    assert!(!check.contains("computed != challenge"), "{check}");
}
