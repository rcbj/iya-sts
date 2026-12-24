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
    ClientAuth, Clock, MemoryAssertionHistory, NoAssertionKeys, Presented,
    Verified,
};
use sts_oauth::scopes::{protected_scopes, ScopePolicy};
use sts_oauth::token_endpoint::{Awaited, TokenAsk, TokenEndpoint};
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
    fn http_signatures_of(&self, _: &str) -> (bool, bool) {
        (false, false)
    }
    fn permissions_held_by(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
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

/// The registers, for a token about dora used at one resource.
struct Staff;
impl sts_oauth::custom_claims::CustomClaims for Staff {
    fn jwt_claims(&self, set: &str, about: &Json) -> Map<String, Json> {
        assert_eq!((set, &about["username"]), ("userinfo", &json!("dora")));
        assert_eq!(about["audience"], "https://sts.example/resource");
        json!({ "roles": ["staff"], "sub": "somebody", "scope": "all" })
            .as_object()
            .unwrap()
            .clone()
    }
    fn saml_attributes(&self, _: &str, _: &Json) -> Vec<Json> {
        Vec::new()
    }
    fn release(&self, _: &mut Map<String, Json>, _: &Json, _: &str) {}
    fn resource_layer(
        &self,
        _: &[String],
        _: &str,
        _: &str,
    ) -> Option<sts_oauth::custom_claims::ResourceLayer> {
        None
    }
}

struct NoSessions;
impl sts_oauth::token_endpoint::GrantSessions for NoSessions {
    fn ended(&self, _: &str) -> String {
        String::new()
    }

    fn act_while_live(&self, _: &str) {}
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
    fn sign_octets<'a>(
        &'a self,
        _: &'a str,
        _: &'a (dyn Fn(&str) -> Result<Vec<u8>, String> + Send + Sync),
    ) -> Awaited<'a, Result<(String, Vec<u8>), String>> {
        Box::pin(async { Err("no octets here".to_string()) })
    }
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

/// The token endpoint of a service that signs nothing.
fn endpoint(w: &World, people: Arc<Dora>) -> TokenEndpoint {
    let clock = Arc::new(Pinned);
    let revoked = sts_oauth::revocation::RevokedTokens::new(
        &w.lifecycle,
        &w.handles,
        w.settings.clone(),
    );
    TokenEndpoint {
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
        registered: None,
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
        issuance: Arc::new(Issues),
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
        consents: None,
        offers: none_offered(),
        kerberos: Default::default(),
        uma: Default::default(),
        fine: Arc::default(),
        servers: None,
        sightings: Default::default(),
    }
}

fn userinfo(w: &World, people: Arc<Dora>) -> UserInfo {
    UserInfo {
        tokens: Arc::new(endpoint(w, people)),
        directory: Arc::new(NoDirectory),
        pairwise: None,
        release: None,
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
    // What the registers say of the person is under the protocol's own.
    let mut told = userinfo(&w, Arc::new(Dora::default()));
    let tokens = Arc::get_mut(&mut told.tokens).unwrap();
    tokens.custom = Some(Arc::new(Staff));
    let body = told.answer(&ask(DORA)).await;
    let sts_oauth::answer::Body::Raw(body) = body.body else {
        panic!("no document: {body:?}")
    };
    let body: Json = serde_json::from_str(&body).unwrap();
    assert_eq!(body["roles"], json!(["staff"]), "{body}");
    assert_eq!(body["sub"], DORA);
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

/// Dora's entry: what they agreed to, and what they withdrew.
#[derive(Default)]
struct Agreements(std::sync::Mutex<HashMap<String, Vec<String>>>);
impl sts_oauth::consent::ConsentDirectory for Agreements {
    fn values_of(&self, _: &str, attribute: &str) -> Option<Vec<String>> {
        let held = self.0.lock().unwrap().get(attribute).cloned();
        Some(held.unwrap_or_default())
    }
    fn add_values(
        &self,
        key: &str,
        attribute: &str,
        values: &[String],
    ) -> Result<bool, String> {
        self.replace_values(key, attribute, &[], values)
    }
    fn replace_values(
        &self,
        _: &str,
        attribute: &str,
        gone: &[String],
        added: &[String],
    ) -> Result<bool, String> {
        let mut held = self.0.lock().unwrap();
        let mine = held.entry(attribute.to_string()).or_default();
        mine.retain(|v| !gone.contains(v));
        mine.extend(added.iter().cloned());
        Ok(true)
    }
    fn name_for_subject(&self, _: &str) -> String {
        "dora".into()
    }
}

#[tokio::test]
async fn a_withdrawn_consent_takes_the_tokens_issued_under_it() {
    use sts_oauth::consent::{ConsentDirectory, ConsentRegister};
    use sts_oauth::consent_withdrawal::Withdrawing;
    let w = world(json!({}));
    let entry = Arc::new(Agreements::default());
    let agreed: Vec<String> = ["openid rp", "api rp", "api other"]
        .iter()
        .map(|one| format!("20261212000000Z {one}"))
        .collect();
    entry.add_values("dora", "oauthConsent", &agreed).unwrap();
    let mut tokens = endpoint(&w, Arc::new(Dora::default()));
    tokens.consents = Some(Arc::new(ConsentRegister {
        settings: w.settings.clone(),
        clients: Arc::new(Declared),
        directory: entry.clone(),
        answers: ConsentRegister::declare_answers(&w.lifecycle, &w.handles),
        now_ms: Arc::new(|| NOW_S as f64 * 1000.0),
    }));
    let realm = sts_core::realm::current_id();
    for (jti, kind, client, who, scope) in [
        ("access", "access_token", "rp", "dora", "openid api"),
        ("signs-in", "access_token", "rp", "dora", "openid"),
        ("refresh", "refresh_token", "rp", "dora", "openid api"),
        ("theirs", "access_token", "other", "dora", "api"),
        ("hanks", "access_token", "rp", "hank", "api"),
    ] {
        tokens.register.record_jwt(
            &realm,
            &json!({ "jti": jti, "client_id": client, "username": who,
                     "scope": scope, "exp": NOW_S + 600 }),
            "",
            &sts_oauth::minted::IssuedUnder {
                kind: kind.into(),
                ..Default::default()
            },
            NOW_S * 1000,
        );
    }
    // The refresh token's grant issued a token that carries no `api`.
    tokens.grants.note_grant_tokens(
        false,
        "grant",
        "refresh",
        "signs-in",
        "rp",
        (NOW_S + 600) as f64,
        (NOW_S * 1000) as f64,
    );
    let api = Withdrawing::Scope {
        client: "rp",
        scope: "api",
    };
    let done = tokens.withdraw_consent("dora", api, "dora").await.unwrap();
    assert_eq!((done.removed, done.revoked), (1, 3), "{}", done.message);
    for gone in ["access", "refresh", "signs-in"] {
        assert!(tokens.register.is_revoked(gone), "{gone}");
    }
    assert!(!tokens.register.is_revoked("theirs"));
    assert!(!tokens.register.is_revoked("hanks"));
    let left = entry.values_of("dora", "oauthConsent").unwrap();
    assert_eq!(left, [agreed[0].clone(), agreed[2].clone()]);
    let noted = entry.values_of("dora", "oauthConsentWithdrawn").unwrap();
    assert_eq!(noted, [format!("{} api rp", done.at)]);
    let again = tokens.withdraw_consent("dora", api, "dora").await;
    assert_eq!(again.unwrap_err().code.as_str(), "STS-REG-0032");
    let blank = Withdrawing::Application(" ");
    let blank = tokens.withdraw_consent("dora", blank, "dora").await;
    assert_eq!(blank.unwrap_err().code.as_str(), "STS-REG-0031");
    let all = Withdrawing::Everything;
    let all = tokens.withdraw_consent("dora", all, "hank").await.unwrap();
    assert_eq!((all.removed, all.revoked), (2, 1));
    // A global consent withdrawn: hank never agreed to it themselves.
    let noted = std::sync::Mutex::new(String::new());
    let note = |at: &str| {
        *noted.lock().unwrap() = at.to_string();
        true
    };
    let done = tokens
        .withdraw_global_consent("rp", "api", "an-admin", &note)
        .await;
    assert_eq!(*noted.lock().unwrap(), done.at);
    assert!(!done.message.contains("own surfaces"));
}

/// Everything may be issued: what these vectors are about is asked after.
struct Issues;
impl sts_oauth::issuance::IssuanceGate for Issues {
    fn check(
        &self,
        _: &sts_oauth::issuance::Question<'_>,
    ) -> Result<sts_oauth::issuance::Caps, sts_oauth::issuance::Refused> {
        Ok(None)
    }
    fn role_to_choose(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<(), sts_oauth::issuance::Refused> {
        Ok(())
    }
    fn role_choice_owed(&self, _: &Json, _: &str) -> bool {
        false
    }
}

/// A client with a secret, which it authenticates with by any method.
struct WithSecret;
impl sts_oauth::clients::Clients for WithSecret {
    fn http_signatures_of(&self, _: &str) -> (bool, bool) {
        (false, false)
    }
    fn permissions_held_by(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn client_config_of(&self, _: &str) -> Json {
        let mut one = sts_oauth::clients::unknown_client();
        one["known"] = json!(true);
        one["registered"] = json!(true);
        one["declared"] = json!(true);
        one["token_endpoint_auth_method"] = json!("client_secret_post");
        one["token_endpoint_auth_methods"] = json!(["client_secret_post"]);
        one["client_secret"] = json!("a client secret of its own");
        one
    }
    fn declared_flows_of(&self, _: &str) -> Option<Json> {
        None
    }
}

struct NoPassword;
impl sts_oauth::token_endpoint::PasswordChecks for NoPassword {
    fn verify<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
    ) -> Awaited<
        'a,
        Result<
            Result<String, (String, String)>,
            sts_threads::crypto::PoolError,
        >,
    > {
        Box::pin(async { Ok(Err(("unknown".into(), String::new()))) })
    }
    fn second_factor(&self, _: &str) -> String {
        String::new()
    }
}

/// Metadata never advertises what the endpoint refuses: every grant type
/// reaches the grant it names, and every authentication method the check it
/// names, in both modes.
#[tokio::test]
async fn what_the_metadata_advertises_the_token_endpoint_answers() {
    for mode in ["development", "product"] {
        let w = world(json!({ "global": { "mode": mode } }));
        let mut tokens = endpoint(&w, Arc::default());
        tokens.clients = Arc::new(WithSecret);
        tokens.passwords = Some(Arc::new(NoPassword));
        let base = "https://sts.example";
        let document = sts_oauth::metadata::as_metadata(
            &sts_oauth::metadata::MetadataInputs {
                settings: &w.settings,
                mode: &w.mode,
                base,
                ui_locales: Vec::new(),
                grant_types: tokens.grant_types_supported(),
                details_types: tokens.rich().types_supported(),
                mtls_available: true,
                realm_base: base,
            },
        );
        let listed = |name: &str| -> Vec<String> {
            serde_json::from_value(document[name].clone()).unwrap()
        };
        let grants = listed("grant_types_supported");
        assert!(grants.len() > 5, "{mode}: {grants:?}");
        // `implicit` is the authorization endpoint's.
        for grant in grants.iter().filter(|g| *g != "implicit") {
            let answer = tokens
                .answer(&TokenAsk {
                    base: base.into(),
                    body: sts_oauth::js::form_encode(&[
                        ("grant_type".into(), grant.clone()),
                        ("client_id".into(), "rp".into()),
                        (
                            "client_secret".into(),
                            "a client secret of its own".into(),
                        ),
                    ]),
                    ..TokenAsk::default()
                })
                .await;
            let body = answer.json_body().cloned().unwrap_or_default();
            let error = body["error"].as_str().unwrap_or_default();
            assert!(
                error != "unsupported_grant_type" && error != "invalid_client",
                "{mode}: {grant} is advertised and answered {body}"
            );
        }
        let methods = listed("token_endpoint_auth_methods_supported");
        assert!(methods.len() > 5, "{mode}: {methods:?}");
        // `none` is no credential: the token endpoint itself answers a
        // public client, which the verifier is never asked about.
        for method in methods.into_iter().filter(|m| m != "none") {
            let mut registered = sts_oauth::clients::unknown_client();
            registered["token_endpoint_auth_method"] = json!(method);
            registered["token_endpoint_auth_methods"] = json!([method]);
            let verdict = tokens
                .auth
                .verify(
                    &Presented {
                        method: method.clone(),
                        client_id: "rp".into(),
                        ..Presented::default()
                    },
                    &registered,
                    &Verified::default(),
                )
                .await;
            let unknown = verdict.err().is_some_and(|refused| {
                refused.code == sts_core::errors::codes::STS_OAUTH_0025
            });
            assert!(!unknown, "{mode}: {method} is advertised, not verified");
        }
    }
}

/// Credential Offers of which none was made.
struct NoneOffered;
impl sts_oauth::token_endpoint::pre_authorized::CredentialOffers
    for NoneOffered
{
    fn redeem<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
    ) -> sts_oauth::token_endpoint::Awaited<
        'a,
        Result<
            sts_oauth::token_endpoint::pre_authorized::Offered,
            (sts_core::errors::ErrorCode, String),
        >,
    > {
        Box::pin(async {
            Err((
                sts_core::errors::codes::STS_OAUTH_0207,
                "Unknown or already-used pre-authorized code.".to_string(),
            ))
        })
    }
    fn detail(&self, asked: &Json) -> Result<Json, String> {
        Ok(asked.clone())
    }
    fn answered(
        &self,
        _: &sts_oauth::token_endpoint::pre_authorized::Offered,
        _: &str,
    ) {
    }
}
fn none_offered() -> Arc<sts_oauth::token_endpoint::pre_authorized::OffersSlot>
{
    let slot = std::sync::OnceLock::new();
    let filled: Arc<
        dyn sts_oauth::token_endpoint::pre_authorized::CredentialOffers,
    > = Arc::new(NoneOffered);
    slot.set(filled).ok();
    Arc::new(slot)
}
