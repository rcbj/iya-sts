// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The `/admin-api/applications` operations through the router, over a
//! real application register and a real directory, in development's open
//! API: each answer is held to its closed model by the router itself
//! (#1353; a mismatch is a 500 marked STS-API-0139), so a 200 here is an
//! answer the model accepts — `getApplications`' page above all. What each
//! act answers, sentence for sentence, is `sts-registers`'
//! `applications_vectors` test, against Node.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value as Json};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_core::version::VersionInfo;
use sts_directory::shared::SharedDirectory;
use sts_directory::Directory;
use sts_mgmt_api::config_view::ProcessFacts;
use sts_mgmt_api::families::{Asked, FamilyPorts};
use sts_mgmt_api::gate::{
    write_principal, BuiltInAccess, Caller, ConsoleOperation, Effective,
    GatePorts,
};
use sts_mgmt_api::router::{router, KeySource, Services};
use sts_mgmt_api::setup::{Answered, Listener, Seeded, SetupPorts};
use sts_oauth::dpop_stores::DpopStores;
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_registers::applications::env::{CoreEnv, NoEffects};
use sts_registers::applications::ApplicationRegistry;
use sts_store::key_sets::KeySet;
use tower::ServiceExt;

struct Fake {
    applications: Arc<ApplicationRegistry>,
}

impl Fake {
    fn empty() -> Fake {
        let settings = Arc::new(Settings::new(json!({}), HashMap::new()));
        Fake {
            applications: Arc::new(ApplicationRegistry::new(
                None,
                Arc::new(CoreEnv {
                    settings: settings.clone(),
                    mode: Mode::shared(settings),
                }),
                Arc::new(NoEffects),
            )),
        }
    }
}

impl GatePorts for Fake {
    fn revoked(&self, _: &str, _: &str) -> bool {
        false
    }
    fn disabled(&self, _: &str, _: &str) -> bool {
        false
    }
    fn session_ended(&self, _: &str, _: &str) -> bool {
        false
    }
    fn client_method(&self, _: &str, _: &str) -> String {
        String::new()
    }
    fn certificate_declaration(&self, _: &str, _: &str) -> String {
        String::new()
    }
    fn declares(&self, _: &str, _: &str, _: &str) -> bool {
        false
    }
    fn effective_roles(&self, _: &str, _: &Json, _: &[String]) -> Effective {
        Effective {
            roles: Vec::new(),
            withdrawn: Vec::new(),
            why: String::new(),
            subject_kind: String::new(),
            subject_name: String::new(),
        }
    }
    fn security_change(
        &self,
        _: &str,
        _: &ConsoleOperation,
        _: &Json,
    ) -> Option<String> {
        None
    }
    fn realm_refusal(
        &self,
        _: &str,
        _: &ConsoleOperation,
        _: Option<&Json>,
    ) -> Option<String> {
        None
    }
}

impl SetupPorts for Fake {
    fn seed_administrator(&self, _: &str) -> Seeded {
        Seeded::default()
    }
    fn kid_of(&self, _: &str) -> String {
        String::new()
    }
    fn listeners_of(&self, _: &str) -> Vec<Listener> {
        Vec::new()
    }
    fn advertised_base(&self, _: &str) -> String {
        String::new()
    }
    fn reserved(&self) -> Vec<String> {
        Vec::new()
    }
    fn totals(&self, _: &str) -> Json {
        json!({})
    }
    fn person_act(
        &self,
        _: &str,
        _: &Json,
        _: Option<&sts_mgmt_api::gate::Caller>,
    ) -> Option<sts_mgmt_api::setup::Answered> {
        None
    }
    fn later(
        &self,
        _: sts_mgmt_api::setup::Later,
    ) -> sts_mgmt_api::setup::Retiring<'_> {
        Box::pin(async {
            sts_mgmt_api::setup::Answered::ok(json!({ "ok": true }))
        })
    }
    fn retire(&self, _: String) -> sts_mgmt_api::setup::Retiring<'_> {
        Box::pin(async {
            sts_mgmt_api::setup::Answered::ok(json!({ "ok": true }))
        })
    }
    fn applications(&self) -> Option<Arc<ApplicationRegistry>> {
        Some(self.applications.clone())
    }
}

struct Keys(Option<Json>);

impl KeySource for Keys {
    fn key_set(&self, _: &str) -> Option<KeySet> {
        self.0.clone().map(|blob| KeySet {
            realm: "default".into(),
            blob,
        })
    }
    fn issue_nonce(&self) -> String {
        "nonce".into()
    }
}

/// The router over `families`, and over a real application register, in
/// development's open API.
fn app(families: Arc<dyn sts_mgmt_api::families::FamilyPorts>) -> axum::Router {
    app_with(
        json!({ "adminApi": { "authRequired": false } }),
        Arc::new(Keys(None)),
        None,
        families,
    )
}

const NOW: i64 = 1_794_657_600;

/// The same router, its settings, keys and gate's registers given.
fn app_with(
    file: Json,
    keys: Arc<Keys>,
    gate: Option<Arc<dyn GatePorts>>,
    families: Arc<dyn sts_mgmt_api::families::FamilyPorts>,
) -> axum::Router {
    let settings = Arc::new(Settings::new(file, HashMap::new()));
    let mode = Mode::shared(settings.clone());
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let lifecycle =
        RealmLifecycle::new(registry.clone(), settings.clone(), mode.clone());
    let dpop = DpopStores::new(
        &lifecycle,
        &StoreHandles::new(),
        settings.clone(),
        Arc::new(|| NOW),
    );
    let directory =
        Arc::new(SharedDirectory::from(Directory::new("dc=example,dc=com")));
    let applications = Arc::new(ApplicationRegistry::new(
        Some(directory),
        Arc::new(CoreEnv {
            settings: settings.clone(),
            mode: mode.clone(),
        }),
        Arc::new(NoEffects),
    ));
    let fake = Arc::new(Fake { applications });
    let services = Arc::new(Services {
        passwords: Arc::new(sts_mgmt_api::router::NoPasswordScreen),
        crypto: sts_threads::crypto::CryptoPool::start(1, 16).unwrap(),
        settings: settings.clone(),
        mode: mode.clone(),
        lifecycle,
        registry: registry.clone(),
        tokens: Arc::new(JwtAccessTokens::new(settings.clone())),
        keys,
        gate_ports: gate.unwrap_or_else(|| fake.clone()),
        access: Arc::new(BuiltInAccess::new()),
        dpop,
        setup_ports: fake.clone(),
        console: Arc::new(sts_mgmt_api::console::NoConsole),
        families,
        transactions: sts_transactions::Transactions::new(
            sts_transactions::Parts::alone(settings.clone()),
        ),
        acts: Arc::new(sts_mgmt_api::acts::ProcessCounter::default()),
        connections: Arc::new(sts_mgmt_api::tls_connection::NoConnections),
        facts: ProcessFacts {
            config_file: None,
            defaults_file: String::new(),
            persists_appconfig: false,
            persists_realms: false,
            persistence_mode: String::new(),
            persistence_enabled: false,
        },
        version: serde_json::from_value::<VersionInfo>(json!({
            "version": "1.1.0", "major": "1", "minor": "1",
            "builtAt": "", "stamped": false, "release": false,
            "commit": ""
        }))
        .unwrap(),
        eddsa_curve: String::new(),
        now: Arc::new(|| NOW),
    });
    let layer =
        sts_http::HttpLayer::new(registry.clone(), settings.clone(), mode);
    layer.wrap(router(services))
}

fn send(method: &str, url: &str, body: Option<Json>) -> Request<Body> {
    let mut r = Request::builder()
        .method(method)
        .uri(url)
        .header("host", "127.0.0.1:8081")
        .header("accept", "application/json");
    let body = match body {
        Some(b) => {
            let text = b.to_string();
            r = r
                .header("content-type", "application/json")
                .header("content-length", text.len());
            Body::from(text)
        }
        None => Body::empty(),
    };
    r.body(body).unwrap()
}

/// A handler that adds a member to a group that exists, and folds the
/// directory's refusal into an answer of its own.
struct AddsAMember;

impl FamilyPorts for AddsAMember {
    fn answer(&self, _: &Asked<'_>) -> Option<Answered> {
        let mut d = Directory::new("dc=example,dc=com");
        let dn = "cn=staff,ou=groups,dc=example,dc=com";
        let group = |member: &str| {
            vec![
                ("cn".to_string(), vec!["staff".to_string()]),
                ("member".to_string(), vec![member.to_string()]),
            ]
        };
        d.put_entry(0, dn, &group("uid=a"), None, None).unwrap();
        let refused = d.put_entry(0, dn, &group("uid=b"), None, None);
        Some(Answered {
            status: if refused.is_err() { 400 } else { 200 },
            body: json!({ "ok": refused.is_ok(),
                          "errors": ["The act failed."] }),
            code: refused.err().and_then(|e| e.code),
        })
    }
}

/// #2971: with the API open nobody is asking, so nobody holds Admin Write,
/// and the caller is told what was refused whatever the act said of it.
#[tokio::test]
async fn an_open_api_changes_no_protected_field() {
    let response = app(Arc::new(AddsAMember))
        .oneshot(send("POST", "/admin-api/acme/create-eab", Some(json!({}))))
        .await
        .unwrap();
    let code = sts_http::code_of(&response).map(|c| c.as_str().to_string());
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let said = String::from_utf8_lossy(&bytes).into_owned();
    assert_eq!(status, 403, "{said}");
    assert_eq!(
        code.as_deref(),
        Some(sts_core::errors::codes::STS_API_0152.as_str())
    );
    assert!(
        said.contains("This caller may not change member on"),
        "{said}"
    );
}

/// Admin Write is the scope AND the role, and a caller who holds both is
/// asked for no narrower grant.
#[test]
fn admin_write_is_the_scope_and_the_role() {
    let caller = |scopes: &[&str], roles: &[&str]| Caller {
        kind: "person".into(),
        name: "ada".into(),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        roles: roles.iter().map(|s| s.to_string()).collect(),
        ..Caller::default()
    };
    let holds = |c: &Caller| {
        write_principal(&Fake::empty(), "default", false, Some(c)).admin_write
    };
    assert!(holds(&caller(&["admin:write"], &["ADMIN_WRITE"])));
    assert!(!holds(&caller(&["owner:write"], &["ADMIN_WRITE"])));
    assert!(!holds(&caller(&["admin:write"], &["ADMIN_READ"])));
}

#[tokio::test]
async fn the_applications_operations_answer_within_their_models() {
    let app = app(Arc::new(sts_mgmt_api::families::NoFamilies));
    let cases = vec![
        (
            "POST",
            "/admin-api/applications/create",
            Some(json!({ "identifier": "router-app", "name": "Router app",
                      "protocols": ["oauth2", "oidc"],
                      "fields": { "oauthRedirectUri":
                                  ["https://router.example/cb"] } })),
            200,
        ),
        (
            "POST",
            "/admin-api/applications/create",
            Some(json!({ "identifier": "router-app" })),
            400,
        ),
        (
            "POST",
            "/admin-api/applications/set",
            Some(json!({ "application": "router-app", "attribute": "appName",
                      "value": "Renamed" })),
            200,
        ),
        (
            "POST",
            "/admin-api/applications/add-secret",
            Some(json!({ "application": "router-app" })),
            200,
        ),
        (
            "POST",
            "/admin-api/applications/reveal-secret",
            Some(json!({ "application": "router-app",
                         "secret": "scimClientPassword" })),
            400,
        ),
        (
            "POST",
            "/admin-api/applications/update-fields",
            Some(json!({ "application": "router-app",
                      "fields": { "appHomePageUrl": "https://router.example/" } })),
            200,
        ),
        ("GET", "/admin-api/applications", None, 200),
        ("GET", "/admin-api/applications?q=router&per=1", None, 200),
        (
            "GET",
            "/admin-api/applications?application=router-app",
            None,
            200,
        ),
        (
            "POST",
            "/admin-api/applications/teleport",
            Some(json!({ "application": "router-app" })),
            400,
        ),
        (
            "POST",
            "/admin-api/applications/generate-did-key",
            Some(json!({ "application": "router-app" })),
            404,
        ),
        (
            "POST",
            "/admin-api/applications/forget",
            Some(json!({ "application": "router-app" })),
            200,
        ),
    ];
    for (method, url, body, status) in cases {
        let response =
            app.clone().oneshot(send(method, url, body)).await.unwrap();
        let got = response.status().as_u16();
        let code = sts_http::code_of(&response).map(|c| c.as_str().to_string());
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            got,
            status,
            "{method} {url}: {got} ({code:?}) {}",
            String::from_utf8_lossy(&bytes)
        );
    }
}

// ---- WHAT A WRITE IS ASKED BEFORE IT ACTS (#2161, #2168, #2247) -----------

/// The gate's registers for a signed token: the subject holds the role of
/// every scope the token carries, `nightly` is a service account, and an
/// act on `eve` is a security change.
struct Holds;

impl GatePorts for Holds {
    fn revoked(&self, _: &str, _: &str) -> bool {
        false
    }
    fn disabled(&self, _: &str, _: &str) -> bool {
        false
    }
    fn session_ended(&self, _: &str, _: &str) -> bool {
        false
    }
    fn client_method(&self, _: &str, _: &str) -> String {
        String::new()
    }
    fn certificate_declaration(&self, _: &str, _: &str) -> String {
        String::new()
    }
    fn declares(&self, _: &str, _: &str, _: &str) -> bool {
        true
    }
    fn effective_roles(
        &self,
        _: &str,
        claims: &Json,
        scopes: &[String],
    ) -> Effective {
        let of = |s: &String| match s.as_str() {
            "admin:read" => Some("ADMIN_READ"),
            "admin:write" => Some("ADMIN_WRITE"),
            "admin:security" => Some("SECURITY_ADMIN"),
            _ => None,
        };
        let name = claims["username"].as_str().unwrap_or("").to_string();
        Effective {
            roles: scopes.iter().filter_map(of).map(String::from).collect(),
            subject_kind: if name.is_empty() {
                "application"
            } else {
                "user"
            }
            .into(),
            subject_name: name,
            ..Effective::default()
        }
    }
    fn security_change(
        &self,
        _: &str,
        _: &ConsoleOperation,
        body: &Json,
    ) -> Option<String> {
        (body["user"] == json!("eve")).then(|| "eve holds the role".into())
    }
    fn realm_refusal(
        &self,
        _: &str,
        _: &ConsoleOperation,
        _: Option<&Json>,
    ) -> Option<String> {
        None
    }
    fn is_service_account(&self, _: &str, name: &str) -> bool {
        name == "nightly"
    }
}

struct Signed {
    app: axum::Router,
    signer: sts_oauth::token_endpoint::KeySetSigner,
}

/// What an answer says: the status, the code, the challenge, Retry-After.
type Said = (u16, String, String, String);

impl Signed {
    fn new(file: Json) -> Signed {
        let blob =
            sts_store::key_sets::generate_key_set((NOW - 60) * 1000).unwrap();
        Signed {
            app: app_with(
                file,
                Arc::new(Keys(Some(blob.clone()))),
                Some(Arc::new(Holds)),
                Arc::new(sts_mgmt_api::families::NoFamilies),
            ),
            signer: sts_oauth::token_endpoint::KeySetSigner {
                set: Arc::new(KeySet {
                    realm: "default".into(),
                    blob,
                }),
                threads: Arc::new(sts_crypto::signer::InPlace),
            },
        }
    }

    /// A token of `who` (nobody for a client's own), signed in `ago`
    /// seconds ago.
    fn token(&self, who: &str, scope: &str, ago: i64) -> String {
        use sts_oauth::token_endpoint::Signer as _;
        let base = "http://127.0.0.1:8081";
        let mut claims = json!({
            "iss": base, "aud": format!("{base}/admin-api"), "jti": "j",
            "sub": if who.is_empty() { "cli" } else { who },
            "client_id": "cli", "typ": "Bearer", "scope": scope,
            "iat": NOW - 5, "exp": NOW + 600,
        });
        if !who.is_empty() {
            claims["username"] = json!(who);
            claims["auth_time"] = json!(NOW - ago);
        }
        // `InPlace` signs at the first poll.
        let mut signing =
            self.signer
                .sign(claims.as_object().unwrap(), "at+jwt", "RS256");
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match signing.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(token) => token.unwrap(),
            std::task::Poll::Pending => panic!("signed on another thread"),
        }
    }

    async fn ask(&self, token: &str, url: &str, body: Json) -> Said {
        let mut request = send("POST", url, Some(body));
        request.headers_mut().insert(
            "authorization",
            format!("Bearer {token}").parse().unwrap(),
        );
        let response = self.app.clone().oneshot(request).await.unwrap();
        let head = |n: &str| {
            response
                .headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        (
            response.status().as_u16(),
            sts_http::code_of(&response)
                .map(|c| c.as_str().to_string())
                .unwrap_or_default(),
            head("www-authenticate"),
            head("retry-after"),
        )
    }
}

fn an_application(n: usize) -> Json {
    json!({ "identifier": format!("asked-{n}"), "name": "Asked",
            "protocols": ["oauth2"] })
}

const CREATE: &str = "/admin-api/applications/create";

#[tokio::test]
async fn a_change_to_who_signs_in_needs_a_recent_sign_in() {
    let s = Signed::new(json!({ "account": { "recentAuthMinutes": 15 },
        "adminApi": { "authRequired": true } }));
    let write = "admin:read admin:write";
    let stale = s
        .ask(&s.token("ada", write, 901), CREATE, an_application(1))
        .await;
    assert_eq!(stale.0, 401, "{stale:?}");
    assert_eq!(stale.1, "STS-API-0145");
    assert_eq!(
        stale.2,
        "Bearer error=\"insufficient_user_authentication\", max_age=900"
    );
    let recent = s
        .ask(&s.token("ada", write, 890), CREATE, an_application(1))
        .await;
    assert_eq!(recent.0, 200, "{recent:?}");
    // A client's own token and a service account's carry no sign-in, and
    // are not a person's to be asked again.
    for (n, who) in [(2, ""), (3, "nightly")] {
        let said = s
            .ask(&s.token(who, write, NOW), CREATE, an_application(n))
            .await;
        assert_eq!(said.0, 200, "{who}: {said:?}");
    }
    // A malformed body is told so first.
    let malformed = s
        .ask(&s.token("ada", write, 901), CREATE, json!({ "nope": 1 }))
        .await;
    assert_eq!(malformed.1, "STS-API-0009");
    // A security change is one whatever page it is on.
    let url = "/admin-api/users/disable";
    let body = json!({ "user": "eve" });
    let token = s.token("ada", "admin:security", 901);
    assert_eq!(s.ask(&token, url, body).await.1, "STS-API-0145");
}

#[tokio::test]
async fn a_refusal_names_the_scope_a_second_authorization_would_add() {
    let s = Signed::new(json!({ "adminApi": { "authRequired": true } }));
    let read = s
        .ask(&s.token("ada", "admin:read", 1), CREATE, an_application(1))
        .await;
    assert_eq!((read.0, read.1.as_str()), (403, "STS-API-0005"));
    assert_eq!(
        read.2,
        "Bearer error=\"insufficient_scope\", scope=\"admin:write\""
    );
    let owner = s
        .ask(
            &s.token("ada", "admin:read owner:read", 1),
            "/admin-api/applications/set",
            json!({ "application": "a", "attribute": "appName",
                    "value": "b" }),
        )
        .await;
    assert!(
        owner.2.ends_with("scope=\"admin:write owner:write\""),
        "{owner:?}"
    );
    let security = s
        .ask(
            &s.token("ada", "admin:write", 1),
            "/admin-api/users/disable",
            json!({ "user": "eve" }),
        )
        .await;
    assert_eq!((security.0, security.1.as_str()), (403, "STS-API-0138"));
    assert!(security.2.ends_with("scope=\"admin:security\""));
    // A remote PEP's token is never an administrator's, the policy layer
    // off as well.
    let s = Signed::new(json!({ "adminApi": { "authRequired": true },
        "xacml": { "enforceAccess": false } }));
    let pep = s
        .ask(
            &s.token("ada", "xacml:pep-audit", 1),
            CREATE,
            an_application(1),
        )
        .await;
    assert_eq!((pep.0, pep.1.as_str()), (403, "STS-API-0147"));
}

#[tokio::test]
async fn one_callers_writes_are_bounded() {
    let s = Signed::new(json!({ "adminApi": { "authRequired": true,
        "writesPerSubject": 3, "writeWindowS": 600,
        "burstWritesPerSubject": 2, "burstWindowS": 10 } }));
    let write = "admin:read admin:write";
    let ada = s.token("ada", write, 1);
    for n in 0..2 {
        assert_eq!(s.ask(&ada, CREATE, an_application(n)).await.0, 200);
    }
    let over = s.ask(&ada, CREATE, an_application(2)).await;
    assert_eq!((over.0, over.1.as_str()), (429, "STS-API-0148"));
    assert_eq!(over.3, "10", "the burst's window");
    let over = s.ask(&ada, CREATE, an_application(2)).await;
    assert_eq!(
        (over.0, over.3.as_str()),
        (429, "600"),
        "a refused one counts"
    );
    // Somebody else's budget is their own, and a program has none.
    let bob = s.token("bob", write, 1);
    assert_eq!(s.ask(&bob, CREATE, an_application(5)).await.0, 200);
    let program = s.token("", write, 1);
    for n in 10..14 {
        assert_eq!(s.ask(&program, CREATE, an_application(n)).await.0, 200);
    }
}
