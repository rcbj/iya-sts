// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a person answers and takes back: a device code and a CIBA request
//! answered once wherever they are answered (#2845), a CIBA user code, and
//! a consent that was withdrawn held against the refresh tokens it covered
//! (#172).

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{Claim, ClaimRefused, Claims};
use sts_core::errors::ErrorCode;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_oauth::ciba::{CibaNotices, CibaRequests, UserCodes};
use sts_oauth::consent::{ConsentDirectory, ConsentRegister};
use sts_oauth::device_authorization::DeviceCodes;
use sts_registers::applications::{env::NoEffects, AppEffects};

const NOW_MS: f64 = 1_797_000_000_000.0;

/// The claims every node shares: each value once, or a store that cannot
/// be asked.
#[derive(Default)]
struct Shared {
    taken: Mutex<HashSet<String>>,
    down: bool,
}
impl Claims for Shared {
    fn claim(
        &self,
        scope: &str,
        value: &str,
        realm: &str,
        _: f64,
    ) -> BoxFuture<'_, Result<Claim, ClaimRefused>> {
        let key = format!("{realm} {scope} {value}");
        Box::pin(async move {
            if self.down {
                return Err(ClaimRefused::Store("down".into()));
            }
            if !self.taken.lock().unwrap().insert(key.clone()) {
                return Err(ClaimRefused::Held);
            }
            Ok(Claim {
                claimed_at: NOW_MS,
                handle: json!(key),
            })
        })
    }
    fn release(&self, handle: &Json) -> BoxFuture<'_, ()> {
        let key = handle.as_str().unwrap_or_default().to_string();
        Box::pin(async move {
            self.taken.lock().unwrap().remove(&key);
        })
    }
}

/// One person's entry, and what was recorded and sent about them.
#[derive(Default)]
struct Entry {
    held: Mutex<HashMap<String, Vec<String>>>,
    said: Mutex<Vec<String>>,
}
impl UserCodes for Entry {
    fn read(&self, _: &str) -> String {
        let held = self.held.lock().unwrap();
        held.get("code").map(|v| v[0].clone()).unwrap_or_default()
    }
    fn write(&self, username: &str, hashed: &str) -> bool {
        let mut held = self.held.lock().unwrap();
        held.insert("code".into(), vec![hashed.to_string()]);
        username == "dora"
    }
}
impl ConsentDirectory for Entry {
    fn values_of(&self, key: &str, attribute: &str) -> Option<Vec<String>> {
        let held = self.held.lock().unwrap();
        (key == "dora")
            .then(|| held.get(attribute).cloned().unwrap_or_default())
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
        let mut held = self.held.lock().unwrap();
        let mine = held.entry(attribute.to_string()).or_default();
        mine.retain(|v| !gone.contains(v));
        mine.extend(added.iter().cloned());
        Ok(true)
    }
    fn name_for_subject(&self, _: &str) -> String {
        String::new()
    }
}
struct Effects(Arc<Entry>);
impl AppEffects for Effects {
    fn audit(&self, row: &Json) {
        let mut said = self.0.said.lock().unwrap();
        said.push(row["action"].as_str().unwrap().to_string());
    }
    fn failure(&self, code: ErrorCode, row: &Json) {
        NoEffects.failure(code, row);
    }
    fn credential_changed(&self, notice: &Json) {
        let mut said = self.0.said.lock().unwrap();
        said.push(notice["changeType"].as_str().unwrap().to_string());
    }
    fn certificate_changed(&self, notice: &Json) {
        NoEffects.certificate_changed(notice)
    }
    fn application_removed(&self, identifier: &str, dn: &str, via: &str) {
        NoEffects.application_removed(identifier, dn, via)
    }
    fn end_gnap_grants(&self, id: &str, changed: bool, how: &Json) -> i64 {
        NoEffects.end_gnap_grants(id, changed, how)
    }
    fn claims_fan_out(&self, id: &str, a: &str, removed: &str, aud: &str) {
        NoEffects.claims_fan_out(id, a, removed, aud)
    }
    fn scope_kept(&self, scope: &str, identifier: &str) -> bool {
        NoEffects.scope_kept(scope, identifier)
    }
    fn certificate_registration_problem(
        &self,
        usage: &str,
        der: &[u8],
    ) -> Option<(String, ErrorCode)> {
        NoEffects.certificate_registration_problem(usage, der)
    }
    fn ssf_event_known(&self, uri: &str) -> bool {
        NoEffects.ssf_event_known(uri)
    }
    fn kerberos_accepts_realm(&self, realm: &str) -> bool {
        NoEffects.kerberos_accepts_realm(realm)
    }
    fn xml_rsa_floor_problem(&self, der: &[u8]) -> Option<String> {
        NoEffects.xml_rsa_floor_problem(der)
    }
    fn dial_problem(&self, url: &str) -> String {
        NoEffects.dial_problem(url)
    }
}

struct World {
    settings: Arc<Settings>,
    lifecycle: Arc<RealmLifecycle>,
    handles: Arc<StoreHandles>,
    entry: Arc<Entry>,
}

fn world(file: Json) -> World {
    let settings = Arc::new(Settings::new(file, HashMap::new()));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    World {
        lifecycle: RealmLifecycle::new(
            registry,
            settings.clone(),
            Mode::shared(settings.clone()),
        ),
        handles: StoreHandles::new(),
        settings,
        entry: Arc::new(Entry::default()),
    }
}

fn devices(w: &World, claims: Arc<Shared>) -> Arc<DeviceCodes> {
    DeviceCodes::declare(
        &w.lifecycle,
        &w.handles,
        w.settings.clone(),
        claims,
        Arc::new(|| NOW_MS),
    )
}

#[tokio::test]
async fn a_device_code_is_answered_once() {
    let w = world(json!({}));
    let shared = Arc::new(Shared::default());
    // Two nodes: each its own copy of the row, one claim store.
    let here = devices(&w, shared.clone());
    let there = {
        let w = world(json!({}));
        devices(&w, shared)
    };
    let made = here.create("tv", "TV", "openid", "").unwrap();
    for (key, row) in here.codes.entries() {
        there.codes.set(&key, row);
    }
    let code = made["userCode"].as_str().unwrap();
    let how = json!({ "acr": "1" });
    let answered = here.answer(code, "dora", true, &how);
    assert_eq!(answered.await.unwrap()["state"], "approved");
    let second = there.answer(code, "dora", false, &Json::Null).await;
    let second = second.unwrap_err();
    assert!(second.answered);
    assert_eq!(second.code.unwrap().as_str(), "STS-OAUTH-1032");
    // At the node that answered it, the code is gone.
    let again = here.answer(code, "dora", false, &Json::Null).await;
    assert_eq!(again.unwrap_err().code, None);

    let down = devices(
        &world(json!({})),
        Arc::new(Shared {
            down: true,
            ..Shared::default()
        }),
    );
    let made = down.create("tv", "", "openid", "").unwrap();
    let code = made["userCode"].as_str().unwrap();
    let refused = down.answer(code, "dora", true, &Json::Null).await;
    let refused = refused.unwrap_err();
    assert_eq!(refused.code.unwrap().as_str(), "STS-OAUTH-1033");
    assert!(!refused.answered && down.by_user_code(code).is_some());
}

fn ciba(w: &World, claims: Arc<Shared>) -> CibaRequests {
    let made = CibaRequests::declare(
        &w.lifecycle,
        &w.handles,
        w.settings.clone(),
        claims,
        Arc::new(|| NOW_MS),
        w.entry.clone(),
        Arc::new(Effects(w.entry.clone())),
    );
    Arc::into_inner(made).unwrap()
}

fn asked(ciba: &CibaRequests, mode: &str) -> String {
    let spec = json!({ "clientId": "till", "username": "dora",
                       "scope": "openid", "mode": mode });
    ciba.create(&spec).unwrap().1
}

struct Told(Mutex<Vec<String>>);
impl CibaNotices for Told {
    fn answered<'a>(
        &'a self,
        record: &'a Json,
    ) -> sts_oauth::token_endpoint::Awaited<'a, ()> {
        let state = record["state"].as_str().unwrap().to_string();
        self.0.lock().unwrap().push(state);
        Box::pin(async {})
    }
}

#[tokio::test]
async fn a_ciba_request_is_answered_once_by_the_person_it_names() {
    let w = world(json!({}));
    let shared = Arc::new(Shared::default());
    let here = ciba(&w, shared.clone());
    let there = ciba(&world(json!({})), shared);
    let id = asked(&here, "poll");
    for (key, row) in here.requests.entries() {
        there.requests.set(&key, row);
    }
    let facts = json!({ "acr": "1", "amr": ["pwd"], "sessionId": "s" });
    let other = here.answer(&id, "hank", true, &facts).await.unwrap_err();
    assert_eq!((other.code, other.answered), (None, false));
    let row = here.answer(&id, "Dora", true, &facts).await.unwrap();
    assert_eq!(row["state"], "approved");
    assert_eq!(row["approval"]["authTime"], json!(1_797_000_000));
    assert_eq!(row["approval"]["sessionId"], "s");
    let second = there.answer(&id, "dora", false, &facts).await.unwrap_err();
    assert_eq!(second.code.unwrap().as_str(), "STS-OAUTH-1032");
    assert!(second.answered);
    let second = here.answer(&id, "dora", false, &facts).await.unwrap_err();
    assert_eq!((second.code, second.answered), (None, true));
    assert_eq!(*w.entry.said.lock().unwrap(), ["ciba.approved"]);
}

#[tokio::test]
async fn a_ping_is_answered_only_where_it_can_be_sent() {
    let w = world(json!({}));
    let mut here = ciba(&w, Arc::new(Shared::default()));
    let id = asked(&here, "ping");
    let refused = here.answer(&id, "dora", true, &Json::Null).await;
    let refused = refused.unwrap_err();
    assert_eq!(refused.code.unwrap().as_str(), "STS-OAUTH-1033");
    // Nothing was claimed: it can be answered once something delivers.
    let told = Arc::new(Told(Mutex::new(Vec::new())));
    here.notices = Some(told.clone());
    here.answer(&id, "dora", false, &Json::Null).await.unwrap();
    assert_eq!(*told.0.lock().unwrap(), ["denied"]);
}

#[tokio::test]
async fn a_user_code_is_four_to_sixty_four_characters_and_hashed() {
    let w = world(json!({}));
    let here = ciba(&w, Arc::new(Shared::default()));
    let pool = sts_threads::crypto::CryptoPool::start(1, 16).unwrap();
    for wrong in ["123", &"9".repeat(65)] {
        let refused = here.set_user_code(&pool, "dora", wrong).await;
        assert!(refused.unwrap_err().why.contains("4 to 64"));
    }
    assert!(!here.set_user_code(&pool, "dora", "").await.unwrap());
    assert!(here.set_user_code(&pool, "dora", "1234").await.unwrap());
    assert!(here.user_code_matches("dora", "1234"));
    assert!(!here.user_code_matches("dora", "12345"));
    assert!(!w.entry.read("dora").contains("1234"));
    assert!(here.set_user_code(&pool, "dora", "56789").await.unwrap());
    assert!(!here.set_user_code(&pool, "dora", "").await.unwrap());
    let said = w.entry.said.lock().unwrap().clone();
    assert_eq!(said, ["create", "update", "delete"]);
    assert!(here.set_user_code(&pool, "nobody", "1234").await.is_err());
}

struct Everybody(Vec<String>, Vec<String>);
impl sts_oauth::clients::Clients for Everybody {
    fn permissions_held_by(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn client_config_of(&self, _: &str) -> Json {
        sts_oauth::clients::unknown_client()
    }
    fn declared_flows_of(&self, _: &str) -> Option<Json> {
        None
    }
    fn allowed_scopes_of(&self, _: &str) -> Option<Vec<String>> {
        None
    }
    fn global_consents_of(&self, _: &str) -> Vec<String> {
        self.0.clone()
    }
    fn global_withdrawals_of(&self, _: &str) -> Vec<String> {
        self.1.clone()
    }
}

/// A register over one person's consents and withdrawals.
fn register(
    file: Json,
    agreed: &[&str],
    withdrawn: &[&str],
    everybody: Everybody,
) -> ConsentRegister {
    let w = world(file);
    let texts = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
    let mut held = w.entry.held.lock().unwrap();
    held.insert("oauthConsent".into(), texts(agreed));
    held.insert("oauthConsentWithdrawn".into(), texts(withdrawn));
    drop(held);
    ConsentRegister {
        settings: w.settings.clone(),
        clients: Arc::new(everybody),
        directory: w.entry.clone(),
        answers: ConsentRegister::declare_answers(&w.lifecycle, &w.handles),
        now_ms: Arc::new(|| NOW_MS),
    }
}

#[test]
fn a_refresh_stands_on_the_consent_it_was_granted_under() {
    // 2026-12-22T10:00:00Z.
    const GRANTED: f64 = 1_797_933_600_000.0;
    let nobody = || Everybody(Vec::new(), Vec::new());
    let ask = |r: &ConsentRegister, at: f64, grant: &str| {
        r.refresh_refusal("dora", "rp", "openid api", at, grant)
            .map(|g| (g.code.as_str(), g.scope))
    };
    let gone = |scope: &str| Some(("STS-OAUTH-0615", scope.to_string()));
    let code = "authorization_code";
    let agreed = ["20261222095900Z openid rp", "20261222095900Z api rp"];

    // Withdrawn after the grant, in its own millisecond, and before it;
    // consent given again since revives nothing.
    let after = ["20261222100000.001Z api rp"];
    let r = register(json!({}), &agreed, &after, nobody());
    assert_eq!(ask(&r, GRANTED, code), gone("api"));
    assert_eq!(ask(&r, GRANTED + 1.0, code), gone("api"));
    assert_eq!(ask(&r, GRANTED + 2.0, code), None);
    assert_eq!(ask(&r, f64::NAN, "password"), gone("api"), "no instant");
    // Another application's withdrawal is not this one's.
    let theirs = ["20261222100000.001Z api other"];
    let r = register(json!({}), &agreed, &theirs, nobody());
    assert_eq!(ask(&r, GRANTED, code), None);

    // The consent for everybody withdrawn: a person's own still stands.
    let global =
        || Everybody(Vec::new(), vec!["20261222100500.000Z api".to_string()]);
    let r = register(json!({}), &agreed, &[], global());
    assert_eq!(ask(&r, GRANTED, code), None);
    let r = register(json!({}), &agreed[..1], &[], global());
    assert_eq!(ask(&r, GRANTED, code), gone("api"));

    // Nothing records it, where consent is required.
    let required = json!({ "oauth2": {
        "consentRequired": true, "refreshRequiresConsent": true } });
    let r = register(required.clone(), &agreed[..1], &[], nobody());
    let missing = Some(("STS-OAUTH-0616", "api".to_string()));
    assert_eq!(ask(&r, GRANTED, code), missing);
    assert_eq!(ask(&r, GRANTED, "device_code"), None);
    let everybody = Everybody(vec!["api".into()], Vec::new());
    let r = register(required, &agreed[..1], &[], everybody);
    assert_eq!(ask(&r, GRANTED, code), None);
}
