// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The sessions' two-way proof over a REAL store (#444 phase 5; rcbj,
//! 2026-11-14: the Rust runtime upgrades a 1.x install in place, so a person
//! signed in before the upgrade is signed in after it, and the reverse).
//! Node's half is `tests/tools/session-interop.js`; both run against one
//! store with its schema applied (`STS_TEST_DATABASE_URL`),
//! sharing one durable key-encryption key in `STS_INTEROP_DIR`, which is
//! never committed. In order:
//!
//! 1. `session-interop.js write` — Node signs people in through
//!    `authn.ts`'s `startSession()` and flushes them with
//!    `persistence_minted.js`;
//! 2. [`rust_honours_what_node_wrote`] — this runtime's persistence restores
//!    them into [`Sessions`]'s store, and each cookie Node wrote is honoured
//!    by [`Sessions::session_of`], the row Node's own, member for member;
//!    the session Node ended stays ended;
//! 3. with `STS_INTEROP_WRITE=1`, [`rust_signs_in_for_node`] — the minted
//!    tables cleared, people signed in through [`Sessions::start_session`]
//!    and flushed by this runtime's minted persistence, one ended, and what
//!    was written recorded in `session-interop-rust.json`;
//! 4. `session-interop.js read` — Node restores them and holds its own
//!    doors to them.
//!
//! BOTH ENGINES: the URL's scheme picks the driver. In step 3
//! `STS_INTEROP_UNITS=true` makes every sign-in and sign-out a unit of work
//! that the unit committer stores (`persistence.atomicUnits`; #444, D17),
//! where the flush stores them otherwise. Node must honour both alike.
//!
//! Each side also signs two people in in ONE browser with
//! `authn.multipleAccounts` on (#561): the other side's set must open from
//! the `sts_accounts` cookie as written, list both accounts, choose nobody
//! unhinted, and choose each by a hint naming them.
//!
//! The ports are what a composition root would pass for a realm with no
//! policy: the directory's subjects, every mechanism allowed, the gate
//! permitting. With either variable unset it says so and passes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sts_authn::js::Object;
use sts_authn::ports::*;
use sts_authn::{Sessions, SessionsDeps};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings as CoreSettings;
use sts_core::unit::{Ended, Units};
use sts_guards::databases::interop;
use sts_store::mariadb::MariadbDriver;
use sts_store::persistence::{MemoryDirectory, Persistence, StoreMode};
use sts_store::postgres::PostgresDriver;
use sts_store::unit_commit::{Commits, UnitCommits};
use sts_store::Driver;

const PEOPLE: &[(&str, &str)] = &[
    ("dora", "0b6f6c1e-8c55-4b8a-9b2e-3d1f0d5c2a11"),
    ("fay", "3c9e7b55-2d8a-4e1f-9b3c-6a5d4e2f1b33"),
    ("gil", "5e4d3c2b-1a09-4f8e-9d7c-6b5a4e3d2c55"),
    ("emil", "7d0f2a44-1b9c-4f3e-8a6d-5c2b1e9f4d22"),
];

/// The ports of a realm with no policy.
struct Plain {
    now: Mutex<f64>,
    /// `authn.multipleAccounts`: on for the browser with two accounts.
    multiple: AtomicBool,
}

impl Settings for Plain {
    fn value(&self, key: &str) -> Value {
        match key {
            "authn.sessionLifetimeS" => json!(3600),
            "authn.pendingTtlS" => json!(600),
            "authn.maxSessions" => json!(100000),
            "authn.maxSessionsPerSubject" => json!(32),
            "authn.sessionShedPerSweep" => json!(100),
            "global.https" => json!(true),
            "authn.multipleAccounts" => {
                json!(self.multiple.load(Ordering::SeqCst))
            }
            "authn.maxBrowserAccounts" => json!(10),
            "authn.rememberedAccountDays" => json!(30),
            _ => Value::Null,
        }
    }
    fn cookie_domain_attribute(&self) -> String {
        String::new()
    }
}

impl ModeQuestions for Plain {
    fn requires_attested_hardware_of_everyone(&self) -> bool {
        false
    }
    fn verifies_credentials(&self) -> bool {
        true
    }
    fn revokes_access_tokens_at_sign_out(&self) -> bool {
        true
    }
}

impl Realms for Plain {
    fn retiring_refusal(&self) -> Option<Value> {
        None
    }
    fn ids(&self) -> Vec<String> {
        vec!["default".into()]
    }
    fn run_in(&self, _id: &str, work: &mut dyn FnMut()) {
        work()
    }
}

impl People for Plain {
    fn user_for(&self, username: &str) -> Value {
        json!({"sub": self.subject_for_name(username), "username": username,
               "preferred_username": username})
    }
    fn subject_for_name(&self, name: &str) -> String {
        PEOPLE
            .iter()
            .find(|p| p.0 == name)
            .map(|p| format!("urn:uuid:{}", p.1))
            .unwrap_or_default()
    }
    fn name_for_subject(&self, subject: &str) -> String {
        let id = subject.trim_start_matches("urn:uuid:");
        PEOPLE
            .iter()
            .find(|p| p.1 == id)
            .map(|p| p.0.to_string())
            .unwrap_or_default()
    }
    fn has_subject_resolver(&self) -> bool {
        true
    }
}

impl Accounts for Plain {
    fn disabled_state(&self, _who: &str) -> sts_directory::AccountLock {
        sts_directory::AccountLock::Enabled
    }
    fn service_account_refuses_door(&self, _u: &str, _d: &str) -> bool {
        false
    }
}

impl SignInPolicy for Plain {
    fn require_attested_hardware(&self) -> bool {
        false
    }
    fn allows(&self, _m: &str, _r: &str) -> bool {
        true
    }
    fn declared_mechanisms(&self, _a: &str, _u: &str) -> Vec<String> {
        Vec::new()
    }
    fn mfa_allowed(&self, _a: &str, _u: &str) -> Vec<String> {
        Vec::new()
    }
    fn certificate_used(&self, _: &str, _: &str) {}

    fn post_login_next(
        &self,
        _u: &str,
        _a: &str,
        _d: &[String],
        _s: bool,
    ) -> Option<Value> {
        None
    }
    fn select_passkey_policy(&self, _u: &str, _a: &Value) {}
}

impl Gate for Plain {
    fn check(&self, _ask: &Value) -> Value {
        json!({"allowed": true, "why": ""})
    }
    fn device_requirement(&self) -> Vec<String> {
        Vec::new()
    }
    fn role_offer(
        &self,
        _: &sts_authn::ports::RoleQuestion<'_>,
    ) -> sts_authn::ports::RoleOffer {
        sts_authn::ports::RoleOffer::default()
    }
    fn role_application(&self, named: &str) -> String {
        named.to_string()
    }
}

impl CredentialChecks for Plain {
    fn hardware_token_of(&self, _: &str, _: &Value) -> Option<Value> {
        None
    }
    fn built_in_administrator(&self, _u: &str) -> bool {
        false
    }
    fn exempt_service_account(&self, _u: &str) -> bool {
        false
    }
    fn passkey_sign_in_refusal(&self, _u: &str, _c: &Value) -> Option<Value> {
        None
    }
    fn recovery_refusal_at_session(
        &self,
        _u: &str,
        _c: &Value,
    ) -> Option<Value> {
        None
    }
    fn note_algorithm_mismatch(&self, _u: &str, _c: &Value, _v: &Value) {}
    fn note_passkey_standing(&self, _u: &str, _c: &Value, _r: &Value) {}
    fn recovery_completed(&self, _u: &str, _d: &Value) {}
}

impl Devices for Plain {
    fn recognize(&self, _a: &Value, _r: &Request) -> Result<Value, String> {
        Ok(Value::Null)
    }
    fn client_hello(&self, _r: &Request) -> Option<Value> {
        None
    }
}

impl Records for Plain {
    fn record_authentication(&self, _r: &Value, _q: Option<&Request>) {}
    fn revoke_session_tokens(
        &self,
        _s: &str,
        _a: bool,
        _r: &str,
        _o: &Value,
        _t: &[String],
    ) -> usize {
        0
    }
    fn note_key_enrolled(&self, _u: &str) {}
    fn note_activity(&self, _u: &str, _s: &str) {}
    fn record_account_choice(&self, _k: &str, _n: Option<u64>) {}
}

impl AuditLog for Plain {
    fn audit(&self, _row: &Value) {}
}

impl DeviceBinding for Plain {
    fn offer(&self, _s: &Value) -> Option<Value> {
        None
    }
    fn honours(&self, _s: &Value, _r: Option<&Request>) -> bool {
        true
    }
    fn note_skipped(&self, _s: &Value, _r: Option<&Request>) -> Option<Value> {
        None
    }
    fn binding_of(&self, _s: &Value) -> Value {
        Value::Null
    }
}

impl Clock for Plain {
    fn now_ms(&self) -> f64 {
        *self.now.lock().unwrap()
    }
    fn random_id(&self, bytes: usize) -> String {
        SystemClock.random_id(bytes)
    }
}

struct Proc {
    persistence: Arc<Persistence>,
    sessions: Arc<Sessions>,
    plain: Arc<Plain>,
    units: Arc<Units>,
}

impl Proc {
    /// One request's work, which is one unit where units are on.
    async fn request<T>(&self, work: impl FnOnce() -> T) -> T {
        match self.units.run("interop", async { work() }, |_| true).await {
            Ended::Committed(out) => out,
            Ended::RolledBack(_) => panic!("rolled back"),
            Ended::Refused(_, why) => panic!("refused: {why}"),
        }
    }
}

fn mariadb(url: &str) -> bool {
    url.starts_with("mariadb://") || url.starts_with("mysql://")
}

/// Whether what this side writes is written in units of work.
fn atomic() -> bool {
    std::env::var("STS_INTEROP_UNITS").is_ok_and(|v| v == "true")
}

fn proc(url: &str, dir: &std::path::Path, now: f64) -> Proc {
    let env: HashMap<String, String> = [
        ("STS_MODE", "product"),
        ("STS_KEYS_SOURCE", "persisted"),
        ("STS_KEYS_KEK_PROVIDER", "file"),
        ("STS_SECRETS_ALLOW_LOCAL_SECRETS", "true"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .chain(std::iter::once((
        "STS_KEYS_KEK_FILE".to_string(),
        dir.join("interop-kek.txt").to_str().unwrap().to_string(),
    )))
    .collect();
    let settings = Arc::new(CoreSettings::new(
        json!({"persistence": {"writeDelay": 0, "atomicUnits": atomic()}}),
        env,
    ));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let lifecycle = RealmLifecycle::new(
        registry,
        settings.clone(),
        Arc::new(Mode::new(settings.clone())),
    );
    let handles = StoreHandles::new();
    let plain = Arc::new(Plain {
        now: Mutex::new(now),
        multiple: AtomicBool::new(false),
    });
    let p = plain.clone();
    let sessions = Arc::new(Sessions::new(
        SessionsDeps {
            settings: p.clone(),
            mode: p.clone(),
            realms: p.clone(),
            people: p.clone(),
            accounts: p.clone(),
            policy: p.clone(),
            gate: p.clone(),
            credentials: p.clone(),
            devices: p.clone(),
            records: p.clone(),
            audit: p.clone(),
            binding: p.clone(),
            backchannel: None,
            session_management: None,
            risk: None,
            claims: None,
            shared_claims: None,
            clock: p,
        },
        &lifecycle,
        &handles,
    ));
    let (mode, driver): (_, Arc<dyn Driver>) = if mariadb(url) {
        let driver = MariadbDriver::new(url, false, "", 4).unwrap();
        (StoreMode::Mariadb, Arc::new(driver))
    } else {
        let driver = PostgresDriver::new(url, false, 4).unwrap();
        (StoreMode::Postgres, Arc::new(driver))
    };
    let units = Units::new(settings.clone());
    let persistence = Persistence::new(
        mode,
        Some(driver),
        settings,
        lifecycle,
        Arc::new(MemoryDirectory::default()),
    );
    persistence.attach_minted(handles);
    units.commit_through(Arc::new(Commits(UnitCommits::new(&persistence))));
    Proc {
        persistence,
        sessions,
        plain,
        units,
    }
}

fn request(cookie: &str) -> Request {
    Request {
        cookie: format!("sts_session={}", cookie),
        user_agent: "Interop/1.0".into(),
        ..Request::default()
    }
}

#[tokio::test]
async fn rust_honours_what_node_wrote() {
    let Some((url, dir)) = interop() else {
        return;
    };
    if std::env::var("STS_INTEROP_WRITE").is_ok() {
        return;
    }
    let Ok(text) =
        std::fs::read_to_string(dir.join("session-interop-node.json"))
    else {
        eprintln!("no session-interop-node.json: skipped");
        return;
    };
    let v: Value = serde_json::from_str(&text).unwrap();
    let p = proc(&url, &dir, v["now"].as_f64().unwrap());
    p.persistence.start().await.unwrap();
    let mut failures = Vec::new();
    for one in v["sessions"].as_array().unwrap() {
        let name = one["name"].as_str().unwrap();
        let cookie = one["cookie"].as_str().unwrap();
        let row = &one["row"];
        match p.sessions.session_of(&request(cookie), false) {
            None => failures.push(format!(
                "{name}: the cookie Node wrote names no live session here"
            )),
            Some(s) => {
                if serde_json::to_string(&s).unwrap()
                    != serde_json::to_string(row).unwrap()
                {
                    failures.push(format!(
                        "{name}:\n    Rust restored {s}\n    Node wrote {row}"
                    ));
                }
            }
        }
        if !p
            .sessions
            .session_is_live(one["sid"].as_str().unwrap(), None)
        {
            failures.push(format!("{name}: session_is_live() says no"));
        }
    }
    let ended = v["ended"].as_str().unwrap();
    if p.sessions.session_by_id(ended).is_some() {
        failures.push("the session Node ended came back here".into());
    }
    match v.get("browser") {
        Some(b) => hold_browser(&p, b, &mut failures),
        None => failures.push("Node wrote no browser with two accounts".into()),
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    eprintln!(
        "Rust honours all {} session(s) Node flushed, and the one it ended \
         stays ended",
        v["sessions"].as_array().unwrap().len()
    );
}

/// What the other side's browser holding two accounts says to this side's
/// doors (#561).
fn hold_browser(p: &Proc, b: &Value, failures: &mut Vec<String>) {
    p.plain.multiple.store(true, Ordering::SeqCst);
    let cookie = b["cookie"].as_str().unwrap_or("");
    let req = || Request {
        cookie: cookie.to_string(),
        user_agent: "Interop/1.0".into(),
        url: "/".into(),
        ..Request::default()
    };
    let cookies = sts_authn::cookie::cookies_of(cookie);
    match p.sessions.account_sets().set_of(&cookies) {
        None => failures.push("the sts_accounts cookie opens no set".into()),
        Some(set) => {
            if serde_json::to_string(&set).unwrap()
                != serde_json::to_string(&b["set"]).unwrap()
            {
                failures.push(format!(
                    "the account set:\n    read {}\n    written {}",
                    Value::Object(set),
                    b["set"]
                ));
            }
        }
    }
    let sids = b["sids"].as_array().cloned().unwrap_or_default();
    let listed = p.sessions.browser_accounts(&req());
    let live = listed["accounts"]
        .as_array()
        .map(|a| a.iter().filter(|x| x["state"] == "signed-in").count())
        .unwrap_or(0);
    if live != sids.len() {
        failures.push(format!(
            "browser_accounts() lists {live} signed in, not {}",
            sids.len()
        ));
    }
    if p.sessions.session_of(&req(), false).is_some() {
        failures.push("session_of() chose an account unhinted".into());
    }
    for sid in &sids {
        let sid = sid.as_str().unwrap_or("");
        let name = p
            .sessions
            .session_by_id(sid)
            .map(|s| s["user"]["username"].as_str().unwrap_or("").to_string())
            .unwrap_or_default();
        let r = req();
        p.sessions.hint_account(&r, &json!({"loginHint": name}));
        let chosen = p.sessions.session_of(&r, false).map(|s| s["id"].clone());
        if chosen != Some(json!(sid)) {
            failures
                .push(format!("a hint naming {name} does not choose {sid}"));
        }
    }
    p.plain.multiple.store(false, Ordering::SeqCst);
}

/// One browser, two accounts (#561): dora and then emil, with
/// `authn.multipleAccounts` on, so the second joins the first's set.
async fn two_accounts(p: &Proc) -> Value {
    p.plain.multiple.store(true, Ordering::SeqCst);
    let mut held: Vec<(String, String)> = Vec::new();
    let mut sids = Vec::new();
    for username in ["dora", "emil"] {
        let r = Request {
            cookie: held
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
            user_agent: "Interop/1.0".into(),
            url: "/".into(),
            ..Request::default()
        };
        let mut response = Response::default();
        let mut d: Object = json!({"application": "app-one",
            "credential": {"kind": "password"}})
        .as_object()
        .cloned()
        .unwrap();
        let s = p
            .request(|| {
                p.sessions.start_session(
                    &mut response,
                    username,
                    &["pwd".to_string()],
                    "1",
                    "OAuth 2.0 / OIDC",
                    &mut d,
                    Some(&r),
                )
            })
            .await
            .unwrap_or_else(|| panic!("{username} was refused: {d:?}"));
        sids.push(s["id"].clone());
        for line in &response.cookies {
            let first = line.split(';').next().unwrap_or("");
            let (name, value) = first.split_once('=').unwrap_or((first, ""));
            held.retain(|(n, _)| n != name);
            if !value.is_empty() && !line.contains("Max-Age=0") {
                held.push((name.to_string(), value.to_string()));
            }
        }
    }
    p.plain.multiple.store(false, Ordering::SeqCst);
    let cookie = held
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    json!({"cookie": cookie, "sids": sids})
}

const CLEARED: [&str; 4] = [
    "sts_minted",
    "sts_minted_index",
    "sts_sessions",
    "sts_changes",
];

async fn clear(url: &str) {
    if mariadb(url) {
        use mysql_async::prelude::Queryable;
        let url = url.replacen("mariadb://", "mysql://", 1);
        let tls = mysql_async::SslOpts::default()
            .with_danger_accept_invalid_certs(true)
            .with_danger_skip_domain_validation(true);
        let opts = mysql_async::OptsBuilder::from_opts(
            mysql_async::Opts::from_url(&url).unwrap(),
        );
        let mut conn =
            mysql_async::Conn::new(opts.ssl_opts(tls)).await.unwrap();
        for table in CLEARED {
            conn.query_drop(format!("DELETE FROM {table}"))
                .await
                .unwrap();
        }
        conn.disconnect().await.unwrap();
        return;
    }
    let mut tls =
        openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls())
            .unwrap();
    tls.set_verify(openssl::ssl::SslVerifyMode::NONE);
    let mut connector = postgres_openssl::MakeTlsConnector::new(tls.build());
    connector.set_callback(|c, _| {
        c.set_verify_hostname(false);
        Ok(())
    });
    let (client, conn) = tokio_postgres::connect(url, connector).await.unwrap();
    tokio::spawn(conn);
    for table in CLEARED {
        client
            .execute(&format!("DELETE FROM {}", table), &[])
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn rust_signs_in_for_node() {
    let Some((url, dir)) = interop() else {
        return;
    };
    if std::env::var("STS_INTEROP_WRITE").is_err() {
        return;
    }
    clear(&url).await;
    let now = sts_core::time::now_ms_f64().floor();
    let p = proc(&url, &dir, now);
    p.persistence.start().await.unwrap();
    let start = async |username: &str,
                       amr: &[&str],
                       acr: &str,
                       via: &str,
                       detail: Value,
                       cookie: &str| {
        let mut response = Response::default();
        let mut d: Object = detail.as_object().cloned().unwrap();
        let amr: Vec<String> = amr.iter().map(|a| a.to_string()).collect();
        let r = Request {
            cookie: if cookie.is_empty() {
                String::new()
            } else {
                format!("sts_session={}", cookie)
            },
            user_agent: "Interop/1.0".into(),
            ..Request::default()
        };
        let s = p
            .request(|| {
                p.sessions.start_session(
                    &mut response,
                    username,
                    &amr,
                    acr,
                    via,
                    &mut d,
                    Some(&r),
                )
            })
            .await
            .unwrap_or_else(|| panic!("{username} was refused: {d:?}"));
        let line = response.cookies.first().cloned().unwrap_or_default();
        let value = line
            .split(';')
            .next()
            .unwrap_or("")
            .trim_start_matches("sts_session=")
            .to_string();
        (
            s,
            if value.is_empty() {
                cookie.to_string()
            } else {
                value
            },
        )
    };
    let (dora, c) = start(
        "dora",
        &["pwd"],
        "1",
        "OAuth 2.0 / OIDC",
        json!({"application": "app-one", "credential": {"kind": "password"}}),
        "",
    )
    .await;
    *p.plain.now.lock().unwrap() = now + 30_000.0;
    let (up, c) = start(
        "dora",
        &["pwd", "otp"],
        "mfa",
        "OAuth 2.0 / OIDC",
        json!({"application": "app-two", "credential": {"kind": "totp"}}),
        &c,
    )
    .await;
    assert_eq!(dora["id"], up["id"], "a step-up keeps the sid");
    let mut out = vec![json!({"name": "a password sign-in stepped up",
        "cookie": c, "sid": up["id"]})];
    let (fay, c) = start(
        "fay",
        &["hwk", "user"],
        "mfa",
        "OAuth 2.0 / OIDC",
        json!({"application": "app-one", "credential": {"kind": "webauthn",
            "id": "cred-fay", "ceremony": "assertion",
            "backupEligible": false, "attestationTrusted": true,
            "algorithm": "ES256", "coseAlg": -7, "lane": "primary"}}),
        "",
    )
    .await;
    out.push(json!({"name": "a passkey sign-in", "cookie": c,
        "sid": fay["id"]}));
    let (gil, c) = start(
        "gil",
        &["pwd"],
        "1",
        "SAML 2.0",
        json!({"application": "sp-one",
            "credential": {"kind": "federation", "relationship": "p1"},
            "federation": {"id": "p1", "peer": "https://idp.example",
                           "subject": "g-1"},
            "fedPartnerSession": {"relationship": "p1",
                                  "sessionIndex": "idx-1"},
            "sessionNotOnOrAfter": now + 20.0 * 60.0 * 1000.0}),
        "",
    )
    .await;
    out.push(
        json!({"name": "a federated sign-in, bounded by its partner",
        "cookie": c, "sid": gil["id"]}),
    );
    let (gone, _) = start(
        "gil",
        &["pwd"],
        "1",
        "OAuth 2.0 / OIDC",
        json!({"application": "app-one", "credential": {"kind": "password"}}),
        "",
    )
    .await;
    let ended = gone["id"].as_str().unwrap().to_string();
    let why = "the interop proof";
    p.request(|| p.sessions.end_session_by_id(&ended, why, "admin"))
        .await
        .unwrap();
    let mut browser = two_accounts(&p).await;
    p.persistence.flush().await.unwrap();
    let set_id = p
        .sessions
        .session_by_id(browser["sids"][0].as_str().unwrap())
        .unwrap()["accountSetId"]
        .as_str()
        .unwrap_or("")
        .to_string();
    browser["set"] = Value::Object(
        p.sessions.account_sets().by_id(&set_id).unwrap_or_default(),
    );
    for one in out.iter_mut() {
        let row = p.sessions.session_by_id(one["sid"].as_str().unwrap());
        one["row"] = row.unwrap();
    }
    std::fs::write(
        dir.join("session-interop-rust.json"),
        serde_json::to_string_pretty(&json!({"now": now + 30_000.0,
            "sessions": out, "ended": ended, "browser": browser}))
        .unwrap(),
    )
    .unwrap();
    eprintln!(
        "Rust signed in {} session(s), ended one, and flushed them",
        3
    );
}
