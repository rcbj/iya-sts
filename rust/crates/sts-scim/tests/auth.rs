// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The turnstile held to Node's (`scim-node.json`'s `auth`): credentials of
//! every scheme, shown well and badly, and HOBA registrations; and copies
//! of one credential shown at once.

mod support;

use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};
use std::sync::{Arc, Barrier, Mutex, PoisonError};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::jws_alg::Hash;
use sts_scim::auth::{
    Access, Ask, AuthDeps, Caller, Certificate, Connection, Denied,
    DigestHashes, Host, Need, NotRegistered, Password, Passwords, Presented,
    Records, Registered, Registration, Session, Sessions, Token, TokenRefused,
    Tokens, Turnstile,
};
use sts_scim::challenges::{Bounds, Challenges, Kind, Ledger, Spent};
use sts_scim::schemes::{self, AuthSettings};
use sts_scim::store::Settings;
use support::{auth_settings, rows, s, seed, vectors, State, World};

fn sha256_hex(text: &str) -> String {
    let hash = Hash::Sha256.digest(text.as_bytes());
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

const NOW: i64 = 1_000_000;

// What the turnstile asks, answered as the vector tool answers Node.
#[derive(Default)]
struct Fake {
    seen: Mutex<Vec<String>>,
    now: AtomicI64,
    drawn: AtomicU8,
    hashes: Json,
    cluster: String,
    ledger: Challenges,
}

impl Fake {
    fn saw(&self, what: String) {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.push(what);
    }
}

fn code(name: &Json) -> Option<ErrorCode> {
    // The few the tool marks its own answers with.
    [codes::STS_OAUTH_0002, codes::STS_PKI_0117]
        .into_iter()
        .find(|c| c.as_str() == s(name))
}

impl Tokens for Fake {
    fn present(&self, sent: &Presented<'_>) -> Result<Token, TokenRefused> {
        let header = sent.authorization.unwrap_or_default();
        let said = header.split(' ').nth(1).unwrap_or_default();
        let said = URL_SAFE_NO_PAD.decode(said).unwrap_or_default();
        let said: Json = serde_json::from_slice(&said).unwrap_or_default();
        if let Some(no) = said.get("refuse") {
            let headers = no["headers"].as_object().into_iter().flatten();
            return Err(TokenRefused {
                status: no["status"].as_u64().and_then(|n| n.try_into().ok()),
                code: code(&no["code"]),
                detail: no["body"]["error_description"]
                    .as_str()
                    .map(str::to_string),
                headers: headers
                    .map(|(k, v)| (k.clone(), s(v).to_string()))
                    .collect(),
            });
        }
        if said["verified"] != json!(true) {
            return Ok(Token::Unverified);
        }
        Ok(Token::Verified {
            dpop: said["scheme"] == "dpop",
            claims: said["claims"].clone(),
            jkt: said["jkt"].as_str().map(str::to_string),
        })
    }
    fn is_revoked(&self, jti: &str) -> bool {
        jti == "revoked"
    }
    fn name_of(&self, subject: &str) -> Option<String> {
        (subject == "urn:uuid:alice").then(|| "alice".to_string())
    }
}

impl Passwords for Fake {
    fn is_blocked(&self, _sent: &Presented<'_>, name: &str) -> bool {
        name == "blocked"
    }
    fn verify(&self, _name: &str, password: &str) -> Password {
        match password {
            "invalid" => Password::Reserved(None),
            "wrong" => Password::Refused(Some(codes::STS_SCIM_0036)),
            "app" => Password::App("mail".to_string()),
            _ => Password::Accepted,
        }
    }
    fn failed(&self, _sent: &Presented<'_>, name: &str) {
        self.saw(format!("doorFailed {name}"));
    }
    fn succeeded(&self, _sent: &Presented<'_>, name: &str) {
        self.saw(format!("doorSucceeded {name}"));
    }
    fn shared_digest_password(&self) -> String {
        "shared".to_string()
    }
}

impl Sessions for Fake {
    fn of(&self, sent: &Presented<'_>) -> Option<Session> {
        let said: Json = serde_json::from_str(sent.cookie?).ok()?;
        Some(Session {
            id: s(&said["id"]).to_string(),
            user_name: s(&said["username"]).to_string(),
            acr: s(&said["acr"]).to_string(),
            authenticated: said["authenticated"] != json!(false),
        })
    }
    fn record(&self, caller: &Caller, key: &str) -> Result<Session, String> {
        let name = caller.principal();
        if name == "nosession" {
            return Err("no".to_string());
        }
        self.saw(format!("session | {name} | {key} | {}", caller.client_id()));
        Ok(Session {
            id: format!("sid-{name}"),
            user_name: name.to_string(),
            ..Session::default()
        })
    }
}

impl Access for Fake {
    fn declares(&self, application: &str, _scope: &str) -> bool {
        application == "app"
    }
    fn console_groups(&self, name: &str) -> Vec<String> {
        vec![format!("g-{name}")]
    }
    fn check(&self, ask: &Ask<'_>) -> Result<(), (Option<ErrorCode>, String)> {
        self.saw(
            [
                "asked",
                match ask.need {
                    Some(Need::Write) => "write",
                    _ => "read",
                },
                ask.name,
                &ask.roles.unwrap_or_default().join(" "),
                &ask.groups.clone().unwrap_or_default().join(" "),
                ask.session.unwrap_or_default(),
                ask.method,
                ask.target,
                ask.caller.scheme().facts().id,
            ]
            .join(" | "),
        );
        if ask.name == "denied" {
            return Err((None, "Not today.".to_string()));
        }
        Ok(())
    }
}

impl DigestHashes for Fake {
    fn hex(&self, hash: &str, text: &str) -> Option<String> {
        if hash == "sha256" {
            return Some(sha256_hex(text));
        }
        // A text Node never hashed answers a hash that matches nothing.
        let known = self.hashes[format!("{hash} {text}")].as_str();
        Some(known.unwrap_or("none").to_string())
    }
}

impl Host for Fake {
    fn now_ms(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
    fn random(&self, bytes: usize) -> Vec<u8> {
        vec![self.drawn.fetch_add(1, Ordering::SeqCst) + 1; bytes]
    }
}

impl Records for Fake {
    fn signed_in(&self, caller: &Caller) -> Result<(), String> {
        let name = caller.principal();
        if name == "uncounted" {
            return Err("no".to_string());
        }
        let facts = caller.scheme().facts();
        let amr = match facts.id {
            "digest" => "pwd",
            "hoba" => "sig",
            _ => "",
        };
        self.saw(format!(
            "recorded | {name} | {} | {amr} | {}",
            facts.name,
            caller.note()
        ));
        Ok(())
    }
    fn not_taken(&self, code: ErrorCode, target: &str, why: &str) {
        self.saw(format!("audit | {} | {target} | {why}", code.as_str()));
    }
    fn key_registered(&self, key: &Registered) {
        let how = if key.replaced { "update" } else { "create" };
        self.saw(format!("signal {} {how}", key.username));
    }
}

// One process's challenges, and what the others say.
impl Ledger for Fake {
    fn issued(&self, kind: Kind, key: &str, now: i64, bounds: &Bounds) {
        self.ledger.issued(kind, key, now, bounds);
    }
    fn issued_at(&self, kind: Kind, key: &str) -> Option<i64> {
        self.ledger.issued_at(kind, key)
    }
    fn forget(&self, kind: Kind, key: &str) {
        self.ledger.forget(kind, key);
    }
    fn is_spent(&self, kind: Kind, key: &str, value: &str) -> bool {
        self.ledger.is_spent(kind, key, value)
    }
    fn spend(
        &self,
        kind: Kind,
        key: &str,
        value: &str,
        now: i64,
        bounds: &Bounds,
    ) -> Spent {
        let here = self.ledger.spend(kind, key, value, now, bounds);
        match (here, self.cluster.as_str()) {
            (Spent::First, "used") => Spent::Elsewhere,
            (Spent::First, "away") => Spent::Unknown("gone".to_string()),
            (here, _) => here,
        }
    }
}

struct Tls<'a>(&'a Json);

impl Connection for Tls<'_> {
    fn presented_certificate(&self) -> Option<&[u8]> {
        None
    }
    fn certificate(&self) -> Certificate {
        let c = self.0;
        let text = |name: &str| s(&c[name]).to_string();
        let subject = c["dn"].as_str().unwrap_or("CN=other").to_string();
        let fingerprint = c["fingerprint"].as_str().map(str::to_string);
        match s(&c["kind"]) {
            "revoked" => {
                Certificate::Revoked(code(&c["code"]), "gone".to_string())
            }
            "notStored" => Certificate::NotStored("nowhere".to_string()),
            "storedTwice" => Certificate::StoredTwice("twice".to_string()),
            "refused" => Certificate::Refused("other".to_string()),
            "unknown" => Certificate::Unknown,
            "application" => Certificate::Application {
                name: text("name"),
                subject,
                fingerprint,
            },
            "stored" => Certificate::Stored {
                person: text("name"),
                dn: text("dn"),
                subject,
                fingerprint,
            },
            "subject" => Certificate::Subject {
                dn: text("dn"),
                fingerprint,
            },
            _ => Certificate::None,
        }
    }
}

fn settings(one: &Json) -> AuthSettings {
    let said = &one["settings"];
    let on = |name: &str| said[name] != json!(false);
    let text = |name: &str| s(&said[name]).to_string();
    let count = |name: &str| {
        let n = said[name].as_u64().unwrap_or(100);
        usize::try_from(n).unwrap_or_default()
    };
    let flag =
        |name: &str, or: bool| one["flags"][name].as_bool().unwrap_or(or);
    AuthSettings {
        bearer: on("scim.authBearer"),
        basic: on("scim.authBasic"),
        digest: on("scim.authDigest"),
        hoba: on("scim.authHoba"),
        cookie: on("scim.authCookie"),
        client_cert: on("scim.authClientCert"),
        discovery: said["scim.authDiscovery"] == json!(true),
        realm: text("scim.authRealm"),
        scope_read: text("scim.scopeRead"),
        scope_write: text("scim.scopeWrite"),
        digest_md5: said["scim.digestMd5"] == json!(true),
        max_digest_nonces: count("scim.maxDigestNonces"),
        max_hoba_challenges: count("scim.maxHobaChallenges"),
        max_hoba_seen: count("scim.maxHobaSeen"),
        verifies_credentials: flag("verifiesCredentials", false),
        opens_test_controls: flag("opensTestControls", true),
        auto_creates: flag("autoCreates", true),
        restricts_unscoped_people: flag("restrictsUnscopedPeople", false),
        ..auth_settings()
    }
}

fn deps(fake: &Arc<Fake>, state: &Arc<Mutex<State>>) -> AuthDeps {
    let world = World {
        state: state.clone(),
        settings: Settings {
            enabled: true,
            invent_on_create: true,
            max_results: 5,
            bulk_max_operations: 5,
            bulk_max_payload_size: 5,
            protect_administrators: true,
            security_group: String::new(),
        },
    };
    AuthDeps {
        tokens: fake.clone(),
        passwords: fake.clone(),
        sessions: fake.clone(),
        access: fake.clone(),
        ledger: fake.clone(),
        hashes: fake.clone(),
        host: fake.clone(),
        records: fake.clone(),
        directory: Arc::new(world),
    }
}

fn headers(all: &[(String, String)]) -> Json {
    let mut out = json!({});
    for (name, value) in all {
        match out.get_mut(name).and_then(Json::as_array_mut) {
            Some(list) => list.push(json!(value)),
            None => out[name] = json!([value]),
        }
    }
    out
}

// Node's headers, each a list.
fn listed(all: &Json) -> Json {
    let mut out = json!({});
    for (name, value) in all.as_object().into_iter().flatten() {
        // An empty list is a header that is not sent.
        if rows(value).is_empty() && value.is_array() {
            continue;
        }
        out[name] = match value {
            Json::Array(_) => value.clone(),
            one => json!([one]),
        };
    }
    out
}

fn admitted(caller: &Caller) -> Json {
    json!({
        "scheme": caller.scheme().facts().id,
        "principal": caller.principal(),
        "isClient": caller.is_client(),
        "clientId": caller.client_id(),
        "note": caller.note(),
        "headers": headers(caller.headers()),
    })
}

fn denied(e: &Denied) -> Json {
    json!({
        "status": e.error.status,
        "code": e.error.recorded_as().as_str(),
        "detail": settled(&e.error.detail),
        "headers": headers(&e.headers),
    })
}

// A sentence without what is said differently on purpose: an engine's own
// words, the shared password, and a key's kind.
fn settled(detail: &str) -> String {
    let cuts = [
        "cannot be read back by this server",
        "every user shares one password",
        "That public key could not be read",
    ];
    if detail.contains("and RFC 7486 registers two signature algorithms") {
        return "not an RSA key".to_string();
    }
    cuts.iter()
        .find_map(|cut| detail.find(cut).map(|at| &detail[..at + cut.len()]))
        .unwrap_or(detail)
        .to_string()
}

fn node(one: &Json) -> Json {
    let a = &one["answer"];
    if a["ok"] != json!(true) {
        return json!({
            "status": a["status"],
            "code": one["code"],
            "detail": settled(s(&a["detail"])),
            "headers": listed(&a["headers"]),
        });
    }
    if a["scheme"] == "anonymous" {
        return json!(null);
    }
    json!({
        "scheme": a["scheme"],
        "principal": a["principal"],
        "isClient": a["isClient"],
        "clientId": s(&a["clientId"]),
        "note": a["note"],
        "headers": listed(&a["headers"]),
    })
}

fn registered(done: Result<Registered, NotRegistered>) -> Json {
    match done {
        Ok(done) => json!({ "status": 201, "body": done.body }),
        Err(e) => json!({
            "status": e.status,
            "code": e.code.as_str(),
            "detail": settled(&e.detail),
        }),
    }
}

fn world(held: &Json) -> Arc<Mutex<State>> {
    let mut state = seed();
    let keys = rows(held).iter().map(|v| s(v).to_string()).collect();
    if let Some(alice) = state.entries.get_mut("uid=alice,ou=users,dc=x") {
        alice.insert("hobapublickey".to_string(), keys);
    }
    Arc::new(Mutex::new(state))
}

#[test]
fn every_credential_answers_as_nodes() {
    let Some(all) = vectors("auth") else {
        eprintln!("no vectors: skipped");
        return;
    };
    let (mut asked, mut wrong) = (0, Vec::new());
    let mut same = |what: String, mine: Json, theirs: Json| {
        asked += 1;
        if mine != theirs {
            wrong.push(format!("{what}\n  node {theirs}\n  rust {mine}"));
        }
    };
    for one in rows(&all["cases"]) {
        let settings = settings(one);
        let state = world(&all["held"]);
        let fake = Arc::new(Fake {
            hashes: all["hashes"].clone(),
            cluster: s(&one["cluster"]).to_string(),
            ..Fake::default()
        });
        let deps = deps(&fake, &state);
        let turnstile = Turnstile {
            deps: &deps,
            settings: &settings,
        };
        let base = one["base"].as_str().unwrap_or(s(&all["origin"]));
        for (step, theirs) in
            rows(&one["steps"]).iter().zip(rows(&one["answers"]))
        {
            let at = step["at"].as_i64().unwrap_or_default();
            fake.now.store(NOW + at, Ordering::SeqCst);
            let connection = Tls(&step["certificate"]);
            let sent = Presented {
                method: s(&step["method"]),
                target: s(&step["target"]),
                base,
                authorization: step["authorization"].as_str(),
                cookie: step["cookie"].as_str(),
                dpop: None,
                address: None,
                connection: &connection,
            };
            let what = format!("{step} {} {}", one["settings"], one["flags"]);
            let (mine, node) = if let Some(form) = step.get("register") {
                let done = turnstile.register_hoba_key(
                    &sent,
                    &Registration {
                        public_key: s(&form["pub"]).to_string(),
                        kid: s(&form["kid"]).to_string(),
                        username: s(&form["username"]).to_string(),
                    },
                );
                let answer = &theirs["answer"];
                let node = if answer["ok"] == json!(true) {
                    json!({ "status": 201, "body": answer["body"] })
                } else {
                    json!({
                        "status": answer["status"],
                        "code": theirs["code"],
                        "detail": settled(s(&answer["detail"])),
                    })
                };
                let state =
                    state.lock().unwrap_or_else(PoisonError::into_inner);
                same(
                    format!("entries after {what}"),
                    json!(state.entries),
                    theirs["entries"].clone(),
                );
                (registered(done), node)
            } else {
                let need = match s(&step["need"]) {
                    "read" => Some(Need::Read),
                    "write" => Some(Need::Write),
                    _ => None,
                };
                let came = match need {
                    Some(need) => turnstile.admit(&sent, need).map(Some),
                    None => turnstile.discover(&sent),
                };
                let mine = match &came {
                    Ok(Some(caller)) => admitted(caller),
                    Ok(None) => json!(null),
                    Err(e) => denied(e),
                };
                (mine, self::node(theirs))
            };
            same(what.clone(), mine, node);
            let mut seen =
                fake.seen.lock().unwrap_or_else(PoisonError::into_inner);
            let mine = json!(std::mem::take(&mut *seen));
            same(format!("seen by {what}"), mine, theirs["seen"].clone());
        }
        let published = schemes::published(&settings, s(&all["origin"]));
        let mut theirs = one["published"].clone();
        for scheme in theirs.as_array_mut().into_iter().flatten() {
            // `scim.ts` marks it as it sends the document.
            if one["primary"] != "" && scheme["type"] == "oauthbearertoken" {
                scheme["primary"] = json!(true);
            }
        }
        same("published".to_string(), json!(published), theirs);
        same(
            "described".to_string(),
            schemes::describe(&settings),
            one["describes"].clone(),
        );
    }
    eprintln!("auth: {asked} compared");
    assert!(
        wrong.is_empty(),
        "{} of {asked} differ\n{}",
        wrong.len(),
        wrong[..wrong.len().min(20)].join("\n")
    );
}

// Many copies of one Digest credential at once: one gets in, and the
// others are told it is a replay.
#[test]
fn one_copy_of_a_credential_gets_in() {
    for _ in 0..50 {
        let settings = auth_settings();
        let fake = Arc::new(Fake::default());
        let deps = deps(&fake, &world(&json!([])));
        let turnstile = Turnstile {
            deps: &deps,
            settings: &settings,
        };
        let none = Json::Null;
        let connection = Tls(&none);
        let mut sent = Presented {
            method: "GET",
            target: "/x",
            base: "https://sts.example",
            authorization: None,
            cookie: None,
            dpop: None,
            address: None,
            connection: &connection,
        };
        assert!(turnstile.admit(&sent, Need::Read).is_err());
        let nonce = base64::engine::general_purpose::STANDARD.encode([1; 18]);
        let hash = |t: String| sha256_hex(&t);
        let ha1 = hash("alice:SCIM:shared".to_string());
        let ha2 = hash("GET:/x".to_string());
        let response = hash(format!("{ha1}:{nonce}:1:c:auth:{ha2}"));
        let header = format!(
            "Digest username=\"alice\", nonce=\"{nonce}\", uri=\"/x\", \
             qop=auth, nc=1, cnonce=\"c\", algorithm=SHA-256, \
             response=\"{response}\""
        );
        sent.authorization = Some(&header);
        let start = Barrier::new(8);
        let came: Vec<Result<Caller, Denied>> = std::thread::scope(|scope| {
            let all: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        turnstile.admit(&sent, Need::Read)
                    })
                })
                .collect();
            all.into_iter().filter_map(|t| t.join().ok()).collect()
        });
        let refused: Vec<_> =
            came.iter().filter_map(|c| c.as_ref().err()).collect();
        assert_eq!((came.len(), refused.len()), (8, 7));
        for e in refused {
            assert_eq!(e.error.code, Some(codes::STS_SCIM_0045));
        }
    }
}

// Nothing printed about a request holds a credential.
#[test]
fn a_request_prints_without_its_credentials() {
    let none = Json::Null;
    let sent = Presented {
        method: "GET",
        target: "/x",
        base: "",
        authorization: Some("Basic c2VjcmV0"),
        cookie: Some("hidden"),
        dpop: Some("proof"),
        address: None,
        connection: &Tls(&none),
    };
    let text = format!("{sent:?}");
    for secret in ["c2VjcmV0", "hidden", "proof"] {
        assert!(!text.contains(secret), "{text}");
    }
}
