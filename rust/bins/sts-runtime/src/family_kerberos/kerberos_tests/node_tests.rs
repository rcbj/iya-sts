// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TWO KDCS OVER ONE STORE, on PostgreSQL and on MariaDB, with units of work
//! off and on: what is good once is good once however many nodes it is sent
//! to, and one realm has one krbtgt key however many could make it.
//!
//! Each test has a realm of its own, so a store may be used again.

use mysql_async::prelude::Queryable as _;
use sts_core::realm;
use sts_guards::databases::Database;
use sts_kerberos::fast::{
    self, pa, Armor, FastReq, FastRequest, FastResponse, OtpChallenge,
    OtpRequest,
};

use super::super::KerberosFamily;
use super::*;

const DATABASES: [(&str, Database); 2] = [
    ("postgres", Database::Services),
    ("mariadb", Database::ServicesMariadb),
];

struct Node {
    stack: Arc<Stack>,
    kdc: SocketAddr,
}

/// The two nodes, and the realm the test made at the first.
struct Pair {
    one: Node,
    two: Node,
    id: String,
    realm: String,
    kek: std::path::PathBuf,
}

impl Node {
    async fn at(settings: Json) -> Node {
        let (stack, kdc) = start(settings).await;
        Node { stack, kdc }
    }

    fn family(&self) -> &KerberosFamily {
        self.stack.families.the::<KerberosFamily>()
    }

    async fn catches_up(&self) {
        self.stack.persistence.pull_changes().await.unwrap();
    }

    /// `POST`s a form or JSON to this node's own router.
    async fn post(&self, path: &str, kind: &str, body: String) -> (u16, Json) {
        let request = Request::post(path)
            .header("host", "sts.example")
            .header("content-type", kind)
            .header("content-length", body.len())
            .body(Body::from(body))
            .unwrap();
        let said = self.stack.router().oneshot(request).await.unwrap();
        let status = said.status().as_u16();
        let body = axum::body::to_bytes(said.into_body(), 1 << 20).await;
        let body = serde_json::from_slice(&body.unwrap());
        (status, body.unwrap_or(Json::Null))
    }

    async fn act(&self, path: &str, body: Json) {
        self.act_in("", path, body).await;
    }

    async fn act_in(&self, realm: &str, path: &str, body: Json) {
        let path = format!("{realm}/admin-api/{path}");
        let json = "application/json";
        let (status, said) = self.post(&path, json, body.to_string()).await;
        assert_eq!(status, 200, "{path}: {said}");
    }
}

fn drawn() -> String {
    sts_crypto::random::random_uuid().unwrap()[..8].to_string()
}

impl Pair {
    async fn start(which: (&str, &str), units: bool, more: Json) -> Pair {
        let (mode, url) = which;
        let run = drawn();
        let kek = std::env::temp_dir().join(format!("sts-krb-kek-{run}"));
        // The same at every run: the store keeps what it sealed.
        std::fs::write(&kek, "00".repeat(32)).unwrap();
        let node = |name: &str| {
            let mut out = json!({
                "persistence": {
                    "mode": mode, "databaseUrl": url, "atomicUnits": units,
                    "databaseTlsRejectUnauthorized": false,
                },
                "cluster": { "mode": "active-active",
                             "nodeName": format!("{name}-{run}") },
                "keys": { "source": "persisted", "kekProvider": "file",
                          "kekFile": kek.to_str().unwrap() },
                "adminApi": { "authRequired": false },
                // The store keeps what a failed run made.
                "realms": { "maxCount": 1000 },
                "risk": { "assessSignIns": false },
                "global": { "publicBaseUrl": "https://sts.example" },
            });
            for (group, values) in more.as_object().unwrap() {
                let Some(values) = values.as_object() else {
                    out[group] = values.clone();
                    continue;
                };
                for (name, value) in values {
                    out[group][name] = value.clone();
                }
            }
            out
        };
        let one = Node::at(node("one")).await;
        let two = Node::at(node("two")).await;
        let id = format!("krb-{run}");
        Pair {
            one,
            two,
            realm: format!("{}.EXAMPLE", id.to_uppercase()),
            id,
            kek,
        }
    }

    fn realm_made(&self) {
        let own = [
            ("krb5.enabled".to_string(), json!(true)),
            ("krb5.realm".to_string(), json!(self.realm)),
        ];
        let own = own.into_iter().collect();
        let domain = format!("{}.example", self.id);
        let kept = &self.one.stack.lifecycle;
        let made = kept.create(&self.id, "", "", &domain, &own, false);
        assert!(made.is_ok(), "{:?}", made.err());
    }

    /// The realm is at both, with what was written about it.
    async fn settled(&self) {
        self.one.stack.persistence.flush().await.unwrap();
        self.two.catches_up().await;
    }

    async fn stop(self) {
        // Its realm goes with a test that passed.
        let kept = &self.one.stack.lifecycle;
        if self.one.stack.registry.get(&self.id).is_some() {
            assert!(kept.remove(&self.id).is_ok());
            self.one.stack.persistence.flush().await.unwrap();
        }
        self.two.stack.stop().await;
        self.one.stack.stop().await;
        std::fs::remove_file(self.kek).unwrap();
    }
}

/// An AS-REQ whose client puts `inner` under this armor (RFC 6113 section
/// 5.4.2), and the armor key.
fn fast_req(
    armor: &Held,
    who: &str,
    inner: impl FnOnce(&EncryptionKey) -> Vec<PaData>,
) -> (Vec<u8>, EncryptionKey) {
    let subkey = EncryptionKey::new(AES256, random_bytes(32).unwrap());
    let (_, key) = sts_crypto::krb5_prf::krb_fx_cf2(
        (AES256 as i32, &subkey.key),
        (armor.key.etype as i32, &armor.key.key),
        b"subkeyarmor",
        b"ticketarmor",
    )
    .unwrap();
    let key = EncryptionKey::new(AES256, key);
    let proof = Authenticator {
        vno: 5,
        crealm: armor.realm.clone(),
        cname: named(&armor.who),
        cksum: None,
        cusec: next_cusec(),
        ctime: now(),
        subkey: Some(subkey),
        seq_number: None,
        authorization_data: None,
    };
    let usage = key_usage::AP_REQ_AUTH;
    let ap = ApReq {
        pvno: 5,
        msg_type: 14,
        ap_options: Vec::new(),
        ticket: armor.ticket.clone(),
        authenticator: seal(&armor.key.key, usage, &proof.encode()),
    };
    let mut asked = body(&armor.realm, Some(who), &["krbtgt", &armor.realm]);
    let raw = asked.encode().unwrap();
    asked.raw = Some(raw.clone());
    let request = FastReq {
        fast_options: Vec::new(),
        padata: inner(&key),
        req_body: asked.clone(),
    };
    let usage = fast::key_usage::FAST_REQ_CHKSUM;
    let aes = Enctype::by_id(AES256).unwrap();
    let armored = FastRequest {
        armor: Some(Armor {
            r#type: fast::ARMOR_AP_REQUEST,
            value: ap.encode().unwrap(),
        }),
        req_checksum: Checksum {
            r#type: 16,
            checksum: aes.checksum(&key.key, usage, &raw).unwrap(),
        },
        enc_fast_req: seal(
            &key.key,
            fast::key_usage::FAST_ENC,
            &request.encode().unwrap(),
        ),
    };
    let request = KdcReq {
        pvno: 5,
        msg_type: 10,
        padata: vec![PaData::new(pa::FX_FAST, armored.encode())],
        req_body: asked,
    };
    (request.encode().unwrap(), key)
}

/// The challenge a KDC asks for a code with, and its cookie.
async fn challenged(
    at: SocketAddr,
    armor: &Held,
    who: &str,
) -> (Vec<u8>, Option<PaData>) {
    let (request, key) = fast_req(armor, who, |_| Vec::new());
    let reply = send(at, Over::Tcp, &request).await;
    let refused = KrbError::read(&reply).unwrap();
    let padata = refused.e_data_pa_data.clone().flatten();
    let padata = padata.unwrap_or_else(|| panic!("{refused:?}"));
    let one = |all: &[PaData], kind: i64| {
        all.iter().find(|p| p.r#type == kind).cloned()
    };
    let sealed = one(&padata, pa::FX_FAST).unwrap().value;
    let sealed = fast::read_fast_reply(&sealed).unwrap();
    let inside = open(&key.key, fast::key_usage::FAST_REP, &sealed);
    let inside = FastResponse::read(&inside).unwrap().padata;
    let asked = one(&inside, pa::OTP_CHALLENGE);
    let asked = asked.unwrap_or_else(|| panic!("{inside:?}"));
    let asked = OtpChallenge::read(&asked.value).unwrap();
    (asked.nonce, one(&inside, pa::FX_COOKIE))
}

/// Sends a code and the password as its PIN; whether a ticket came back, and
/// the refusal's code.
async fn code_sent(
    at: SocketAddr,
    armor: &Held,
    who: &str,
    (nonce, cookie): &(Vec<u8>, Option<PaData>),
    code: &str,
) -> Result<(), i64> {
    let (request, _) = fast_req(armor, who, |key| {
        let said = fast::enc_otp_enc_request(nonce);
        let usage = fast::key_usage::OTP_REQUEST;
        let request = OtpRequest {
            flags: Vec::new(),
            nonce: None,
            enc_data: seal(&key.key, usage, &said),
            hashing: false,
            value: Some(code.to_string()),
            pin: Some(PEOPLE_PASSWORD.to_string()),
            time: None,
            vendor: None,
        };
        let request = request.encode().unwrap();
        let sent = PaData::new(pa::OTP_REQUEST, request);
        cookie.iter().cloned().chain([sent]).collect()
    });
    let reply = send(at, Over::Tcp, &request).await;
    match KdcRep::read(&reply) {
        Ok(_) => Ok(()),
        Err(_) => {
            let no = KrbError::read(&reply).unwrap();
            println!("refused at {at}: {} {:?}", no.error_code, no.e_text);
            Err(no.error_code)
        }
    }
}

async fn a_code_at_two_nodes(which: (&str, &str), units: bool) {
    let what = format!("{}, units {units}", which.0);
    // The steps around this one are good too, so that none is waited for.
    let steps = json!({ "totp": { "window": 2 } });
    let on = Pair::start(which, units, steps).await;
    on.realm_made();
    let there = format!("/realm/{}", on.id);
    let alice = json!({ "username": "alice" });
    on.one.act_in(&there, "users/create", alice).await;
    let here = on.one.stack.registry.get(&on.id).unwrap();
    let held = &on.one.stack.signin.signin.credentials;
    let (secret, step) = realm::run_sync(here, || {
        let begun = held.begin_totp_enrolment("alice", "https://sts.example");
        assert!(begun.ok(), "{}", begun.value);
        let secret = begun.value["secret"].as_str().unwrap().to_string();
        let step = (now().0 / 30) as f64;
        let code = code_of(&on.one, &secret, step - 2.0);
        let done = held.confirm_totp_enrolment("alice", &json!(code)).unwrap();
        assert!(done.ok(), "{}", done.value);
        (secret, step)
    });
    on.settled().await;
    let armor = signed_in(on.one.kdc, Over::Tcp, &on.realm, "bob").await;
    let asked = challenged(on.one.kdc, &armor, "alice").await;
    for after in [-1.0, 0.0, 1.0] {
        let code = code_of(&on.one, &secret, step + after);
        // Each node hears it twice, all at once.
        let ats = [on.one.kdc, on.two.kdc, on.one.kdc, on.two.kdc];
        let sent = ats
            .iter()
            .map(|at| code_sent(*at, &armor, "alice", &asked, &code));
        let all = futures_util::future::join_all(sent).await;
        let given = all.iter().filter(|said| said.is_ok()).count();
        assert_eq!(given, 1, "{what}, step {after}: {all:?}");
        for refused in all.iter().filter_map(|said| said.err()) {
            assert_eq!(refused, 24, "{what}: {all:?}");
        }
    }
    on.stop().await;
}

fn code_of(on: &Node, secret: &str, step: f64) -> String {
    let codes = &on.stack.signin.signin.credentials;
    let at = step * 30_000.0;
    codes
        .totp()
        .code_at(secret, Some(at), None, None, None)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_time_code_buys_one_ticket_at_two_nodes() {
    on_each(a_code_at_two_nodes).await;
}

/// One pair of nodes at a time. A pair in product mode makes a random krbtgt
/// key for every realm of the database, which closes the tickets that a pair
/// in development mode beside it had sealed under the password's.
static PAIRS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Runs it over each database that is named, without units and with them.
async fn on_each(test: impl AsyncFn((&str, &str), bool)) {
    let _alone = PAIRS.lock().await;
    for (mode, database) in DATABASES {
        let Some(url) = database.address() else {
            continue;
        };
        for units in [false, true] {
            test((mode, &url), units).await;
        }
    }
}

/// The change log's table, locked by somebody else until it is let go.
enum Lock {
    Postgres(tokio_postgres::Client),
    Mariadb(Box<mysql_async::Conn>),
}

impl Lock {
    async fn taken((mode, url): (&str, &str)) -> Lock {
        if mode == "mariadb" {
            let ssl = mysql_async::SslOpts::default()
                .with_danger_accept_invalid_certs(true)
                .with_danger_skip_domain_validation(true);
            // The application role may not lock a table there.
            let url = Database::ServicesMariadb.address_of_the_owner();
            let opts = mysql_async::Opts::from_url(&url.unwrap()).unwrap();
            let opts = mysql_async::OptsBuilder::from_opts(opts)
                .prefer_socket(false)
                .ssl_opts(ssl);
            let mut conn = mysql_async::Conn::new(opts).await.unwrap();
            conn.query_drop("LOCK TABLES sts_changes WRITE")
                .await
                .unwrap();
            return Lock::Mariadb(Box::new(conn));
        }
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
        let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
        tls.set_verify(SslVerifyMode::NONE);
        let tls = postgres_openssl::MakeTlsConnector::new(tls.build());
        let (client, link) = tokio_postgres::connect(url, tls).await.unwrap();
        tokio::spawn(link);
        let lock = "BEGIN; LOCK TABLE sts_changes IN ACCESS EXCLUSIVE MODE";
        client.batch_execute(lock).await.unwrap();
        Lock::Postgres(client)
    }

    async fn let_go(self) {
        match self {
            Lock::Postgres(client) => {
                client.batch_execute("COMMIT").await.unwrap();
            }
            Lock::Mariadb(mut conn) => {
                conn.query_drop("UNLOCK TABLES").await.unwrap();
                conn.disconnect().await.unwrap();
            }
        }
    }
}

/// The krbtgt key a node holds for the realm: its version and a mark of it.
fn krbtgt_of(on: &Node, id: &str) -> Option<(i64, String)> {
    let family = on.family();
    let ctx = family.principals.realm(id);
    let here = on.stack.registry.get(id).unwrap();
    realm::run_sync(here, || family.keys.krbtgt_mark(&ctx))
}

async fn a_key_nobody_may_make_yet(which: (&str, &str), units: bool) {
    let what = format!("{}, units {units}", which.0);
    let more = json!({ "workers": { "readBarrierTimeoutMs": 700 } });
    let on = Pair::start(which, units, more).await;
    // Only product keys a KDC at random. It would not have opened a store
    // whose certificate it cannot check, so it is that from here on.
    for node in [&on.one, &on.two] {
        let settings = &node.stack.settings;
        let set = settings.set_override("global.mode", json!("product"));
        set.unwrap();
    }
    on.realm_made();
    on.settled().await;
    let family = on.one.family();
    let ctx = family.principals.realm(&on.id);
    let here = on.one.stack.registry.get(&on.id).unwrap();
    assert!(!ctx.krbtgt_from_password, "{what}: it is keyed at random");
    assert_eq!(krbtgt_of(&on.one, &on.id), None, "{what}");
    // What the other nodes stored cannot be read.
    let lock = Lock::taken(which).await;
    let ensured = realm::run(here.clone(), family.keys.ensure(&ctx)).await;
    assert!(!ensured, "{what}: it is not known to be done");
    assert_eq!(krbtgt_of(&on.one, &on.id), None, "{what}: none was made");
    lock.let_go().await;
    // The claim was given back, so either node may make it, and one does. A
    // node that finds the other at it is asked again, as by a message.
    let there = on.two.family();
    let theirs = there.principals.realm(&on.id);
    let at_two = on.two.stack.registry.get(&on.id).unwrap();
    let mut tries = 0;
    loop {
        let (a, b) = tokio::join!(
            realm::run(here.clone(), family.keys.ensure(&ctx)),
            realm::run(at_two.clone(), there.keys.ensure(&theirs)),
        );
        if a && b {
            break;
        }
        tries += 1;
        assert!(tries < 20, "{what}: one of them never had it");
    }
    on.settled().await;
    on.two.stack.persistence.flush().await.unwrap();
    on.one.catches_up().await;
    let made = krbtgt_of(&on.one, &on.id);
    assert!(made.is_some(), "{what}");
    assert_eq!(made, krbtgt_of(&on.two, &on.id), "{what}: one key");
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_krbtgt_key_is_made_before_the_others_writes_are_read() {
    on_each(a_key_nobody_may_make_yet).await;
}

const AP_REQ: &str = "http://docs.oasis-open.org/wss/\
    oasis-wss-kerberos-token-profile-1.1#GSS_Kerberosv5_AP_REQ";
const SECRET: &str = "A-Client-Secret-Of-Its-Own-3";

/// Kerberos tokens are taken and issued, under a service password that the
/// tests know.
fn exchanging() -> Json {
    json!({
        "krb5": { "servicePassword": PEOPLE_PASSWORD },
        "oauth2": { "tokenExchangeKerberosInput": true,
                    "tokenExchangeKerberosOutput": true },
    })
}

impl Node {
    /// A Kerberos service that is an OAuth client of the same name.
    async fn service(&self, name: &str) {
        let whole = format!("{name}@EXAMPLE.COM");
        let made = json!({
            "identifier": whole, "name": name,
            "protocols": ["krb5", "oauth2"],
            "fields": {
                "oauthClientId": name,
                "oauthTokenEndpointAuthMethod": ["client_secret_post"],
            },
        });
        self.act("applications/create", made).await;
        let key = json!({ "spn": name });
        self.act("kerberos/principals/create-service", key).await;
        let secret = json!({ "application": whole,
            "attribute": "oauthClientSecret", "value": SECRET });
        self.act("applications/set", secret).await;
    }

    /// Exchanges a service's own token for one to another service, of this
    /// type or an access token.
    async fn exchange(
        &self,
        web: &str,
        back: &str,
        token: &str,
        wanted: Option<&str>,
    ) -> (u16, Json) {
        let audience = format!("{back}@EXAMPLE.COM");
        let mut form = vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("client_id", web),
            ("client_secret", SECRET),
            ("subject_token", token),
            ("subject_token_type", AP_REQ),
            ("audience", &audience),
        ];
        form.extend(wanted.map(|wanted| ("requested_token_type", wanted)));
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let kind = "application/x-www-form-urlencoded";
        self.post("/oauth2/token", kind, form).await
    }
}

/// A service's own ticket for this server.
fn token_of(service: &str) -> String {
    let ticket = Forged {
        who: service,
        ..for_the_door(PEOPLE_PASSWORD)
    };
    ticket.gss()
}

async fn a_token_at_two_nodes(which: (&str, &str), units: bool) {
    let what = format!("{}, units {units}", which.0);
    let on = Pair::start(which, units, exchanging()).await;
    let [web, back] = ["web", "back"].map(|n| format!("HTTP/{n}.{}", on.id));
    on.one.service(&web).await;
    on.one.service(&back).await;
    on.settled().await;
    for wanted in [None, Some(AP_REQ)] {
        let token = token_of(&web);
        // Each node is sent it twice, all at once.
        let sent = [&on.one, &on.two, &on.one, &on.two]
            .map(|node| node.exchange(&web, &back, &token, wanted));
        let all = futures_util::future::join_all(sent).await;
        let given: Vec<&Json> =
            all.iter().filter(|s| s.0 == 200).map(|s| &s.1).collect();
        assert_eq!(given.len(), 1, "{what}: {all:?}");
        let turned = all.iter().filter(|s| s.0 == 400).count();
        assert_eq!(turned, 3, "{what}: {all:?}");
        let kind = wanted.map_or("Bearer", |_| "N_A");
        assert_eq!(given[0]["token_type"], kind, "{what}: {}", given[0]);
        // And later, wherever it was taken.
        for node in [&on.one, &on.two] {
            let later = node.exchange(&web, &back, &token, wanted).await;
            assert_eq!(later.0, 400, "{what}: {later:?}");
        }
    }
    on.stop().await;
}

/// THE KDC'S OWN POLICY DECIDES A TICKET BOUGHT THIS WAY TOO: a service that
/// wants a role is reached by nobody without it, and the ticket that was
/// presented is spent all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_that_wants_a_role_is_not_reached_by_an_exchange() {
    let (stack, kdc) = start(json!({
        "krb5": { "servicePassword": PEOPLE_PASSWORD },
        "oauth2": { "tokenExchangeKerberosOutput": true },
        "adminApi": { "authRequired": false },
        "global": { "publicBaseUrl": "https://sts.example" },
    }))
    .await;
    let on = Node { stack, kdc };
    let (web, back) = ("HTTP/web.one.example", "HTTP/back.one.example");
    on.service(web).await;
    on.service(back).await;
    let wanted = Some(AP_REQ);
    let said = on.exchange(web, back, &token_of(web), wanted).await;
    assert_eq!(said.0, 200, "{said:?}");
    assert!(said.1["session_key"].is_string(), "{said:?}");
    let role = json!({ "application": format!("{back}@EXAMPLE.COM"),
        "attribute": "appRequiredRole", "value": "gate-role" });
    on.act("applications/add", role).await;
    let token = token_of(web);
    let (status, said) = on.exchange(web, back, &token, wanted).await;
    assert_eq!((status, &said["error"]), (400, &json!("access_denied")));
    assert!(said["access_token"].is_null(), "{said}");
    let (status, said) = on.exchange(web, back, &token, wanted).await;
    assert_eq!((status, &said["error"]), (400, &json!("invalid_request")));
    on.stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ticket_is_exchanged_once_at_two_nodes() {
    on_each(a_token_at_two_nodes).await;
}
