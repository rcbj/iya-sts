// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The register of devices at `/admin-api`, over HTTP: what each operation
//! answers, what its receivers hear, whose device a sign-in was made from,
//! and that two nodes keep one register.

use sts_guards::databases::Database;
use sts_tls::{ConnectionFacts, TlsFacts};

use super::change_tests::{hears_all, until};
use super::claim_tests::Browser;
use super::role_tests::PATIENCE;
use super::*;

const NODE_DATABASES: [(&str, Database); 2] = [
    ("postgres", Database::Services),
    ("mariadb", Database::ServicesMariadb),
];

/// A client's own certificate, and its DER.
fn certificate() -> (String, Vec<u8>) {
    let made = sts_pki::listener::bootstrap(
        &sts_pki::listener::ListenerIdentity {
            hostnames: vec!["laptop.example".into()],
            ips: vec![],
            organisation: "a test".into(),
            rsa_bits: 2048,
            self_signed_years: 1,
        },
        "rsa",
    )
    .unwrap();
    let der = sts_pki::x509::keys::pem_to_der(&made.cert_pem).unwrap();
    (made.cert_pem, der)
}

fn presenting(der: &[u8], authorized: bool) -> ConnectionFacts {
    ConnectionFacts {
        listener: "main".into(),
        tls: Some(TlsFacts {
            peer_chain: vec![der.to_vec()],
            authorized,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn a_jwk() -> Json {
    let key = sts_crypto::jws::generate_key("ES256").unwrap();
    json!(key.public_jwk().unwrap().unwrap())
}

/// A key of its own, proven over a challenge as it was answered.
fn key_proof(asked: &Json) -> String {
    let key = sts_crypto::jws::generate_key("ES256").unwrap();
    let jwk = key.public_jwk().unwrap().unwrap();
    let head = json!({ "alg": "ES256", "typ": asked["typ"], "jwk": jwk });
    let claims = json!({
        "nonce": asked["challenge"], "aud": asked["audience"],
        "iat": chrono::Utc::now().timestamp(),
    });
    let part = |of: Json| sts_crypto::b64::encode(of.to_string().as_bytes());
    let input = format!("{}.{}", part(head), part(claims));
    let signed =
        sts_crypto::jws::sign_input("ES256", &key, input.as_bytes()).unwrap();
    format!("{input}.{}", sts_crypto::b64::encode(&signed))
}

impl Service {
    /// An act on a device that is done; what it answers.
    async fn device(&self, act: &str, body: Json) -> Json {
        let path = format!("/admin-api/devices/{act}");
        let (code, said) = self.admin_act(path, body).await;
        assert_eq!((code, &said["ok"]), (200, &json!(true)), "{act}: {said}");
        said
    }

    async fn get(&self, path: &str) -> Json {
        let (code, said) = self.admin(path, None).await;
        assert_eq!(code, 200, "{path}: {said}");
        said
    }

    async fn registered(&self, who: &str, label: &str) -> String {
        let made = json!({ "owner": who, "label": label });
        let made = self.device("create", made).await;
        made["id"].as_str().unwrap().to_string()
    }
}

/// Every operation, one after another, in a realm of its own beside another.
async fn every_operation(units: bool) {
    let on = Service::start(hears_all(units)).await;
    on.person("dora").await;
    let ear = on.ear("listener").await;
    let laptop = on.registered("dora", "Laptop").await;

    let shown = on.get("/admin-api/devices?owner=dora").await;
    assert_eq!((&shown["total"], &shown["matched"]), (&json!(1), &json!(1)));
    assert_eq!(shown["devices"][0]["ownerName"], "dora", "{shown}");
    assert_eq!(shown["devicesPaging"]["noun"], "devices", "{shown}");
    let there = on.get("/realm/acme/admin-api/devices").await;
    assert_eq!(there["total"], 0, "another realm's: {there}");
    let form = on.get("/admin-api/devices/new").await;
    assert_eq!(form["createFields"][0]["name"], "owner", "{form}");

    let saved = json!({ "id": laptop, "label": "Dora's" });
    let saved = on.device("update", saved).await;
    assert_eq!(saved["device"]["label"], "Dora's");
    let key = json!({ "id": laptop, "kind": "jwk", "value": a_jwk() });
    let key = on.device("add-key", key).await["key"].clone();
    let heard = ear.next(1).await.remove(0);
    assert_eq!(heard.kind, "credential-change", "{heard:?}");
    assert_eq!(heard.body["change_type"], "create", "{heard:?}");
    let gone = json!({ "id": laptop, "key": key });
    on.device("remove-key", gone).await;
    assert_eq!(ear.next(1).await[0].body["change_type"], "delete");

    let to = |status: &str| json!({ "id": laptop, "status": status });
    let set = on.device("set-compliance", to("compliant")).await;
    assert_eq!(set["previous"], "unknown", "{set}");
    let heard = ear.next(1).await.remove(0);
    assert_eq!(heard.kind, "device-compliance-change", "{heard:?}");
    assert_eq!(heard.body["current_status"], "compliant", "{heard:?}");
    assert!(heard.subject.to_string().contains(&laptop), "{heard:?}");
    // Nothing moved, so nothing is told.
    on.device("set-compliance", to("compliant")).await;
    assert!(ear.quiet().await.is_empty());

    let feed = "/admin-api/device-compliance".to_string();
    let reports = json!({ "reports": [
        { "id": laptop, "status": "not-compliant" },
        { "id": "nothing", "status": "compliant" }] });
    let (code, said) = on.admin_act(feed.clone(), reports).await;
    assert_eq!((code, &said["applied"]), (200, &json!(1)), "{said}");
    assert_eq!(ear.next(1).await[0].body["current_status"], "not-compliant");
    let none = json!({ "id": "nothing", "status": "compliant" });
    assert_eq!(on.admin_act(feed, none).await.0, 400);

    let theirs = on.get("/admin-api/users/devices?user=dora").await;
    let first = &theirs["devices"][0];
    assert_eq!(first["compliance"], "not-compliant", "{theirs}");
    let set = on.device("set-status", to("compromised")).await;
    assert_eq!(set["sessionsEnded"], 0, "{set}");
    let risk = ear.next(1).await.remove(0);
    assert_eq!(risk.kind, "risk-level-change", "{risk:?}");

    let monitor = on.get("/admin-api/devices/monitor?days=2").await;
    assert_eq!(monitor["counts"]["total"], 1, "{monitor}");
    assert_eq!(monitor["timeline"]["rows"].as_array().unwrap().len(), 2);
    let page = on.get("/admin-api/device-registration").await;
    let anchors = page["trustAnchors"].as_array().unwrap();
    assert_eq!(anchors.len(), 4, "{page}");
    assert_eq!(anchors[0]["source"], "shipped", "{page}");
    assert!(page["settings"].is_object() || page["settings"].is_array());

    // Another person's is not theirs to be taken from.
    let remove = "/admin-api/users/remove-device".to_string();
    let of = |who: &str| json!({ "user": who, "id": laptop });
    assert_eq!(on.admin_act(remove.clone(), of("eve")).await.0, 400);
    let (code, said) = on.admin_act(remove.clone(), of("dora")).await;
    assert_eq!((code, &said["removed"]), (200, &json!(laptop)), "{said}");
    assert_eq!(on.admin_act(remove, of("dora")).await.0, 400);
    let one = format!("/admin-api/devices?device={laptop}");
    assert_eq!(on.get(&one).await["found"], false);
    let made = on.registered("dora", "Another").await;
    on.device("remove", json!({ "id": made })).await;
    let act = "/admin-api/devices/remove".to_string();
    let (code, said) = on.admin_act(act, json!({ "id": made })).await;
    assert_eq!(code, 400, "{said}");
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_keeps_the_register() {
    every_operation(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_keeps_the_register_in_units() {
    every_operation(true).await;
}

/// Somebody deleted, whichever door it was at, leaves no device to whoever
/// is given the name next.
async fn a_person_goes(units: bool) {
    let on = Service::start(hears_all(units)).await;
    for who in ["dora", "eve"] {
        on.person(who).await;
        on.registered(who, "Phone").await;
    }
    let dora = on.scim_id("dora").await;
    let gone = on.scim("DELETE", &dora, &json!({})).await;
    assert_eq!(gone.status, 204, "{}", gone.text);
    let left = on.get("/admin-api/devices").await;
    assert_eq!(left["total"], 1, "{left}");
    assert_eq!(left["devices"][0]["ownerName"], "eve", "{left}");
    on.person("dora").await;
    let theirs = on.get("/admin-api/users/devices?user=dora").await;
    assert_eq!(theirs["devices"], json!([]), "{theirs}");
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_devices_go_with_them() {
    for units in [false, true] {
        a_person_goes(units).await;
    }
}

/// The devices the sessions of a service were opened from.
fn from(on: &Service) -> Vec<Json> {
    let sessions = &on.stack.signin.sessions;
    let rows = sessions.store().entries().into_iter();
    rows.flat_map(|(_, session)| {
        let events = session["events"].as_array().cloned();
        events.unwrap_or_default()
    })
    .map(|event| event["registeredDevice"].clone())
    .collect()
}

/// A sign-in over a connection whose certificate is a device's key is one
/// from that device, and it ends when the device is marked compromised.
async fn a_sign_in(units: bool) {
    let (pem, der) = certificate();
    let mut more = hears_all(units);
    more["global"] = json!({ "publicBaseUrl": "http://sts.example" });
    let on = Service::start_over(more, presenting(&der, false)).await;
    on.person("dora").await;
    // Nobody's device yet.
    let mut early = Browser::new(&on, "default");
    early.password("dora").await;
    assert_eq!(from(&on), [Json::Null]);
    let laptop = on.registered("dora", "Laptop").await;
    let key = json!({ "id": laptop, "kind": "x509", "value": pem });
    on.device("add-key", key).await;
    let mut later = Browser::new(&on, "default");
    later.password("dora").await;
    let facts = from(&on);
    let mine: Vec<&Json> = facts.iter().filter(|f| f.is_object()).collect();
    assert_eq!(mine.len(), 1, "{facts:?}");
    assert_eq!(mine[0]["id"], json!(laptop));
    assert_eq!(mine[0]["via"], "x509");
    assert_eq!(mine[0]["ownerMatches"], true, "{}", mine[0]);
    let monitor = on.get("/admin-api/devices/monitor").await;
    assert_eq!(monitor["activity"]["recognitions"]["x509"], 1, "{monitor}");

    let gone = json!({ "id": laptop, "status": "compromised" });
    let gone = on.device("set-status", gone).await;
    assert_eq!(gone["sessionsEnded"], 1, "{gone}");
    assert_eq!(from(&on), [Json::Null]);
    // Nor does another session begin on it.
    let mut again = Browser::new(&on, "default");
    let (code, no) = again.tried("dora").await;
    assert_eq!((code, &no["next"]), (400, &json!("refused")), "{no}");
    assert_eq!(from(&on), [Json::Null]);
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_is_known_by_the_devices_certificate() {
    for units in [false, true] {
        a_sign_in(units).await;
    }
}

/// Two nodes of one cluster on each database that is named (unset: this
/// says so and passes, unless the run requires its databases).
async fn on_two_nodes(kind: &str, database: Database, units: bool) {
    let Some(url) = database.address() else {
        return;
    };
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-devices-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let more = |name: &str| {
        let mut out = hears_all(units);
        out["persistence"] = json!({
            "mode": kind, "atomicUnits": units, "databaseUrl": url,
            "databaseTlsRejectUnauthorized": false,
        });
        let node = format!("{name}-{run}");
        out["cluster"] = json!({ "mode": "active-active", "nodeName": node });
        out["keys"] = json!({ "source": "persisted", "kekProvider": "file",
                              "kekFile": kek.to_str().unwrap() });
        out["global"] = json!({ "publicBaseUrl": "http://sts.example" });
        out
    };
    let one = Service::start(more("one")).await;
    let two = Service::start(more("two")).await;
    let who = format!("dora-{run}");
    one.person(&who).await;
    let mine = format!("/admin-api/users/devices?user={who}");
    let has_them = |on: &Service| {
        let found = on.stack.directory.find_in("default", &|key, _| {
            key.starts_with(&format!("uid={who},"))
        });
        found.is_some()
    };
    until("the other node has the person", || has_them(&two)).await;

    // Registered at both nodes at once: none is lost.
    const EACH: usize = 6;
    let made = (0..2 * EACH).map(|n| {
        let on = if n % 2 == 0 { &one } else { &two };
        on.registered(&who, "one of many")
    });
    let made = futures_util::future::join_all(made).await;
    for on in [&one, &two] {
        until("both nodes have them all", || {
            made.iter().all(|id| {
                let key = format!("cn={id},");
                on.stack
                    .directory
                    .find_in("default", &|k, _| k.starts_with(&key))
                    .is_some()
            })
        })
        .await;
        let held = on.get(&mine).await;
        assert_eq!(held["devices"].as_array().unwrap().len(), 2 * EACH);
    }

    // One key given to two devices at the two nodes at once is one's.
    for _ in 0..4 {
        let jwk = a_jwk();
        let give = async |on: &Service, id: &str| {
            let body = json!({ "id": id, "kind": "jwk", "value": jwk });
            let path = "/admin-api/devices/add-key".to_string();
            on.admin_act(path, body).await.0
        };
        let (first, second) =
            tokio::join!(give(&one, &made[0]), give(&two, &made[1]));
        let mut both = [first, second];
        both.sort_unstable();
        assert_eq!(both, [200, 400], "{kind}");
        // And after it has been given back, still.
        assert_eq!(give(&two, &made[2]).await, 400, "{kind}");
    }

    // One challenge answered many times at both nodes at once registers one
    // device.
    // Another test of this database may have been first to name the
    // portal's address, and this service's is pinned, so never learnt. A
    // refusal says that it is there already, which is as good.
    let address = json!({
        "application": "sts-user-portal", "attribute": "oauthRedirectUri",
        "value": "http://sts.example/portal/callback",
    });
    let path = "/admin-api/applications/add".to_string();
    let (_, said) = one.admin_act(path, address).await;
    tracing::debug!("the portal's address: {said}");
    let here = Browser::portal(&one, "default", &who).await;
    let there = here.at_node(&two);
    let (code, asked) = here
        .ask("POST", "/devices/challenge", Some(json!({})))
        .await;
    assert_eq!(code, 200, "{asked}");
    let is_there = async {
        while there.ask("GET", "/devices", None).await.1["proof"]["challenge"]
            != asked["challenge"]
        {}
    };
    let waited = tokio::time::timeout(PATIENCE, is_there).await;
    assert!(waited.is_ok(), "{kind}: the other node has no challenge");
    let answers = (0..6).map(|n| {
        let at = if n % 2 == 0 { &here } else { &there };
        let body = json!({ "challenge": asked["challenge"],
                           "proof": key_proof(&asked) });
        at.ask("POST", "/devices/proof", Some(body))
    });
    let answers = futures_util::future::join_all(answers).await;
    let made = answers.iter().filter(|(code, _)| *code == 201).count();
    assert_eq!(made, 1, "{kind}: {answers:?}");
    let held = one.get(&mine).await;
    assert_eq!(held["devices"].as_array().unwrap().len(), 2 * EACH + 1);
    one.stop().await;
    two.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_keep_one_register() {
    for (kind, database) in NODE_DATABASES {
        for units in [false, true] {
            on_two_nodes(kind, database, units).await;
        }
    }
}
