// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A dataset's life at two nodes, on this process's own rows and on each
//! database. Every dataset here is invented: none is a provider's.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::settings::Settings;
use sts_guards::databases::Database;
use sts_risk::catalogue::Download;
use sts_risk::datasets::Datasets;
use sts_risk::import::{Content, Import};
use sts_risk::ports::{DatasetPorts, MdsVerdict, PortFuture};
use sts_risk::store::RiskStore;
use sts_store::mariadb::MariadbDriver;
use sts_store::postgres::PostgresDriver;
use sts_store::Driver;
use sts_threads::blocking::BlockingThreads;
use tokio::sync::oneshot;

const DAY: i64 = 24 * 60 * 60 * 1000;

/// The service around the datasets, as a test says it is.
#[derive(Default)]
struct Around {
    now: AtomicI64,
    /// What the address answers.
    served: Mutex<Option<Vec<u8>>>,
    audited: Mutex<Vec<Json>>,
    activated: Mutex<Vec<String>>,
    verdict: Mutex<MdsVerdict>,
}

impl DatasetPorts for Around {
    fn now_ms(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
    fn host(&self) -> String {
        "a-host".into()
    }
    fn realm_exists(&self, id: &str) -> bool {
        id == "acme"
    }
    fn audit(&self, event: Json) {
        self.audited.lock().unwrap().push(event);
    }
    fn fetch<'a>(
        &'a self,
        _what: &'static Download,
        _url: &'a str,
        _cap: u64,
    ) -> PortFuture<'a, Result<Vec<u8>, String>> {
        let served = self.served.lock().unwrap().clone();
        Box::pin(async move { served.ok_or("no answer".to_string()) })
    }
    fn verify_mds<'a>(
        &'a self,
        _blob: &'a str,
        _override_signature: bool,
    ) -> PortFuture<'a, MdsVerdict> {
        let verdict = self.verdict.lock().unwrap().clone();
        Box::pin(async move { verdict })
    }
    fn android_list_activated(&self, version: &str) {
        self.activated.lock().unwrap().push(version.to_string());
    }
}

struct Stand {
    around: Arc<Around>,
    nodes: [Arc<Datasets>; 2],
}

fn stand(stores: [Arc<RiskStore>; 2], settings: Json) -> Stand {
    let around = Arc::new(Around::default());
    around.now.store(1_800_000_000_000, Ordering::SeqCst);
    let settings = Arc::new(Settings::new(settings, HashMap::new()));
    let nodes = stores.map(|store| {
        let threads = BlockingThreads::new(4);
        Datasets::new(settings.clone(), store, around.clone(), threads, None)
    });
    Stand { around, nodes }
}

/// The tests share a database and its one stalled-load sweep, which would
/// give up another test's load: one at a time.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

/// A database keeps what the test before left in it: no version of it is in
/// use when the next one begins, or counts towards how many are kept.
async fn emptied(of: Stand) -> Stand {
    let [node, _] = &of.nodes;
    let shown = node.registry("acme").await.unwrap();
    for row in shown["datasets"].as_array().unwrap() {
        let said = |key: &str| row[key].as_str().unwrap().to_string();
        let (realm, id) = (said("realm"), said("dataset"));
        for of in row["versions"].as_array().unwrap() {
            let state = of["state"].as_str().unwrap();
            if ["active", "ready", "superseded"].contains(&state) {
                let version = of["version"].as_str().unwrap();
                let gone = node.delete_version(&realm, &id, version, "test");
                assert_eq!(gone.await.unwrap().unloaded, state == "active");
            }
        }
    }
    of
}

async fn on_every_store(settings: Json, work: impl AsyncFn(&Stand)) {
    let _turn = ONE_AT_A_TIME.lock().await;
    let own = Arc::new(RiskStore::new(None, "memory"));
    work(&stand([own.clone(), own], settings.clone())).await;
    if let Some(url) = Database::Postgres.address() {
        let mut stores = Vec::new();
        for _ in 0..2 {
            let driver = PostgresDriver::new(&url, false, 4).unwrap();
            driver.open().await.unwrap();
            let driver: Arc<dyn Driver> = Arc::new(driver);
            stores.push(Arc::new(RiskStore::new(Some(driver), "postgres")));
        }
        let stores = stores.try_into().ok().unwrap();
        work(&emptied(stand(stores, settings.clone())).await).await;
    }
    if let Some(url) = Database::Mariadb.address() {
        let mut stores = Vec::new();
        for _ in 0..2 {
            let driver = MariadbDriver::new(&url, false, "", 4).unwrap();
            driver.open().await.unwrap();
            let driver: Arc<dyn Driver> = Arc::new(driver);
            stores.push(Arc::new(RiskStore::new(Some(driver), "mariadb")));
        }
        let stores = stores.try_into().ok().unwrap();
        work(&emptied(stand(stores, settings.clone())).await).await;
    }
}

fn uuid() -> String {
    sts_crypto::random::random_uuid().unwrap()
}

/// `count` addresses no other content has.
fn addresses(count: usize) -> String {
    let mut out = format!("# {}\n", uuid());
    for i in 0..count {
        out.push_str(&format!("198.51.{}.{}\n", i / 256, i % 256));
    }
    out
}

fn list(text: &str) -> Import {
    let content = Content::Text(text.to_string());
    let mut out = Import::new("iplist.operator-deny", "ip-list", content);
    out.realm = "acme".into();
    out.actor = "alice".into();
    out
}

async fn denied(at: &Datasets, address: &str) -> bool {
    // The test runs no change log, so a node is told by hand.
    at.forget();
    !at.lookup(address, "acme").await.unwrap().lists.is_empty()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_is_loaded_used_rolled_back_and_removed() {
    on_every_store(json!({}), async |s| {
        let [a, b] = &s.nodes;
        let first = a.import(list(&addresses(12_000))).await.unwrap();
        assert!(first.activated && !first.duplicate, "{first:?}");
        assert_eq!((first.rows, first.skipped), (12_000, 0));
        assert!(denied(b, "198.51.3.7").await);
        assert!(!denied(b, "203.0.113.1").await);
        let other = b.lookup("198.51.3.7", "").await.unwrap();
        assert!(other.lists.is_empty(), "a realm's own list");

        let second = b.import(list(&addresses(8000))).await.unwrap();
        assert!(second.activated);
        assert!(!denied(a, "198.51.40.1").await);
        let back = a.rollback("acme", "iplist.operator-deny", "bob").await;
        assert_eq!(back.unwrap().version, first.version);
        assert!(denied(b, "198.51.40.1").await);

        let id = "iplist.operator-deny";
        let gone = b.delete_version("acme", id, &first.version, "bob").await;
        let gone = gone.unwrap();
        assert!(gone.unloaded);
        assert_eq!(gone.rows, 12_000);
        assert!(!denied(a, "198.51.3.7").await);
        let why = a.activate_version("acme", id, &first.version, "bob").await;
        assert_eq!(why.unwrap_err().code, codes::STS_RISK_0007);
        let shown = a.registry("acme").await.unwrap();
        let rows = shown["datasets"].as_array().unwrap();
        let row = rows.iter().find(|d| d["dataset"] == id).unwrap();
        assert_eq!(row["state"], "empty");
        assert!(row["versions"][0].get("errorCode").is_none());
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_file_at_two_nodes_is_loaded_once() {
    on_every_store(json!({}), async |s| {
        let [a, b] = &s.nodes;
        let text = addresses(6000);
        let (x, y) = tokio::join!(a.import(list(&text)), b.import(list(&text)));
        let (x, y) = (x.unwrap(), y.unwrap());
        assert_ne!(x.duplicate, y.duplicate, "{x:?} {y:?}");
        assert_eq!(x.version, y.version);
        assert_eq!(x.rows + y.rows, 6000);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_cannot_be_the_dataset_leaves_the_one_in_use() {
    on_every_store(json!({}), async |s| {
        let [a, b] = &s.nodes;
        a.import(list(&addresses(100))).await.unwrap();
        let mut named = list(&addresses(100));
        named.sha256 = "0".repeat(64);
        let mut many = addresses(100);
        many.push_str(&"no address\n".repeat(20));
        // A file of its own each time: a refused one stays recorded.
        let nothing = format!("# {}\nnothing\n", uuid());
        let mut elsewhere = list("192.0.2.1");
        elsewhere.realm = "nowhere".into();
        let mut odd = list("192.0.2.1");
        odd.version = "a\nb".into();
        for (ask, code) in [
            (named, codes::STS_RISK_0002),
            (list(&addresses(40)), codes::STS_RISK_0003),
            (list(&nothing), codes::STS_RISK_0004),
            (list(&many), codes::STS_RISK_0056),
            (elsewhere, codes::STS_RISK_0001),
            (odd, codes::STS_RISK_0057),
        ] {
            let why = b.import(ask).await.unwrap_err();
            assert_eq!(why.code, code, "{}", why.why);
            let audited = s.around.audited.lock().unwrap();
            let last = audited.last().unwrap();
            assert_eq!(last["errorCode"], code.to_string());
        }
        assert!(denied(b, "198.51.0.99").await);
        // What was refused is recorded, with no row of it left.
        let shown = b.registry("acme").await.unwrap();
        let rows = shown["datasets"].as_array().unwrap();
        let id = "iplist.operator-deny";
        let row = rows.iter().find(|d| d["dataset"] == id).unwrap();
        let versions = row["versions"].as_array().unwrap();
        let refused = versions.iter().filter(|v| v["state"] == "refused");
        assert!(refused.count() >= 4);
        assert_eq!(a.retain_versions().await.unwrap().1, 0);
    })
    .await;
}

/// The terms are asked for once, and again when nobody accepted these.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_s_terms_come_first() {
    let own = Arc::new(RiskStore::new(None, "memory"));
    let s = stand([own.clone(), own], json!({}));
    let [a, b] = &s.nodes;
    let ask = || {
        let text = Content::Text(addresses(10));
        Import::new("iplist.tor-exit", "ip-list", text)
    };
    let why = a.import(ask()).await.unwrap_err();
    assert_eq!(why.code, codes::STS_RISK_0014);
    let accepting = || Import {
        accept_terms: true,
        actor: "alice".into(),
        ..ask()
    };
    a.precheck(&accepting()).await.unwrap();
    assert!(b.import(ask()).await.is_err(), "a check accepts nothing");
    a.import(accepting()).await.unwrap();
    let done = b.import(ask()).await.unwrap();
    assert!(done.activated);
    let known = b.lookup("198.51.0.1", "acme").await.unwrap();
    assert_eq!(known.lists[0].category, "tor-exit");
    assert_eq!(known.credits[0]["provider"], "tor-project");
    // Too old to be read, though the answer was held.
    s.around.now.fetch_add(2 * DAY, Ordering::SeqCst);
    let known = b.lookup("198.51.0.1", "acme").await.unwrap();
    assert!(known.lists.is_empty());
    assert_eq!(known.stale, ["iplist.tor-exit"]);
}

fn status_list(serials: &[&str]) -> Vec<u8> {
    let mut entries = serde_json::Map::new();
    for serial in serials {
        let entry = json!({ "status": "REVOKED", "reason": "KEY_COMPROMISE" });
        entries.insert((*serial).to_string(), entry);
    }
    // The comment makes it a list no other run has loaded.
    json!({ "entries": entries, "note": uuid() })
        .to_string()
        .into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn google_s_list_is_downloaded_asked_and_grows_old() {
    on_every_store(json!({}), async |s| {
        let [a, b] = &s.nodes;
        let serve = |bytes| *s.around.served.lock().unwrap() = Some(bytes);
        assert_eq!(
            a.refresh_android().await.unwrap_err().code,
            codes::STS_RISK_0046
        );
        serve(status_list(&["00ab:CD", "77"]));
        let done = a.refresh_android().await.unwrap();
        assert!(done.imported);
        assert_eq!(done.rows, 2);
        assert_eq!(
            *s.around.activated.lock().unwrap(),
            std::slice::from_ref(&done.version)
        );
        let again = b.refresh_android().await.unwrap();
        assert!(again.duplicate && !again.imported);

        let ask = ["0xABCD".to_string(), "5".to_string()];
        b.forget();
        let said = b.attestation_serials(&ask).await.unwrap();
        assert!(said.checked);
        assert_eq!(said.hits.len(), 1);
        assert_eq!(said.hits[0].serial, "abcd");
        assert_eq!(said.hits[0].reason, "KEY_COMPROMISE");

        // What is not the list leaves the one in use.
        serve(b"<html>".to_vec());
        let bad = a.refresh_android().await.unwrap();
        assert!(bad.fetched && !bad.imported && !bad.why.is_empty());
        let state = b.android_status().await.unwrap();
        assert_eq!(state["active"], json!(done.version));

        // The next one replaces it, and only the latest has rows.
        serve(status_list(&["5"]));
        let next = b.refresh_android().await.unwrap();
        a.forget();
        let said = a.attestation_serials(&ask).await.unwrap();
        assert_eq!(said.version, next.version);
        assert_eq!(said.hits[0].serial, "5");

        // A removed version comes back only as the same file.
        let id = "android.attestation-status";
        a.delete_version("", id, &next.version, "bob")
            .await
            .unwrap();
        b.forget();
        let none = b.attestation_serials(&ask).await.unwrap();
        assert!(!none.checked && none.why.contains("no Android"));
        let back = b.reload_version("", id, &next.version, "bob").await;
        assert!(back.unwrap().activated);
        a.delete_version("", id, &next.version, "bob")
            .await
            .unwrap();
        serve(status_list(&["5"]));
        let other = b.reload_version("", id, &next.version, "bob").await;
        assert_eq!(other.unwrap_err().code, codes::STS_RISK_0053);
        b.refresh_android().await.unwrap();

        s.around.now.fetch_add(3 * DAY, Ordering::SeqCst);
        let old = b.attestation_serials(&ask).await.unwrap();
        assert!(!old.checked && old.why.contains("stale"), "{old:?}");
        s.around.now.fetch_sub(3 * DAY, Ordering::SeqCst);
    })
    .await;
}

/// A process that stopped part-way leaves a load that another node ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_load_that_stopped_is_given_up() {
    on_every_store(json!({}), async |s| {
        let [a, b] = &s.nodes;
        let (tell, begun) = oneshot::channel();
        let mut ask = list(&addresses(50_000));
        ask.begun = Some(tell);
        let node = a.clone();
        let running = tokio::spawn(async move { node.import(ask).await });
        let begun = begun.await.unwrap();
        s.around.now.fetch_add(DAY, Ordering::SeqCst);
        // It is alive until it stops: here it is taken for dead.
        let (_, _) = b.abandon_stalled().await.unwrap();
        let ended = running.await.unwrap();
        let shown = b.registry("acme").await.unwrap();
        let rows = shown["datasets"].as_array().unwrap();
        let id = "iplist.operator-deny";
        let row = rows.iter().find(|d| d["dataset"] == id).unwrap();
        let versions = row["versions"].as_array().unwrap();
        let version = versions
            .iter()
            .find(|v| v["version"] == json!(begun.version))
            .unwrap();
        // Whichever was first: both say the same.
        match ended {
            Ok(done) => assert!(done.activated && version["state"] == "active"),
            Err(why) => {
                assert_eq!(why.code, codes::STS_RISK_0035, "{}", why.why);
                assert_eq!(version["state"], "refused");
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blob_that_is_not_newer_is_a_rollback() {
    let own = Arc::new(RiskStore::new(None, "memory"));
    let s = stand([own.clone(), own], json!({}));
    let [a, _] = &s.nodes;
    let aaguid = "0102030405060708090a0b0c0d0e0f10";
    let blob = |no: i64| MdsVerdict {
        payload: Some(json!({ "no": no, "nextUpdate": "2099-01-01",
            "legalHeader": "invented",
            "entries": [{ "aaguid": "01020304-0506-0708-090A-0B0C0D0E0F10",
                "metadataStatement": { "description": "a key" },
                "statusReports": [{ "status": "REVOKED",
                    "effectiveDate": "2026-01-01" }] }] })),
        revocation: "good".into(),
        ..MdsVerdict::default()
    };
    let serve = |verdict| *s.around.verdict.lock().unwrap() = verdict;
    let ask = || {
        let text = Content::Text(uuid());
        Import {
            accept_terms: true,
            ..Import::new("fido.mds3", "fido-mds3-jwt", text)
        }
    };
    serve(blob(7));
    let done = a.import(ask()).await.unwrap();
    assert_eq!((done.version.as_str(), done.serial), ("no-7", Some(7)));
    let said = a.describe_authenticator(aaguid).await;
    assert_eq!(said["listed"], true);
    assert_eq!(said["model"]["compromised"], true);
    serve(blob(6));
    let why = a.import(ask()).await.unwrap_err();
    assert_eq!(why.code, codes::STS_RISK_0024);
    serve(MdsVerdict {
        why: "the signature does not verify".into(),
        ..MdsVerdict::default()
    });
    let why = a.import(ask()).await.unwrap_err();
    assert_eq!(why.code, codes::STS_RISK_0022);
    serve(MdsVerdict {
        revocation: "revoked".into(),
        ..blob(9)
    });
    let mut over = ask();
    over.override_signature = true;
    let why = a.import(over).await.unwrap_err();
    assert_eq!(why.code, codes::STS_RISK_0023, "never over a revocation");
    let model = a
        .authenticator("aaguid", "01020304-0506-0708-090a-0b0c0d0e0f10")
        .await;
    assert_eq!(model.unwrap().unwrap().version, "no-7");
}
