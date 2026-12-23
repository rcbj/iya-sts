// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A secret setting is sealed where it is written down (#222): `scim.
//! digestPassword`, of the service and of a realm, over the ldif store and
//! over each database there is a URL for (`support`). What is stored is
//! never the value; the next start reads it; a value that does not open is
//! left out and stays in the store; and Node and Rust open each other's
//! (`sealed-settings-node.json`, `sealed-settings-rust.json`).

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::settings;
use sts_core::unit::Ended;
use sts_store::batch::{FlushBatch, OverridesPart, RealmsPart};
use sts_store::keystore::DataKeys;
use sts_store::ldif_driver::LdifDriver;
use sts_store::persistence::StoreMode;
use sts_store::sealed_settings::{is_secret, SealedSettings};
use sts_store::shadow::{AppconfigDelta, RealmChange, RealmsDelta};
use sts_store::Driver;
use support::{process, process_with, Engine, Owner, TURN};

const SECRET: &str = "scim.digestPassword";
const PLAIN: &str = "scim.maxResults";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join(format!("sts-sealed-settings-{name}-{}", std::process::id()));
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn ldif(dir: &std::path::Path) -> Arc<dyn Driver> {
    Arc::new(LdifDriver::new(dir.to_path_buf()))
}

/// The service's secret, then a realm's, each in a flush that also carries
/// a setting that is not one. `atomic`: the service's in a unit of work,
/// which the unit committer stores and no flush.
async fn write_both(mode: StoreMode, driver: Arc<dyn Driver>, atomic: bool) {
    let p = process_with(mode, Some(driver), atomic);
    p.persistence.start().await.unwrap();
    let set = async {
        p.settings
            .set_override(SECRET, json!("of the service"))
            .unwrap();
        p.settings.set_override(PLAIN, json!(77)).unwrap();
    };
    let ended = p.units.run("set", set, |()| true).await;
    assert!(matches!(ended, Ended::Committed(())), "{ended:?}");
    if !atomic {
        p.persistence.config_changed(None);
        p.persistence.flush().await.unwrap();
    }
    p.lifecycle
        .create("acme", "acme", "", "", &Map::new(), false)
        .unwrap();
    p.lifecycle
        .set_override("acme", SECRET, json!("of the realm"))
        .unwrap();
    p.persistence.realms_changed();
    p.persistence.flush().await.unwrap();
    assert_eq!(p.settings.runtime_overrides()[SECRET], "of the service");
    p.persistence.stop().await.unwrap();
}

/// What is stored of the two, as the driver answers it.
async fn stored(driver: &dyn Driver) -> (Map<String, Json>, Json) {
    let service = driver.load_overrides().await.unwrap().unwrap();
    let realms = driver.load_realms().await.unwrap().unwrap();
    let acme = realms.iter().find(|r| r["id"] == "acme").unwrap();
    (service, acme["overrides"].clone())
}

/// Sealed, and under the data key of the realm that set it.
fn is_sealed(value: &Json) -> bool {
    value.as_str().unwrap().starts_with("$aesgcm$2$")
}

async fn both_ways(
    mode: StoreMode,
    open: impl Fn() -> Arc<dyn Driver>,
    atomic: bool,
) {
    write_both(mode, open(), atomic).await;
    let driver = open();
    driver.open().await.unwrap();
    let (service, realm) = stored(driver.as_ref()).await;
    assert!(is_sealed(&service[SECRET]), "the service's is sealed");
    assert!(is_sealed(&realm[SECRET]), "the realm's is sealed");
    assert_eq!(service[PLAIN], 77);
    let rows = driver.load_keys().await.unwrap();
    for row in ["dek:service:default", "dek:service:acme"] {
        let text = &rows.iter().find(|(k, _)| k == row).unwrap().1;
        assert!(text.contains("\"setting-secret\""), "{row}");
    }
    driver.close().await.unwrap();

    let again = process(mode, open());
    again.persistence.start().await.unwrap();
    assert_eq!(again.settings.runtime_overrides()[SECRET], "of the service");
    assert_eq!(
        again.lifecycle.overrides("acme").unwrap()[SECRET],
        "of the realm"
    );
    // Reading it made nothing to write: the shadow holds plaintext.
    again.persistence.config_changed(None);
    again.persistence.flush().await.unwrap();
    again.persistence.stop().await.unwrap();
    let driver = open();
    driver.open().await.unwrap();
    let after = stored(driver.as_ref()).await;
    driver.close().await.unwrap();
    if mode.is_database() {
        assert_eq!(after.0[SECRET], service[SECRET]);
        assert_eq!(after.1[SECRET], realm[SECRET]);
    }
}

#[tokio::test]
async fn sealed_in_the_files_and_opened_at_the_next_start() {
    for atomic in [false, true] {
        in_the_files(atomic).await;
    }
}

async fn in_the_files(atomic: bool) {
    let dir = scratch("ldif");
    both_ways(StoreMode::Ldif, || ldif(&dir), atomic).await;
    for file in std::fs::read_dir(&dir).unwrap() {
        let path = file.unwrap().path();
        if path.is_file() {
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(!text.contains("of the service"), "{path:?}");
            assert!(!text.contains("of the realm"), "{path:?}");
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sealed_in_each_database_and_taken_by_another_node() {
    let _turn = TURN.lock().await;
    for engine in [Engine::Postgres, Engine::Mariadb] {
        let Some(url) = engine.url() else {
            continue;
        };
        let owner = Owner::new(engine, &url).await;
        owner.clean().await;
        both_ways(engine.mode(), || engine.driver(&url), false).await;
        owner.clean().await;
        both_ways(engine.mode(), || engine.driver(&url), true).await;

        // A node that was running before the realm had a data key of this
        // class meets the key in the value, and reads its row.
        owner.clean().await;
        let other = process(engine.mode(), engine.driver(&url));
        other.persistence.start().await.unwrap();
        write_both(engine.mode(), engine.driver(&url), true).await;
        other.persistence.pull_changes().await.unwrap();
        assert_eq!(
            other.settings.runtime_overrides()[SECRET],
            "of the service"
        );
        assert_eq!(
            other.lifecycle.overrides("acme").unwrap()[SECRET],
            "of the realm"
        );
        other.persistence.stop().await.unwrap();
        owner.clean().await;
    }
}

#[tokio::test]
async fn a_value_that_does_not_open_is_left_out() {
    let dir = scratch("unopened");
    write_both(StoreMode::Ldif, ldif(&dir), false).await;
    // Every data key lost: the values name keys nobody holds.
    std::fs::remove_file(dir.join("keys.json")).unwrap();
    let again = process(StoreMode::Ldif, ldif(&dir));
    again.persistence.start().await.unwrap();
    assert!(!again.settings.runtime_overrides().contains_key(SECRET));
    assert_eq!(again.settings.runtime_overrides()[PLAIN], 77);
    assert!(!again
        .lifecycle
        .overrides("acme")
        .unwrap()
        .contains_key(SECRET));
    again.persistence.stop().await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

fn one_map(value: &str) -> Map<String, Json> {
    json!({ SECRET: value, PLAIN: 5 })
        .as_object()
        .unwrap()
        .clone()
}

fn batch() -> FlushBatch {
    let row = json!({ "id": "acme", "overrides": one_map("r") });
    FlushBatch {
        realms: Some(RealmsPart {
            rows: vec![row.clone()],
            delta: RealmsDelta {
                upserts: vec![RealmChange {
                    row,
                    name: false,
                    description: false,
                    set: one_map("r"),
                    cleared: Vec::new(),
                    retiring: false,
                    new: false,
                }],
                ..RealmsDelta::default()
            },
            whole: false,
        }),
        overrides: Some(OverridesPart {
            live: one_map("s"),
            delta: AppconfigDelta {
                set: one_map("s"),
                ..AppconfigDelta::default()
            },
        }),
        ..FlushBatch::default()
    }
}

/// Every copy of the secret a batch carries.
fn copies(b: &FlushBatch) -> Vec<Json> {
    let realms = b.realms.as_ref().unwrap();
    let settings = b.overrides.as_ref().unwrap();
    vec![
        settings.live[SECRET].clone(),
        settings.delta.set[SECRET].clone(),
        realms.rows[0]["overrides"][SECRET].clone(),
        realms.delta.upserts[0].row["overrides"][SECRET].clone(),
        realms.delta.upserts[0].set[SECRET].clone(),
    ]
}

#[tokio::test]
async fn every_copy_in_a_batch_or_none_and_nothing_without_a_durable_key() {
    let mut plain = batch();
    for keys in [
        DataKeys::none(),
        DataKeys::ephemeral(&"ab".repeat(32)).unwrap(),
    ] {
        SealedSettings::new(keys).seal_batch(&mut plain).unwrap();
        assert_eq!(copies(&plain), copies(&batch()));
    }
    let dir = scratch("batch");
    let keys = DataKeys::durable(vec![7; 32], false, ldif(&dir), None).unwrap();
    let mut sealed = batch();
    SealedSettings::new(keys.clone())
        .seal_batch(&mut sealed)
        .unwrap();
    assert!(copies(&sealed).iter().all(is_sealed));
    assert_eq!(sealed.overrides.as_ref().unwrap().live[PLAIN], 5);
    // Sealed already is left as it is.
    let once = copies(&sealed);
    SealedSettings::new(keys).seal_batch(&mut sealed).unwrap();
    assert_eq!(copies(&sealed), once);
    std::fs::remove_dir_all(dir).unwrap();
}

fn vectors() -> Option<(PathBuf, Json)> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: Node is not checked");
        return None;
    };
    let dir = PathBuf::from(dir);
    let text =
        std::fs::read_to_string(dir.join("sealed-settings-node.json")).ok()?;
    Some((dir, serde_json::from_str(&text).unwrap()))
}

#[tokio::test]
async fn node_and_rust_open_each_others() {
    let Some((dir, v)) = vectors() else {
        return;
    };
    let ours: Vec<&str> = settings::rows()
        .iter()
        .map(|r| r.key)
        .filter(|k| is_secret(k))
        .collect();
    let mut theirs: Vec<&str> = v["secretKeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap())
        .collect();
    theirs.sort_unstable();
    let mut sorted = ours.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, theirs);

    let kek_file = v["kekFile"].as_str().unwrap();
    let (kek, text) =
        DataKeys::read_kek_file(dir.join(kek_file).to_str().unwrap()).unwrap();
    let store = scratch("vectors");
    let driver = ldif(&store);
    for row in v["keys"].as_array().unwrap() {
        driver
            .save_keys(
                row["realm"].as_str().unwrap(),
                row["material"].as_str().unwrap(),
            )
            .await
            .unwrap();
    }
    let keys = DataKeys::durable(kek, text, driver.clone(), None).unwrap();
    // Not loaded: the data keys are met in the values.
    let sealed = SealedSettings::new(keys.clone());
    let service = v["stored"]["overrides"].as_object().unwrap().clone();
    assert!(is_sealed(&service[SECRET]));
    assert_eq!(
        Json::Object(sealed.open_overrides(service).await),
        v["read"]["overrides"]
    );
    let realms = v["stored"]["realms"].as_array().unwrap().clone();
    assert_eq!(
        Json::Array(sealed.open_realms(realms).await),
        v["read"]["realms"]
    );

    if std::env::var("STS_WRITE_VECTORS").is_ok() {
        let mut out = batch();
        sealed.seal_batch(&mut out).unwrap();
        keys.settle().await.unwrap();
        let rows: Vec<Json> = driver
            .load_keys()
            .await
            .unwrap()
            .into_iter()
            .map(|(realm, material)| {
                json!({ "realm": realm, "material": material })
            })
            .collect();
        let answer = json!({
            "kekFile": kek_file,
            "keys": rows,
            "overrides": out.overrides.unwrap().live,
            "realms": out.realms.unwrap().rows,
            "expected": { "service": "s", "realms": { "acme": "r" } },
        });
        std::fs::write(
            dir.join("sealed-settings-rust.json"),
            answer.to_string(),
        )
        .unwrap();
    }
    std::fs::remove_dir_all(store).unwrap();
}
