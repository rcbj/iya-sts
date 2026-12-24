// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the store holds under each data key, and the same sealed under a new
//! one (`sealed_rows.rs`), on both engines: a key is counted unused only
//! when nothing names it, a run goes on after it stopped, and no write that
//! came in between is lost.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_crypto::secrets::{self, KekInput};
use sts_store::keystore::DataKeys;
use sts_store::sealed_rows::{
    EntrySwap, Held, Reseal, SealedRows, Swap, COLUMNS,
};
use sts_store::shadow::EntryLookup;
use support::{entry, kek_file, process_with, Engine, Owner, Process, TURN};

const REALM: &str = "default";
const SECRET: &str = "scim.digestPassword";
const CLASS: &str = "totp-secret";

fn dn(n: &str) -> String {
    format!("uid={n},dc=example,dc=com")
}

/// An entry with a value that is sealed before the entry is.
fn put(p: &Process, n: &str, value: &str) {
    let keys = p.persistence.data_keys();
    let sealed = keys.seal(value, CLASS, REALM).unwrap();
    p.directory.put(
        REALM,
        entry(&dn(n), &[("uid", n), ("sealedValue", &sealed)]),
    );
    p.persistence.directory_changed(Some(&dn(n)));
}

fn value_of(p: &Process, n: &str) -> (String, Option<String>) {
    let held = p.directory.entry_at(REALM, &dn(n)).unwrap();
    let sealed = held.attributes["sealedValue"][0].clone();
    let opened = p.persistence.data_keys().open(&sealed, CLASS);
    (sealed, opened)
}

/// Every data key in the store, with its class and realm.
async fn keys_of(owner: &Owner) -> BTreeMap<String, (String, String)> {
    let rows = owner
        .texts("SELECT material FROM sts_keys WHERE realm LIKE 'dek:%'")
        .await;
    let mut out = BTreeMap::new();
    for row in rows {
        let row: Json = serde_json::from_str(&row).unwrap();
        for one in row["deks"].as_array().unwrap() {
            let text = |v: &Json| v.as_str().unwrap().to_string();
            let what = (text(&one["cls"]), text(&row["realm"]));
            out.insert(text(&one["id"]), what);
        }
    }
    out
}

/// A second data key of every class, in the store: the one that seals from
/// now on.
async fn rotate(owner: &Owner) {
    let (kek, is_text) = DataKeys::read_kek_file(&kek_file()).unwrap();
    let rows = owner
        .texts("SELECT material FROM sts_keys WHERE realm LIKE 'dek:%'")
        .await;
    let now = sts_core::time::now_ms_f64().floor();
    for row in rows {
        let mut row: Json = serde_json::from_str(&row).unwrap();
        let name = format!(
            "dek:{}:{}",
            row["scope"].as_str().unwrap(),
            row["realm"].as_str().unwrap()
        );
        let mut added = Vec::new();
        for old in row["deks"].as_array().unwrap() {
            let mut new = old.clone();
            let id = secrets::generate_dek_id().unwrap();
            let alg = old["alg"].as_str().unwrap();
            let key = secrets::generate_dek(alg).unwrap();
            let aad = format!(
                "sts dek v1|{id}|{}|{}|{}",
                row["scope"].as_str().unwrap(),
                row["realm"].as_str().unwrap(),
                old["cls"].as_str().unwrap()
            );
            let kek = match is_text {
                true => KekInput::Text(std::str::from_utf8(&kek).unwrap()),
                false => KekInput::Bytes(&kek),
            };
            new["wrapped"] = json!(secrets::wrap_dek(kek, &key, &aad).unwrap());
            new["id"] = json!(id);
            for at in ["createdAt", "activateAt", "wrappedAt"] {
                new[at] = json!(now);
            }
            added.push(new);
        }
        row["deks"].as_array_mut().unwrap().extend(added);
        owner
            .run(&format!(
                "UPDATE sts_keys SET material = '{row}' WHERE realm = '{name}'"
            ))
            .await;
    }
}

fn anew(keys: Arc<DataKeys>, of: BTreeMap<String, (String, String)>) -> Reseal {
    Arc::new(move |value| {
        let id = secrets::dek_id_of(value)?;
        let (class, realm) = of.get(id)?;
        keys.seal(&keys.open(value, class)?, class, realm)
    })
}

/// A row of every table no process here writes, each with a sealed value.
async fn rows_of_others(owner: &Owner, engine: Engine, keys: &DataKeys) {
    let s = |class: &str| keys.seal(class, class, REALM).unwrap();
    let key = match engine {
        Engine::Postgres => "key",
        Engine::Mariadb => "`key`",
    };
    let own = s("sessions");
    let rows = [
        format!(
            "INSERT INTO sts_used_assertions (realm, {key}, format, used_as, \
             issuer, identifier, client_id, subject, state, reservation, \
             used_at, expires_at) VALUES ('sealed-rows', 'one', 'jwt', 'x', \
             '{}', '{}', '{}', '{}', 'spent', 'r', 1, 9000000000000)",
            s("used"),
            s("used"),
            s("used"),
            s("used"),
        ),
        format!(
            "INSERT INTO sts_changes (origin, kind, realm, {key}) VALUES \
             ('sealed-rows', 'nothing', '', 'dGVzdA.{own}')"
        ),
        format!(
            "INSERT INTO sts_cluster_secrets (name, material, created_at) \
             VALUES ('sealed-rows', '{}', 1)",
            s("cluster-secret")
        ),
        format!(
            "INSERT INTO sts_audit (realm, origin, seq, at, body) VALUES \
             ('sealed-rows', 'o', 1, 1, '{}')",
            s("audit")
        ),
        format!(
            "INSERT INTO sts_keys (realm, material) VALUES ('sealed-rows', \
             '{{\"a\":\"{}\",\"b\":\"{}\"}}')",
            s("signing-keys"),
            s("signing-keys")
        ),
        format!(
            "INSERT INTO sts_minted (handle, realm, {key}, body, key_sealed) \
             VALUES ('sealed-rows', '', 'digest', '{own}', '{own}')"
        ),
    ];
    for row in rows {
        owner.run(&row).await;
    }
}

async fn others_go(owner: &Owner) {
    for (table, column) in [
        ("sts_used_assertions", "realm"),
        ("sts_changes", "origin"),
        ("sts_cluster_secrets", "name"),
        ("sts_audit", "realm"),
        ("sts_keys", "realm"),
        ("sts_minted", "handle"),
    ] {
        owner
            .run(&format!(
                "DELETE FROM {table} WHERE {column} = 'sealed-rows'"
            ))
            .await;
    }
}

/// On MariaDB the service counts, and no trigger: a row deleted behind its
/// back stays counted.
async fn counts_go(owner: &Owner) {
    if matches!(owner, Owner::Mariadb(_)) {
        owner.run("DELETE FROM sts_ldap_entry_keys").await;
        owner.run("DELETE FROM sts_ldap_dek_counts").await;
    }
}

/// What the entries say of their own keys, for the counts kept beside them.
async fn keys_beside_entries(owner: &Owner) -> BTreeMap<String, u64> {
    let to = match owner {
        Owner::Postgres(_) => "dek_keys::text",
        Owner::Mariadb(_) => "dek_keys",
    };
    let rows = owner
        .texts(&format!("SELECT {to} FROM sts_ldap_entries"))
        .await;
    let mut out = BTreeMap::new();
    for row in rows {
        let row: Json = serde_json::from_str(&row).unwrap();
        for (id, n) in row.as_object().unwrap() {
            *out.entry(id.clone()).or_default() += n.as_u64().unwrap();
        }
    }
    out
}

async fn counted_beside_entries(owner: &Owner) -> BTreeMap<String, u64> {
    let to = match owner {
        Owner::Postgres(_) => "TEXT",
        Owner::Mariadb(_) => "CHAR",
    };
    let rows = owner
        .texts(&format!(
            "SELECT CONCAT(dek_id, ' ', CAST(SUM(n) AS {to})) FROM \
             sts_ldap_dek_counts GROUP BY dek_id HAVING SUM(n) <> 0"
        ))
        .await;
    let one = |r: &String| {
        let (id, n) = r.split_once(' ').unwrap();
        (id.to_string(), n.parse().unwrap())
    };
    rows.iter().map(one).collect()
}

/// Runs until there is no more, two rows at a time: the entries it wrote.
async fn all_of(
    sealed: &dyn SealedRows,
    ids: &[String],
    reseal: &Reseal,
) -> u64 {
    let mut entries = 0;
    for _ in 0..200 {
        let done = sealed.reseal_sealed(ids, reseal.clone(), 2).await.unwrap();
        let wrote = done.minted + done.entries + done.secrets + done.other;
        assert!(wrote <= 2, "over its limit: {done:?}");
        assert_eq!(done.changed.len() as u64, done.entries + done.entries_lost);
        entries += done.entries;
        if !done.more {
            return entries;
        }
    }
    panic!("it never came to an end");
}

async fn a_key_is_replaced(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    others_go(&owner).await;
    counts_go(&owner).await;
    let start =
        || process_with(engine.mode(), Some(engine.driver(&url)), false);
    let p = start();
    p.persistence.start().await.unwrap();
    let sealed = p.persistence.sealed_rows().unwrap();
    p.settings.set_override(SECRET, json!("kept")).unwrap();
    p.persistence.config_changed(None);
    p.change("one");
    p.minted.set("row", json!({ "n": 1 }));
    for n in 0..5 {
        put(&p, &format!("p{n}"), &format!("value {n}"));
    }
    let keys = p.persistence.data_keys();
    rows_of_others(&owner, engine, &keys).await;
    p.persistence.flush().await.unwrap();

    let old = keys_of(&owner).await;
    let mut ids: Vec<String> = old.keys().cloned().collect();
    ids.push("a-key-of-nobody".to_string());
    let before = sealed.count_sealed(&ids).await.unwrap();
    assert_eq!(before["a-key-of-nobody"], 0);
    let of = |counts: &BTreeMap<String, u64>, class: &str| -> u64 {
        let ours = old.iter().filter(|(_, (c, _))| c == class);
        ours.map(|(id, _)| counts[id]).sum()
    };
    for (class, n) in [
        (CLASS, 5),
        ("used", 4),
        ("cluster-secret", 1),
        ("audit", 1),
        ("signing-keys", 2),
    ] {
        assert_eq!(of(&before, class), n, "{engine:?} {class}: {before:?}");
    }
    // The minted row, the one of others with its name, and a change's key.
    assert!(of(&before, "sessions") >= 3, "{engine:?}: {before:?}");
    let all = sealed.count_all_sealed().await.unwrap();
    for (id, n) in &before {
        assert_eq!(all.get(id).copied().unwrap_or(0), *n, "{engine:?}");
    }

    rotate(&owner).await;
    keys.load(false).await.unwrap();
    let reseal = anew(keys.clone(), old.clone());
    let changes = "SELECT realm FROM sts_changes WHERE kind = 'directory'";
    let told = owner.texts(changes).await.len();
    let (was, _) = value_of(&p, "p0");
    let entries = all_of(&*sealed, &ids, &reseal).await;
    assert!(entries >= 6, "{engine:?}: {entries}");
    let news = owner.texts(changes).await.len() - told;
    assert_eq!(news as u64, entries, "{engine:?}: the others are told");

    // THIS PROCESS'S COPY TOO: its next write would name the old key.
    let (now, opened) = value_of(&p, "p0");
    assert_ne!(was, now, "{engine:?}: it is held as it was");
    assert_eq!(opened.as_deref(), Some("value 0"));

    // What is counted and not sealed anew is all that is left.
    let after = sealed.count_sealed(&ids).await.unwrap();
    for (id, n) in &after {
        let class = old.get(id).map_or("", |(c, _)| c.as_str());
        let left = match class {
            "audit" => 1,
            "signing-keys" => 2,
            _ => 0,
        };
        assert_eq!(*n, left, "{engine:?} {class}");
    }
    let beside = keys_beside_entries(&owner).await;
    assert_eq!(counted_beside_entries(&owner).await, beside, "{engine:?}");

    // Nothing is left to do, and nothing is done twice.
    let again = sealed.reseal_sealed(&ids, reseal, 100).await.unwrap();
    let nothing = Default::default();
    assert_eq!(again, nothing, "{engine:?}");
    others_go(&owner).await;
    p.persistence.stop().await.unwrap();
    let next = start();
    next.persistence.start().await.unwrap();
    assert_eq!(next.settings.runtime_overrides()[SECRET], "kept");
    assert_eq!(next.minted.get("row"), Some(json!({ "n": 1 })));
    for n in 0..5 {
        let (_, opened) = value_of(&next, &format!("p{n}"));
        assert_eq!(opened, Some(format!("value {n}")), "{engine:?}");
    }
    next.persistence.stop().await.unwrap();
    owner.clean().await;
}

#[tokio::test]
async fn postgres_a_key_is_replaced_and_counts_none() {
    a_key_is_replaced(Engine::Postgres).await;
}

#[tokio::test]
async fn mariadb_a_key_is_replaced_and_counts_none() {
    a_key_is_replaced(Engine::Mariadb).await;
}

/// Somebody writes between the reading and the replacing, and all the while.
async fn a_write_in_between_stands(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    counts_go(&owner).await;
    let driver = engine.driver(&url);
    let p = process_with(engine.mode(), Some(driver.clone()), false);
    p.persistence.start().await.unwrap();
    put(&p, "raced", "first");
    p.minted.set("raced", json!("first"));
    p.persistence.flush().await.unwrap();
    let old = keys_of(&owner).await;
    let ids: Vec<String> = old.keys().cloned().collect();

    let rows = driver.sealed_engine().unwrap();
    let bodies = COLUMNS.iter().find(|c| c.column == "body").unwrap();
    let held = rows.held(bodies, Some(&ids), None, 100).await.unwrap();
    let entries = rows.entries(&ids, None, 100).await.unwrap();
    assert!(!held.is_empty() && !entries.is_empty(), "{engine:?}");
    put(&p, "raced", "second");
    p.minted.set("raced", json!("second"));
    p.persistence.flush().await.unwrap();
    let raced = |h: &Held| h.at[0] == "test.flush";
    let swaps: Vec<Swap> = held
        .into_iter()
        .filter(raced)
        .map(|held| Swap {
            next: held.text.clone(),
            held,
        })
        .collect();
    assert_eq!(swaps.len(), 1, "{engine:?}");
    assert_eq!(rows.swap(bodies, &swaps).await.unwrap(), 0, "{engine:?}");
    let swaps: Vec<EntrySwap> = entries
        .into_iter()
        .filter(|e| e.dn == dn("raced"))
        .map(|row| EntrySwap {
            next: Some(row.attrs.clone()),
            dek_keys: json!({}),
            row,
        })
        .collect();
    assert_eq!(swaps.len(), 1, "{engine:?}");
    assert_eq!(rows.swap_entries(&swaps).await.unwrap(), 0, "{engine:?}");

    // A writer that does not stop while everything is sealed anew.
    rotate(&owner).await;
    let keys = p.persistence.data_keys();
    keys.load(false).await.unwrap();
    let sealed = p.persistence.sealed_rows().unwrap();
    let reseal = anew(keys, old);
    let writes = async {
        for n in 0..40 {
            put(&p, "raced", &format!("value {n}"));
            p.minted.set("raced", json!(n));
            p.persistence.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let passes = async {
        for _ in 0..10 {
            all_of(&*sealed, &ids, &reseal).await;
        }
    };
    tokio::join!(writes, passes);
    all_of(&*sealed, &ids, &reseal).await;
    let left = sealed.count_sealed(&ids).await.unwrap();
    assert!(left.values().all(|n| *n == 0), "{engine:?}: {left:?}");
    let beside = keys_beside_entries(&owner).await;
    assert_eq!(counted_beside_entries(&owner).await, beside, "{engine:?}");
    p.persistence.stop().await.unwrap();
    let next = process_with(engine.mode(), Some(engine.driver(&url)), false);
    next.persistence.start().await.unwrap();
    assert_eq!(value_of(&next, "raced").1.as_deref(), Some("value 39"));
    assert_eq!(next.minted.get("raced"), Some(json!(39)), "{engine:?}");
    next.persistence.stop().await.unwrap();
    owner.clean().await;
}

#[tokio::test]
async fn postgres_a_write_in_between_stands() {
    a_write_in_between_stands(Engine::Postgres).await;
}

#[tokio::test]
async fn mariadb_a_write_in_between_stands() {
    a_write_in_between_stands(Engine::Mariadb).await;
}

/// Entries of an older schema say nothing of their keys: no count is given
/// until they do.
#[tokio::test]
async fn nothing_is_counted_before_every_entry_names_its_keys() {
    let engine = Engine::Postgres;
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Owner::new(engine, &url).await;
    owner.clean().await;
    let p = process_with(engine.mode(), Some(engine.driver(&url)), false);
    p.persistence.start().await.unwrap();
    for n in 0..3 {
        put(&p, &format!("old{n}"), "value");
    }
    p.persistence.flush().await.unwrap();
    let ids: Vec<String> = keys_of(&owner).await.into_keys().collect();
    let sealed = p.persistence.sealed_rows().unwrap();
    let whole = sealed.count_sealed(&ids).await.unwrap();
    owner
        .run("UPDATE sts_ldap_entries SET dek_keys = NULL")
        .await;
    let refused = sealed.count_sealed(&ids).await.unwrap_err();
    assert!(refused.to_string().contains("not yet"), "{refused}");
    assert!(sealed.count_all_sealed().await.is_err());
    let none = sealed.index_sealed(Duration::ZERO).await.unwrap();
    assert!(none.remaining && none.indexed == 0, "{none:?}");
    let done = sealed.index_sealed(Duration::from_secs(30)).await.unwrap();
    assert!(!done.remaining && done.indexed >= 3, "{done:?}");
    assert_eq!(sealed.count_sealed(&ids).await.unwrap(), whole);
    p.persistence.stop().await.unwrap();
    owner.clean().await;
}

/// A column on Node's list and not on this one would count as empty.
#[test]
fn every_column_node_knows_is_known() {
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../persistence/persistence_postgres.js"
    ))
    .unwrap();
    let list = source.split("const EXTRA_SEALED = [").nth(1).unwrap();
    let list = list.split("\n  ];").next().unwrap();
    let mut node = BTreeSet::from([
        ("sts_keys".to_string(), "material".to_string()),
        ("sts_minted".to_string(), "body".to_string()),
        ("sts_cluster_secrets".to_string(), "material".to_string()),
    ]);
    for one in list.split("{ table: '").skip(1) {
        let table = one.split('\'').next().unwrap().to_string();
        let column = one.split("column: '").nth(1).unwrap();
        let column = column.split('\'').next().unwrap().to_string();
        node.insert((table, column));
    }
    let ours: BTreeSet<(String, String)> = COLUMNS
        .iter()
        .map(|c| (c.table.to_string(), c.column.to_string()))
        .collect();
    assert_eq!(ours, node);
}

/// What somebody else wrote in between is counted for what it is: a row
/// outside the directory is no entry.
async fn an_overtaken_row_is_no_entry(engine: Engine) {
    let Some(url) = engine.url() else {
        return;
    };
    let _turn = TURN.lock().await;
    let owner = Arc::new(Owner::new(engine, &url).await);
    owner.clean().await;
    let driver = engine.driver(&url);
    let p = process_with(engine.mode(), Some(driver), false);
    p.persistence.start().await.unwrap();
    put(&p, "still", "value");
    p.minted.set("raced", json!("first"));
    p.persistence.flush().await.unwrap();
    let old = keys_of(&owner).await;
    let ids: Vec<String> = old.keys().cloned().collect();
    rotate(&owner).await;
    let keys = p.persistence.data_keys();
    keys.load(false).await.unwrap();
    let sealed = p.persistence.sealed_rows().unwrap();
    let inner = anew(keys, old);
    // A value is sealed anew after its page was read and before it is put
    // back, which is where the other one writes.
    let at = tokio::runtime::Handle::current();
    let other = owner.clone();
    let reseal: Reseal = Arc::new(move |value| {
        tokio::task::block_in_place(|| {
            at.block_on(other.run(
                "UPDATE sts_minted SET body = CONCAT(body, ' ') \
                 WHERE handle = 'test.flush'",
            ))
        });
        inner(value)
    });
    let done = sealed.reseal_sealed(&ids, reseal, 100).await.unwrap();
    assert!(done.lost >= 1 && done.entries >= 1, "{engine:?}: {done:?}");
    assert_eq!(done.entries_lost, 0, "{engine:?}: {done:?}");
    assert_eq!(done.changed.len() as u64, done.entries, "{engine:?}");
    p.persistence.stop().await.unwrap();
    owner.clean().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_an_overtaken_row_is_no_entry() {
    an_overtaken_row_is_no_entry(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mariadb_an_overtaken_row_is_no_entry() {
    an_overtaken_row_is_no_entry(Engine::Mariadb).await;
}
