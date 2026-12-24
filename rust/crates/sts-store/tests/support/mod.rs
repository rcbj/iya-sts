// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the flush's tests share: the two databases as their owner, one
//! process over either, and one change of every part of a flush.
//!
//! `STS_TEST_DATABASE_URL` and `STS_TEST_MARIADB_URL` name databases built
//! from the two `schema.sql` files, as an account that may do anything (the
//! tests make triggers in them). An engine with no URL is said to be
//! unchecked.

#![allow(clippy::unwrap_used, dead_code)] // test support

pub mod proxy;

use std::collections::HashMap;
use std::sync::Arc;

use indexmap::IndexMap;
use mysql_async::prelude::Queryable;
use serde_json::{json, Map, Value as Json};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles, StoreSpec};
use sts_core::settings::Settings;
use sts_core::unit::Units;
use sts_guards::databases::Database;
use sts_pki::authority::merge;
use sts_store::authority_rows::{HierarchyRules, Merged};
use sts_store::keystore::DataKeys;
use sts_store::mariadb::MariadbDriver;
use sts_store::persistence::{
    MemoryDirectory, Persistence, StoreMode, Through,
};
use sts_store::postgres::PostgresDriver;
use sts_store::unit_commit::{Commits, UnitCommits};
use sts_store::{Driver, StoredEntry};

pub const ORG: &str = "saml.organizationName";
/// The same key every test that shares the `sts_keys` rows uses.
const KEK: &str =
    "abababababababababababababababababababababababababababababababab";

/// The tests of one binary run beside each other and share a database.
pub static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Postgres,
    Mariadb,
}

impl Engine {
    pub fn url(self) -> Option<String> {
        match self {
            Engine::Postgres => Database::Postgres,
            Engine::Mariadb => Database::Mariadb,
        }
        .address()
    }

    /// One that seals nothing until a process hands it its keys.
    pub fn driver(self, url: &str) -> Arc<dyn Driver> {
        let driver = self.without_keys(url);
        driver.adopt_data_keys(&DataKeys::none());
        driver
    }

    pub fn without_keys(self, url: &str) -> Arc<dyn Driver> {
        match self {
            Engine::Postgres => {
                Arc::new(PostgresDriver::new(url, false, 6).unwrap())
            }
            Engine::Mariadb => {
                Arc::new(MariadbDriver::new(url, false, "", 6).unwrap())
            }
        }
    }

    pub fn mode(self) -> StoreMode {
        match self {
            Engine::Postgres => StoreMode::Postgres,
            Engine::Mariadb => StoreMode::Mariadb,
        }
    }
}

/// The database as its owner, on a connection of its own.
pub enum Owner {
    Postgres(tokio_postgres::Client),
    Mariadb(Box<tokio::sync::Mutex<mysql_async::Conn>>),
}

impl Owner {
    pub async fn new(engine: Engine, url: &str) -> Owner {
        match engine {
            Engine::Postgres => {
                use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
                let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
                tls.set_verify(SslVerifyMode::NONE);
                let (client, connection) = tokio_postgres::connect(
                    url,
                    postgres_openssl::MakeTlsConnector::new(tls.build()),
                )
                .await
                .unwrap();
                tokio::spawn(connection);
                Owner::Postgres(client)
            }
            Engine::Mariadb => {
                let ssl = mysql_async::SslOpts::default()
                    .with_danger_accept_invalid_certs(true)
                    .with_danger_skip_domain_validation(true);
                let opts = mysql_async::OptsBuilder::from_opts(
                    mysql_async::Opts::from_url(url).unwrap(),
                )
                .prefer_socket(false)
                .ssl_opts(Some(ssl));
                Owner::Mariadb(Box::new(tokio::sync::Mutex::new(
                    mysql_async::Conn::new(opts).await.unwrap(),
                )))
            }
        }
    }

    pub async fn try_run(&self, sql: &str) -> Result<(), String> {
        match self {
            Owner::Postgres(c) => {
                c.batch_execute(sql).await.map_err(|e| e.to_string())
            }
            Owner::Mariadb(c) => c
                .lock()
                .await
                .query_drop(sql)
                .await
                .map_err(|e| e.to_string()),
        }
    }

    pub async fn run(&self, sql: &str) {
        self.try_run(sql).await.unwrap();
    }

    /// The rows of one text column.
    pub async fn texts(&self, sql: &str) -> Vec<String> {
        match self {
            Owner::Postgres(c) => {
                let rows = c.query(sql, &[]).await.unwrap();
                rows.iter().map(|r| r.get(0)).collect()
            }
            Owner::Mariadb(c) => c.lock().await.query(sql).await.unwrap(),
        }
    }

    pub async fn count(&self, table: &str) -> usize {
        let to = match self {
            Owner::Postgres(_) => "TEXT",
            Owner::Mariadb(_) => "CHAR",
        };
        let sql = format!("SELECT CAST(COUNT(*) AS {to}) FROM {table}");
        self.texts(&sql).await[0].parse().unwrap()
    }

    /// Every table a flush writes, emptied.
    pub async fn clean(&self) {
        for (table, _) in FLUSHED {
            self.release(table).await;
            self.run(&format!("DELETE FROM {table}")).await;
        }
        self.run("DELETE FROM sts_sessions").await;
        self.run("DELETE FROM sts_minted_index").await;
        self.run("DELETE FROM sts_cluster_claims").await;
        self.run("DELETE FROM sts_cluster_locks").await;
    }

    /// Every row of every table a flush writes, as text: what is compared
    /// to say that nothing of a flush is stored.
    pub async fn everything(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (table, columns) in FLUSHED {
            let sql = match self {
                Owner::Postgres(_) => format!(
                    "SELECT CONCAT_WS('|', '{table}', {columns}) FROM \
                     {table} ORDER BY 1"
                ),
                Owner::Mariadb(_) => format!(
                    "SELECT CONCAT_WS('|', '{table}', {}) FROM {table} \
                     ORDER BY 1",
                    columns
                        .split(", ")
                        .map(|c| format!(
                            "CONVERT(`{c}` USING utf8mb4) COLLATE utf8mb4_bin"
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            };
            out.extend(self.texts(&sql).await);
        }
        out
    }

    /// Makes every INSERT and UPDATE of a table fail.
    pub async fn refuse(&self, table: &str) {
        match self {
            Owner::Postgres(_) => {
                self.run(&format!(
                    "CREATE OR REPLACE FUNCTION flush_refuse() RETURNS \
                     trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION \
                     'the test refuses {table}'; END $$; \
                     CREATE TRIGGER flush_refuse BEFORE INSERT OR UPDATE ON \
                     {table} FOR EACH ROW EXECUTE FUNCTION flush_refuse()"
                ))
                .await
            }
            Owner::Mariadb(_) => {
                for what in ["INSERT", "UPDATE"] {
                    self.run(&format!(
                        "CREATE TRIGGER flush_refuse_{what} BEFORE {what} \
                         ON {table} FOR EACH ROW SIGNAL SQLSTATE '45000' SET \
                         MESSAGE_TEXT = 'the test refuses {table}'"
                    ))
                    .await;
                }
            }
        }
    }

    /// No row of the table can be deleted until [`Owner::let_go_of`].
    pub async fn keep_rows_of(&self, table: &str) {
        let sql = match self {
            Owner::Postgres(_) => format!(
                "CREATE OR REPLACE FUNCTION flush_keep() RETURNS trigger \
                 LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the test \
                 keeps {table}'; END $$; CREATE TRIGGER flush_keep BEFORE \
                 DELETE ON {table} FOR EACH ROW EXECUTE FUNCTION flush_keep()"
            ),
            Owner::Mariadb(_) => format!(
                "CREATE TRIGGER flush_keep BEFORE DELETE ON {table} FOR EACH \
                 ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'the test \
                 keeps {table}'"
            ),
        };
        self.run(&sql).await;
    }

    pub async fn let_go_of(&self, table: &str) {
        let sql = match self {
            Owner::Postgres(_) => {
                format!("DROP TRIGGER IF EXISTS flush_keep ON {table}")
            }
            Owner::Mariadb(_) => "DROP TRIGGER IF EXISTS flush_keep".into(),
        };
        self.run(&sql).await;
    }

    pub async fn release(&self, table: &str) {
        match self {
            Owner::Postgres(_) => {
                self.run(&format!(
                    "DROP TRIGGER IF EXISTS flush_refuse ON {table}"
                ))
                .await
            }
            Owner::Mariadb(_) => {
                self.run("DROP TRIGGER IF EXISTS flush_refuse_INSERT").await;
                self.run("DROP TRIGGER IF EXISTS flush_refuse_UPDATE").await;
            }
        }
    }
}

/// The tables a flush writes, in the order it writes them, and what of each
/// row is compared.
pub const FLUSHED: [(&str, &str); 6] = [
    ("sts_realms", "id, name, description, overrides"),
    ("sts_appconfig", "key, value"),
    ("sts_keys", "realm, material"),
    ("sts_ldap_entries", "realm, dn_key, attrs"),
    ("sts_minted", "handle, realm, key, body"),
    ("sts_changes", "origin, kind, realm, key"),
];

/// One process, with one declared store of minted rows.
pub struct Process {
    pub persistence: Arc<Persistence>,
    pub lifecycle: Arc<RealmLifecycle>,
    pub settings: Arc<Settings>,
    pub directory: Arc<MemoryDirectory>,
    pub minted: RealmMap<Json>,
    pub units: Arc<Units>,
    /// What a test declares a store of its own on, before the start.
    pub handles: Arc<StoreHandles>,
}

pub fn kek_file() -> String {
    // Written once: a second write would empty it under a test reading it.
    static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let path = std::env::temp_dir()
            .join(format!("sts-flush-kek-{}", std::process::id()));
        std::fs::write(&path, KEK).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&path, mode).unwrap();
        }
        path.to_str().unwrap().to_string()
    })
    .clone()
}

pub fn process(mode: StoreMode, driver: Arc<dyn Driver>) -> Process {
    process_with(mode, Some(driver), false)
}

/// The same, with the switch of the units of work.
pub fn process_with(
    mode: StoreMode,
    driver: Option<Arc<dyn Driver>>,
    atomic: bool,
) -> Process {
    process_over(mode, driver, atomic, &kek_file())
}

/// The same, over a key-encryption key in a file of the caller's.
pub fn process_over(
    mode: StoreMode,
    driver: Option<Arc<dyn Driver>>,
    atomic: bool,
    kek: &str,
) -> Process {
    let settings = Arc::new(Settings::new(
        json!({ "mode": "product",
                "keys": { "kekFile": kek },
                // The key-encryption key is this test's own file, which
                // product refuses unless it is accepted by name.
                "secrets": { "allowLocalSecrets": true },
                // `change()` makes a realm each time, and is made again
                // where a flush of its own accord came in between.
                "realms": { "maxCount": 1000 },
                "persistence": { "writeDelay": 0, "coordinate": true,
                                 "atomicUnits": atomic } }),
        HashMap::new(),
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
    let minted =
        RealmMap::new(&lifecycle, &handles, StoreSpec::persisted("test.flush"));
    let directory = Arc::new(MemoryDirectory::default());
    // As the runtime does it (`stack.rs`).
    directory.follow(&lifecycle);
    let persistence = Persistence::new(
        mode,
        driver,
        settings.clone(),
        lifecycle.clone(),
        directory.clone(),
    );
    persistence.attach_minted(handles.clone());
    let units = Units::new(settings.clone());
    units.commit_through(Arc::new(Commits(UnitCommits::new(&persistence))));
    Process {
        persistence,
        lifecycle,
        settings,
        directory,
        minted,
        units,
        handles,
    }
}

pub fn entry(dn: &str, attrs: &[(&str, &str)]) -> StoredEntry {
    let mut attributes = IndexMap::new();
    attributes.insert("objectClass".to_string(), vec!["top".to_string()]);
    for (k, v) in attrs {
        attributes.insert(k.to_string(), vec![v.to_string()]);
    }
    StoredEntry {
        dn: dn.to_string(),
        attributes,
        ..StoredEntry::default()
    }
}

impl Process {
    /// One change of every part, `n` in each: a realm, a setting, an entry
    /// of that realm and a minted row of it. Nothing is awaited, so on a
    /// runtime of one thread one flush takes it all.
    pub fn change(&self, n: &str) {
        let realm = format!("r{n}");
        self.lifecycle
            .create(&realm, &realm, n, "", &Map::new(), false)
            .unwrap();
        self.settings.set_override(ORG, json!(n)).unwrap();
        self.persistence.config_changed(None);
        let dn = format!("uid={n},dc=example,dc=com");
        self.directory
            .put(&realm, entry(&dn, &[("description", n)]));
        self.persistence.directory_changed(Some(&dn));
        self.minted.in_realm(&realm).set("row", json!({ "n": n }));
    }

    pub async fn through(&self) -> Through {
        self.persistence
            .directory_through(self.persistence.generation())
            .await
    }
}

/// The certificate authorities' rules, as the runtime hands them over
/// (`bins/sts-runtime/src/pki.rs`).
pub struct Rules;

impl HierarchyRules for Rules {
    fn merge(
        &self,
        base: Option<&Json>,
        mine: &Json,
        theirs: Option<&Json>,
    ) -> Merged {
        let out = merge::merge(base, mine, theirs, 0);
        Merged {
            row: out.row,
            lost: out.lost,
        }
    }

    fn standing(&self, was: &Json, mine: &Json) -> Option<Json> {
        merge::standing_revocations(was, mine)
    }

    fn clean(&self, row: &mut Json) -> usize {
        merge::live_again(row).len()
    }
}
