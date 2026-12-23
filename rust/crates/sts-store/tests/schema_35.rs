// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A store Node made at schema version 35, opened and written by this
//! runtime, on both engines: the audit rows it does not serve yet and the
//! transaction registry's rows are left as they are, a change row that carries its
//! transaction's number (`sts_changes.txn`, #1590) is applied, a realm
//! removed here is noted for the audit log's sweep by the database's own
//! trigger (#2585) — and a store of a later version is not opened at all
//! (STS-STORE-0216).
//!
//! `STS_TEST_DATABASE_URL` and `STS_TEST_MARIADB_URL` name databases built
//! from the two `schema.sql` files, as an account that may do anything;
//! `STS_TEST_DATABASE_APP_URL` and `STS_TEST_MARIADB_APP_URL` the same ones
//! as the application account, which the runtime then opens them as. An
//! engine with no URL is said to be unchecked, and passes.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::Arc;

use mysql_async::prelude::Queryable;
use serde_json::{json, Map};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::Settings;
use sts_store::mariadb::MariadbDriver;
use sts_store::persistence::{
    MemoryDirectory, Persistence, StoreMode, Through,
};
use sts_store::postgres::PostgresDriver;
use sts_store::Driver;

/// The owner's connection, for what the runtime may not do.
enum Owner {
    Postgres(tokio_postgres::Client),
    Mariadb(Box<mysql_async::Pool>),
}

impl Owner {
    async fn postgres(url: &str) -> Owner {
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

    fn mariadb(url: &str) -> Owner {
        let ssl = mysql_async::SslOpts::default()
            .with_danger_accept_invalid_certs(true)
            .with_danger_skip_domain_validation(true);
        let opts = mysql_async::OptsBuilder::from_opts(
            mysql_async::Opts::from_url(url).unwrap(),
        )
        .prefer_socket(false)
        .ssl_opts(Some(ssl));
        Owner::Mariadb(Box::new(mysql_async::Pool::new(opts)))
    }

    async fn run(&self, sql: &str) {
        match self {
            Owner::Postgres(c) => c.batch_execute(sql).await.unwrap(),
            Owner::Mariadb(p) => {
                p.get_conn().await.unwrap().query_drop(sql).await.unwrap()
            }
        }
    }

    /// The rows of one text column.
    async fn texts(&self, sql: &str) -> Vec<String> {
        match self {
            Owner::Postgres(c) => {
                let rows = c.query(sql, &[]).await.unwrap();
                rows.iter().map(|r| r.get(0)).collect()
            }
            Owner::Mariadb(p) => {
                p.get_conn().await.unwrap().query(sql).await.unwrap()
            }
        }
    }

    /// Everything the two unserved tables hold, as text.
    async fn untouched(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (table, columns) in [
            ("sts_audit", "realm, origin, seq, at, body"),
            (
                "sts_transactions",
                "id_hash, status_hash, type, realm, client_id, subject, \
                 operation, redemption, created_at, expires_at, redeemed_at",
            ),
        ] {
            out.extend(
                self.texts(&format!(
                    "SELECT CONCAT_WS('|', {columns}) FROM {table} \
                     ORDER BY 1"
                ))
                .await,
            );
        }
        out
    }
}

/// A process over `driver`.
fn process(
    mode: StoreMode,
    driver: Arc<dyn Driver>,
) -> (Arc<Persistence>, Arc<RealmLifecycle>) {
    let settings = Arc::new(Settings::new(
        json!({ "persistence": { "writeDelay": 0, "coordinate": true } }),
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
    let persistence = Persistence::new(
        mode,
        Some(driver),
        settings,
        lifecycle.clone(),
        Arc::new(MemoryDirectory::default()),
    );
    (persistence, lifecycle)
}

async fn flush(p: &Persistence) {
    let through = p.directory_through(p.generation()).await;
    assert!(!matches!(through, Through::Failed(_)), "{:?}", through);
}

async fn check(
    mode: StoreMode,
    owner: &Owner,
    driver: impl Fn() -> Arc<dyn Driver>,
) {
    for sql in [
        "DELETE FROM sts_schema WHERE version > 35",
        "DELETE FROM sts_audit",
        "DELETE FROM sts_transactions",
        "DELETE FROM sts_ldap_entries",
        "DELETE FROM sts_realms",
        "DELETE FROM sts_appconfig",
        "DELETE FROM sts_audit_realm_gone",
        "INSERT INTO sts_audit (realm, origin, seq, at, body) VALUES \
         ('default', 'node-a', 1, 1000, 'one'), \
         ('leaving', 'node-a', 2, 2000, 'two')",
        "INSERT INTO sts_transactions (id_hash, status_hash, type, realm, \
         client_id, subject, operation, redemption, created_at, expires_at) \
         VALUES ('id', 'status', 'account', 'leaving', 'client', 'subject', \
         'password', 'pending', 1000, 4000000000000)",
    ] {
        owner.run(sql).await;
    }
    let before = owner.untouched().await;
    assert_eq!(before.len(), 3, "{:?}", before);

    // Opened, a realm defined and removed, and Node's change row read.
    let (persistence, lifecycle) = process(mode, driver());
    persistence.start().await.unwrap();
    lifecycle
        .create("leaving", "leaving", "", "", &Map::new(), false)
        .unwrap();
    lifecycle
        .create("staying", "staying", "", "", &Map::new(), false)
        .unwrap();
    flush(&persistence).await;
    owner
        .run("UPDATE sts_realms SET name = 'renamed' WHERE id = 'staying'")
        .await;
    owner
        .run(
            "INSERT INTO sts_changes (origin, kind, realm, txn) VALUES \
             ('node-a', 'realms', '', 7)",
        )
        .await;
    persistence.pull_changes().await.unwrap();
    assert_eq!(
        lifecycle.registry().get("staying").unwrap().name,
        "renamed",
        "a change row carrying its transaction's number is applied"
    );
    lifecycle.remove("leaving").unwrap();
    flush(&persistence).await;
    assert_eq!(
        owner
            .texts(
                "SELECT realm FROM sts_audit_realm_gone WHERE gone_at IS \
                 NOT NULL"
            )
            .await,
        vec!["leaving".to_string()],
        "the realm's removal is noted for the audit log's sweep"
    );
    assert_eq!(
        owner.untouched().await,
        before,
        "the audit rows and the transactions are as Node left them"
    );

    // A later version.
    let state = "SELECT CONCAT_WS('|', (SELECT COUNT(*) FROM sts_changes), \
                 (SELECT COUNT(*) FROM sts_schema), \
                 (SELECT COUNT(*) FROM sts_keys), \
                 (SELECT COUNT(*) FROM sts_realms))";
    owner
        .run("INSERT INTO sts_schema (version) VALUES (36)")
        .await;
    let held = owner.texts(state).await;
    let (late, _) = process(mode, driver());
    let refused = late.start().await;
    let after = owner.texts(state).await;
    owner.run("DELETE FROM sts_schema WHERE version > 35").await;
    let why = refused.unwrap_err();
    assert!(why.contains("STS-STORE-0216"), "{}", why);
    assert_eq!(held, after, "nothing was written to it");
    let (again, _) = process(mode, driver());
    again.start().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_at_version_35() {
    let Ok(url) = std::env::var("STS_TEST_DATABASE_URL") else {
        eprintln!("STS_TEST_DATABASE_URL is not set: not checked");
        return;
    };
    let app = std::env::var("STS_TEST_DATABASE_APP_URL")
        .unwrap_or_else(|_| url.clone());
    let owner = Owner::postgres(&url).await;
    check(StoreMode::Postgres, &owner, || {
        Arc::new(PostgresDriver::new(&app, false, 4).unwrap())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mariadb_at_version_35() {
    let Ok(url) = std::env::var("STS_TEST_MARIADB_URL") else {
        eprintln!("STS_TEST_MARIADB_URL is not set: not checked");
        return;
    };
    let app = std::env::var("STS_TEST_MARIADB_APP_URL")
        .unwrap_or_else(|_| url.clone());
    let owner = Owner::mariadb(&url);
    check(StoreMode::Mariadb, &owner, || {
        Arc::new(MariadbDriver::new(&app, false, "", 4).unwrap())
    })
    .await;
}
