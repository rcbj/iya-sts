// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a start finds in a store that has been started on before, and what
//! two that start on an empty one at once make of it (#444). Each over
//! files, and over the two databases, in one of the test's own:
//!
//!   * `STS_TEST_SEED_DATABASE_URL`, PostgreSQL: a database built from
//!     `postgres/schema.sql` that nobody is connected to, which is copied;
//!   * `STS_TEST_SEED_MARIADB_URL`, MariaDB, as an account that may make
//!     databases: `mariadb/schema.sql` is run in a new one.
//!
//! Product mode dials no database it cannot authenticate, so
//! `STS_TEST_SEED_DATABASE_CA` and `STS_TEST_SEED_MARIADB_CA` are the files
//! their certificates are trusted by. AN ENGINE WITH NO URL IS NOT CHECKED,
//! which its test says and then passes.
//!
//! In both modes, with `persistence.atomicUnits` unset and on.

#![allow(clippy::unwrap_used)] // tests

use std::collections::BTreeMap;
use std::process::{Child, Command};

use mysql_async::prelude::Queryable as _;
use serde_json::{json, Value as Json};
use sts_guards::databases;
use sts_oidfed::federation_keys::ROTATE_JOB;

use super::super::LiveDir;
use super::tests::{product, started, Scratch};
use crate::stack::Stack;

const CHILD: &str = "STS_SEED_TEST_CHILD";

/// Every mode, with units off and on.
const KINDS: [(&str, bool); 4] = [
    ("development", false),
    ("development", true),
    ("product", false),
    ("product", true),
];

#[derive(Clone, Copy)]
pub(crate) enum Engine {
    Postgres,
    Mariadb,
}

impl Engine {
    /// `persistence.mode`.
    fn name(self) -> &'static str {
        match self {
            Engine::Postgres => "postgres",
            Engine::Mariadb => "mariadb",
        }
    }

    /// What its tests' databases are made from.
    fn given(self) -> databases::Database {
        match self {
            Engine::Postgres => databases::Database::Seed,
            Engine::Mariadb => databases::Database::SeedMariadb,
        }
    }
}

type Client = tokio_postgres::Client;

async fn connect_mariadb(url: &str) -> mysql_async::Conn {
    let ssl = mysql_async::SslOpts::default()
        .with_danger_accept_invalid_certs(true)
        .with_danger_skip_domain_validation(true);
    let url = url.replacen("mariadb://", "mysql://", 1);
    let opts = mysql_async::Opts::from_url(&url).unwrap();
    let opts = mysql_async::OptsBuilder::from_opts(opts).ssl_opts(ssl);
    mysql_async::Conn::new(opts).await.unwrap()
}

async fn connect(url: &str) -> Client {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    let tls = postgres_openssl::MakeTlsConnector::new(tls.build());
    let (client, connection) = tokio_postgres::connect(url, tls).await.unwrap();
    tokio::spawn(connection);
    client
}

/// How old a database is that no test uses any more, in hours: longer than
/// any run is.
const LEFT_BEHIND: u32 = 6;

/// Whether the databases earlier runs left were looked for in this process.
static SWEPT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
static SWEPT_MARIADB: tokio::sync::OnceCell<()> =
    tokio::sync::OnceCell::const_new();

/// Whether a name is one [`Database::new`] gives, and nothing else.
fn is_a_tests(name: &str) -> bool {
    name.strip_prefix("seed_").is_some_and(|id| {
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// Drops what a test that was killed or hung left behind. Another process
/// may be doing the same, so one that is gone already is no failure; and a
/// server that refuses one is told of and stops no test.
async fn sweep(owner: &Client) {
    // PostgreSQL keeps no date of a database: the file its creation wrote
    // has one. It refuses to drop one somebody is connected to.
    let sql = format!(
        "SELECT datname FROM pg_database WHERE datname LIKE 'seed\\_%' \
         AND (pg_stat_file('base/' || oid || '/PG_VERSION', true)) \
             .modification < now() - interval '{LEFT_BEHIND} hours' \
         AND NOT EXISTS (SELECT 1 FROM pg_stat_activity a \
                         WHERE a.datname = pg_database.datname)"
    );
    let rows = match owner.query(&sql, &[]).await {
        Ok(rows) => rows,
        Err(e) => return eprintln!("old databases are not looked for: {e}"),
    };
    for name in rows.iter().map(|r| r.get::<_, String>(0)) {
        if !is_a_tests(&name) {
            continue;
        }
        let drop = format!("DROP DATABASE IF EXISTS {name}");
        if let Err(e) = owner.batch_execute(&drop).await {
            eprintln!("{name} is left: {e}");
        }
    }
}

/// As [`sweep`]. MariaDB drops a database under whoever is connected to it,
/// so it is asked again before each.
async fn sweep_mariadb(owner: &mut mysql_async::Conn) {
    let old = format!(
        "SELECT CONVERT(table_schema USING utf8mb4) \
         FROM information_schema.tables \
         WHERE table_schema LIKE 'seed\\_%' GROUP BY table_schema \
         HAVING MIN(create_time) < NOW() - INTERVAL {LEFT_BEHIND} HOUR"
    );
    let names: Vec<String> = match owner.query(old).await {
        Ok(names) => names,
        Err(e) => return eprintln!("old databases are not looked for: {e}"),
    };
    for name in names.iter().filter(|n| is_a_tests(n)) {
        let used = format!(
            "SELECT COUNT(*) FROM information_schema.processlist \
             WHERE db = '{name}'"
        );
        match owner.query_first::<u64, _>(used).await {
            Ok(Some(0)) => {}
            Ok(_) => continue,
            Err(e) => {
                eprintln!("{name} is left: {e}");
                continue;
            }
        }
        let drop = format!("DROP DATABASE IF EXISTS {name}");
        if let Err(e) = owner.query_drop(drop).await {
            eprintln!("{name} is left: {e}");
        }
    }
}

/// One database of a test's own.
pub(crate) struct Database {
    engine: Engine,
    pub(crate) url: String,
}

impl Database {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn new(engine: Engine) -> Option<Database> {
        let from = engine.given().address()?;
        let (server, template) = from.rsplit_once('/').unwrap();
        let run = sts_crypto::random::random_uuid().unwrap();
        let name = format!("seed_{}", run.replace('-', ""));
        let url = format!("{server}/{name}");
        if let Engine::Mariadb = engine {
            Database::fill_mariadb(&from, &name, &url).await;
            return Some(Database { engine, url });
        }
        let owner = connect(&format!("{server}/postgres")).await;
        SWEPT.get_or_init(|| sweep(&owner)).await;
        // One copy of a template at a time.
        owner
            .batch_execute("SELECT pg_advisory_lock(444)")
            .await
            .unwrap();
        owner
            .batch_execute(&format!(
                "CREATE DATABASE {name} TEMPLATE {template}"
            ))
            .await
            .unwrap();
        // A database's own setting, which a copy is not given.
        owner
            .batch_execute(&format!(
                "ALTER DATABASE {name} SET search_path = sts, public"
            ))
            .await
            .unwrap();
        Some(Database { engine, url })
    }

    /// Dropped, by a test that passed. One that failed leaves it to be
    /// looked at, for as long as [`LEFT_BEHIND`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn gone(self) {
        let (server, name) = self.url.rsplit_once('/').unwrap();
        assert!(is_a_tests(name), "{name}");
        let drop = format!("DROP DATABASE {name}");
        match self.engine {
            // A connection the service closed may be there a moment longer.
            Engine::Postgres => connect(&format!("{server}/postgres"))
                .await
                .batch_execute(&format!("{drop} WITH (FORCE)"))
                .await
                .unwrap(),
            Engine::Mariadb => connect_mariadb(&self.url)
                .await
                .query_drop(drop)
                .await
                .unwrap(),
        }
    }

    /// One table of it is gone from here on: a store that cannot answer.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) async fn lose(&self, table: &str) {
        self.told(&format!("DROP TABLE {table}")).await;
    }

    /// Nothing can be stored in a table, or it can again.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) async fn set_away(&self, table: &str, away: bool) {
        let elsewhere = format!("{table}_away");
        let mut names = [table, elsewhere.as_str()];
        if !away {
            names.reverse();
        }
        let [from, to] = names;
        self.told(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .await;
    }

    async fn told(&self, sql: &str) {
        if let Engine::Mariadb = self.engine {
            let mut own = connect_mariadb(&self.url).await;
            own.query_drop(sql).await.unwrap();
        } else {
            connect(&self.url).await.batch_execute(sql).await.unwrap();
        }
    }

    /// Its tables, and one of this test's that is told of every write of an
    /// entry, whatever the write changed.
    async fn fill_mariadb(from: &str, name: &str, url: &str) {
        let mut owner = connect_mariadb(from).await;
        SWEPT_MARIADB
            .get_or_init(|| sweep_mariadb(&mut owner))
            .await;
        let made = format!("CREATE DATABASE {name}");
        owner.query_drop(made).await.unwrap();
        let mut own = connect_mariadb(url).await;
        let schema = include_str!("../../../../mariadb/schema.sql");
        own.query_drop(schema).await.unwrap();
        own.query_drop("CREATE TABLE seen_writes (n INT)")
            .await
            .unwrap();
        for act in ["INSERT", "UPDATE", "DELETE"] {
            own.query_drop(format!(
                "CREATE TRIGGER seen_{act} AFTER {act} ON sts_ldap_entries \
                 FOR EACH ROW INSERT INTO seen_writes VALUES (1)"
            ))
            .await
            .unwrap();
        }
    }

    /// Every stored entry, with the transaction that wrote it: a row that
    /// is written again has another, whatever is in it. On MariaDB, with
    /// how many writes there have been.
    async fn rows(&self) -> Vec<String> {
        if let Engine::Mariadb = self.engine {
            let sql = "SELECT CONCAT(realm, ' ', dn, ' ', \
                       CONVERT(attrs USING utf8mb4) \
                       COLLATE utf8mb4_nopad_bin) \
                       FROM sts_ldap_entries \
                       UNION ALL SELECT COUNT(*) FROM seen_writes ORDER BY 1";
            let mut own = connect_mariadb(&self.url).await;
            let rows: Vec<String> = own.query(sql).await.unwrap();
            assert!(rows.len() > 40, "the directory is in the database");
            return rows;
        }
        let sql = "SELECT t.xmin::text || ' ' || t::text \
                   FROM sts.sts_ldap_entries t ORDER BY 1";
        let rows = connect(&self.url).await.query(sql, &[]).await.unwrap();
        rows.iter().map(|r| r.get(0)).collect()
    }
}

/// Where a test's service keeps what it knows.
enum Kept {
    Files,
    Database(Database),
}

impl Kept {
    async fn gone(self) {
        if let Kept::Database(database) = self {
            database.gone().await;
        }
    }

    /// What is stored of the directory.
    async fn rows(&self, scratch: &Scratch) -> Vec<String> {
        match self {
            Kept::Database(d) => d.rows().await,
            Kept::Files => {
                let mut out = Vec::new();
                for one in std::fs::read_dir(scratch.0.join("data")).unwrap() {
                    let file = one.unwrap().path();
                    if file.extension().is_some_and(|e| e == "ldif") {
                        out.push(std::fs::read_to_string(&file).unwrap());
                    }
                }
                out.sort();
                assert!(!out.is_empty(), "the directory is a file");
                out
            }
        }
    }
}

fn operator(kept: &Kept, scratch: &Scratch, kind: (&str, bool)) -> Json {
    let mut out = product(&scratch.0);
    out["mode"] = json!(kind.0);
    // The Entity Collection crawl writes what it found, when it is due.
    out["oidfed"] = json!({ "collectionCrawlS": 0 });
    // What a start writes is compared, and the lists come some time after it.
    out["pki"]["publishCrlToDirectory"] = json!(false);
    if kind.1 {
        out["persistence"]["atomicUnits"] = json!(true);
    }
    if let Kept::Database(d) = kept {
        out["persistence"]["mode"] = json!(d.engine.name());
        out["persistence"]["databaseUrl"] = json!(d.url);
        let ca = d.engine.given().certificate();
        out["persistence"]["databaseTlsCaFile"] = json!(ca);
        out["keys"]["source"] = json!("persisted");
        out["keys"]["kekProvider"] = json!("file");
    }
    out
}

/// The default realm's entries, by the part of their DN before its base.
type Entries = BTreeMap<String, BTreeMap<String, Vec<String>>>;

async fn entries(stack: &Stack) -> Entries {
    let _one = stack.admin.serial.lock().await;
    stack.admin.dir.reload();
    stack.admin.dir.with(|t| {
        let r = LiveDir::realm_index(t, "default").unwrap();
        let base = t.realms()[r].base.to_lowercase();
        let of = |dn: &str| dn.to_lowercase().replace(&base, "");
        t.realms()[r]
            .entries
            .values()
            .map(|e| {
                // An attribute with no values is one that is not stored.
                let held = e.attributes.clone().into_iter();
                (of(&e.dn), held.filter(|(_, v)| !v.is_empty()).collect())
            })
            .collect()
    })
}

/// What two readings of the realm do not agree on.
fn differences(a: &Entries, b: &Entries) -> Vec<String> {
    let names = a.keys().chain(b.keys().filter(|k| !a.contains_key(*k)));
    names
        .filter(|dn| a.get(*dn) != b.get(*dn))
        .map(|dn| format!("{dn}: {:?} / {:?}", a.get(dn), b.get(dn)))
        .collect()
}

fn app(id: &str) -> String {
    format!("cn={id},ou=applications,")
}

/// An entry, and the attribute of it that is set; none deletes the entry.
type Edit<'a> = (&'a str, Option<(&'a str, &'a [&'a str])>);

/// Somebody changes entries: `None` deletes one, and an attribute with no
/// values goes.
async fn edited(stack: &Stack, edits: &[Edit<'_>]) {
    let dir = &stack.admin.dir;
    // One at a time, as a request is: the service's jobs run beside it.
    let _one = stack.admin.serial.lock().await;
    dir.reload();
    {
        let mut t = dir.tree();
        let base = t.realms()[0].base.clone();
        for (dn, to) in edits {
            let dn = format!("{dn}{base}");
            let Some((name, values)) = to else {
                t.remove_entry(0, &dn, "a test").unwrap();
                continue;
            };
            let held = t.get(0, &dn).cloned().unwrap();
            let mut pairs: Vec<(String, Vec<String>)> = held
                .attributes
                .into_iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case(name))
                .collect();
            if !values.is_empty() {
                let values = values.iter().map(|v| v.to_string()).collect();
                pairs.push((name.to_lowercase(), values));
            }
            let origin = held.origin.as_deref();
            t.put_entry(0, &dn, &pairs, origin, None).unwrap();
        }
    }
    dir.write_back();
    stack.persistence.flush().await.unwrap();
}

/// The secrets the management API's client may present, the first one new.
fn secrets(stack: &Stack) -> Vec<(String, i64)> {
    let apps = &stack.admin.first.builder.apps;
    let client = apps.load("sts-api-client").record;
    apps.client_secret_records_of(&client.fields)
        .into_iter()
        .map(|one| (one.secret, one.expires_at))
        .collect()
}

/// The random Kerberos keys and the Federation Entity Keys of a product
/// realm, made now. The hourly rotations make them on their first run, soon
/// after a start and beside this test: a start that took long enough held
/// entries the one before it did not.
async fn keyed(stack: &Stack) {
    for id in ["krb5.krbtgt-rotate", ROTATE_JOB] {
        let job = stack.families.jobs().into_iter().find(|job| job.id == id);
        let context = sts_cluster::schedule::RunContext {
            realm: "default".into(),
            run_id: "one".into(),
            trigger: "test".into(),
            params: Json::Null,
            still_owner: std::sync::Arc::new(|| true),
            now_ms: std::sync::Arc::new(|| {
                chrono::Utc::now().timestamp_millis() as f64
            }),
        };
        let run = job.unwrap().run.unwrap();
        let one = stack.registry.default_realm();
        sts_core::realm::run(one, run(context)).await.unwrap();
    }
    stack.persistence.flush().await.unwrap();
}

async fn starts_again(kept: &Kept, kind: (&str, bool)) {
    let on = match kept {
        Kept::Files => "files",
        Kept::Database(d) => d.engine.name(),
    };
    let what = format!("restart-{on}-{}-{}", kind.0, kind.1);
    let scratch = Scratch::new(&what);
    let mut with = operator(kept, &scratch, kind);
    with["adminApi"] = json!({ "clientSecret": "the first secret" });

    let first = started(with.clone()).await;
    if kind.0 == "product" {
        keyed(&first).await;
    }
    let made = entries(&first).await;
    for spn in ["krbtgt/example.com", "http/web.example.com"] {
        let dn = format!("cn={spn}@example.com,ou=applications,");
        assert!(
            kind.0 != "product" || made.contains_key(&dn),
            "{what}: {spn}"
        );
    }
    let trust = made.get("cn=partner.com,ou=kerberostrusts,");
    assert_eq!(trust.is_some(), kind.0 == "development", "{what}");
    if let Some(trust) = trust {
        // Sealed where the service's keys outlive it, and opened by the
        // reader of trusts either way.
        let keys = &trust["stskrb5trustkeys"][0];
        assert_eq!(
            sts_crypto::secrets::is_encrypted_with_kek(keys),
            first.persistence.data_keys().sealed(),
            "{what}"
        );
        assert!(!trust["stskrb5trustdata"][0].contains("@@"));
    }
    assert_eq!(secrets(&first)[0].0, "the first secret");
    // Somebody who is there in either mode, and goes.
    let (person, person_dn) = if kind.0 == "development" {
        ("uid=alice,ou=users,", "uid=alice,ou=users,")
    } else {
        ("ou=trustanchors,", "ou=trustAnchors,")
    };
    assert!(made.contains_key(person), "{what}");
    let role = made
        .keys()
        .find(|dn| dn.ends_with(",ou=roles,"))
        .unwrap()
        .clone();
    let (console, pep) = (app("sts-admin-console"), app("sts-remote-pep"));
    let (portal, api) = (app("sts-user-portal"), app("sts-account-api"));
    let permissions: Vec<&str> = made[&api]["oauthpermission"]
        .iter()
        .map(String::as_str)
        .filter(|v| !v.starts_with("account:read|"))
        .collect();
    let report = app("sts-report");
    edited(
        &first,
        &[
            (person_dn, None),
            (&report, None),
            (&role, None),
            // An administrator's own.
            (&console, Some(("description", &["ours now"]))),
            (
                &console,
                Some(("oauthRedirectUri", &["https://ours.example/cb"])),
            ),
            // As an earlier release seeded them.
            (&api, Some(("oauthPermission", &permissions))),
            (&pep, Some(("oauthDelegatedPermission", &["urn:x:kept"]))),
            (&portal, Some(("oauthResponseMode", &[]))),
            (
                &pep,
                Some(("oauthTlsClientCertificateBoundAccessTokens", &["TRUE"])),
            ),
        ],
    )
    .await;
    let left = entries(&first).await;
    assert!(!left.contains_key(person), "{what}");
    first.stop().await;

    with["adminApi"]["clientSecret"] = json!("the second secret");
    let second = started(with.clone()).await;
    let now = entries(&second).await;
    assert!(!now.contains_key(person), "{what}: deleted, and stays so");
    assert!(now.contains_key(&report), "{what}: put back");
    assert_eq!(now[&role]["cn"], made[&role]["cn"], "{what}: put back");
    assert_eq!(now[&console], left[&console], "{what}: as it was edited");
    let read = |v: &String| v.starts_with("account:read|");
    assert!(now[&api]["oauthpermission"].iter().any(read), "{what}");
    let grants = &now[&pep]["oauthdelegatedpermission"];
    for one in ["urn:x:kept", "urn:sts:authzen-api:authzen:evaluate"] {
        assert!(grants.iter().any(|v| v == one), "{what}: {one}");
    }
    let flag = "oauthtlsclientcertificateboundaccesstokens";
    assert!(!now[&pep].contains_key(flag), "{what}");
    assert_eq!(
        now[&portal]["oauthresponsemode"], made[&portal]["oauthresponsemode"],
        "{what}"
    );
    let held = secrets(&second);
    assert_eq!(held[0].0, "the second secret", "{what}: adopted");
    let old = held.iter().find(|one| one.0 == "the first secret");
    // The one it replaces ends.
    assert!(old.is_some_and(|one| one.1 > 0), "{what}: {held:?}");
    // Whoever administers it is who did, with the password they had. The
    // Kerberos keys are derived from it once the start is over.
    let but_keys = |entry: &BTreeMap<String, Vec<String>>| {
        let mut entry = entry.clone();
        for derived in ["stskrb5keys", "stskrb5keyinfo", "modifytimestamp"] {
            entry.remove(derived);
        }
        entry
    };
    for (dn, before) in &made {
        if before.contains_key("stsbootstrapadministrator") {
            assert_eq!(but_keys(&now[dn]), but_keys(before), "{what}");
        }
    }
    second.persistence.flush().await.unwrap();
    second.stop().await;

    // Nothing has changed since, so nothing is written.
    let stored = kept.rows(&scratch).await;
    let third = started(with).await;
    let changed = differences(&entries(&third).await, &now);
    assert_eq!(changed, Vec::<String>::new(), "{what}");
    third.persistence.flush().await.unwrap();
    third.stop().await;
    let now = kept.rows(&scratch).await;
    let lines = |all: &[String]| -> Vec<String> {
        all.iter()
            .flat_map(|one| one.lines().map(String::from))
            .collect()
    };
    let (before, after) = (lines(&stored), lines(&now));
    let more: Vec<_> = after.iter().filter(|l| !before.contains(l)).collect();
    let less: Vec<_> = before.iter().filter(|l| !after.contains(l)).collect();
    assert!(now == stored, "{what}: written again: {less:?} -> {more:?}");
}

async fn starts_again_over(engine: Engine) {
    for kind in KINDS {
        let Some(database) = Database::new(engine).await else {
            return;
        };
        let kept = Kept::Database(database);
        starts_again(&kept, kind).await;
        kept.gone().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_start_over_files() {
    for kind in KINDS {
        starts_again(&Kept::Files, kind).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_start_over_postgres() {
    starts_again_over(Engine::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_start_over_mariadb() {
    starts_again_over(Engine::Mariadb).await;
}

fn child(test: &str, is: &Json) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture", test])
        .env(CHILD, is.to_string())
        .spawn()
        .unwrap()
}

/// What a process started by a test was told, in that process.
fn told() -> Option<Json> {
    let text = std::env::var(CHILD).ok()?;
    Some(serde_json::from_str(&text).unwrap())
}

fn name_of(test: &str) -> String {
    let here = module_path!();
    let (_, path) = here.split_once("::").unwrap();
    format!("{path}::{test}")
}

/// Kerberos keys are made once the start is over, so one process may have read
/// the realm before they were there and the other after. What only one of them
/// saw is left out; keys that both saw have to be the same.
fn only_what_both_made(seen: &mut [Entries]) {
    let [one, two] = seen else {
        panic!("two processes");
    };
    let random = |dn: &String| {
        dn.starts_with("cn=krbtgt/") || dn.starts_with("cn=http/")
    };
    let names: Vec<String> = one.keys().chain(two.keys()).cloned().collect();
    for dn in names {
        let (Some(a), Some(b)) = (one.get_mut(&dn), two.get_mut(&dn)) else {
            if random(&dn) {
                one.remove(&dn);
                two.remove(&dn);
            }
            continue;
        };
        if a.contains_key("stskrb5keys") != b.contains_key("stskrb5keys") {
            for made in ["stskrb5keys", "stskrb5keyinfo", "modifytimestamp"] {
                a.remove(made);
                b.remove(made);
            }
        }
    }
}

/// TWO PROCESSES ON ONE EMPTY STORE AT ONCE. Whichever builds the realm, what
/// each holds the moment it has started is the same realm: one secret for
/// each client, one administrator, one password.
async fn two_processes(engine: Engine, test: &str) {
    if let Some(is) = told() {
        let stack = started(is["operator"].clone()).await;
        let out = json!({ "entries": entries(&stack).await });
        std::fs::write(is["out"].as_str().unwrap(), out.to_string()).unwrap();
        stack.stop().await;
        return;
    }
    for kind in KINDS {
        let Some(database) = Database::new(engine).await else {
            return;
        };
        let what = format!("two-{}-{}-{}", engine.name(), kind.0, kind.1);
        let scratch = Scratch::new(&what);
        let kept = Kept::Database(database);
        let mut both = Vec::new();
        for name in ["one", "two"] {
            let mut with = operator(&kept, &scratch, kind);
            // Each its own files, so each password file is its own.
            with["persistence"]["dataDir"] = json!(scratch.0.join(name));
            with["cluster"] =
                json!({ "mode": "active-active", "nodeName": name });
            let out = scratch.0.join(format!("{name}.json"));
            let is = json!({ "operator": with, "out": out });
            both.push((child(&name_of(test), &is), out));
        }
        let mut seen: Vec<Entries> = Vec::new();
        for (mut one, out) in both {
            assert!(one.wait().unwrap().success(), "{what}");
            let text = std::fs::read_to_string(out).unwrap();
            let of: Json = serde_json::from_str(&text).unwrap();
            let of = serde_json::from_value(of["entries"].clone());
            seen.push(of.unwrap());
        }
        assert!(seen[0].len() > 40, "{what}");
        only_what_both_made(&mut seen);
        let apart = differences(&seen[0], &seen[1]);
        assert_eq!(apart, Vec::<String>::new(), "{what}");
        let files = ["one", "two"].map(|name| {
            let file = scratch.0.join(name).join("bootstrap-admin-password");
            std::fs::read_to_string(file).ok()
        });
        let told: Vec<&String> = files.iter().flatten().collect();
        assert_eq!(told.len(), usize::from(kind.0 == "product"), "{what}");
        for text in told {
            let (name, password) = text.trim_end().split_once(':').unwrap();
            let who = &seen[0][&format!("uid={name},ou=users,")];
            let held = &who["userpassword"][0];
            assert!(sts_crypto::secrets::verify_secret(password, held));
        }
        kept.gone().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_processes_on_an_empty_postgres_serve_one_realm() {
    let test = "two_processes_on_an_empty_postgres_serve_one_realm";
    two_processes(Engine::Postgres, test).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_processes_on_an_empty_mariadb_serve_one_realm() {
    let test = "two_processes_on_an_empty_mariadb_serve_one_realm";
    two_processes(Engine::Mariadb, test).await;
}
