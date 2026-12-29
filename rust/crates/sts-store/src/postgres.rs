// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `persistence.mode=postgres` (`persistence/persistence_postgres.js`): the
//! shared store, and the cluster's tables.
//!
//! * **Never dialled in the clear.** TLS is required; whether the server's
//!   certificate is verified is `persistence.databaseTlsRejectUnauthorized`.
//! * **The schema is `postgres/schema.sql`**, applied by the database
//!   container with a least-privilege role that cannot change it. A store
//!   missing a table is refused at open rather than half used.
//! * **Two nodes writing one entry merge** (#46 section 3): every row a
//!   flush writes is read under `SELECT … FOR UPDATE` in the flush's own
//!   transaction, in key order so two flushes cannot deadlock, and what is
//!   written is [`crate::merge::merge_entry`]'s answer against the base the
//!   change was made on. What the store decided differently comes back as
//!   outcomes, which the live directory takes.
//! * **The realm registry and the overrides are written as deltas**: the
//!   keys a change set and cleared, a name or description only when it
//!   changed, the retiring mark only ever set — so two nodes changing
//!   different settings of one realm keep both.
//! * **The cluster's time is the database's** (`clock_timestamp()` in
//!   milliseconds), for membership, leases and claims alike.
//!
//! * **Entries are sealed where a durable key is held** (#391): the driver
//!   adopts the process's data keys when the keystore starts and writes
//!   through [`EntryCodec`], `dek_keys` included, exactly as Node does.
//! * **The schema is Node's, version [`SCHEMA_VERSION`]**: a store a 1.x
//!   install wrote is opened as it is (the cutover upgrades in place).
//!
//! Not yet here: the side tables a windowed process reads
//! (`sts_sessions`, `sts_minted_index`, the counts), and the queries a
//! windowed worker asks.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use deadpool_postgres::{
    ConfigConnectImpl, Manager, ManagerConfig, Pool, PoolError,
    RecyclingMethod, Runtime, TimeoutType,
};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use postgres_openssl::MakeTlsConnector;
use serde_json::{json, Map, Value as Json};
use sts_cluster::membership::{
    ClaimAnswer, ClusterStore, LeaseAnswer, Renewal,
};
use sts_cluster::schedule::BoxFuture;
use sts_core::errors::codes;
use sts_core::log::tag;
use tokio_postgres::error::SqlState;
use tokio_postgres::Row;

use crate::batch::{
    FlushAnswer, FlushBatch, KeyAnswer, KeyRow, OverridesPart, RealmsPart,
};
use crate::codec::EntryCodec;
use crate::commit::{
    conflict_pause, resolve, Changes, CommitCounts, CommitOutcomes, KeyQueue,
    Lost, TxnNumbers, CONFLICT_RETRIES,
};
use crate::driver::{
    minted_change_key, ChangeLog, ChangeRow, Directory, Driver, Fault,
    KeyMerge, MergedRow, MintedDecided, MintedFilter, MintedRow, MintedWrite,
    PurgeKind, StoreError, StoreFuture, StoreResult,
};
use crate::in_hand::{Dialer, Driven};
use crate::login::{Credentials, Dialled, Login, Pooling, ReadAgain};
use crate::merge::{merge_entry, Outcome};
use crate::model::{
    DirectoryChange, DirectoryOutcome, DirectoryUpsert, StoredEntry,
};
use crate::origin::{
    fence_lock_name, fenced, AdoptOptions, Adopted, Holder, Origin,
    OriginClaim, OriginEngine, ScopeClaim, ORIGIN_RETAIN_MS, ORIGIN_SCOPE,
};
use crate::schema::POSTGRES;
use crate::shadow::{AppconfigDelta, RealmsDelta};
use crate::side::{filed, IndexRow, SessionIndex, SESSIONS_HANDLE};

#[path = "sealed_postgres.rs"]
mod sealed;

/// The database's clock, in milliseconds.
const DB_NOW: &str = crate::dialect::POSTGRES_NOW;

/// The schema this driver speaks: `postgres/schema.sql` as the Node
/// service of the same release creates it, read from the model
/// (`schema.rs`), so a store a 1.x install wrote is the store this runtime
/// opens (rcbj, 2026-11-14: the cutover upgrades in place). Its version is
/// written to `sts_schema` on every open, as Node writes it; `ON CONFLICT
/// DO NOTHING` makes the script's row and this one harmless together.
pub const SCHEMA_VERSION: i32 = POSTGRES.version;

const ENTRY_COLUMNS: &str = crate::columns!(
    POSTGRES,
    "sts_ldap_entries",
    realm,
    dn_key,
    dn,
    attrs,
    origin,
    created_at,
    modified_at
);

/// What a statement writes to `sts_cluster_secrets`.
const SECRET_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_cluster_secrets",
    name,
    material,
    created_by,
    created_at
);
/// What a statement writes to `sts_changes`.
const CHANGE_WRITE: &str =
    crate::written!(POSTGRES, "sts_changes", origin, kind, realm, key, txn);
/// What a statement writes to `sts_ldap_entries`.
const ENTRY_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_ldap_entries",
    realm,
    dn_key,
    dn,
    attrs,
    origin,
    created_at,
    modified_at,
    name_keys,
    mail_keys,
    uuid_keys,
    class_keys,
    value_keys,
    attr_names,
    dek_keys
);
/// What a statement writes to `sts_keys`.
const KEY_WRITE: &str =
    crate::written!(POSTGRES, "sts_keys", realm, material, written_at);
/// What a statement writes to `sts_minted`.
const MINTED_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_minted",
    handle,
    realm,
    key,
    body,
    written_at,
    expires_at,
    key_sealed
);
/// What a statement writes to `sts_schema`.
const SCHEMA_WRITE: &str = crate::written!(POSTGRES, "sts_schema", version);
/// What a statement writes to `sts_realms`.
const REALM_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_realms",
    id,
    name,
    description,
    created_at,
    overrides,
    domain,
    retiring_at
);
/// What a statement writes to `sts_appconfig`.
const APPCONFIG_WRITE: &str =
    crate::written!(POSTGRES, "sts_appconfig", key, value);
/// What a statement writes to `sts_cluster_nodes`.
const NODE_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_cluster_nodes",
    node_id,
    name,
    mode,
    version,
    fingerprint,
    started_at,
    heartbeat_at,
    expires_at,
    info
);
/// What a statement writes to `sts_cluster_leases`.
const LEASE_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_cluster_leases",
    name,
    holder,
    token,
    acquired_at,
    expires_at
);
/// What a statement writes to `sts_used_assertions`.
const USED_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_used_assertions",
    realm,
    key,
    format,
    used_as,
    issuer,
    identifier,
    client_id,
    subject,
    state,
    reservation,
    origin,
    used_at,
    spent_at,
    expires_at
);
/// What a used-assertion read answers (`usedRowFrom()`).
const USED_READ: &str = "format, used_as, issuer, identifier, client_id, \
    subject, state, origin, used_at, spent_at, expires_at";

fn used_row_of(
    realm: &str,
    key: &str,
    r: &Row,
) -> crate::driver::UsedAssertionRow {
    crate::driver::UsedAssertionRow {
        realm: realm.to_string(),
        key: key.to_string(),
        format: r.get("format"),
        used_as: r.get("used_as"),
        issuer: r.get("issuer"),
        identifier: r.get("identifier"),
        client_id: r.get("client_id"),
        subject: r.get("subject"),
        state: r.get("state"),
        reservation: String::new(),
        origin: r.get("origin"),
        used_at: r.get("used_at"),
        spent_at: r.get("spent_at"),
        expires_at: r.get("expires_at"),
    }
}

/// What a statement writes to `sts_cluster_counters`.
const COUNTER_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_cluster_counters",
    scope,
    realm,
    key,
    value,
    origin,
    updated_at
);
/// What a statement writes to `sts_cluster_windows`.
const WINDOW_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_cluster_windows",
    scope,
    realm,
    key,
    count,
    window_ends_at,
    origin
);
/// What a statement writes to `sts_cluster_claims`.
const CLAIM_WRITE: &str = crate::written!(
    POSTGRES,
    "sts_cluster_claims",
    scope,
    realm,
    key,
    reservation,
    origin,
    claimed_at,
    expires_at
);

/// The triggers that keep the directory's counts (`postgres/schema.sql`).
const COUNT_TRIGGERS: [&str; 10] = [
    "sts_ldap_entries_count_insert",
    "sts_ldap_entries_count_update",
    "sts_ldap_entries_count_delete",
    "sts_ldap_entries_count_truncate",
    "sts_ldap_count_deltas_fold_sharded",
    "sts_ldap_entries_dek_insert",
    "sts_ldap_entries_dek_update",
    "sts_ldap_entries_dek_delete",
    "sts_ldap_entries_dek_truncate",
    "sts_ldap_dek_deltas_fold_sharded",
];

/// `sts_sessions`' fifteen columns (`SESSION_INDEX_UPSERT`).
pub(crate) const SESSION_COLUMNS: &str = crate::written!(
    POSTGRES,
    "sts_sessions",
    realm,
    key,
    expires_at,
    last_seen_at,
    started_at,
    subject_key,
    username_key,
    chosen,
    authenticated,
    kind,
    rp_surface,
    parent_key,
    backs_console,
    credential_key,
    partner_relationship
);

/// `sts_minted_index`'s five (`MINTED_INDEX_INSERT`).
pub(crate) const INDEX_COLUMNS: &str = crate::written!(
    POSTGRES,
    "sts_minted_index",
    handle,
    realm,
    index_key,
    key,
    sort_at
);

/// The engine's failure as a store failure, and what may be done about it
/// (`dialect.isRetryable()`, `dialect.isPermanentDataError()`).
// Hot path (a value is built): no span.
pub(crate) fn err<E: std::fmt::Display + 'static>(e: E) -> StoreError {
    let any: &dyn std::any::Any = &e;
    let engine = any.downcast_ref::<tokio_postgres::Error>();
    let fault = engine.and_then(tokio_postgres::Error::code).map_or(
        Fault::Other,
        |code| match code.code() {
            "40P01" | "40001" => Fault::Conflict,
            c if c.starts_with("22") => Fault::Permanent,
            _ => Fault::Other,
        },
    );
    if engine.is_some_and(|e| e.code() == Some(&SqlState::QUERY_CANCELED)) {
        crate::login::cancelled(&e);
    }
    // The client library says "db error" and no more; the server's own
    // sentence is what an operator can act on.
    let said = engine
        .and_then(tokio_postgres::Error::as_db_error)
        .map(|d| format!("{} ({})", d.message(), d.code().code()));
    StoreError::of(fault, said.unwrap_or_else(|| e.to_string()))
}

/// Whether a failed COMMIT leaves unknown what became of it: no SQLSTATE
/// (the connection went), a connection exception, or the server ending the
/// session or the statement. Any other error the server sent is its answer:
/// rolled back.
fn answer_lost(e: &tokio_postgres::Error) -> bool {
    match e.code().map(tokio_postgres::error::SqlState::code) {
        None => true,
        Some(c) => {
            c.starts_with("08")
                || matches!(c, "57P01" | "57P02" | "57P03" | "57014")
        }
    }
}

/// Whether the server refused the login itself (`isLoginRefusal()`).
fn login_refused(e: &tokio_postgres::Error) -> bool {
    e.code().is_some_and(|c| {
        *c == SqlState::INVALID_PASSWORD
            || *c == SqlState::INVALID_AUTHORIZATION_SPECIFICATION
    })
}

/// Whether the time for making a connection ran out.
fn timed_out(e: &tokio_postgres::Error) -> bool {
    let of = std::error::Error::source(e);
    of.and_then(|e| e.downcast_ref::<std::io::Error>())
        .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
}

/// What of a connection does not change while the service runs.
struct How {
    verify_tls: bool,
    ca_files: Vec<std::path::PathBuf>,
    pooling: Pooling,
    /// `Login::bound_statements`, in milliseconds.
    bound: AtomicU64,
    /// Every connection there is, of the pools of before as well.
    driven: Driven,
}

/// A pool, and how its connections are made: a close that has to end some on
/// the server makes one more.
struct Dials {
    pool: Pool,
    dialer: Dialer,
    config: tokio_postgres::Config,
}

impl How {
    /// A pool of connections made with these credentials.
    fn pool(&self, with: &Credentials) -> StoreResult<Dials> {
        let (url, verify_chain, verify_hostname) =
            postgres_dial_options(&with.url, self.verify_tls)?;
        let mut config: tokio_postgres::Config = url.parse().map_err(err)?;
        config.ssl_mode(tokio_postgres::config::SslMode::Require);
        config.connect_timeout(self.pooling.connect);
        let bound = self.bound.load(Ordering::Acquire);
        if bound > 0 {
            let own = config.get_options().unwrap_or("").to_string();
            config.options(format!("{own} -c statement_timeout={bound}"));
        }
        let mut tls = SslConnector::builder(SslMethod::tls()).map_err(err)?;
        for file in &self.ca_files {
            tls.set_ca_file(file).map_err(err)?;
        }
        if !verify_chain {
            tls.set_verify(SslVerifyMode::NONE);
        }
        if let Some(client) = &with.client {
            client.present(&mut tls).map_err(err)?;
        }
        let mut connector = MakeTlsConnector::new(tls.build());
        if !verify_hostname {
            connector.set_callback(|c, _| {
                c.set_verify_hostname(false);
                Ok(())
            });
        }
        let dialer = Dialer {
            dials: Arc::new(ConfigConnectImpl { tls: connector }),
            driven: self.driven.clone(),
        };
        let manager = Manager::from_connect(
            config.clone(),
            dialer.clone(),
            ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            },
        );
        let pool = Pool::builder(manager)
            .runtime(Runtime::Tokio1)
            .max_size(self.pooling.connections.max(2))
            .wait_timeout(Some(self.pooling.wait))
            // Past the connection's own limit, whose words are the better.
            .create_timeout(Some(self.pooling.connect + Duration::from_secs(1)))
            .build()
            .map_err(err)?;
        Ok(Dials {
            pool,
            dialer,
            config,
        })
    }
}

/// The postgres store.
pub struct PostgresDriver {
    pool: Dialled<Dials>,
    /// How each pool is made, whatever its credentials are.
    how: How,
    /// When idle connections were last looked for, since `began`.
    began: Instant,
    swept: AtomicU64,
    /// This process's name in the change log, and the claim on a stable
    /// one (`origin.rs`).
    pub(crate) origin: Origin,
    /// The data keys entries are sealed under (#391), adopted when the
    /// keystore starts; held weakly, because the keystore holds this
    /// driver. Until then, and where nothing durable seals, the plaintext
    /// form.
    keys: crate::codec::EntryKeys,
    /// What numbers this process's transactions in the change log, and what
    /// its lost COMMITs came to (`commit.rs`).
    pub(crate) txns: TxnNumbers,
    commits: CommitCounts,
    /// The key rows waiting for a transaction.
    waiting_keys: KeyQueue,
    /// Which realms the store is asked about before a row of theirs.
    asked: crate::realm_rows::Asked,
}

/// The advisory lock two joining nodes serialise on (`JOIN_LOCK`).
const JOIN_LOCK: i64 = 460046;

/// A membership row dead longer than this is swept at a join
/// (`DEAD_NODE_RETENTION_MS`).
pub(crate) const DEAD_NODE_RETENTION_MS: i64 = 24 * 60 * 60 * 1000;

/// One live node in another mode, as `describeDiffering()` names it.
#[tracing::instrument(level = "debug")]
pub(crate) fn differing_of(
    name: &str,
    id: &str,
    mode: &str,
    version: &str,
) -> String {
    format!(
        "{} ({}, {}, {})",
        name,
        id,
        mode,
        if version.is_empty() {
            "unknown version"
        } else {
            version
        }
    )
}

/// `cluster.js`'s refusal of a membership (STS-CLUSTER-0002).
#[tracing::instrument(level = "debug")]
pub(crate) fn refused_join(mode: &str, differing: &[String]) -> String {
    format!(
        "{}cluster: this node ({}) was refused membership: {}. Every node against one store must run the same \
         cluster mode.",
        tag(codes::STS_CLUSTER_0002),
        mode,
        differing.join("; ")
    )
}

/// The channel a commit's NOTIFY goes out on, so another process pulls at
/// once; the poll is the contract, the nudge only makes it prompt.
const CHANNEL: &str = "sts_ldap_change";

/// Change-log rows per INSERT statement.
const CHANGE_ROWS_PER_STATEMENT: usize = 500;

/// `dialOptions(url, verifyTls, ca)` for PostgreSQL (#273, #951): every
/// connection is TLS, so a string whose `sslmode` is `disable` or `allow`
/// is REFUSED (`STS-STORE-0078`), and so is one that is not a
/// `postgres://` URL, since whether it would be dialled in the clear
/// cannot be told. `sslmode`, `ssl` and `ssl-mode` are STRIPPED before the
/// string reaches the client — tokio-postgres knows no `verify-ca` or
/// `verify-full` and refuses the whole string over them — and decide what
/// is verified: `verify-ca` and `verify-full` VERIFY whatever the setting
/// says (rcbj), `verify-ca` the chain without the host name; anything else
/// leaves it to `verify_tls`. Answers the stripped string, whether the
/// chain is verified, and whether the host name is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn postgres_dial_options(
    url: &str,
    verify_tls: bool,
) -> StoreResult<(String, bool, bool)> {
    let refuse = |why: &str| {
        StoreError::new(format!(
            "{}persistence: the database connection string is not dialled: {} (#273).",
            tag(codes::STS_STORE_0078),
            why
        ))
    };
    let (head, query) = match url.find('?') {
        Some(at) => (&url[..at], &url[at + 1..]),
        None => (url, ""),
    };
    let mut sslmode = String::new();
    let mut kept: Vec<&str> = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let (k, v) =
            (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase());
        if k == "sslmode" && (v == "disable" || v == "allow") {
            return Err(refuse(
                "its sslmode asks for a connection in the clear, which this service never opens; use \
                 sslmode=require, or leave sslmode out",
            ));
        }
        match k.as_str() {
            "sslmode" => sslmode = v,
            "ssl" | "ssl-mode" => {}
            _ => kept.push(pair),
        }
    }
    let lower = head.to_ascii_lowercase();
    if !(lower.starts_with("postgres://") || lower.starts_with("postgresql://"))
    {
        return Err(refuse(
            "it is not a postgres:// URL, so whether it would be dialled in the clear cannot be told; write \
             it as a URL",
        ));
    }
    let verify_chain =
        sslmode == "verify-ca" || sslmode == "verify-full" || verify_tls;
    let verify_hostname = sslmode != "verify-ca" && verify_chain;
    let stripped = if kept.is_empty() {
        head.to_string()
    } else {
        format!("{}?{}", head, kept.join("&"))
    };
    Ok((stripped, verify_chain, verify_hostname))
}

impl PostgresDriver {
    /// A pool of at most `pool_max` connections to `url`, over TLS.
    pub fn new(
        url: &str,
        verify_tls: bool,
        pool_max: usize,
    ) -> StoreResult<PostgresDriver> {
        PostgresDriver::with_ca_files(url, verify_tls, &[], pool_max)
    }

    /// The same, verifying the server against the database's own trust
    /// anchors as well (`persistence.databaseTlsCaFile`: the file, or each
    /// `.crt` and `.pem` file of the directory it names, which the
    /// composition root lists). Node trusts them IN PLACE of the default
    /// store; OpenSSL here adds them to it, since replacing the store means
    /// building one, which is the crypto module's (`sts-guards`' third
    /// guard) — a difference only where the platform's store would also
    /// vouch for the database's certificate.
    #[tracing::instrument(level = "debug", skip(url))]
    pub fn with_ca_files(
        url: &str,
        verify_tls: bool,
        ca_files: &[std::path::PathBuf],
        pool_max: usize,
    ) -> StoreResult<PostgresDriver> {
        let how = How {
            verify_tls,
            ca_files: ca_files.to_vec(),
            pooling: Pooling::of(pool_max),
            bound: AtomicU64::default(),
            driven: Driven::default(),
        };
        let with = Credentials {
            url: url.to_string(),
            client: None,
        };
        let pool = how.pool(&with)?;
        Ok(PostgresDriver {
            pool: Dialled::new(with, pool),
            how,
            began: Instant::now(),
            swept: AtomicU64::default(),
            origin: Origin::new()?,
            keys: crate::codec::EntryKeys::default(),
            txns: TxnNumbers::new()?,
            commits: CommitCounts::default(),
            waiting_keys: KeyQueue::default(),
            asked: crate::realm_rows::Asked::default(),
        })
    }

    /// Records what a transaction changed in the change log, and nudges the
    /// other processes (`recordChanges()`). Answers the server process it
    /// ran on, which is what a lost COMMIT is asked about; `None` when the
    /// transaction changed nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn record_changes(
        &self,
        tx: &deadpool_postgres::Transaction<'_>,
        rows: &Changes,
        txn: i64,
    ) -> StoreResult<Option<i64>> {
        let rows = &rows.0;
        if rows.is_empty() {
            return Ok(None);
        }
        let origin = self.origin.id();
        for chunk in rows.chunks(CHANGE_ROWS_PER_STATEMENT) {
            let kinds: Vec<&str> = chunk.iter().map(|r| r.0).collect();
            let realms: Vec<&str> =
                chunk.iter().map(|r| r.1.as_str()).collect();
            let keys: Vec<&str> = chunk.iter().map(|r| r.2.as_str()).collect();
            tx.execute(
                &format!(
                    "INSERT INTO sts_changes ({change_write}) SELECT $1, k, \
                     r, y, $5 FROM unnest($2::text[], $3::text[], \
                     $4::text[]) WITH ORDINALITY AS u(k, r, y, n) ORDER BY n",
                    change_write = CHANGE_WRITE
                ),
                &[&origin, &kinds, &realms, &keys, &txn],
            )
            .await
            .map_err(err)?;
        }
        // EACH KIND ONCE, wherever it is in the list: a payload over 8000
        // bytes fails the transaction, and minted rows of both kinds
        // alternate.
        let mut kinds: Vec<&str> = rows.iter().map(|r| r.0).collect();
        kinds.sort_unstable();
        kinds.dedup();
        let payload =
            json!({ "from": origin, "kinds": kinds, "rows": rows.len() })
                .to_string();
        let row = tx
            .query_one(
                "SELECT pg_notify($1, $2), pg_backend_pid() AS pid",
                &[&CHANNEL, &payload],
            )
            .await
            .map_err(err)?;
        Ok(Some(i64::from(row.get::<_, i32>("pid"))))
    }

    // Hot path (every statement): no span.
    pub(crate) async fn client(
        &self,
    ) -> StoreResult<deadpool_postgres::Object> {
        let was = self.pool.now();
        let e = match was.pool.pool.get().await {
            Ok(client) => {
                self.let_go_of_idle(&was.pool.pool);
                return Ok(client);
            }
            Err(e) => e,
        };
        let refused = match &e {
            PoolError::Backend(e) => login_refused(e),
            // Replaced by another while this one was waited for, or stopped.
            PoolError::Closed => false,
            _ => return Err(self.met(e)),
        };
        match self.pool.instead_of(&was, refused).await {
            Some(now) => now.pool.pool.get().await.map_err(|e| self.met(e)),
            None => Err(self.met(e)),
        }
    }

    /// Why there is no connection, with the setting that is its limit: the
    /// library says that a time ran out and not which.
    // Hot path (a refusal is built, not entered): no span.
    fn met(&self, e: PoolError) -> StoreError {
        let pooling = &self.how.pooling;
        match &e {
            PoolError::Timeout(TimeoutType::Wait) => err(pooling.none_free()),
            PoolError::Timeout(_) => err(pooling.not_made()),
            PoolError::Backend(own) if timed_out(own) => {
                err(pooling.not_made())
            }
            _ => err(e),
        }
    }

    /// The connections nobody has used for `persistence.idleTimeoutMs`,
    /// looked for as one is taken: the change log is read all the time.
    // Hot path (every statement): no span.
    fn let_go_of_idle(&self, pool: &Pool) {
        let idle = self.how.pooling.idle;
        let now = self.began.elapsed().as_millis() as u64;
        let last = self.swept.load(Ordering::Relaxed);
        let step = (idle.as_millis() as u64 / 4).max(1);
        let mine = now >= last + step
            && self
                .swept
                .compare_exchange(
                    last,
                    now,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok();
        if mine {
            pool.retain(|_, used| used.last_used() < idle);
        }
    }

    /// Ends these connections on the server, over one of its own: what that
    /// waits for is neither the pool nor `persistence.poolWaitMs`.
    async fn end_on_the_server(
        &self,
        now: &Arc<crate::login::Held<Dials>>,
        left: &[i32],
    ) -> StoreResult<()> {
        let ends = |of: &Dials| {
            let (dialer, config) = (of.dialer.clone(), of.config.clone());
            let left = left.to_vec();
            async move { dialer.end_on_the_server(&config, &left).await }
        };
        let e = match ends(&now.pool).await {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        // The password may have been changed since the last connection.
        match self.pool.instead_of(now, login_refused(&e)).await {
            Some(next) => ends(&next.pool).await.map_err(err),
            None => Err(err(e)),
        }
    }

    /// How many wait for one that is free.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.pool.now().pool.pool.status().waiting
    }

    /// How many there are, in use or not.
    #[cfg(test)]
    pub(crate) fn connections(&self) -> usize {
        self.pool.now().pool.pool.status().size
    }

    /// The same with other bounds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pooled(mut self, pooling: Pooling) -> StoreResult<PostgresDriver> {
        self.how.pooling = pooling;
        self.dial_with(self.credentials())?;
        Ok(self)
    }

    /// The codec over the adopted data keys (`entryCodec`).
    fn codec(&self) -> StoreResult<EntryCodec> {
        self.keys.codec()
    }

    fn entry_of(codec: &EntryCodec, row: &Row) -> Option<StoredEntry> {
        let attrs: Json = row.get("attrs");
        let key: String = row.get("dn_key");
        let attributes = codec.open_attributes(&key, &attrs)?;
        let created: Option<String> = row.get("created_at");
        let modified: Option<String> = row.get("modified_at");
        let origin: Option<String> = row.get("origin");
        let created = created.filter(|c| !c.is_empty());
        Some(StoredEntry {
            dn: row.get("dn"),
            attributes,
            origin: origin.filter(|o| !o.is_empty()),
            modified_at: modified
                .filter(|m| !m.is_empty())
                .or_else(|| created.clone()),
            created_at: created,
        })
    }

    /// One entry written (`entryParams()`): the attributes sealed, the six
    /// lookups, and `dek_keys` (#623) from the attributes as written and
    /// the blob they were sealed in.
    async fn write_entry(
        codec: &EntryCodec,
        tx: &deadpool_postgres::Transaction<'_>,
        realm: &str,
        key: &str,
        entry: &StoredEntry,
        insert_only: bool,
    ) -> StoreResult<u64> {
        let index = codec.index_of(&entry.attributes);
        let attrs = codec.seal_attributes(realm, key, &entry.attributes)?;
        let dek_keys = EntryCodec::dek_keys_of(&entry.attributes, &attrs);
        let conflict = if insert_only {
            "ON CONFLICT (realm, dn_key) DO NOTHING"
        } else {
            "ON CONFLICT (realm, dn_key) DO UPDATE SET dn = EXCLUDED.dn, attrs = EXCLUDED.attrs, origin = \
             EXCLUDED.origin, created_at = EXCLUDED.created_at, modified_at = EXCLUDED.modified_at, name_keys = \
             EXCLUDED.name_keys, mail_keys = EXCLUDED.mail_keys, uuid_keys = EXCLUDED.uuid_keys, class_keys = \
             EXCLUDED.class_keys, value_keys = EXCLUDED.value_keys, attr_names = EXCLUDED.attr_names, dek_keys = \
             EXCLUDED.dek_keys"
        };
        let sql = format!(
            "INSERT INTO sts_ldap_entries ({entry_write}) VALUES ($1, $2, $3, $4, $5, $6, $7, \
             $8, $9, $10, $11, $12, $13, $14) {}",
            conflict,
                        entry_write = ENTRY_WRITE
        );
        tx.execute(
            &sql,
            &[
                &realm,
                &key,
                &entry.dn,
                &attrs,
                &entry.origin,
                &entry.created_at,
                &entry.modified_at,
                &json!(index.name_keys),
                &json!(index.mail_keys),
                &json!(index.uuid_keys),
                &json!(index.class_keys),
                &json!(index.value_keys),
                &json!(index.attr_names),
                &dek_keys,
            ],
        )
        .await
        .map_err(err)
    }

    /// One upsert, merged against what the store holds (`settle()`).
    async fn settle(
        codec: &EntryCodec,
        tx: &deadpool_postgres::Transaction<'_>,
        row: &DirectoryUpsert,
        theirs: Option<StoredEntry>,
        again: bool,
        outcomes: &mut Vec<DirectoryOutcome>,
    ) -> StoreResult<()> {
        let base = row
            .base
            .as_deref()
            .and_then(|b| serde_json::from_str::<Json>(b).ok())
            .and_then(|b| crate::merge::entry_of_json(&b));
        let verdict =
            merge_entry(base.as_ref(), Some(&row.entry), theirs.as_ref());
        let record = |outcomes: &mut Vec<DirectoryOutcome>| {
            outcomes.push(DirectoryOutcome {
                realm: row.realm.clone(),
                key: row.key.clone(),
                outcome: verdict.outcome,
                entry: verdict.entry.clone(),
            })
        };
        match verdict.outcome {
            Outcome::Theirs | Outcome::Deleted => {
                record(outcomes);
                return Ok(());
            }
            Outcome::Merged => record(outcomes),
            Outcome::Mine => {}
        }
        let Some(entry) = verdict.entry.as_ref() else {
            return Ok(());
        };
        if theirs.is_some() {
            PostgresDriver::write_entry(
                codec, tx, &row.realm, &row.key, entry, false,
            )
            .await?;
            return Ok(());
        }
        let inserted = PostgresDriver::write_entry(
            codec, tx, &row.realm, &row.key, entry, true,
        )
        .await?;
        if inserted > 0 {
            return Ok(());
        }
        if !again {
            PostgresDriver::write_entry(
                codec, tx, &row.realm, &row.key, entry, false,
            )
            .await?;
            return Ok(());
        }
        // Another node inserted it since the lock was asked for: merged
        // against what it wrote, once.
        let found = tx
            .query_opt(
                &format!("SELECT {} FROM sts_ldap_entries WHERE realm = $1 AND dn_key = $2 FOR UPDATE", ENTRY_COLUMNS),
                &[&row.realm, &row.key],
            )
            .await
            .map_err(err)?;
        outcomes.retain(|o| !(o.realm == row.realm && o.key == row.key));
        let now = found
            .as_ref()
            .and_then(|f| PostgresDriver::entry_of(codec, f));
        Box::pin(PostgresDriver::settle(codec, tx, row, now, false, outcomes))
            .await
    }
}

impl PostgresDriver {
    /// One `sts_sessions` row upserted (`SESSION_INDEX_UPSERT`), in the
    /// flush's transaction.
    async fn index_session(
        tx: &deadpool_postgres::Transaction<'_>,
        realm: &str,
        key: &str,
        index: &SessionIndex,
    ) -> StoreResult<()> {
        let i = index.params();
        let sql = format!(
            "INSERT INTO sts_sessions ({}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, \
             $15) ON CONFLICT (realm, key) DO UPDATE SET expires_at = EXCLUDED.expires_at, last_seen_at = \
             EXCLUDED.last_seen_at, started_at = EXCLUDED.started_at, subject_key = EXCLUDED.subject_key, \
             username_key = EXCLUDED.username_key, chosen = EXCLUDED.chosen, authenticated = \
             EXCLUDED.authenticated, kind = EXCLUDED.kind, rp_surface = EXCLUDED.rp_surface, parent_key = \
             EXCLUDED.parent_key, backs_console = EXCLUDED.backs_console, credential_key = \
             EXCLUDED.credential_key, partner_relationship = EXCLUDED.partner_relationship",
            SESSION_COLUMNS
        );
        tx.execute(
            &sql,
            &[
                &realm,
                &key,
                &i.expires_at,
                &i.last_seen_at,
                &i.started_at,
                &i.subject_key,
                &i.username_key,
                &i.chosen,
                &i.authenticated,
                &i.kind,
                &i.rp_surface,
                &i.parent_key,
                &i.backs_console,
                &i.credential_key,
                &i.partner_relationship,
            ],
        )
        .await
        .map_err(err)?;
        Ok(())
    }

    /// An ended session's row removed (`SESSION_INDEX_DELETE`).
    async fn unindex_session(
        tx: &deadpool_postgres::Transaction<'_>,
        realm: &str,
        key: &str,
    ) -> StoreResult<()> {
        tx.execute(
            "DELETE FROM sts_sessions WHERE realm = $1 AND key = $2",
            &[&realm, &key],
        )
        .await
        .map_err(err)?;
        Ok(())
    }

    /// A row's index rows replaced by `rows` (MINTED_FLUSH's `ixd` and
    /// `ixi`): a row filed again is KEPT, its `sort_at` updated in place
    /// where it moved, and the rest deleted. An empty `rows` removes them.
    async fn refile(
        tx: &deadpool_postgres::Transaction<'_>,
        at: (&str, &str, &str),
        rows: &[IndexRow],
    ) -> StoreResult<()> {
        let (handle, realm, key) = at;
        let keep: Vec<&str> =
            rows.iter().map(|r| r.index_key.as_str()).collect();
        tx.execute(
            "DELETE FROM sts_minted_index WHERE handle = $1 AND realm = $2 AND key = $3 AND NOT (index_key = \
             ANY($4::text[]))",
            &[&handle, &realm, &key, &keep],
        )
        .await
        .map_err(err)?;
        if rows.is_empty() {
            return Ok(());
        }
        let mut sorted: Vec<&IndexRow> = rows.iter().collect();
        sorted.sort();
        let h: Vec<&str> = sorted.iter().map(|r| r.handle.as_str()).collect();
        let r: Vec<&str> = sorted.iter().map(|r| r.realm.as_str()).collect();
        let i: Vec<&str> =
            sorted.iter().map(|r| r.index_key.as_str()).collect();
        let k: Vec<&str> = sorted.iter().map(|r| r.key.as_str()).collect();
        let at: Vec<Option<i64>> = sorted.iter().map(|r| r.sort_at).collect();
        let sql = format!(
            "INSERT INTO sts_minted_index ({}) SELECT u.h, u.r, u.i, u.k, u.s FROM unnest($1::text[], \
             $2::text[], $3::text[], $4::text[], $5::bigint[]) AS u(h, r, i, k, s) ORDER BY u.h, u.r, u.i, u.k \
             ON CONFLICT (handle, realm, index_key, key) DO UPDATE SET sort_at = EXCLUDED.sort_at WHERE \
             sts_minted_index.sort_at IS DISTINCT FROM EXCLUDED.sort_at",
            INDEX_COLUMNS
        );
        tx.execute(&sql, &[&h, &r, &i, &k, &at])
            .await
            .map_err(err)?;
        Ok(())
    }
}

/// What the store lacks of the model: a table named once, a column as
/// `table.column`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn missing_of(
    schema: &crate::schema::Schema,
    held: &std::collections::HashSet<(String, String)>,
) -> Vec<String> {
    let mut out = Vec::new();
    for table in schema.tables {
        if !held.iter().any(|(t, _)| t == table.name) {
            out.push(table.name.to_string());
            continue;
        }
        for column in table.columns {
            if !held
                .contains(&(table.name.to_string(), column.name.to_string()))
            {
                out.push(format!("{}.{}", table.name, column.name));
            }
        }
    }
    out
}

/// How long a liveness renewal may take (`renewalBoundMs()`): a third of
/// the lifetime, between a quarter of a second and two seconds.
// Hot path (every entry written, every beat): no span.
pub(crate) fn renewal_bound_ms(ttl_ms: f64) -> u64 {
    let ttl = if ttl_ms > 0.0 { ttl_ms } else { 30_000.0 }.max(1000.0);
    ((ttl / 3.0).floor()).clamp(250.0, 2000.0) as u64
}

/// What a delete leaves in a tombstoned store's row.
pub const TOMBSTONE: &str = "$tombstone$1";

fn minted_row(row: &Row) -> MintedRow {
    let key_sealed: Option<String> = row.get("key_sealed");
    MintedRow {
        handle: row.get("handle"),
        realm: row.get("realm"),
        key: row.get("key"),
        key_sealed: key_sealed.unwrap_or_default(),
        body: row.get("body"),
        written_at: row.get::<_, Option<i64>>("written_ms").unwrap_or(0),
        expires_at: row.get("expires_at"),
    }
}

impl Login for PostgresDriver {
    fn credentials(&self) -> Credentials {
        self.pool.now().with.clone()
    }

    fn dial_with(&self, next: Credentials) -> StoreResult<()> {
        let dials = self.how.pool(&next)?;
        let shut = |of: &Dials| of.pool.close();
        shut(&self.pool.replace(next, dials, shut).pool);
        Ok(())
    }

    fn bound_statements(&self, ms: u64) -> StoreResult<()> {
        self.how.bound.store(ms, Ordering::Release);
        self.dial_with(self.credentials())
    }

    fn try_login<'a>(&'a self, with: &'a Credentials) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let dials = self.how.pool(with)?;
            let client = dials.pool.get().await.map_err(err)?;
            client.simple_query("SELECT 1").await.map_err(err)?;
            Ok(())
        })
    }

    fn read_again_with(&self, read: ReadAgain) {
        self.pool.read_again_with(read);
    }
}

impl Driver for PostgresDriver {
    fn sealed_engine(&self) -> Option<&dyn crate::sealed_rows::SealedEngine> {
        Some(self)
    }

    fn login(&self) -> Option<&dyn Login> {
        Some(self)
    }

    fn name(&self) -> &'static str {
        "postgres"
    }

    fn dialect(&self) -> Option<&'static dyn crate::dialect::Dialect> {
        Some(&crate::dialect::Postgres)
    }

    fn adopt_data_keys(&self, keys: &Arc<crate::keystore::DataKeys>) {
        self.keys.adopt(keys);
    }

    fn follow_realms(&self, of: crate::realm_rows::RealmsOf) {
        self.asked.follow(of);
    }

    fn load_keys(&self) -> StoreFuture<'_, Vec<(String, String)>> {
        Box::pin(async move {
            let client = self.client().await?;
            let rows = client
                .query("SELECT realm, material FROM sts_keys", &[])
                .await
                .map_err(err)?;
            Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
        })
    }

    // A TRANSACTION WITH A CHANGE ROW (#46): a node that never heard of a
    // key write went on using what it had.
    fn save_keys<'a>(
        &'a self,
        realm: &'a str,
        material: &'a str,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let material = material.to_string();
            let merge: KeyMerge = Arc::new(move |_| Ok(Some(material.clone())));
            self.merge_keys(realm, merge).await?;
            Ok(())
        })
    }

    fn merges_keys(&self) -> bool {
        true
    }

    fn shares_secrets(&self) -> bool {
        true
    }

    // FIRST WRITER WINS (`ensureSharedSecret()`): the offer, then the row,
    // `created_at` the database's clock in milliseconds as Node's
    // `dialect.now()` writes it.
    fn ensure_shared_secret<'a>(
        &'a self,
        name: &'a str,
        material: &'a str,
    ) -> StoreFuture<'a, Option<crate::driver::SharedSecretRow>> {
        Box::pin(async move {
            let client = self.client().await?;
            let origin = self.origin.id();
            let inserted = client
                .execute(
                    &format!(
                        "INSERT INTO sts_cluster_secrets ({}) VALUES ($1, $2, $3, \
                         (extract(epoch from clock_timestamp()) * 1000)::bigint) \
                         ON CONFLICT (name) DO NOTHING",
                        SECRET_WRITE
                    ),
                    &[&name, &material, &origin],
                )
                .await
                .map_err(err)?;
            let rows = client
                .query(
                    "SELECT material, created_by, created_at FROM \
                     sts_cluster_secrets WHERE name = $1",
                    &[&name],
                )
                .await
                .map_err(err)?;
            Ok(rows.first().map(|r| crate::driver::SharedSecretRow {
                material: r.get(0),
                created_by: r.get(1),
                created_at: r.get(2),
                offered: inserted > 0,
            }))
        })
    }

    fn holds_used_assertions(&self) -> bool {
        true
    }

    // `claimUsedAssertion()`: ONE statement — inserted where the realm is
    // under its cap, an EXPIRED row with the key replaced, a live one left
    // (nothing returned). Only on that answer is the store asked again, to
    // say which of the two refusals it was and whose row it is.
    fn claim_used_assertion<'a>(
        &'a self,
        row: &'a crate::driver::UsedAssertionRow,
        cap: i64,
        now_ms: i64,
    ) -> StoreFuture<'a, Option<crate::driver::UsedClaim>> {
        Box::pin(async move {
            let client = self.client().await?;
            let won = client
                .query_opt(
                    &format!(
                        "INSERT INTO sts_used_assertions ({w}) SELECT \
                         $1::text, $2::text, $3::text, $4::text, $5::text, \
                         $6::text, $7::text, $8::text, $9::text, $10::text, \
                         $11::text, $12::bigint, $13::bigint, $14::bigint \
                         WHERE (SELECT count(*) FROM sts_used_assertions \
                         WHERE realm = $1::text AND expires_at >= \
                         $15::bigint) < $16::bigint ON CONFLICT (realm, key) \
                         DO UPDATE SET format = EXCLUDED.format, used_as = \
                         EXCLUDED.used_as, issuer = EXCLUDED.issuer, \
                         identifier = EXCLUDED.identifier, client_id = \
                         EXCLUDED.client_id, subject = EXCLUDED.subject, \
                         state = EXCLUDED.state, reservation = \
                         EXCLUDED.reservation, origin = EXCLUDED.origin, \
                         used_at = EXCLUDED.used_at, spent_at = \
                         EXCLUDED.spent_at, expires_at = EXCLUDED.expires_at \
                         WHERE sts_used_assertions.expires_at < $15::bigint \
                         RETURNING key",
                        w = USED_WRITE
                    ),
                    &[
                        &row.realm,
                        &row.key,
                        &row.format,
                        &row.used_as,
                        &row.issuer,
                        &row.identifier,
                        &row.client_id,
                        &row.subject,
                        &row.state,
                        &row.reservation,
                        &row.origin,
                        &row.used_at,
                        &row.spent_at,
                        &row.expires_at,
                        &now_ms,
                        &cap,
                    ],
                )
                .await
                .map_err(err)?;
            if won.is_some() {
                return Ok(Some(crate::driver::UsedClaim {
                    claimed: true,
                    ..Default::default()
                }));
            }
            let found = client
                .query_opt(
                    &format!(
                        "SELECT {} FROM sts_used_assertions WHERE realm = $1 \
                         AND key = $2 AND expires_at >= $3",
                        USED_READ
                    ),
                    &[&row.realm, &row.key, &now_ms],
                )
                .await
                .map_err(err)?;
            let live: i64 = client
                .query_one(
                    "SELECT count(*) AS live FROM sts_used_assertions WHERE \
                     realm = $1 AND expires_at >= $2",
                    &[&row.realm, &now_ms],
                )
                .await
                .map_err(err)?
                .get("live");
            Ok(Some(crate::driver::UsedClaim {
                claimed: false,
                live,
                existing: found.map(|r| used_row_of(&row.realm, &row.key, &r)),
            }))
        })
    }

    fn settle_used_assertion<'a>(
        &'a self,
        realm: &'a str,
        key: &'a str,
        reservation: &'a str,
        spent: bool,
        at_ms: i64,
    ) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            let client = self.client().await?;
            let n = if spent {
                client
                    .execute(
                        "UPDATE sts_used_assertions SET state = 'spent', \
                         spent_at = $4 WHERE realm = $1 AND key = $2 AND \
                         reservation = $3",
                        &[&realm, &key, &reservation, &at_ms],
                    )
                    .await
            } else {
                client
                    .execute(
                        "DELETE FROM sts_used_assertions WHERE realm = $1 \
                         AND key = $2 AND reservation = $3 AND state = \
                         'reserved'",
                        &[&realm, &key, &reservation],
                    )
                    .await
            }
            .map_err(err)?;
            Ok(n)
        })
    }

    fn find_used_assertion<'a>(
        &'a self,
        realm: &'a str,
        key: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, Option<crate::driver::UsedAssertionRow>> {
        Box::pin(async move {
            let found = self
                .client()
                .await?
                .query_opt(
                    &format!(
                        "SELECT {} FROM sts_used_assertions WHERE realm = $1 \
                         AND key = $2 AND expires_at >= $3",
                        USED_READ
                    ),
                    &[&realm, &key, &now_ms],
                )
                .await
                .map_err(err)?;
            Ok(found.map(|r| used_row_of(realm, key, &r)))
        })
    }

    fn list_used_assertions<'a>(
        &'a self,
        realm: &'a str,
        asked: &'a crate::driver::UsedAsked,
    ) -> StoreFuture<'a, crate::driver::UsedPage> {
        Box::pin(async move {
            let client = self.client().await?;
            const MATCHING: &str = "FROM sts_used_assertions WHERE realm = \
                $1::text AND expires_at >= $2::bigint AND ($3::text = '' OR \
                format = $3::text) AND ($4::text = '' OR used_as = $4::text) \
                AND ($5::text = '' OR state = $5::text)";
            let rows = client
                .query(
                    &format!(
                        "SELECT key, {USED_READ} {MATCHING} ORDER BY used_at \
                         DESC LIMIT $6::bigint OFFSET $7::bigint"
                    ),
                    &[
                        &realm,
                        &asked.now_ms,
                        &asked.format,
                        &asked.used_as,
                        &asked.state,
                        &asked.limit,
                        &asked.offset,
                    ],
                )
                .await
                .map_err(err)?;
            let count = |matching: String| {
                format!("SELECT count(*) AS total {matching}")
            };
            let total = client
                .query_one(
                    &count(MATCHING.to_string()),
                    &[
                        &realm,
                        &asked.now_ms,
                        &asked.format,
                        &asked.used_as,
                        &asked.state,
                    ],
                )
                .await
                .map_err(err)?
                .get("total");
            let live = client
                .query_one(
                    "SELECT count(*) AS live FROM sts_used_assertions WHERE \
                     realm = $1 AND expires_at >= $2",
                    &[&realm, &asked.now_ms],
                )
                .await
                .map_err(err)?
                .get("live");
            let rows = rows.iter().map(|r| {
                let key: String = r.get("key");
                used_row_of(realm, &key, r)
            });
            Ok(crate::driver::UsedPage {
                rows: rows.collect(),
                total,
                live,
            })
        })
    }

    fn purge_used_assertions(&self, now_ms: i64) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            self.client()
                .await?
                .execute(
                    "DELETE FROM sts_used_assertions WHERE expires_at < $1",
                    &[&now_ms],
                )
                .await
                .map_err(err)
        })
    }

    fn shares_counters(&self) -> bool {
        true
    }

    // `advanceCounter()`: one conditional upsert under the primary key's row
    // lock. No row answered means the value held is not below the one asked.
    fn advance_counter<'a>(
        &'a self,
        scope: &'a str,
        realm: &'a str,
        key: &'a str,
        value: i64,
    ) -> StoreFuture<'a, sts_core::counters::Raised> {
        Box::pin(async move {
            let origin = self.origin.id();
            let client = self.client().await?;
            let raised = client
                .query_opt(
                    &format!(
                        "INSERT INTO sts_cluster_counters ({w}) VALUES ($1, \
                         $2, $3, $4, $5, {now}) ON CONFLICT (scope, realm, \
                         key) DO UPDATE SET value = EXCLUDED.value, origin = \
                         EXCLUDED.origin, updated_at = EXCLUDED.updated_at \
                         WHERE sts_cluster_counters.value < EXCLUDED.value \
                         RETURNING value",
                        w = COUNTER_WRITE,
                        now = DB_NOW
                    ),
                    &[&scope, &realm, &key, &value, &origin],
                )
                .await
                .map_err(err)?;
            if raised.is_some() {
                return Ok(sts_core::counters::Raised {
                    advanced: true,
                    highest: value,
                });
            }
            let held = client
                .query_opt(
                    "SELECT value FROM sts_cluster_counters WHERE scope = $1 \
                     AND realm = $2 AND key = $3",
                    &[&scope, &realm, &key],
                )
                .await
                .map_err(err)?;
            Ok(sts_core::counters::Raised {
                advanced: false,
                highest: held.map_or(0, |r| r.get::<_, i64>("value")),
            })
        })
    }

    fn shares_windows(&self) -> bool {
        true
    }

    // `countWindow()`: ONE conditional upsert — a passed window is reset
    // to a fresh one at 1, a live one incremented — under the primary
    // key's row lock, so two nodes counting one bucket at once both land.
    // "Now" is taken once, from the inserted row's own window end less the
    // span: two readings of `clock_timestamp()` in one statement are two
    // instants, which at the boundary would reset the count and keep the
    // old window.
    fn count_window<'a>(
        &'a self,
        scope: &'a str,
        realm: &'a str,
        key: &'a str,
        window_ms: i64,
    ) -> StoreFuture<'a, Option<crate::driver::WindowCount>> {
        Box::pin(async move {
            let span = window_ms.max(1);
            let origin = self.origin.id();
            let row = self
                .client()
                .await?
                .query_one(
                    &format!(
                        "INSERT INTO sts_cluster_windows ({w}) VALUES ($1, $2, \
                         $3, 1, {now} + $4::bigint, $5) ON CONFLICT (scope, \
                         realm, key) DO UPDATE SET count = CASE WHEN \
                         sts_cluster_windows.window_ends_at <= \
                         EXCLUDED.window_ends_at - $4::bigint THEN 1 ELSE \
                         sts_cluster_windows.count + 1 END, window_ends_at = \
                         CASE WHEN sts_cluster_windows.window_ends_at <= \
                         EXCLUDED.window_ends_at - $4::bigint THEN \
                         EXCLUDED.window_ends_at ELSE \
                         sts_cluster_windows.window_ends_at END, origin = \
                         EXCLUDED.origin RETURNING count, window_ends_at - \
                         {now} AS remaining",
                        w = WINDOW_WRITE,
                        now = DB_NOW
                    ),
                    &[&scope, &realm, &key, &span, &origin],
                )
                .await
                .map_err(err)?;
            Ok(Some(crate::driver::WindowCount {
                count: row.get::<_, i64>("count"),
                remaining_ms: row.get::<_, i64>("remaining").max(0),
            }))
        })
    }

    fn peek_window<'a>(
        &'a self,
        scope: &'a str,
        realm: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Option<crate::driver::WindowCount>> {
        Box::pin(async move {
            let row = self
                .client()
                .await?
                .query_opt(
                    &format!(
                        "SELECT count, window_ends_at - {now} AS remaining \
                         FROM sts_cluster_windows WHERE scope = $1 AND \
                         realm = $2 AND key = $3 AND window_ends_at > {now}",
                        now = DB_NOW
                    ),
                    &[&scope, &realm, &key],
                )
                .await
                .map_err(err)?;
            Ok(Some(match row {
                Some(r) => crate::driver::WindowCount {
                    count: r.get::<_, i64>("count"),
                    remaining_ms: r.get::<_, i64>("remaining").max(0),
                },
                None => crate::driver::WindowCount::default(),
            }))
        })
    }

    fn clear_window<'a>(
        &'a self,
        scope: &'a str,
        realm: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let n = self
                .client()
                .await?
                .execute(
                    "DELETE FROM sts_cluster_windows WHERE scope = $1 AND \
                     realm = $2 AND key = $3",
                    &[&scope, &realm, &key],
                )
                .await
                .map_err(err)?;
            Ok(n > 0)
        })
    }

    fn purge_windows(&self) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            self.client()
                .await?
                .execute(
                    &format!(
                        "DELETE FROM sts_cluster_windows WHERE \
                         window_ends_at <= {}",
                        DB_NOW
                    ),
                    &[],
                )
                .await
                .map_err(err)
        })
    }

    fn shares_claims(&self) -> bool {
        true
    }

    fn purge_claims(&self) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            self.client()
                .await?
                .execute(
                    &format!(
                        "DELETE FROM sts_cluster_claims WHERE expires_at <= \
                         {now} AND (scope <> $1 OR expires_at <= {now} - \
                         $2::bigint)",
                        now = DB_NOW
                    ),
                    &[&ORIGIN_SCOPE, &ORIGIN_RETAIN_MS],
                )
                .await
                .map_err(err)
        })
    }

    fn mints(&self) -> bool {
        true
    }

    // ONLY WHAT IS STILL WORTH HAVING (#333): the realms that exist, a
    // row's own expiry against the caller's clock (the stores computed it
    // on theirs), and a short-lived store's row with no expiry by its age.
    fn load_minted(
        &self,
        filter: MintedFilter,
    ) -> StoreFuture<'_, Vec<MintedRow>> {
        Box::pin(async move {
            let client = self.client().await?;
            let aged =
                filter.stale_before > 0 && !filter.age_handles.is_empty();
            let base = "SELECT handle, realm, key, body, (extract(epoch from written_at) * 1000)::bigint AS \
                        written_ms, expires_at, key_sealed FROM sts_minted WHERE body <> $1 AND realm = \
                        ANY($2::text[]) AND (expires_at IS NULL OR expires_at > $3)";
            let mut sql = base.to_string();
            let mut params: Vec<
                Box<dyn tokio_postgres::types::ToSql + Sync + Send>,
            > = vec![
                Box::new(TOMBSTONE),
                Box::new(filter.realms.clone()),
                Box::new(filter.now_ms),
            ];
            if aged {
                params.push(Box::new(filter.age_handles.clone()));
                params.push(Box::new(filter.stale_before as f64));
                sql.push_str(&format!(
                    " AND NOT (expires_at IS NULL AND handle = ANY(${}::text[]) AND written_at < to_timestamp(${}::float8 \
                     / 1000.0))",
                    params.len() - 1,
                    params.len()
                ));
            }
            // The stores whose expiring rows a start does not read (#883):
            // a NULL expires_at, the operational row, is still read.
            if !filter.null_expiry_handles.is_empty() {
                params.push(Box::new(filter.null_expiry_handles.clone()));
                sql.push_str(&format!(
                    " AND NOT (handle = ANY(${}::text[]) AND expires_at IS NOT NULL)",
                    params.len()
                ));
            }
            let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
                .iter()
                .map(|p| {
                    p.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync)
                })
                .collect();
            let rows = client.query(&sql, &refs).await.map_err(err)?;
            Ok(rows.iter().map(minted_row).collect())
        })
    }

    // ONE TRANSACTION FOR THE WHOLE BATCH, IN ONE ORDER BY PRIMARY KEY,
    // upserts and deletes interleaved: every transaction takes its row
    // locks in the same order, which makes a deadlock impossible rather
    // than rare. A tombstoned store's delete leaves TOMBSTONE behind and an
    // upsert of it is refused; a merging store's row is read FOR UPDATE
    // and handed to its merge.
    fn save_minted(
        &self,
        upserts: Vec<MintedWrite>,
        deletes: Vec<MintedWrite>,
    ) -> StoreFuture<'_, MintedDecided> {
        Box::pin(async move {
            let batch = FlushBatch {
                upserts,
                deletes,
                ..FlushBatch::default()
            };
            Ok(self.store(&batch).await?.minted)
        })
    }

    fn save_together<'a>(
        &'a self,
        batch: &'a FlushBatch,
    ) -> StoreFuture<'a, FlushAnswer> {
        Box::pin(self.store(batch))
    }

    fn key_queue(&self) -> Option<&KeyQueue> {
        Some(&self.waiting_keys)
    }

    fn read_minted_many(
        &self,
        refs: Vec<(String, String, String)>,
    ) -> StoreFuture<'_, Vec<MintedRow>> {
        Box::pin(async move {
            if refs.is_empty() {
                return Ok(Vec::new());
            }
            let handles: Vec<&str> =
                refs.iter().map(|r| r.0.as_str()).collect();
            let realms: Vec<&str> = refs.iter().map(|r| r.1.as_str()).collect();
            let keys: Vec<&str> = refs.iter().map(|r| r.2.as_str()).collect();
            let client = self.client().await?;
            let rows = client
                .query(
                    "SELECT m.handle, m.realm, m.key, m.body, (extract(epoch from m.written_at) * 1000)::bigint AS \
                     written_ms, m.expires_at, m.key_sealed FROM sts_minted m JOIN unnest($1::text[], $2::text[], \
                     $3::text[]) AS w(handle, realm, key) ON m.handle = w.handle AND m.realm = w.realm AND m.key = \
                     w.key WHERE m.body <> $4",
                    &[&handles, &realms, &keys, &TOMBSTONE],
                )
                .await
                .map_err(err)?;
            Ok(rows.iter().map(minted_row).collect())
        })
    }

    // `minted_queries.js`'s NEWEST, the columns a minted row is read with
    // added: an ordered walk of `sts_minted_index_sort` on the outside and
    // one primary-key probe per row inside a LATERAL with LIMIT 1, which
    // keeps the generic plan off a bitmap scan of the whole store (#820).
    fn read_minted_newest<'a>(
        &'a self,
        handle: &'a str,
        realm: &'a str,
        now_ms: i64,
        limit: i64,
    ) -> StoreFuture<'a, Vec<MintedRow>> {
        Box::pin(async move {
            let client = self.client().await?;
            let rows = client
                .query(
                    "SELECT m.handle, m.realm, m.key, m.body, m.written_ms, m.expires_at, m.key_sealed FROM \
                     sts_minted_index i CROSS JOIN LATERAL (SELECT x.handle, x.realm, x.key, x.key_sealed, x.body, \
                     (extract(epoch from x.written_at) * 1000)::bigint AS written_ms, x.expires_at FROM sts_minted \
                     x WHERE x.handle = i.handle AND x.realm = i.realm AND x.key = i.key AND x.body <> $3 AND \
                     (x.expires_at IS NULL OR x.expires_at > $4) LIMIT 1) m WHERE i.handle = $1 AND i.realm = $2 \
                     AND i.sort_at IS NOT NULL ORDER BY i.sort_at DESC, i.key DESC LIMIT $5",
                    &[
                        &handle,
                        &realm,
                        &TOMBSTONE,
                        &now_ms,
                        &crate::driver::newest_limit(limit),
                    ],
                )
                .await
                .map_err(err)?;
            Ok(rows.iter().map(minted_row).collect())
        })
    }

    fn purge_tombstones(&self, before_ms: i64) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let client = self.client().await?;
            client
                .execute(
                    "DELETE FROM sts_minted WHERE body = $1 AND written_at < to_timestamp($2::float8 / 1000.0)",
                    &[&TOMBSTONE, &(before_ms as f64)],
                )
                .await
                .map_err(err)
        })
    }

    // BOUNDED: one batch of `limit` rows by ctid, so a backlog is a few
    // short statements over several runs, never one delete holding locks
    // on the busiest table here.
    fn purge_expired_minted(
        &self,
        kind: PurgeKind,
        limit: i64,
    ) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let client = self.client().await?;
            let limit = limit.max(1);
            let wrap = |filter: &str| {
                format!(
                    "DELETE FROM sts_minted WHERE ctid = ANY(ARRAY(SELECT ctid FROM sts_minted WHERE {} LIMIT {}))",
                    filter, limit
                )
            };
            match kind {
                PurgeKind::Expired { now_ms } => {
                    client
                        .execute(&wrap("expires_at IS NOT NULL AND expires_at <= $1"), &[&now_ms])
                        .await
                }
                PurgeKind::Orphan { default_realm, before_ms } => {
                    client
                        .execute(
                            &wrap(
                                "realm <> '' AND realm <> $1 AND written_at < to_timestamp($2::float8 / 1000.0) AND NOT \
                                 EXISTS (SELECT 1 FROM sts_realms r WHERE r.id = sts_minted.realm)",
                            ),
                            &[&default_realm, &(before_ms as f64)],
                        )
                        .await
                }
                PurgeKind::Stale { handles, before_ms } => {
                    if handles.is_empty() || before_ms <= 0 {
                        return Ok(0);
                    }
                    client
                        .execute(
                            &wrap(
                                "expires_at IS NULL AND body <> $1 AND handle = ANY($2::text[]) AND written_at < \
                                 to_timestamp($3::float8 / 1000.0)",
                            ),
                            &[&TOMBSTONE, &handles, &(before_ms as f64)],
                        )
                        .await
                }
            }
            .map_err(err)
        })
    }

    fn purge_minted(&self, before_ms: i64) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let client = self.client().await?;
            client
                .execute(
                    "DELETE FROM sts_minted WHERE written_at < to_timestamp($1::float8 / 1000.0)",
                    &[&(before_ms as f64)],
                )
                .await
                .map_err(err)
        })
    }

    // Under the row's lock: two processes making a data key for one class
    // at once keep both. A row nobody has yet is locked by inserting it, and
    // the loser of that race merges against the winner's.
    fn merge_keys<'a>(
        &'a self,
        realm: &'a str,
        merge: KeyMerge,
    ) -> StoreFuture<'a, Option<String>> {
        Box::pin(self.waiting_keys.write(
            realm,
            merge,
            move |keys| async move {
                let batch = FlushBatch {
                    keys,
                    ..FlushBatch::default()
                };
                Ok(self.store(&batch).await?.keys)
            },
        ))
    }

    fn change_log(&self) -> Option<&dyn ChangeLog> {
        Some(self)
    }

    fn transactions(
        &self,
    ) -> Option<&dyn crate::transactions::TransactionRows> {
        Some(self)
    }

    fn report_artifacts(
        &self,
    ) -> Option<&dyn crate::report_artifacts::ReportArtifacts> {
        Some(self)
    }

    fn risk(&self) -> Option<&dyn crate::risk::RiskTables> {
        Some(self)
    }

    fn open(&self) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let client = self.client().await?;
            // EVERY TABLE AND COLUMN OF THE MODEL, asked of the catalogue
            // in one read: a store the script has not brought level is
            // refused whole, rather than half used.
            let names: Vec<&str> = POSTGRES.table_names();
            let rows = client
                .query(
                    "SELECT table_name::text, column_name::text FROM information_schema.columns WHERE \
                     table_schema = current_schema() AND table_name = ANY($1::text[])",
                    &[&names],
                )
                .await
                .map_err(err)?;
            let held: std::collections::HashSet<(String, String)> = rows
                .iter()
                .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
                .collect();
            // A NEWER STORE IS REFUSED BEFORE ANYTHING ELSE IS SAID OF IT:
            // what it lacks may be what its version dropped.
            if held.contains(&("sts_schema".into(), "version".into())) {
                let stored: i64 = client
                    .query_one(
                        "SELECT COALESCE(MAX(version), 0)::bigint FROM sts_schema",
                        &[],
                    )
                    .await
                    .map_err(err)?
                    .get(0);
                if let Some(why) = POSTGRES.newer_than_known(stored) {
                    return Err(StoreError::new(why));
                }
            }
            let missing = missing_of(&POSTGRES, &held);
            if !missing.is_empty() {
                // Node creates what is missing where its role may, and says
                // STS-STORE-0029 where it may not; this runtime never
                // changes the schema, so it is always the second case.
                return Err(StoreError::new(format!(
                    "{}persistence: the postgres store could not be opened — it is missing {}. This role may \
                     not create what is missing, which is how it is meant to be: build the schema once with \
                     postgres/schema.sql (and postgres/upgrade-1.0.0.sql), run by a superuser or by the owner of \
                     the database. If the objects ARE there, check the search path: this driver names them \
                     unqualified, and the script sets it on the database.",
                    tag(codes::STS_STORE_0029),
                    missing.join(", ")
                )));
            }
            // THE COUNTS ARE THE DATABASE'S ON THIS ENGINE (#618, #623):
            // `sts_ldap_counts` and `sts_ldap_dek_counts` are kept by the
            // statement triggers `postgres/schema.sql` installs, and this
            // driver writes entries counting on them, as Node does. Node's
            // open() installs a missing one where its role may; this runtime
            // changes no schema, so a store without them is refused.
            let triggers = client
                .query(
                    "SELECT tgname::text FROM pg_trigger WHERE NOT tgisinternal AND tgname = ANY($1::text[])",
                    &[&COUNT_TRIGGERS.as_slice()],
                )
                .await
                .map_err(err)?;
            let found: Vec<String> =
                triggers.iter().map(|r| r.get(0)).collect();
            let absent: Vec<&str> = COUNT_TRIGGERS
                .iter()
                .filter(|t| !found.iter().any(|f| f == *t))
                .copied()
                .collect();
            if !absent.is_empty() {
                return Err(StoreError::new(format!(
                    "{}persistence: the postgres store could not be opened — it is missing the counting \
                     trigger(s) {}. Build them with postgres/schema.sql, run by the owner of the database.",
                    tag(codes::STS_STORE_0029),
                    absent.join(", ")
                )));
            }
            // A DIRECTORY TABLE FROM BEFORE SCHEMA VERSION 14 has its lookups
            // GENERATED from plaintext attributes, beside a sealed blob the
            // database cannot read: refused, as Node refuses it (#391's
            // rule is that such a store is recreated, not migrated).
            let generated = client
                .query_opt(
                    "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND \
                     table_name = 'sts_ldap_entries' AND column_name = 'name_keys' AND upper(is_generated) = \
                     'ALWAYS'",
                    &[],
                )
                .await
                .map_err(err)?;
            if generated.is_some() {
                return Err(StoreError::new(format!(
                    "{}the store's sts_ldap_entries was built before schema version 14: its lookup columns are \
                     generated from plaintext attributes, and this build seals every entry (#391). Recreate the \
                     database (and run postgres/schema.sql as its owner); it is not migrated.",
                    tag(codes::STS_STORE_0074)
                )));
            }
            // `dek_keys` (#623, version 17) is the newest column this driver
            // writes; a store without it is one the script has not brought
            // level.
            let dek_keys = client
                .query_opt(
                    "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND \
                     table_name = 'sts_ldap_entries' AND column_name = 'dek_keys'",
                    &[],
                )
                .await
                .map_err(err)?;
            if dek_keys.is_none() {
                return Err(StoreError::new(format!(
                    "{}persistence: the postgres store could not be opened — sts_ldap_entries has no dek_keys \
                     column (schema version 17). Bring it level with postgres/schema.sql and \
                     postgres/upgrade-1.0.0.sql, run by the owner of the database.",
                    tag(codes::STS_STORE_0029)
                )));
            }
            client
                .execute(
                    &format!("INSERT INTO sts_schema ({schema_write}) VALUES ($1) ON CONFLICT (version) DO NOTHING",
                schema_write = SCHEMA_WRITE
            ),
                    &[&SCHEMA_VERSION],
                )
                .await
                .map_err(err)?;
            tracing::info!(
                "persistence: the postgres store is open; schema version {} is present.",
                SCHEMA_VERSION
            );
            Ok(())
        })
    }

    fn close(&self) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            // Those that nobody has end with the pool. The ones that are out
            // are waited for whichever pool they came from.
            let now = self.pool.close();
            now.pool.pool.close();
            let left = self.how.driven.end().await;
            if left.is_empty() {
                return Ok(());
            }
            self.end_on_the_server(&now, &left).await?;
            tracing::warn!(
                "postgres: {} connection(s) were still in use as the store \
                 closed and were ended. What they had not committed is \
                 undone.",
                left.len()
            );
            Ok(())
        })
    }

    fn load_directory(&self) -> StoreFuture<'_, Option<Directory>> {
        Box::pin(async move {
            let client = self.client().await?;
            let rows = client
                .query(&format!("SELECT {} FROM sts_ldap_entries ORDER BY realm, dn_key", ENTRY_COLUMNS), &[])
                .await
                .map_err(err)?;
            if rows.is_empty() {
                return Ok(None);
            }
            let mut out = Directory::new();
            let mut unreadable = 0;
            let codec = self.codec()?;
            for row in &rows {
                match PostgresDriver::entry_of(&codec, row) {
                    Some(entry) => out
                        .entry(row.get::<_, String>("realm"))
                        .or_default()
                        .push(entry),
                    None => unreadable += 1,
                }
            }
            if unreadable > 0 {
                tracing::error!(
                    "{}persistence: {} directory entry/entries are sealed and did not open in this process, and were \
                     not restored.",
                    tag(codes::STS_STORE_0072),
                    unreadable
                );
            }
            Ok(Some(out))
        })
    }

    fn load_realms(&self) -> StoreFuture<'_, Option<Vec<Json>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let rows = client
                .query(
                    "SELECT id, name, description, created_at, overrides, domain, retiring_at FROM sts_realms ORDER \
                     BY created_at NULLS FIRST, id",
                    &[],
                )
                .await
                .map_err(err)?;
            if rows.is_empty() {
                return Ok(None);
            }
            Ok(Some(
                rows.iter()
                    .map(|r| {
                        json!({
                            "id": r.get::<_, String>("id"),
                            "name": r.get::<_, Option<String>>("name"),
                            "description": r.get::<_, Option<String>>("description"),
                            "domain": r.get::<_, Option<String>>("domain").unwrap_or_default(),
                            "createdAt": r.get::<_, Option<i64>>("created_at"),
                            "overrides": r.get::<_, Option<Json>>("overrides").unwrap_or_else(|| json!({})),
                            "retiringSince": r.get::<_, Option<i64>>("retiring_at"),
                        })
                    })
                    .collect(),
            ))
        })
    }

    fn load_overrides(&self) -> StoreFuture<'_, Option<Map<String, Json>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let rows = client
                .query("SELECT key, value FROM sts_appconfig", &[])
                .await
                .map_err(err)?;
            if rows.is_empty() {
                return Ok(None);
            }
            let mut out = Map::new();
            for r in rows {
                let value: Json = r.get("value");
                let raw = value.get("raw").cloned().unwrap_or(value);
                out.insert(r.get("key"), raw);
            }
            Ok(Some(out))
        })
    }

    fn save_directory<'a>(
        &'a self,
        change: &'a DirectoryChange,
    ) -> StoreFuture<'a, Vec<DirectoryOutcome>> {
        Box::pin(async move {
            let batch = FlushBatch {
                directory: Some(change.clone()),
                ..FlushBatch::default()
            };
            Ok(self.store(&batch).await?.outcomes)
        })
    }

    fn save_realms<'a>(&'a self, rows: &'a [Json]) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let delta = RealmsDelta {
                upserts: rows
                    .iter()
                    .map(|row| crate::shadow::RealmChange {
                        row: row.clone(),
                        name: true,
                        description: true,
                        set: row
                            .get("overrides")
                            .and_then(Json::as_object)
                            .cloned()
                            .unwrap_or_default(),
                        cleared: Vec::new(),
                        retiring: false,
                        new: false,
                    })
                    .collect(),
                ..RealmsDelta::default()
            };
            self.write_realms(delta, true).await
        })
    }

    fn save_realms_delta<'a>(
        &'a self,
        _rows: &'a [Json],
        delta: &'a RealmsDelta,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move { self.write_realms(delta.clone(), false).await })
    }

    fn save_overrides<'a>(
        &'a self,
        overrides: &'a Map<String, Json>,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let delta = AppconfigDelta {
                set: overrides.clone(),
                cleared: Vec::new(),
            };
            self.write_overrides(delta).await
        })
    }

    fn save_overrides_delta<'a>(
        &'a self,
        _overrides: &'a Map<String, Json>,
        delta: &'a AppconfigDelta,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move { self.write_overrides(delta.clone()).await })
    }
}

impl PostgresDriver {
    async fn write_realms(
        &self,
        delta: RealmsDelta,
        whole: bool,
    ) -> StoreResult<()> {
        let batch = FlushBatch {
            realms: Some(RealmsPart {
                rows: Vec::new(),
                delta,
                whole,
            }),
            ..FlushBatch::default()
        };
        self.store(&batch).await.map(drop)
    }

    async fn write_overrides(&self, delta: AppconfigDelta) -> StoreResult<()> {
        let batch = FlushBatch {
            overrides: Some(OverridesPart {
                live: Map::new(),
                delta,
            }),
            ..FlushBatch::default()
        };
        self.store(&batch).await.map(drop)
    }

    /// What this process's lost COMMITs came to (`commitOutcomes()`).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn commit_outcomes(&self) -> CommitOutcomes {
        self.commits.read()
    }

    /// ONE BATCH, ONE TRANSACTION (`withTransaction()` around
    /// `saveTogether()`): run again when the database undid it to break a
    /// deadlock, every merge in it included.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn store(&self, batch: &FlushBatch) -> StoreResult<FlushAnswer> {
        // Only entries are sealed here: a key row is written without.
        let codec = match &batch.directory {
            Some(_) => self.codec()?,
            None => EntryCodec::plain(),
        };
        // THE KEYS FIRST (`prepareKeys()`, 2026-10-27): each realm's
        // `directory` data key made, and its row written, before any
        // entry sealed under it — a key first made inside the write
        // would commit after the entries, and every other process's
        // reader would drop them (STS-STORE-0042/0072).
        if let Some(change) = batch.directory.as_ref() {
            if codec.sealing() && !change.upserts.is_empty() {
                let mut realms: Vec<String> =
                    change.upserts.iter().map(|u| u.realm.clone()).collect();
                realms.sort();
                realms.dedup();
                codec.prepare_keys(&realms);
                let settled = codec.keys().settle().await;
                settled.map_err(StoreError::new)?;
            }
        }
        let mut attempt = 0;
        loop {
            match self.store_once(&codec, batch).await {
                Err(e)
                    if e.fault == Fault::Conflict
                        && attempt < CONFLICT_RETRIES =>
                {
                    tracing::info!(
                        "persistence: a flush was rolled back by the \
                         database ({}); running it again (attempt {} of {}).",
                        e,
                        attempt + 2,
                        CONFLICT_RETRIES + 1
                    );
                    conflict_pause(attempt).await;
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    async fn store_once(
        &self,
        codec: &EntryCodec,
        batch: &FlushBatch,
    ) -> StoreResult<FlushAnswer> {
        let txn = self.txns.next();
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(err)?;
        let (answer, backend) =
            match self.write_batch(codec, &tx, batch, txn).await {
                Ok(done) => done,
                Err(e) => {
                    if let Err(undo) = tx.rollback().await {
                        tracing::warn!(
                            "{}persistence: a ROLLBACK failed: {}",
                            tag(codes::STS_STORE_0032),
                            undo
                        );
                    }
                    return Err(e);
                }
            };
        let Err(e) = tx.commit().await else {
            return Ok(answer);
        };
        if !answer_lost(&e) {
            return Err(err(e));
        }
        // Not given back to the pool while it is asked about.
        drop(client);
        let origin = self.origin.id();
        let lost = Lost {
            origin: &origin,
            txn,
            backend,
            error: err(e),
        };
        resolve(
            &self.commits,
            lost,
            |pid| async move {
                let row = self
                    .client()
                    .await?
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                         WHERE pid = $1) AS alive",
                        &[&(pid as i32)],
                    )
                    .await
                    .map_err(err)?;
                Ok(row.get("alive"))
            },
            || async {
                let row = self
                    .client()
                    .await?
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM sts_changes WHERE \
                         origin = $1 AND txn = $2) AS found",
                        &[&origin, &txn],
                    )
                    .await
                    .map_err(err)?;
                Ok(row.get("found"))
            },
        )
        .await?;
        Ok(answer)
    }

    /// The five parts, in `saveTogether()`'s order, then the change rows.
    async fn write_batch(
        &self,
        codec: &EntryCodec,
        tx: &deadpool_postgres::Transaction<'_>,
        batch: &FlushBatch,
        txn: i64,
    ) -> StoreResult<(FlushAnswer, Option<i64>)> {
        self.check_origin_fence(tx).await?;
        let gone = self.gone_realms(tx, batch).await?;
        let kept;
        let batch = if gone.is_empty() {
            batch
        } else {
            kept = crate::realm_rows::without(batch, &gone)?;
            &kept
        };
        let mut answer = FlushAnswer::default();
        let mut changes = Changes::default();
        if let Some(part) = &batch.realms {
            PostgresDriver::realms_on(tx, part, &mut changes).await?;
        }
        if let Some(part) = &batch.overrides {
            PostgresDriver::overrides_on(tx, &part.delta, &mut changes).await?;
        }
        for row in &batch.keys {
            let said = PostgresDriver::key_on(tx, row, &mut changes).await?;
            answer.keys.push(row.said(said)?);
        }
        if let Some(change) = &batch.directory {
            answer.outcomes =
                PostgresDriver::directory_on(codec, tx, change, &mut changes)
                    .await?;
        }
        answer.minted =
            PostgresDriver::minted_on(tx, batch, &mut changes).await?;
        let backend = self.record_changes(tx, &changes, txn).await?;
        Ok((answer, backend))
    }

    /// The realm rows, in id order on every node.
    /// The realms of a batch the registry no longer has, or has as another
    /// realm; the rows of the others are held against a removal until this
    /// transaction ends, in one order on every node.
    async fn gone_realms(
        &self,
        tx: &deadpool_postgres::Transaction<'_>,
        batch: &FlushBatch,
    ) -> StoreResult<Vec<String>> {
        let (mut gone, ask) = self.asked.of(batch);
        if ask.is_empty() {
            return Ok(gone);
        }
        let ids: Vec<&str> = ask.keys().map(String::as_str).collect();
        let stored = tx
            .query(
                "SELECT r.id, r.created_at, (SELECT k.material FROM sts_keys \
                 k WHERE k.realm = 'dek:service:' || r.id) AS deks FROM \
                 sts_realms r WHERE r.id = ANY($1::text[]) ORDER BY r.id FOR \
                 KEY SHARE OF r",
                &[&ids],
            )
            .await
            .map_err(err)?;
        let mut deks = stored
            .iter()
            .map(|r| {
                let row: Option<String> = r.get("deks");
                (r.get("id"), row.unwrap_or_default())
            })
            .collect::<std::collections::BTreeMap<String, String>>();
        let stored = stored
            .iter()
            .map(|r| (r.get("id"), r.get("created_at")))
            .collect();
        let missing = crate::realm_rows::missing(&ask, &stored);
        deks.retain(|id, _| !missing.contains(id));
        crate::realm_rows::keyless(batch, &self.codec()?, &deks)?;
        gone.extend(missing);
        Ok(gone)
    }

    /// Everything a realm has but its directory: its registry row FIRST,
    /// which waits for whoever is writing rows of it and turns away whoever
    /// comes after, then its keys and its other rows.
    async fn realm_off(
        tx: &deadpool_postgres::Transaction<'_>,
        realm: &str,
    ) -> StoreResult<()> {
        tx.execute("DELETE FROM sts_realms WHERE id = $1", &[&realm])
            .await
            .map_err(err)?;
        tx.execute(
            "DELETE FROM sts_keys WHERE realm = $1 OR realm = 'pki:' || $1 \
             OR (realm LIKE 'dek:%' AND right(realm, length($1) + 1) = \
             ':' || $1)",
            &[&realm],
        )
        .await
        .map_err(err)?;
        for table in crate::realm_rows::REALM_TABLES {
            tx.execute(
                &format!("DELETE FROM {} WHERE realm = $1", table),
                &[&realm],
            )
            .await
            .map_err(err)?;
        }
        Ok(())
    }

    async fn realms_on(
        tx: &deadpool_postgres::Transaction<'_>,
        part: &RealmsPart,
        changes: &mut Changes,
    ) -> StoreResult<()> {
        let whole = part.whole;
        let (removed, upserts) = part.delta.in_order();
        for id in removed {
            PostgresDriver::realm_off(tx, id).await?;
        }
        for one in upserts {
            let row = &one.row;
            let text =
                |k: &str| row.get(k).and_then(Json::as_str).map(str::to_string);
            let overrides =
                row.get("overrides").cloned().unwrap_or_else(|| json!({}));
            let retiring = row
                .get("retiringSince")
                .and_then(Json::as_f64)
                .filter(|n| *n > 0.0)
                .map(|n| n as i64);
            let domain = text("domain").filter(|d| !d.is_empty());
            tx.execute(
                &format!("INSERT INTO sts_realms ({realm_write}) VALUES \
                 ($1, $2, $3, $4, $5, $11, $12) ON CONFLICT (id) DO UPDATE SET retiring_at = \
                 COALESCE(sts_realms.retiring_at, EXCLUDED.retiring_at), domain = COALESCE(sts_realms.domain, \
                 EXCLUDED.domain), name = CASE WHEN $6 THEN EXCLUDED.name ELSE sts_realms.name END, description = \
                 CASE WHEN $7 THEN EXCLUDED.description ELSE sts_realms.description END, created_at = \
                 COALESCE(sts_realms.created_at, EXCLUDED.created_at), overrides = CASE WHEN $10 THEN \
                 EXCLUDED.overrides ELSE (COALESCE(sts_realms.overrides, '{{}}'::jsonb) - $8::text[]) || $9 END",
                realm_write = REALM_WRITE
            ),
                &[
                    &text("id").unwrap_or_default(),
                    &text("name"),
                    &text("description"),
                    &row.get("createdAt").and_then(Json::as_i64),
                    &overrides,
                    &one.name,
                    &one.description,
                    &one.cleared,
                    &Json::Object(one.set.clone()),
                    &whole,
                    &domain,
                    &retiring,
                ],
            )
            .await
            .map_err(err)?;
        }
        if !part.delta.upserts.is_empty() || !part.delta.removed.is_empty() {
            changes.add("realms", "", "");
        }
        Ok(())
    }

    /// The process-wide settings, in key order on every node.
    async fn overrides_on(
        tx: &deadpool_postgres::Transaction<'_>,
        delta: &AppconfigDelta,
        changes: &mut Changes,
    ) -> StoreResult<()> {
        let set = delta.in_order();
        if !delta.cleared.is_empty() {
            tx.execute(
                "DELETE FROM sts_appconfig WHERE key = ANY($1::text[])",
                &[&delta.cleared],
            )
            .await
            .map_err(err)?;
        }
        for (key, value) in set {
            tx.execute(
                &format!("INSERT INTO sts_appconfig ({appconfig_write}) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = \
                 EXCLUDED.value",
                appconfig_write = APPCONFIG_WRITE
            ),
                &[key, &json!({ "raw": value })],
            )
            .await
            .map_err(err)?;
        }
        if !delta.is_empty() {
            changes.add("appconfig", "", "");
        }
        Ok(())
    }

    /// One key row, under its lock. A row nobody has yet is locked by
    /// inserting it, and the loser of that race merges against the winner's.
    /// The merge's own refusal is this row's answer and fails nothing else.
    async fn key_on(
        tx: &deadpool_postgres::Transaction<'_>,
        row: &KeyRow,
        changes: &mut Changes,
    ) -> StoreResult<KeyAnswer> {
        for _ in 0..2 {
            let current: Option<String> = tx
                .query_opt(
                    "SELECT material FROM sts_keys WHERE realm = $1 FOR UPDATE",
                    &[&row.realm],
                )
                .await
                .map_err(err)?
                .map(|r| r.get(0));
            let next = match (row.merge)(current.as_deref()) {
                Ok(next) => next,
                Err(why) => return Ok(Err(why)),
            };
            let Some(next) = next.filter(|n| Some(n) != current.as_ref())
            else {
                return Ok(Ok(current));
            };
            let written = if current.is_some() {
                tx.execute(
                    "UPDATE sts_keys SET material = $2, written_at = now() \
                     WHERE realm = $1",
                    &[&row.realm, &next],
                )
                .await
            } else {
                tx.execute(
                    &format!(
                        "INSERT INTO sts_keys ({key_write}) VALUES ($1, $2, \
                         now()) ON CONFLICT (realm) DO NOTHING",
                        key_write = KEY_WRITE
                    ),
                    &[&row.realm, &next],
                )
                .await
            }
            .map_err(err)?;
            if written > 0 {
                changes.add("keys", &row.realm, "");
                return Ok(Ok(Some(next)));
            }
        }
        Ok(Err(format!(
            "the \"{}\" key row was written by another process at the same \
             moment; try again",
            row.realm
        )))
    }

    /// The directory's rows, each merged with what the store holds.
    async fn directory_on(
        codec: &EntryCodec,
        tx: &deadpool_postgres::Transaction<'_>,
        change: &DirectoryChange,
        changes: &mut Changes,
    ) -> StoreResult<Vec<DirectoryOutcome>> {
        let id = |realm: &str, key: &str| format!("{}\n{}", realm, key);
        // Every row this flush changes is locked, in key order.
        let mut locking: Vec<(String, String)> = change
            .upserts
            .iter()
            .map(|u| (u.realm.clone(), u.key.clone()))
            .chain(
                change
                    .deletes
                    .iter()
                    .map(|d| (d.realm.clone(), d.key.clone())),
            )
            .collect();
        locking.sort_by_key(|(r, k)| id(r, k));
        let mut stored: std::collections::HashMap<String, StoredEntry> =
            std::collections::HashMap::new();
        for chunk in locking.chunks(500) {
            let realms: Vec<&str> =
                chunk.iter().map(|(r, _)| r.as_str()).collect();
            let keys: Vec<&str> =
                chunk.iter().map(|(_, k)| k.as_str()).collect();
            let rows = tx
                .query(
                    &format!(
                        "SELECT {} FROM sts_ldap_entries WHERE (realm, dn_key) IN (SELECT r, k FROM \
                         unnest($1::text[], $2::text[]) AS u(r, k)) ORDER BY realm, dn_key FOR UPDATE",
                        ENTRY_COLUMNS
                    ),
                    &[&realms, &keys],
                )
                .await
                .map_err(err)?;
            for row in &rows {
                let key = id(row.get("realm"), row.get("dn_key"));
                match PostgresDriver::entry_of(codec, row) {
                    Some(entry) => {
                        stored.insert(key, entry);
                    }
                    None => {
                        return Err(StoreError::new(format!(
                            "{}the directory entry {} is sealed and does not open in this process",
                            tag(codes::STS_STORE_0072),
                            key.replace('\n', " in ")
                        )))
                    }
                }
            }
        }
        let mut upserts: Vec<&DirectoryUpsert> =
            change.upserts.iter().collect();
        upserts.sort_by_key(|u| id(&u.realm, &u.key));
        let mut outcomes = Vec::new();
        for row in upserts {
            let theirs = stored.get(&id(&row.realm, &row.key)).cloned();
            PostgresDriver::settle(codec, tx, row, theirs, true, &mut outcomes)
                .await?;
        }
        for d in &change.deletes {
            tx.execute(
                "DELETE FROM sts_ldap_entries WHERE realm = $1 AND dn_key = $2",
                &[&d.realm, &d.key],
            )
            .await
            .map_err(err)?;
        }
        let decided_elsewhere = |realm: &str, key: &str| {
            outcomes.iter().any(|o: &DirectoryOutcome| {
                o.realm == realm
                    && o.key == key
                    && matches!(o.outcome, Outcome::Theirs | Outcome::Deleted)
            })
        };
        for u in &change.upserts {
            if !decided_elsewhere(&u.realm, &u.key) {
                changes.add("directory", &u.realm, &u.key);
            }
        }
        for d in &change.deletes {
            changes.add("directory", &d.realm, &d.key);
        }
        for realm in &change.removed_realms {
            PostgresDriver::realm_off(tx, realm).await?;
            tx.execute(
                "DELETE FROM sts_ldap_entries WHERE realm = $1",
                &[realm],
            )
            .await
            .map_err(err)?;
        }
        Ok(outcomes)
    }

    /// The minted rows, upserts and deletes in one lock order.
    async fn minted_on(
        tx: &deadpool_postgres::Transaction<'_>,
        batch: &FlushBatch,
        changes: &mut Changes,
    ) -> StoreResult<MintedDecided> {
        let mut statements: Vec<(&MintedWrite, bool)> = batch
            .upserts
            .iter()
            .map(|w| (w, true))
            .chain(batch.deletes.iter().map(|w| (w, false)))
            .collect();
        statements.sort_by(|a, b| {
            (&a.0.handle, &a.0.realm, &a.0.key).cmp(&(
                &b.0.handle,
                &b.0.realm,
                &b.0.key,
            ))
        });
        let mut decided = MintedDecided::default();
        for (row, upsert) in statements {
            let change_key =
                minted_change_key(&row.handle, &row.key, &row.key_sealed);
            let kind = if row.own { "minted-own" } else { "minted" };
            if !upsert {
                if row.tombstone {
                    // A TOMBSTONE HAS NO EXPIRY OF ITS OWN: it lives for
                    // persistence.mintedRetention.
                    tx.execute(
                        &format!("INSERT INTO sts_minted ({minted_write}) \
                         VALUES ($1, $2, $3, $4, now(), NULL, $5) ON CONFLICT (handle, realm, key) DO UPDATE \
                         SET body = EXCLUDED.body, written_at = now(), expires_at = NULL, key_sealed = \
                         EXCLUDED.key_sealed",
            minted_write = MINTED_WRITE
        ),
                        &[&row.handle, &row.realm, &row.key, &TOMBSTONE, &row.key_sealed],
                    )
                    .await
                    .map_err(err)?;
                } else {
                    tx.execute(
                        "DELETE FROM sts_minted WHERE handle = $1 AND realm = $2 AND key = $3",
                        &[&row.handle, &row.realm, &row.key],
                    )
                    .await
                    .map_err(err)?;
                }
                // THE SIDE ROWS GO WITH THE BODY (#350, #820).
                if row.handle == SESSIONS_HANDLE {
                    PostgresDriver::unindex_session(tx, &row.realm, &row.key)
                        .await?;
                }
                if row.indexed {
                    PostgresDriver::refile(
                        tx,
                        (&row.handle, &row.realm, &row.key),
                        &[],
                    )
                    .await?;
                }
                changes.add(kind, &row.realm, &change_key);
                continue;
            }
            let mut guarded = row.tombstone;
            let mut taken: Option<MergedRow> = None;
            if let Some(merge) = row.merge.as_ref() {
                guarded = true;
                let found: Option<String> = tx
                    .query_opt(
                        "SELECT body FROM sts_minted WHERE handle = $1 AND realm = $2 AND key = $3 FOR UPDATE",
                        &[&row.handle, &row.realm, &row.key],
                    )
                    .await
                    .map_err(err)?
                    .map(|r| r.get(0));
                if found.as_deref() == Some(TOMBSTONE) {
                    decided.refused.push((
                        row.handle.clone(),
                        row.realm.clone(),
                        row.journal_key.clone(),
                    ));
                    continue;
                }
                if let Some(stored) = found.filter(|f| *f != row.body) {
                    if let Some(merged) = merge(&stored) {
                        if merged.body != row.body {
                            decided.merged.push((
                                row.handle.clone(),
                                row.realm.clone(),
                                row.journal_key.clone(),
                                merged.body.clone(),
                            ));
                            taken = Some(merged);
                        }
                    }
                }
            }
            // What is written: the merge's answer whole, or the row.
            let (body, expires_at, session_index, lookups, sort_at) =
                match taken.as_ref() {
                    Some(m) => (
                        &m.body,
                        m.expires_at,
                        m.session_index.as_ref(),
                        m.lookups.as_ref(),
                        m.sort_at,
                    ),
                    None => (
                        &row.body,
                        row.expires_at,
                        row.session_index.as_ref(),
                        row.lookups.as_ref(),
                        row.sort_at,
                    ),
                };
            let expires = expires_at.filter(|e| *e > 0);
            let sql = format!(
                "INSERT INTO sts_minted ({minted_write}) VALUES \
                 ($1, $2, $3, $4, now(), $5, $6) ON CONFLICT (handle, realm, key) DO UPDATE SET body = \
                 EXCLUDED.body, written_at = now(), expires_at = EXCLUDED.expires_at, key_sealed = \
                 EXCLUDED.key_sealed{}",
                if guarded { " WHERE sts_minted.body <> $7" } else { "" },
                    minted_write = MINTED_WRITE
            );
            let written = if guarded {
                tx.execute(
                    &sql,
                    &[
                        &row.handle,
                        &row.realm,
                        &row.key,
                        body,
                        &expires,
                        &row.key_sealed,
                        &TOMBSTONE,
                    ],
                )
                .await
            } else {
                tx.execute(
                    &sql,
                    &[
                        &row.handle,
                        &row.realm,
                        &row.key,
                        body,
                        &expires,
                        &row.key_sealed,
                    ],
                )
                .await
            }
            .map_err(err)?;
            if guarded && written == 0 {
                // A REFUSED UPSERT CHANGED NOTHING, so it tells nobody.
                decided.refused.push((
                    row.handle.clone(),
                    row.realm.clone(),
                    row.journal_key.clone(),
                ));
                continue;
            }
            // THE SIDE TABLES, after the body and only for a body that
            // was written (MINTED_FLUSH's `ses` and `ixi` read `ins`).
            if row.handle == SESSIONS_HANDLE {
                if let Some(index) = session_index {
                    PostgresDriver::index_session(
                        tx, &row.realm, &row.key, index,
                    )
                    .await?;
                }
            }
            if let Some(lookups) = lookups {
                let rows =
                    filed(&row.handle, &row.realm, &row.key, lookups, sort_at);
                PostgresDriver::refile(
                    tx,
                    (&row.handle, &row.realm, &row.key),
                    &rows,
                )
                .await?;
            }
            changes.add(kind, &row.realm, &change_key);
        }
        Ok(decided)
    }

    fn pending<'a, T: Send + 'a>(
        &'a self,
        f: impl std::future::Future<Output = StoreResult<T>> + Send + 'a,
    ) -> BoxFuture<'a, Result<T, String>> {
        Box::pin(async move { f.await.map_err(|e| e.to_string()) })
    }
}

impl ClusterStore for PostgresDriver {
    fn now(&self) -> BoxFuture<'_, Result<f64, String>> {
        self.pending(async move {
            let row = self
                .client()
                .await?
                .query_one(&format!("SELECT {} AS now", DB_NOW), &[])
                .await
                .map_err(err)?;
            Ok(row.get::<_, i64>("now") as f64)
        })
    }

    // JOINING (`joinCluster()`, `cluster.js`'s `join()`). One transaction
    // under the advisory JOIN_LOCK, so two nodes starting together cannot
    // both see "nobody else runs a different mode" and both write a row.
    // Rows dead for longer than DEAD_NODE_RETENTION_MS are swept on the
    // way; a live node in another mode writes nothing and is refused with
    // STS-CLUSTER-0002, the sentence `cluster.js` says. The mode, the name
    // and the version come in `info` (`mode`, `name`, `version`); a caller
    // that names no mode joins active-active, as this driver always did.
    fn join(
        &self,
        node: &str,
        ttl_ms: f64,
        info: Json,
    ) -> BoxFuture<'_, Result<(), String>> {
        let node = node.to_string();
        self.pending(async move {
            let field = |k: &str| {
                info.get(k).and_then(Json::as_str).unwrap_or("").to_string()
            };
            let (name, version) = (field("name"), field("version"));
            let mode = Some(field("mode"))
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| "active-active".to_string());
            let mut client = self.client().await?;
            let tx = client.transaction().await.map_err(err)?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&JOIN_LOCK])
                .await
                .map_err(err)?;
            tx.execute(
                &format!(
                    "DELETE FROM sts_cluster_nodes WHERE expires_at < {} - $1",
                    DB_NOW
                ),
                &[&DEAD_NODE_RETENTION_MS],
            )
            .await
            .map_err(err)?;
            let live = tx
                .query(
                    &format!(
                        "SELECT node_id, name, mode, version FROM sts_cluster_nodes WHERE left_at = 0 AND \
                         expires_at > {} AND node_id <> $1",
                        DB_NOW
                    ),
                    &[&node],
                )
                .await
                .map_err(err)?;
            let differing: Vec<String> = live
                .iter()
                .filter(|r| r.get::<_, Option<String>>("mode").as_deref() != Some(mode.as_str()))
                .map(|r| {
                    differing_of(
                        &r.get::<_, Option<String>>("name").unwrap_or_default(),
                        &r.get::<_, String>("node_id"),
                        &r.get::<_, Option<String>>("mode").unwrap_or_default(),
                        &r.get::<_, Option<String>>("version").unwrap_or_default(),
                    )
                })
                .collect();
            if !differing.is_empty() {
                tx.rollback().await.map_err(err)?;
                return Err(StoreError::new(refused_join(&mode, &differing)));
            }
            tx.execute(
                &format!(
                    "INSERT INTO sts_cluster_nodes ({node_write}) VALUES ($1, $2, $3, $4, '', {now}, {now}, {now} + \
                     $5, $6)",
                    node_write = NODE_WRITE,
                    now = DB_NOW
                ),
                &[&node, &name, &mode, &version, &(ttl_ms as i64), &info],
            )
            .await
            .map_err(err)?;
            tx.commit().await.map_err(err)?;
            tracing::info!(
                "cluster: node {} ({}) joined in {} mode; {} other live node(s).",
                node,
                name,
                mode,
                live.len()
            );
            Ok(())
        })
    }

    fn heartbeat(
        &self,
        node: &str,
        ttl_ms: f64,
    ) -> BoxFuture<'_, Result<Renewal, String>> {
        let node = node.to_string();
        self.pending(async move {
            // BOUNDED (#770, `renewalBoundMs()`): a lock wait the renewal
            // meets — a takeover's UPDATE of the lease row — fails inside
            // the bound instead of holding the heartbeat for the lifetime,
            // and the next heartbeat tries again.
            let bound = std::time::Duration::from_millis(
                renewal_bound_ms(ttl_ms),
            );
            let client = self.client().await?;
            let ttl = ttl_ms as i64;
            let sql = format!(
                        "WITH n AS (UPDATE sts_cluster_nodes SET heartbeat_at = {now}, expires_at = {now} + $2 \
                         WHERE node_id = $1 AND left_at = 0 AND expires_at > {now} RETURNING node_id), l AS (UPDATE \
                         sts_cluster_leases SET expires_at = {now} + $2 WHERE holder = $1 AND expires_at > {now} AND \
                         EXISTS (SELECT 1 FROM n) RETURNING name, token) SELECT (SELECT count(*) FROM n) AS alive, \
                         COALESCE((SELECT json_agg(json_build_object('name', name, 'token', token) ORDER BY name) \
                         FROM l), '[]'::json) AS leases",
                        now = DB_NOW
                    );
            let params: [&(dyn tokio_postgres::types::ToSql + Sync); 2] =
                [&node, &ttl];
            let asked = client.query_one(&sql, &params);
            let row = tokio::time::timeout(bound, asked)
                .await
                .map_err(|_| {
                    err(format!(
                        "the heartbeat did not finish within its bound of {} ms",
                        bound.as_millis()
                    ))
                })?
                .map_err(err)?;
            let leases: Json = row.get("leases");
            Ok(Renewal {
                alive: row.get::<_, i64>("alive") > 0,
                leases: leases
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|l| {
                                (l["name"].as_str().unwrap_or("").to_string(), l["token"].as_u64().unwrap_or(0))
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        })
    }

    fn acquire_lease(
        &self,
        name: &str,
        node: &str,
        ttl_ms: f64,
    ) -> BoxFuture<'_, Result<LeaseAnswer, String>> {
        let (name, node) = (name.to_string(), node.to_string());
        self.pending(async move {
            let client = self.client().await?;
            let won = client
                .query_opt(
                    &format!(
                        "INSERT INTO sts_cluster_leases ({lease_write}) SELECT $1, $2, \
                         1, {now}, {now} + $3 WHERE EXISTS (SELECT 1 FROM sts_cluster_nodes WHERE node_id = $2 AND \
                         left_at = 0 AND expires_at > {now}) ON CONFLICT (name) DO UPDATE SET holder = \
                         EXCLUDED.holder, token = CASE WHEN sts_cluster_leases.holder = EXCLUDED.holder AND \
                         sts_cluster_leases.expires_at > {now} THEN sts_cluster_leases.token ELSE \
                         sts_cluster_leases.token + 1 END, acquired_at = CASE WHEN sts_cluster_leases.holder = \
                         EXCLUDED.holder AND sts_cluster_leases.expires_at > {now} THEN \
                         sts_cluster_leases.acquired_at ELSE EXCLUDED.acquired_at END, expires_at = \
                         EXCLUDED.expires_at WHERE sts_cluster_leases.expires_at <= {now} OR \
                         sts_cluster_leases.holder = EXCLUDED.holder RETURNING holder, token",
                        lease_write = LEASE_WRITE,
                        now = DB_NOW
                    ),
                    &[&name, &node, &(ttl_ms as i64)],
                )
                .await
                .map_err(err)?;
            if let Some(row) = won.filter(|r| r.get::<_, String>("holder") == node) {
                return Ok(LeaseAnswer { held: true, token: row.get::<_, i64>("token") as u64, holder: node });
            }
            let other = client
                .query_opt("SELECT holder, token FROM sts_cluster_leases WHERE name = $1", &[&name])
                .await
                .map_err(err)?;
            Ok(LeaseAnswer {
                held: false,
                token: other.as_ref().map_or(0, |r| r.get::<_, i64>("token") as u64),
                holder: other.map(|r| r.get("holder")).unwrap_or_default(),
            })
        })
    }

    fn release_lease(
        &self,
        name: &str,
        node: &str,
        token: u64,
    ) -> BoxFuture<'_, Result<bool, String>> {
        let (name, node) = (name.to_string(), node.to_string());
        self.pending(async move {
            let n = self
                .client()
                .await?
                .execute(
                    "UPDATE sts_cluster_leases SET expires_at = 0 WHERE name = $1 AND holder = $2 AND token = $3",
                    &[&name, &node, &(token as i64)],
                )
                .await
                .map_err(err)?;
            Ok(n > 0)
        })
    }

    fn leave(&self, node: &str) -> BoxFuture<'_, Result<(), String>> {
        let node = node.to_string();
        self.pending(async move {
            let client = self.client().await?;
            client
                .execute(
                    &format!(
                        "UPDATE sts_cluster_nodes SET left_at = {now}, expires_at = LEAST(expires_at, {now}) WHERE \
                         node_id = $1",
                        now = DB_NOW
                    ),
                    &[&node],
                )
                .await
                .map_err(err)?;
            client
                .execute("UPDATE sts_cluster_leases SET expires_at = 0 WHERE holder = $1", &[&node])
                .await
                .map_err(err)?;
            Ok(())
        })
    }

    fn claim_once(
        &self,
        scope: &str,
        realm: &str,
        key: &str,
        ttl_ms: f64,
        reservation: &str,
        origin: &str,
    ) -> BoxFuture<'_, Result<ClaimAnswer, String>> {
        let args = [scope, realm, key, reservation, origin].map(str::to_string);
        self.pending(async move {
            let [scope, realm, key, reservation, origin] = args;
            let client = self.client().await?;
            let won = client
                .query_opt(
                    &format!(
                        "INSERT INTO sts_cluster_claims ({claim_write}) VALUES ($1, $2, $3, $4, $5, {now}, {now} + $6) ON CONFLICT (scope, realm, key) \
                         DO UPDATE SET reservation = EXCLUDED.reservation, origin = EXCLUDED.origin, claimed_at = \
                         EXCLUDED.claimed_at, expires_at = EXCLUDED.expires_at WHERE sts_cluster_claims.expires_at \
                         <= EXCLUDED.claimed_at RETURNING claimed_at",
                        claim_write = CLAIM_WRITE,
                        now = DB_NOW
                    ),
                    &[&scope, &realm, &key, &reservation, &origin, &(ttl_ms.max(1.0) as i64)],
                )
                .await
                .map_err(err)?;
            if let Some(row) = won {
                return Ok(ClaimAnswer::Claimed { claimed_at: row.get::<_, i64>("claimed_at") as f64 });
            }
            let held = client
                .query_opt(
                    "SELECT origin, claimed_at, expires_at FROM sts_cluster_claims WHERE scope = $1 AND realm = $2 \
                     AND key = $3",
                    &[&scope, &realm, &key],
                )
                .await
                .map_err(err)?;
            Ok(match held {
                Some(r) => ClaimAnswer::Used {
                    origin: r.get("origin"),
                    claimed_at: r.get::<_, i64>("claimed_at") as f64,
                    expires_at: r.get::<_, i64>("expires_at") as f64,
                },
                None => ClaimAnswer::Used { origin: String::new(), claimed_at: 0.0, expires_at: 0.0 },
            })
        })
    }

    fn release_claim(
        &self,
        scope: &str,
        realm: &str,
        key: &str,
        reservation: &str,
    ) -> BoxFuture<'_, Result<bool, String>> {
        let args = [scope, realm, key, reservation].map(str::to_string);
        self.pending(async move {
            let [scope, realm, key, reservation] = args;
            let n = self
                .client()
                .await?
                .execute(
                    "DELETE FROM sts_cluster_claims WHERE scope = $1 AND realm = $2 AND key = $3 AND reservation = $4",
                    &[&scope, &realm, &key, &reservation],
                )
                .await
                .map_err(err)?;
            Ok(n > 0)
        })
    }

    fn claim_held(
        &self,
        scope: &str,
        realm: &str,
        key: &str,
    ) -> BoxFuture<'_, Result<bool, String>> {
        let args = [scope, realm, key].map(str::to_string);
        self.pending(async move {
            let [scope, realm, key] = args;
            let held = self
                .client()
                .await?
                .query_opt(
                    &format!(
                        "SELECT 1 FROM sts_cluster_claims WHERE scope = $1 \
                         AND realm = $2 AND key = $3 AND expires_at > {}",
                        DB_NOW
                    ),
                    &[&scope, &realm, &key],
                )
                .await
                .map_err(err)?;
            Ok(held.is_some())
        })
    }
}

/// A shared handle to the driver, as both the store and the cluster's.
pub type SharedPostgres = Arc<PostgresDriver>;

fn change_row(r: &Row) -> ChangeRow {
    ChangeRow {
        seq: r.get("seq"),
        origin: r.get("origin"),
        kind: r.get("kind"),
        realm: r.get("realm"),
        key: r.get("key"),
    }
}

impl ChangeLog for PostgresDriver {
    fn origin(&self) -> String {
        self.origin.id()
    }

    fn latest_change_seq(&self) -> StoreFuture<'_, i64> {
        Box::pin(async move {
            let row = self
                .client()
                .await?
                .query_one("SELECT COALESCE(MAX(seq), 0)::bigint AS seq FROM sts_changes", &[])
                .await
                .map_err(err)?;
            Ok(row.get("seq"))
        })
    }

    fn changes_since(
        &self,
        after: i64,
        limit: i64,
    ) -> StoreFuture<'_, Vec<ChangeRow>> {
        Box::pin(async move {
            let rows = self
                .client()
                .await?
                .query(
                    "SELECT seq, origin, kind, realm, key FROM sts_changes WHERE seq > $1 ORDER BY seq ASC LIMIT $2",
                    &[&after, &limit],
                )
                .await
                .map_err(err)?;
            Ok(rows.iter().map(change_row).collect())
        })
    }

    fn changes_at(&self, seqs: Vec<i64>) -> StoreFuture<'_, Vec<ChangeRow>> {
        Box::pin(async move {
            let rows = self
                .client()
                .await?
                .query(
                    "SELECT seq, origin, kind, realm, key FROM sts_changes WHERE seq = ANY($1) ORDER BY seq",
                    &[&seqs],
                )
                .await
                .map_err(err)?;
            Ok(rows.iter().map(change_row).collect())
        })
    }

    fn read_entry<'a>(
        &'a self,
        realm: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Option<StoredEntry>> {
        Box::pin(async move {
            let row = self
                .client()
                .await?
                .query_opt(
                    &format!("SELECT {} FROM sts_ldap_entries WHERE realm = $1 AND dn_key = $2", ENTRY_COLUMNS),
                    &[&realm, &key],
                )
                .await
                .map_err(err)?;
            match row {
                None => Ok(None),
                Some(r) => PostgresDriver::entry_of(&self.codec()?, &r)
                    .map(Some)
                    .ok_or_else(|| crate::driver::unopened(key)),
            }
        })
    }

    fn read_entries(
        &self,
        refs: Vec<(String, String)>,
    ) -> StoreFuture<'_, crate::driver::EntriesRead> {
        Box::pin(async move {
            let realms: Vec<&str> = refs.iter().map(|r| r.0.as_str()).collect();
            let keys: Vec<&str> = refs.iter().map(|r| r.1.as_str()).collect();
            let rows = self
                .client()
                .await?
                .query(
                    &format!(
                        "SELECT {} FROM sts_ldap_entries WHERE (realm, dn_key) IN (SELECT r, k FROM \
                         unnest($1::text[], $2::text[]) AS u(r, k))",
                        ENTRY_COLUMNS
                    ),
                    &[&realms, &keys],
                )
                .await
                .map_err(err)?;
            let codec = self.codec()?;
            let read = |row: &tokio_postgres::Row| {
                let at: (String, String) =
                    (row.get("realm"), row.get("dn_key"));
                let entry = PostgresDriver::entry_of(&codec, row)
                    .ok_or_else(|| crate::driver::unopened(&at.1));
                (at, entry)
            };
            Ok(rows.iter().map(read).collect())
        })
    }
}

impl PostgresDriver {
    /// `reassertOrigin()`, by the reservation: by whoever asks, on the
    /// connection it has.
    async fn reassert_on(
        client: &impl tokio_postgres::GenericClient,
        claim: &OriginClaim,
    ) -> StoreResult<bool> {
        let update = format!(
            "UPDATE sts_cluster_claims SET expires_at = {} + $4 WHERE \
             scope = $1 AND realm = '' AND key = $2 AND reservation = $3",
            DB_NOW
        );
        let extended = client
            .execute(
                &update,
                &[&ORIGIN_SCOPE, &claim.key, &claim.reservation, &claim.ttl_ms],
            )
            .await
            .map_err(err)?
            > 0;
        if extended {
            tracing::debug!(
                "persistence: the claim on origin {} had lapsed with nobody \
                 else taking it, and was extended.",
                claim.key
            );
        }
        Ok(extended)
    }

    /// `checkOriginFence()`: in every write transaction, before it writes —
    /// the fence lock share-locked, then the claim read. A lock that is
    /// gone is a successor's claim; a claim that lapsed under our lock is
    /// extended on this connection (with a transaction open, no second one
    /// is waited for) and read again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn check_origin_fence(
        &self,
        tx: &deadpool_postgres::Transaction<'_>,
    ) -> StoreResult<()> {
        let Some(held) = self.origin.held() else {
            return Ok(());
        };
        let lock = fence_lock_name("origin", &held.key, &held.reservation);
        let locked = tx
            .query_opt(
                "SELECT 1 FROM sts_cluster_locks WHERE name = $1 FOR SHARE",
                &[&lock],
            )
            .await
            .map_err(err)?;
        if locked.is_none() {
            return Err(self.origin.lost(fenced(&format!(
                "this process no longer holds its origin {} (its fence lock is gone, so another process took \
                 the claim), so it may not write.",
                held.key
            ))));
        }
        let live = format!(
            "SELECT 1 FROM sts_cluster_claims WHERE scope = $1 AND realm = '' AND key = $2 AND reservation = \
             $3 AND expires_at > {}",
            DB_NOW
        );
        let args: [&(dyn tokio_postgres::types::ToSql + Sync); 3] =
            [&ORIGIN_SCOPE, &held.key, &held.reservation];
        if tx.query_opt(&live, &args).await.map_err(err)?.is_some() {
            return Ok(());
        }
        // LAPSED IS NOT TAKEN: the lock is still ours, so nobody wrote
        // under this origin in between.
        if !PostgresDriver::reassert_on(&**tx, &held).await? {
            return Err(self.origin.lost(fenced(&format!(
                "this process no longer holds its origin {} (another process took it after the claim \
                 lapsed), so it may not write.",
                held.key
            ))));
        }
        if tx.query_opt(&live, &args).await.map_err(err)?.is_none() {
            return Err(self.origin.lost(fenced(&format!(
                "this process no longer holds its origin {} (the claim was not live after it was extended), \
                 so it may not write.",
                held.key
            ))));
        }
        Ok(())
    }

    /// `swapOriginLock()`: this reservation's fence lock in, every other
    /// of the key's out.
    async fn swap_origin_lock(
        tx: &deadpool_postgres::Transaction<'_>,
        claim: &OriginClaim,
    ) -> StoreResult<()> {
        let name = fence_lock_name("origin", &claim.key, &claim.reservation);
        let prefix = format!("fence:origin:{}:", claim.key);
        tx.execute(
            "INSERT INTO sts_cluster_locks (name) VALUES ($1) ON CONFLICT (name) DO NOTHING",
            &[&name],
        )
        .await
        .map_err(err)?;
        tx.execute(
            "DELETE FROM sts_cluster_locks WHERE left(name, char_length($1)) = $1 AND name <> $2",
            &[&prefix, &name],
        )
        .await
        .map_err(err)?;
        Ok(())
    }

    /// `adoptOrigin()` (`origin.rs`).
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn adopt_origin(
        &self,
        opts: &AdoptOptions,
    ) -> StoreResult<Adopted> {
        self.origin.adopt(self, opts).await
    }

    /// `renewOrigin()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn renew_origin(&self, ttl_ms: i64) -> StoreResult<bool> {
        self.origin.renew(self, ttl_ms).await
    }

    /// `setOriginLost()`: who is told when a write is refused because
    /// this process's origin was taken ([`Origin::set_lost`]).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_origin_lost(&self, f: Option<crate::origin::OriginLost>) {
        self.origin.set_lost(f);
    }

    /// `releaseOrigin()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn release_origin(&self) -> StoreResult<bool> {
        self.origin.release(self).await
    }

    /// One page of a parent's children in key order after `after`
    /// (`directory_queries.js`'s one-level `page`), opened.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn directory_children_page(
        &self,
        realm: &str,
        parent: &str,
        after: &str,
        limit: i64,
    ) -> StoreResult<Vec<StoredEntry>> {
        let rows = self
            .client()
            .await?
            .query(
                &format!(
                    "SELECT {} FROM sts_ldap_entries WHERE realm = $1 AND parent_key = $2 AND dn_key > $3 ORDER BY \
                     dn_key LIMIT $4",
                    ENTRY_COLUMNS
                ),
                &[&realm, &parent, &after, &limit.max(1)],
            )
            .await
            .map_err(err)?;
        let codec = self.codec()?;
        Ok(rows
            .iter()
            .filter_map(|r| PostgresDriver::entry_of(&codec, r))
            .collect())
    }

    /// How many entries are strictly under a base, '' for the realm
    /// (`count`): the counter rows the triggers keep, summed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn directory_count(
        &self,
        realm: &str,
        base: &str,
    ) -> StoreResult<i64> {
        let row = self
            .client()
            .await?
            .query_one(
                "SELECT COALESCE(sum(n), 0)::bigint AS n FROM sts_ldap_counts WHERE realm = $1 AND base_key = $2 \
                 AND attribute = ''",
                &[&realm, &base],
            )
            .await
            .map_err(err)?;
        Ok(row.get("n"))
    }

    /// `claimsOfScope()` (#884): the live claims of one scope, every realm.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn claims_of_scope(
        &self,
        scope: &str,
    ) -> StoreResult<Vec<ScopeClaim>> {
        let rows = self
            .client()
            .await?
            .query(
                &format!(
                    "SELECT scope, realm, key, reservation, origin FROM sts_cluster_claims WHERE scope = $1 AND \
                     expires_at > {}",
                    DB_NOW
                ),
                &[&scope],
            )
            .await
            .map_err(err)?;
        Ok(rows
            .iter()
            .map(|r| ScopeClaim {
                scope: r.get("scope"),
                realm: r.get("realm"),
                key: r.get("key"),
                reservation: r.get("reservation"),
                origin: r
                    .get::<_, Option<String>>("origin")
                    .unwrap_or_default(),
            })
            .collect())
    }
}

impl OriginEngine for PostgresDriver {
    fn claim_origin<'a>(
        &'a self,
        claim: &'a OriginClaim,
        holder: &'a str,
    ) -> StoreFuture<'a, Result<(), Holder>> {
        Box::pin(async move {
            let mut client = self.client().await?;
            let tx = client.transaction().await.map_err(err)?;
            let won = tx
                .query_opt(
                    &format!(
                        "INSERT INTO sts_cluster_claims ({claim_write}) VALUES ($1, '', $2, $3, $4, {now}, \
                         {now} + $5) ON CONFLICT (scope, realm, key) DO UPDATE SET reservation = \
                         EXCLUDED.reservation, origin = EXCLUDED.origin, claimed_at = EXCLUDED.claimed_at, \
                         expires_at = EXCLUDED.expires_at WHERE sts_cluster_claims.expires_at <= \
                         EXCLUDED.claimed_at RETURNING claimed_at",
                        claim_write = CLAIM_WRITE,
                        now = DB_NOW
                    ),
                    &[&ORIGIN_SCOPE, &claim.key, &claim.reservation, &holder, &claim.ttl_ms],
                )
                .await
                .map_err(err)?;
            if won.is_some() {
                PostgresDriver::swap_origin_lock(&tx, claim).await?;
                tx.commit().await.map_err(err)?;
                return Ok(Ok(()));
            }
            let row = tx
                .query_opt(
                    "SELECT origin, expires_at FROM sts_cluster_claims WHERE scope = $1 AND realm = '' AND key = \
                     $2",
                    &[&ORIGIN_SCOPE, &claim.key],
                )
                .await
                .map_err(err)?;
            tx.commit().await.map_err(err)?;
            Ok(Err(row.map_or_else(Holder::default, |r| Holder {
                origin: r
                    .get::<_, Option<String>>("origin")
                    .unwrap_or_default(),
                expires_at: r.get("expires_at"),
            })))
        })
    }

    fn take_over_from_gone<'a>(
        &'a self,
        claim: &'a OriginClaim,
        holder: &'a str,
        node_id: &'a str,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let mut client = self.client().await?;
            let tx = client.transaction().await.map_err(err)?;
            let n = tx
                .execute(
                    &format!(
                        "UPDATE sts_cluster_claims c SET reservation = $3, origin = $4, claimed_at = {now}, \
                         expires_at = {now} + $5 WHERE c.scope = $1 AND c.realm = '' AND c.key = $2 AND \
                         position('@' in c.origin) > 0 AND split_part(c.origin, '@', 2) <> $6 AND EXISTS \
                         (SELECT 1 FROM sts_cluster_nodes n WHERE n.node_id = split_part(c.origin, '@', 2) AND \
                         (n.left_at > 0 OR n.expires_at <= {now}))",
                        now = DB_NOW
                    ),
                    &[&ORIGIN_SCOPE, &claim.key, &claim.reservation, &holder, &claim.ttl_ms, &node_id],
                )
                .await
                .map_err(err)?;
            if n == 0 {
                tx.commit().await.map_err(err)?;
                return Ok(false);
            }
            PostgresDriver::swap_origin_lock(&tx, claim).await?;
            tx.commit().await.map_err(err)?;
            Ok(true)
        })
    }

    fn renew_live<'a>(
        &'a self,
        claim: &'a OriginClaim,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let n = self
                .client()
                .await?
                .execute(
                    &format!(
                        "UPDATE sts_cluster_claims SET expires_at = {now} + $4 WHERE scope = $1 AND realm = '' \
                         AND key = $2 AND reservation = $3 AND expires_at > {now}",
                        now = DB_NOW
                    ),
                    &[&ORIGIN_SCOPE, &claim.key, &claim.reservation, &claim.ttl_ms],
                )
                .await
                .map_err(err)?;
            Ok(n > 0)
        })
    }

    fn reassert<'a>(&'a self, claim: &'a OriginClaim) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let client = self.client().await?;
            PostgresDriver::reassert_on(&**client, claim).await
        })
    }

    fn release<'a>(&'a self, claim: &'a OriginClaim) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let mut client = self.client().await?;
            let tx = client.transaction().await.map_err(err)?;
            let n = tx
                .execute(
                    "DELETE FROM sts_cluster_claims WHERE scope = $1 AND realm = '' AND key = $2 AND reservation = \
                     $3",
                    &[&ORIGIN_SCOPE, &claim.key, &claim.reservation],
                )
                .await
                .map_err(err)?;
            if n > 0 {
                tx.execute(
                    "DELETE FROM sts_cluster_locks WHERE name = $1",
                    &[&fence_lock_name(
                        "origin",
                        &claim.key,
                        &claim.reservation,
                    )],
                )
                .await
                .map_err(err)?;
            }
            tx.commit().await.map_err(err)?;
            Ok(n > 0)
        })
    }

    fn clock(&self) -> StoreFuture<'_, i64> {
        Box::pin(async move {
            let row = self
                .client()
                .await?
                .query_one(&format!("SELECT {} AS now", DB_NOW), &[])
                .await
                .map_err(err)?;
            Ok(row.get("now"))
        })
    }
}

#[cfg(test)]
mod dial_tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::postgres_dial_options;

    #[test]
    fn the_verify_modes_verify_and_are_stripped() {
        let (url, chain, host) = postgres_dial_options(
            "postgres://u:p@db:5432/sts?sslmode=verify-full&application_name=x",
            false,
        )
        .unwrap();
        assert_eq!(url, "postgres://u:p@db:5432/sts?application_name=x");
        assert!(chain && host);
        let (_, chain, host) =
            postgres_dial_options("postgres://db/sts?sslmode=verify-ca", false)
                .unwrap();
        assert!(chain && !host);
        let (url, chain, host) =
            postgres_dial_options("postgresql://db/sts?sslmode=require", false)
                .unwrap();
        assert_eq!(url, "postgresql://db/sts");
        assert!(!chain && !host);
        let (_, chain, host) =
            postgres_dial_options("postgres://db/sts", true).unwrap();
        assert!(chain && host);
    }

    #[test]
    fn the_clear_and_a_non_url_are_refused() {
        for url in [
            "postgres://db/sts?sslmode=disable",
            "postgres://db/sts?SSLMODE=Allow",
            "host=db dbname=sts",
        ] {
            let e = postgres_dial_options(url, true).unwrap_err();
            assert!(e.message.contains("STS-STORE-0078"), "{}", url);
        }
    }
}
