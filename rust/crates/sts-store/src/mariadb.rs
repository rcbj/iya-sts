// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `persistence.mode=mariadb` (#677): the shared store on the second engine,
//! as `persistence_postgres.js` keeps it there through
//! `directory_portable.js`, `store_portable.js`, `minted_portable.js`,
//! `cluster_portable.js` and `open_mariadb.js`. The schema is
//! `mariadb/schema.sql`, the model's (`schema.rs`), and a store Node wrote
//! on MariaDB is the store this opens, and the reverse.
//!
//! WHAT IS THE SAME AS POSTGRESQL: the contract [`Driver`] states, the
//! sealed entry blob and its keyed lookups (`codec.rs`), the three-way merge
//! (`merge.rs`), the minted rows and their side tables (`side.rs`), the
//! change log's rows, the cluster's tables, the origin claim and its fence
//! (`origin.rs`).
//!
//! WHAT THIS ENGINE DOES DIFFERENTLY, each as Node does it:
//!
//! * **NO NUDGE.** There is no LISTEN/NOTIFY, so the change log is polled
//!   (`dialect.rs`, `POLL_WITHOUT_NUDGE_MS`); a commit writes its rows and
//!   nothing else.
//! * **`sts_ldap_entry_keys` IN PLACE OF GIN.** Every entry written or
//!   deleted has its key rows deleted and its current ones inserted in the
//!   same transaction, from the same index the JSON lookup columns are
//!   filled from: names, mails, UUIDs, group classes, values, the asked
//!   attribute names and the data keys, a value over 344 characters
//!   digested (`tableKey()`).
//! * **THE COUNTS ARE KEPT HERE.** No statement trigger exists, so what each
//!   write replaced is counted in the transaction — per base of the entry's
//!   parent and per counted attribute, and per data key — and folded last,
//!   in key order, into one shard chosen per transaction; a missing count
//!   row is made to exist first by an autocommit `INSERT IGNORE … n = 0` on
//!   another connection, so the fold's UPDATE is the only lock it takes.
//! * **CLAIMS, LEASES AND THE CLOCK** in MariaDB's text
//!   (`cluster_portable.js`): `SYSDATE(6)` as the statement clock, an
//!   expired claim deleted and the claim inserted-or-nothing, a lease
//!   renewed or taken by one UPDATE whose SET writes `holder` last.
//! * **THE RESTORE IS PAGED**, a primary-key page at a time in key order
//!   (`loadRows()`), and so is a removed realm's walk.
//! * **TLS, ALWAYS** (#273): a string that asks for the clear is refused
//!   (STS-STORE-0078); whether the server's chain and name are verified is
//!   `persistence.databaseTlsRejectUnauthorized` or the string's own
//!   `sslmode=verify-ca|verify-full`, against the operator's CA where given.
//! * **WIDTHS.** A DN key over 352 characters or a realm over 64 cannot be
//!   a key here, and a minted value longer than its column is refused rather
//!   than truncated (STS-STORE-0140, STS-STORE-0120).
//! * **EVERY SESSION** is UTC, binary NO PAD comparison, READ COMMITTED,
//!   strict, and counts the rows an UPDATE matched (`FOUND_ROWS`), as
//!   `knex_store.js` sets each connection.
//!
//! WHY `mysql_async`: it is the asynchronous MySQL/MariaDB protocol client
//! of the tokio ecosystem (the runtime's), maintained, with a connection
//! pool, server-side prepared statements, transactions and TLS through
//! `native-tls` — OpenSSL on Linux, the library the postgres connection
//! already uses — without `sqlx`'s compile-time database and macro layer,
//! which a driver whose statements are checked against the model rather
//! than against a live database does not want.
//!
//! A WRITE NAMES ITS ROWS BY COLUMN EQUALITIES (Node's `whereKeys()`,
//! develop 7b4af8837): 11.8 plans a DELETE or UPDATE whose WHERE is a
//! one-tuple row constructor as a table scan, which deadlocked concurrent
//! flushes. Each minted, session, index and claim row is removed here by
//! `a = ? AND b = ?`; the two row constructors Node keeps in its directory
//! flush are kept with it, and `tests/mariadb_write_keys.rs` holds the line.
//!
//! ONE BATCH IS ONE TRANSACTION ([`MariadbDriver::store`]), run again when
//! the engine undid it over a deadlock or a lock wait (`retryingConflicts()`).
//! Its outcomes are made inside the one attempt that commits them.
//!
//! Not here, as on PostgreSQL: the queries a windowed worker asks beyond
//! [`MariadbDriver::directory_children_page`] and
//! [`MariadbDriver::directory_count`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use mysql_async::prelude::Queryable;
use mysql_async::{
    Conn, Opts, OptsBuilder, Pool, PoolConstraints, PoolOpts, Row, SslOpts,
    TxOpts, Value,
};
use serde_json::{json, Map, Value as Json};
use sts_cluster::membership::{
    ClaimAnswer, ClusterStore, LeaseAnswer, Renewal,
};
use sts_cluster::schedule::BoxFuture;
use sts_core::errors::codes;
use sts_core::log::tag;

use crate::batch::{
    FlushAnswer, FlushBatch, KeyAnswer, KeyRow, OverridesPart, RealmsPart,
};
use crate::codec::EntryCodec;
use crate::commit::{
    conflict_pause, resolve, Changes, CommitCounts, CommitOutcomes, KeyQueue,
    Lost, TxnNumbers, CONFLICT_RETRIES,
};
use crate::dialect::MARIADB_NOW as NOW;
use crate::driver::{
    minted_change_key, ChangeLog, ChangeRow, Directory, Driver, Fault,
    KeyMerge, MergedRow, MintedDecided, MintedFilter, MintedRow, MintedWrite,
    PurgeKind, StoreError, StoreFuture, StoreResult,
};
use crate::in_hand::{Held, InHand, PATIENCE};
use crate::login::{Credentials, Dialled, Login, Pooling, ReadAgain};
use crate::merge::{merge_entry, Outcome};
use crate::model::{
    DirectoryChange, DirectoryOutcome, DirectoryUpsert, StoredEntry,
};
use crate::origin::{
    fence_lock_name, fenced, AdoptOptions, Adopted, Holder, Origin,
    OriginClaim, OriginEngine, ScopeClaim, ORIGIN_RETAIN_MS, ORIGIN_SCOPE,
};
use crate::postgres::{missing_of, TOMBSTONE};
use crate::schema::MARIADB;
use crate::shadow::{AppconfigDelta, RealmsDelta};
use crate::side::{filed, IndexRow, SessionIndex, SESSIONS_HANDLE};

#[path = "sealed_mariadb.rs"]
mod sealed;

/// The schema this driver speaks: `mariadb/schema.sql`'s, from the model.
pub const SCHEMA_VERSION: i32 = MARIADB.version;

/// The widths `mariadb/CLAUDE.md` gives the keyed columns.
const DN_KEY_LIMIT: usize = 352;
const REALM_LIMIT: usize = 64;
/// A lookup value longer than this is digested (`KEY_LIMIT`).
const KEY_LIMIT: usize = 344;
/// A page of the restore and of a removed realm's walk.
const PAGE: usize = 1000;
/// `COUNT_SHARDS`, PostgreSQL's.
const COUNT_SHARDS: u64 = 16;
/// Change-log rows one INSERT carries.
const CHANGE_ROWS_PER_STATEMENT: usize = 500;
/// Count rows one fold statement carries.
const COUNT_ROWS_PER_STATEMENT: usize = 200;
/// Key rows one INSERT carries.
const KEY_ROWS_PER_STATEMENT: usize = 1000;

/// `directory_queries.js`'s ASKED_ATTRIBUTES: the attribute names a holder
/// question asks, which alone are filed as `attr` key rows.
pub const ASKED_ATTRIBUTES: &[&str] = &[
    "federationlink",
    "hobapublickey",
    "memberof",
    "oauthconsent",
    "pwdaccountlockedtime",
    "stsacmeeabkey",
    "stsandroidattestedcredential",
    "stsassertionissuer",
    "stsassertionkeypair",
    "stsbackupcodes",
    "stscertificatehostname",
    "stsclaimsourcetokens",
    "stsdefaultdelegationsemantics",
    "stsdelegationsemantics",
    "stsdeviceandroidkey",
    "stsdevicekey",
    "stsenrolledcertificate",
    "stsenrolledprivatekey",
    "stskrb5keyinfo",
    "stskrb5keys",
    "stsmailfactor",
    "stsmayact",
    "stsnotdelegated",
    "stssamlassertionissuer",
    "stssamlassertionkeypair",
    "stsscepchallenge",
    "stsselfissuedsubject",
    "stsserviceaccount",
    "ststotpcredential",
    "stswebauthncredential",
    "stswebauthnuserhandle",
];

/// `COUNTED_ATTRIBUTES`: the attributes whose holders are counted.
pub const COUNTED_ATTRIBUTES: &[&str] = &["userpassword"];

/// The connection settings every session takes (`MARIADB_SESSION`), once: a
/// pool that reset a connection between two uses would put the server's own
/// back, and its isolation is REPEATABLE READ.
const SESSION: &[&str] = &[
    "SET NAMES utf8mb4 COLLATE utf8mb4_nopad_bin",
    "SET time_zone = '+00:00'",
    "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
    "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ENGINE_SUBSTITUTION,PIPES_AS_CONCAT,\
     ERROR_FOR_DIVISION_BY_ZERO'",
];

const ENTRY_READ: &str = crate::columns!(
    MARIADB,
    "sts_ldap_entries",
    realm,
    dn_key,
    dn,
    attrs,
    origin,
    created_at,
    modified_at
);
const ENTRY_LOCK: &str = crate::columns!(
    MARIADB,
    "sts_ldap_entries",
    realm,
    dn_key,
    dn,
    attrs,
    origin,
    created_at,
    modified_at,
    attr_names,
    dek_keys
);
const ENTRY_WRITE: &str = crate::written!(
    MARIADB,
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
const ENTRY_KEY_WRITE: &str =
    crate::written!(MARIADB, "sts_ldap_entry_keys", realm, kind, k, dn_key);
const COUNT_KEY: &str =
    crate::columns!(MARIADB, "sts_ldap_counts", realm, base_key, attribute);
const COUNT_WRITE: &str = crate::written!(
    MARIADB,
    "sts_ldap_counts",
    realm,
    base_key,
    attribute,
    shard,
    n
);
const DEK_COUNT_KEY: &str =
    crate::columns!(MARIADB, "sts_ldap_dek_counts", dek_id);
const DEK_COUNT_WRITE: &str =
    crate::written!(MARIADB, "sts_ldap_dek_counts", dek_id, shard, n);
const CHANGE_WRITE: &str =
    crate::written!(MARIADB, "sts_changes", origin, kind, realm, key, txn);
const CHANGE_READ: &str =
    crate::columns!(MARIADB, "sts_changes", seq, origin, kind, realm, key);
const KEY_WRITE: &str =
    crate::written!(MARIADB, "sts_keys", realm, material, written_at);
/// What a statement writes to `sts_cluster_secrets`.
const SECRET_WRITE: &str = crate::written!(
    MARIADB,
    "sts_cluster_secrets",
    name,
    material,
    created_by,
    created_at
);
const REALM_COLUMNS: &str = crate::written!(
    MARIADB,
    "sts_realms",
    id,
    name,
    description,
    created_at,
    overrides,
    domain,
    retiring_at
);
const APPCONFIG_WRITE: &str =
    crate::written!(MARIADB, "sts_appconfig", key, value);
const MINTED_WRITE: &str = crate::written!(
    MARIADB,
    "sts_minted",
    handle,
    realm,
    key,
    body,
    written_at,
    expires_at,
    key_sealed
);
const SESSION_WRITE: &str = crate::written!(
    MARIADB,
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
const INDEX_WRITE: &str = crate::written!(
    MARIADB,
    "sts_minted_index",
    handle,
    realm,
    index_key,
    key,
    sort_at
);
const NODE_WRITE: &str = crate::written!(
    MARIADB,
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
const LEASE_WRITE: &str = crate::written!(
    MARIADB,
    "sts_cluster_leases",
    name,
    holder,
    token,
    acquired_at,
    expires_at
);
const CLAIM_WRITE: &str = crate::written!(
    MARIADB,
    "sts_cluster_claims",
    scope,
    realm,
    key,
    reservation,
    origin,
    claimed_at,
    expires_at
);
const LOCK_WRITE: &str = crate::written!(MARIADB, "sts_cluster_locks", name);
/// What a statement writes to `sts_used_assertions`.
const USED_WRITE: &str = crate::written!(
    MARIADB,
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
/// What a used-assertion read answers (`USED_COLUMNS`).
const USED_READ: &str = "format, used_as, issuer, identifier, client_id, \
    subject, state, origin, used_at, spent_at, expires_at";

fn used_row_of(
    realm: &str,
    key: &str,
    r: &Row,
) -> crate::driver::UsedAssertionRow {
    let t = |name: &str| text(r, name).unwrap_or_default();
    let n = |name: &str| {
        r.get_opt::<i64, _>(name).and_then(Result::ok).unwrap_or(0)
    };
    crate::driver::UsedAssertionRow {
        realm: realm.to_string(),
        key: key.to_string(),
        format: t("format"),
        used_as: t("used_as"),
        issuer: t("issuer"),
        identifier: t("identifier"),
        client_id: t("client_id"),
        subject: t("subject"),
        state: t("state"),
        reservation: String::new(),
        origin: t("origin"),
        used_at: n("used_at"),
        spent_at: n("spent_at"),
        expires_at: n("expires_at"),
    }
}

/// `liveCount(realm, now)`: the realm's unexpired used-assertion rows.
async fn used_live(
    conn: &mut Conn,
    realm: &str,
    now_ms: i64,
) -> StoreResult<i64> {
    let n: Option<i64> = conn
        .exec_first(
            "SELECT count(*) FROM sts_used_assertions WHERE realm = ? AND \
             expires_at >= ?",
            (realm, now_ms),
        )
        .await
        .map_err(err)?;
    Ok(n.unwrap_or(0))
}

/// What a statement writes to `sts_cluster_counters`.
const COUNTER_WRITE: &str = crate::written!(
    MARIADB,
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
    MARIADB,
    "sts_cluster_windows",
    scope,
    realm,
    key,
    count,
    window_ends_at,
    origin
);

/// The bounded columns a minted flush writes (`minted_portable.js`
/// LIMITS), in characters.
const MINTED_LIMITS: &[(&str, usize)] =
    &[("handle", 64), ("realm", 64), ("key", 512)];

/// The engine's failure as a store failure, and what may be done about it
/// (`dialect.isRetryable()`, `dialect.isPermanentDataError()`): 1213 is a
/// deadlock and 1205 a lock wait that ran out.
// Hot path (a value is built): no span.
pub(crate) fn err<E: std::fmt::Display + 'static>(e: E) -> StoreError {
    let any: &dyn std::any::Any = &e;
    let code = any
        .downcast_ref::<mysql_async::Error>()
        .and_then(server_code);
    if code == Some(1969) {
        crate::login::cancelled(&e);
    }
    let fault = match code {
        Some(1213 | 1205) => Fault::Conflict,
        Some(1264 | 1690 | 1406 | 1292 | 1366) => Fault::Permanent,
        _ => Fault::Other,
    };
    StoreError::of(fault, e.to_string())
}

/// Whether a failed COMMIT leaves unknown what became of it: no answer from
/// the server, or the server ending the session or the statement.
fn answer_lost(e: &mysql_async::Error) -> bool {
    match e {
        mysql_async::Error::Server(s) => {
            s.state.starts_with("08") || s.state == "70100"
        }
        _ => true,
    }
}

/// The server's error number, for the dialect's questions.
fn server_code(e: &mysql_async::Error) -> Option<u16> {
    match e {
        mysql_async::Error::Server(s) => Some(s.code),
        _ => None,
    }
}

fn is_duplicate(e: &mysql_async::Error) -> bool {
    server_code(e) == Some(1062)
}

/// A string bound, `NULL` for none.
fn opt(v: Option<&str>) -> Value {
    v.map_or(Value::NULL, Value::from)
}

/// A column as text, `None` for NULL or a column the row lacks.
fn text(row: &Row, name: &str) -> Option<String> {
    let at = row
        .columns_ref()
        .iter()
        .position(|c| c.name_str() == name)?;
    match row.as_ref(at)? {
        Value::NULL => None,
        Value::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
        other => Some(other.as_sql(true).trim_matches('\'').to_string()),
    }
}

/// A column as a whole number.
fn int(row: &Row, name: &str) -> Option<i64> {
    let at = row
        .columns_ref()
        .iter()
        .position(|c| c.name_str() == name)?;
    match row.as_ref(at)? {
        Value::NULL => None,
        Value::Int(n) => Some(*n),
        Value::UInt(n) => i64::try_from(*n).ok(),
        Value::Bytes(b) => String::from_utf8_lossy(b).trim().parse().ok(),
        Value::Double(d) => Some(*d as i64),
        Value::Float(f) => Some(*f as i64),
        _ => None,
    }
}

/// A JSON column, parsed; a text that is not JSON as the string it is.
fn json_of(row: &Row, name: &str) -> Option<Json> {
    let t = text(row, name)?;
    Some(serde_json::from_str(&t).unwrap_or(Json::String(t)))
}

/// Characters, as a VARCHAR counts them.
fn chars(s: &str) -> usize {
    s.chars().count()
}

/// `tableKey()`: a lookup value as a key row holds it, digested past
/// KEY_LIMIT characters.
// Hot path (every entry written, every beat): no span.
pub fn table_key(form: &str) -> String {
    if chars(form) <= KEY_LIMIT {
        return form.to_string();
    }
    let digest = sts_crypto::jws_alg::Hash::Sha256.digest(form.as_bytes());
    format!(
        "#{}",
        digest
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    )
}

/// `parentOf()`: what follows the first comma, or ''.
fn parent_of(key: &str) -> &str {
    key.find(',').map_or("", |at| &key[at + 1..])
}

/// `basesOf()`: the parent, every suffix after a comma, and '' unless the
/// parent is '' — `sts_ldap_count_bases()`, a duplicate included.
// Hot path (every entry written, every beat): no span.
pub fn bases_of(parent: &str) -> Vec<String> {
    let mut out = vec![parent.to_string()];
    for (i, c) in parent.char_indices() {
        if c == ',' {
            out.push(parent[i + 1..].to_string());
        }
    }
    if !parent.is_empty() {
        out.push(String::new());
    }
    out
}

/// What `dialOptions()` decided of a MariaDB string (#273).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dial {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub database: String,
    pub verify_chain: bool,
    pub verify_hostname: bool,
}

fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 3 <= bytes.len() {
            let pair = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
            if let Some(b) = pair.and_then(|p| u8::from_str_radix(p, 16).ok()) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Dial {
    /// `dialOptions(url, verifyTls, ca, 'mariadb')`: refused where the
    /// string asks for the clear or is not `mariadb://` / `mysql://`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse(url: &str, verify_tls: bool) -> StoreResult<Dial> {
        let refuse = |why: &str| {
            StoreError::new(format!(
                "{}persistence: the database connection string is not dialled: {} (#273).",
                tag(codes::STS_STORE_0078),
                why
            ))
        };
        let lower = url.to_ascii_lowercase();
        let (head, query) = match lower.find('?') {
            Some(at) => (&url[..at], &lower[at + 1..]),
            None => (url, ""),
        };
        let mut sslmode = String::new();
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let (k, v) = (k.trim(), v.trim());
            if (k == "sslmode" && (v == "disable" || v == "allow"))
                || (k == "ssl" && (v == "false" || v == "0"))
                || (k == "ssl-mode" && v == "disabled")
            {
                return Err(refuse(
                    "its sslmode asks for a connection in the clear, which this service never opens; use \
                     sslmode=require, or leave sslmode out",
                ));
            }
            if k == "sslmode" {
                sslmode = v.to_string();
            }
        }
        let rest = if let Some(r) = head.strip_prefix("mariadb://") {
            r
        } else if let Some(r) = head.strip_prefix("mysql://") {
            r
        } else if head.len() > 10
            && (head[..10].eq_ignore_ascii_case("mariadb://")
                || head[..8].eq_ignore_ascii_case("mysql://"))
        {
            head.split_once("://").map_or("", |(_, r)| r)
        } else {
            return Err(refuse(
                "persistence.mode is mariadb and it is not a mariadb:// URL",
            ));
        };
        let (auth, place) = match rest.rfind('@') {
            Some(at) => (&rest[..at], &rest[at + 1..]),
            None => ("", rest),
        };
        let (user, password) = auth.split_once(':').unwrap_or((auth, ""));
        let (hostport, database) = place.split_once('/').unwrap_or((place, ""));
        let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
            let (h, p) = h.split_once(']').unwrap_or((h, ""));
            (h.to_string(), p.trim_start_matches(':').to_string())
        } else {
            let (h, p) = hostport.split_once(':').unwrap_or((hostport, ""));
            (h.to_string(), p.to_string())
        };
        let verify_chain =
            sslmode == "verify-ca" || sslmode == "verify-full" || verify_tls;
        Ok(Dial {
            host: if host.is_empty() {
                "localhost".to_string()
            } else {
                host
            },
            port: port.parse().unwrap_or(3306),
            user: decoded(user),
            password: decoded(password),
            database: decoded(database),
            verify_chain,
            verify_hostname: sslmode != "verify-ca" && verify_chain,
        })
    }
}

/// A transaction's pending count changes (`freshTally()`).
#[derive(Default)]
struct Tally {
    counts: BTreeMap<(String, String, String), i64>,
    deks: BTreeMap<String, i64>,
    removed: HashSet<String>,
}

/// What `contribute()` reads of a row.
struct EntryState {
    realm: String,
    key: String,
    attr_names: Vec<String>,
    dek_keys: Option<Json>,
}

impl Tally {
    /// `contribute()`: one row's part of the counts, added or taken away.
    fn contribute(&mut self, state: &EntryState, sign: i64) {
        let held: Vec<&str> = COUNTED_ATTRIBUTES
            .iter()
            .filter(|a| state.attr_names.iter().any(|n| n == *a))
            .copied()
            .collect();
        for base in bases_of(parent_of(&state.key)) {
            for attribute in std::iter::once("").chain(held.iter().copied()) {
                *self
                    .counts
                    .entry((
                        state.realm.clone(),
                        base.clone(),
                        attribute.to_string(),
                    ))
                    .or_default() += sign;
            }
        }
        self.contribute_deks(state.dek_keys.as_ref(), sign);
    }

    // The values under each data key, added or taken away.
    fn contribute_deks(&mut self, dek_keys: Option<&Json>, sign: i64) {
        if let Some(Json::Object(deks)) = dek_keys {
            for (id, n) in deks {
                let n = n.as_f64().map_or(0, |f| f.floor() as i64);
                if !id.is_empty() && n != 0 {
                    *self.deks.entry(id.clone()).or_default() += sign * n;
                }
            }
        }
    }
}

/// One entry as it is written (`entryWrite()`): its fourteen values, its
/// key rows and its part of the counts.
struct EntryWrite {
    values: Vec<Value>,
    keys: Vec<(String, String)>,
    state: EntryState,
}

fn entry_write(
    codec: &EntryCodec,
    realm: &str,
    key: &str,
    entry: &StoredEntry,
) -> StoreResult<EntryWrite> {
    let index = codec.index_of(&entry.attributes);
    let sealed = codec.seal_attributes(realm, key, &entry.attributes)?;
    let dek_keys = EntryCodec::dek_keys_of(&entry.attributes, &sealed);
    let keys = entry_key_rows(codec, &entry.attributes, &dek_keys);
    let values = vec![
        Value::from(realm),
        Value::from(key),
        Value::from(entry.dn.as_str()),
        Value::from(sealed.to_string()),
        opt(entry.origin.as_deref()),
        opt(entry.created_at.as_deref()),
        opt(entry.modified_at.as_deref()),
        Value::from(json!(index.name_keys).to_string()),
        Value::from(json!(index.mail_keys).to_string()),
        Value::from(json!(index.uuid_keys).to_string()),
        Value::from(json!(index.class_keys).to_string()),
        Value::from(json!(index.value_keys).to_string()),
        Value::from(json!(index.attr_names).to_string()),
        Value::from(dek_keys.to_string()),
    ];
    Ok(EntryWrite {
        values,
        keys,
        state: EntryState {
            realm: realm.to_string(),
            key: key.to_string(),
            attr_names: index.attr_names.clone(),
            dek_keys: Some(dek_keys),
        },
    })
}

/// An entry's `sts_ldap_entry_keys` rows (`entryWrite()`'s keys): its
/// names, mails, UUIDs, group classes and values, the asked attribute
/// names and the data keys its blob names, each once, as `(kind, k)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn entry_key_rows(
    codec: &EntryCodec,
    attributes: &indexmap::IndexMap<String, Vec<String>>,
    dek_keys: &Json,
) -> Vec<(String, String)> {
    let index = codec.index_of(attributes);
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |kind: &str, k: String| {
        if seen.insert(format!("{}\n{}", kind, k)) {
            keys.push((kind.to_string(), k));
        }
    };
    for (kind, list) in [
        ("name", &index.name_keys),
        ("mail", &index.mail_keys),
        ("uuid", &index.uuid_keys),
        ("class", &index.class_keys),
        ("value", &index.value_keys),
    ] {
        for one in list {
            add(kind, table_key(one));
        }
    }
    for name in &index.attr_names {
        if ASKED_ATTRIBUTES.contains(&name.as_str()) {
            add("attr", table_key(name));
        }
    }
    if let Json::Object(deks) = dek_keys {
        for id in deks.keys() {
            add("dek", table_key(id));
        }
    }
    keys
}

/// A locked row as `contribute()` reads it (`stateOfRow()`).
fn state_of_row(row: &Row) -> EntryState {
    EntryState {
        realm: text(row, "realm").unwrap_or_default(),
        key: text(row, "dn_key").unwrap_or_default(),
        attr_names: json_of(row, "attr_names")
            .and_then(|j| {
                j.as_array().map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
            })
            .unwrap_or_default(),
        dek_keys: json_of(row, "dek_keys"),
    }
}

/// `?, ?, …`.
fn marks(n: usize) -> String {
    vec!["?"; n].join(", ")
}

/// `directory_portable.js`'s `keysMatch()` (#1788): the WHERE text naming
/// `count` rows by their key columns, `((a = ? AND b = ?) OR …)`, the values
/// tuple by tuple in the order a row-constructor IN list took them. MariaDB
/// 11.8 plans a DELETE or UPDATE whose WHERE is `(a, b) IN ((?, ?), …)` as a
/// scan (`type ALL`, or `type index` for the counts' fold) though the tuple
/// is the whole key, and a scanning write at READ COMMITTED waits on every
/// row another transaction holds; this plans a range on the key. A SELECT
/// keeps the row constructor, which MariaDB plans on the key.
fn keys_match(columns: &[&str], count: usize) -> String {
    if count == 0 {
        // An empty OR would match every row.
        return "(1 = 0)".to_string();
    }
    let one = format!(
        "({})",
        columns
            .iter()
            .map(|c| format!("{c} = ?"))
            .collect::<Vec<_>>()
            .join(" AND ")
    );
    format!("({})", vec![one.as_str(); count].join(" OR "))
}

const SIDE_CONNECTIONS: usize = 2;

/// Whether the server refused the login itself (`isLoginRefusal()`).
fn login_refused(e: &mysql_async::Error) -> bool {
    matches!(e, mysql_async::Error::Server(e) if e.code == 1045)
}

fn told_of_ended(n: usize) {
    tracing::warn!(
        "mariadb: {n} connection(s) were still in use as the store closed and \
         were ended. What they had not committed is undone."
    );
}

fn closed() -> StoreError {
    err("the connections to the store are closed")
}

/// The connections made with one set of credentials.
struct Pools {
    main: Pool,
    /// Where a count row is made to exist while a flush's transaction is
    /// open (Node's `tallyPool`). NEVER THE POOL THE TRANSACTION CAME FROM:
    /// with every connection of that one held or waiting on a row the flush
    /// has locked, the flush would wait for a connection for ever.
    side: Pool,
}

/// What of a connection does not change while the service runs.
struct How {
    verify_tls: bool,
    ca: String,
    pooling: Pooling,
    /// `Login::bound_statements`, in milliseconds.
    bound: AtomicU64,
}

impl How {
    fn opts(&self, with: &Credentials) -> StoreResult<OptsBuilder> {
        let dial = Dial::parse(&with.url, self.verify_tls)?;
        let mut ssl = SslOpts::default()
            .with_danger_accept_invalid_certs(!dial.verify_chain)
            .with_danger_skip_domain_validation(!dial.verify_hostname);
        if !self.ca.trim().is_empty() {
            let ca = self.ca.as_bytes().to_vec();
            ssl = ssl.with_root_certs(vec![ca.into()]);
        }
        if let Some(client) = &with.client {
            // The certificate this connection presents (#2254).
            let bag = client.pkcs12().map_err(err)?;
            let pair = mysql_async::ClientIdentity::new(bag.into());
            ssl = ssl.with_client_identity(Some(pair));
        }
        let mut session: Vec<String> =
            SESSION.iter().map(|s| s.to_string()).collect();
        let bound = self.bound.load(Ordering::Acquire);
        if bound > 0 {
            let seconds = bound as f64 / 1000.0;
            session.push(format!("SET SESSION max_statement_time = {seconds}"));
        }
        Ok(OptsBuilder::default()
            .ip_or_hostname(dial.host.clone())
            .tcp_port(dial.port)
            .user(Some(dial.user.clone()))
            .pass(Some(dial.password.clone()))
            .db_name(Some(dial.database.clone()))
            .prefer_socket(false)
            .client_found_rows(true)
            .ssl_opts(Some(ssl))
            .init(session))
    }

    fn pools(&self, with: &Credentials) -> StoreResult<Pools> {
        let of_at_most = |n| {
            PoolConstraints::new(0, n)
                .map(|c| {
                    // As Node's pool. What is left open is rolled back
                    // before another has the connection all the same.
                    PoolOpts::default()
                        .with_constraints(c)
                        .with_reset_connection(false)
                        .with_inactive_connection_ttl(self.pooling.idle)
                })
                .ok_or_else(|| err("the pool's bounds are not a range"))
        };
        let opts = self.opts(with)?;
        let side = opts.clone().pool_opts(of_at_most(SIDE_CONNECTIONS)?);
        let opts = opts.pool_opts(of_at_most(self.pooling.connections.max(2))?);
        Ok(Pools {
            main: Pool::new(Opts::from(opts)),
            side: Pool::new(Opts::from(side)),
        })
    }
}

/// The MariaDB store.
pub struct MariadbDriver {
    pool: Dialled<Pools>,
    /// How each pool is made, whatever its credentials are.
    how: How,
    /// The connections that are out, of whichever pool.
    in_hand: InHand,
    pub(crate) origin: Origin,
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

type Tx = mysql_async::Transaction<'static>;

impl MariadbDriver {
    /// A pool of at most `pool_max` connections to `url`, over TLS; `ca` is
    /// the PEM of the database's own trust anchors, or empty for the
    /// platform's.
    #[tracing::instrument(level = "debug", skip(url, ca))]
    pub fn new(
        url: &str,
        verify_tls: bool,
        ca: &str,
        pool_max: usize,
    ) -> StoreResult<MariadbDriver> {
        let how = How {
            verify_tls,
            ca: ca.to_string(),
            pooling: Pooling::of(pool_max),
            bound: AtomicU64::default(),
        };
        let with = Credentials {
            url: url.to_string(),
            client: None,
        };
        let pools = how.pools(&with)?;
        Ok(MariadbDriver {
            pool: Dialled::new(with, pools),
            how,
            in_hand: InHand::default(),
            origin: Origin::new()?,
            keys: crate::codec::EntryKeys::default(),
            txns: TxnNumbers::new()?,
            commits: CommitCounts::default(),
            waiting_keys: KeyQueue::default(),
            asked: crate::realm_rows::Asked::default(),
        })
    }

    // Hot path (every statement): no span.
    pub(crate) async fn conn(&self) -> StoreResult<Held<Conn>> {
        let ask = |pool: Pool| async move { pool.get_conn().await };
        let conn = self.taken(self.most(), |of| &of.main, ask).await?;
        let id = conn.id();
        self.in_hand.hold(conn, id).ok_or_else(closed)
    }

    // Hot path (every flush): no span.
    async fn side(&self) -> StoreResult<Held<Conn>> {
        let ask = |pool: Pool| async move { pool.get_conn().await };
        let conn = self.taken(SIDE_CONNECTIONS, |of| &of.side, ask).await?;
        let id = conn.id();
        self.in_hand.hold(conn, id).ok_or_else(closed)
    }

    // Hot path (every write): no span.
    pub(crate) async fn begin(&self) -> StoreResult<Held<Tx>> {
        let ask = |pool: Pool| async move {
            pool.start_transaction(TxOpts::default()).await
        };
        let tx = self.taken(self.most(), |of| &of.main, ask).await?;
        let id = tx.id();
        self.in_hand.hold(tx, id).ok_or_else(closed)
    }

    /// What `ask` takes from one of the pools, which has at most so many
    /// connections: of the pool that is current, and once more of the next
    /// one where the login was refused. A close ends the wait.
    // Hot path (every statement): no span.
    async fn taken<T, F>(
        &self,
        most: usize,
        which: impl Fn(&Pools) -> &Pool,
        ask: impl Fn(Pool) -> F,
    ) -> StoreResult<T>
    where
        F: Future<Output = mysql_async::Result<T>>,
    {
        let from = |pools: &Pools| {
            let pool = which(pools).clone();
            let taken = ask(pool.clone());
            async move {
                tokio::select! {
                    biased;
                    done = self.in_time(&pool, most, taken) => done.map_err(Some),
                    () = self.in_hand.ended() => Err(None),
                }
            }
        };
        let was = self.pool.now();
        let e = match from(&was.pool).await {
            Ok(done) => return Ok(done),
            Err(e) => e.ok_or_else(closed)?,
        };
        let now = match login_refused(&e) {
            true => self.pool.instead_of(&was, true).await,
            false => None,
        };
        match now {
            Some(now) => from(&now.pool)
                .await
                .map_err(|e| e.map_or_else(closed, err)),
            None => Err(err(e)),
        }
    }

    /// The library has no limit of its own. Where every connection is in use
    /// when the wait for a free one is over, that is what was met; otherwise
    /// one is being made, and the time for that begins.
    // Hot path (every statement): no span.
    async fn in_time<T>(
        &self,
        pool: &Pool,
        most: usize,
        taken: impl Future<Output = mysql_async::Result<T>>,
    ) -> mysql_async::Result<T> {
        let pooling = &self.how.pooling;
        let in_use = || {
            let metrics = pool.metrics();
            metrics.connections_in_use.load(Ordering::Relaxed) >= most
        };
        let ended = |why: String| Err(mysql_async::Error::Other(why.into()));
        let mut taken = std::pin::pin!(taken);
        if let Ok(done) = tokio::time::timeout(pooling.wait, &mut taken).await {
            return done;
        }
        if in_use() {
            return ended(match most {
                SIDE_CONNECTIONS => format!(
                    "none of the {most} connections for the counts was free \
                     within {:?} (persistence.poolWaitMs)",
                    pooling.wait
                ),
                _ => pooling.none_free(),
            });
        }
        match tokio::time::timeout(pooling.connect, taken).await {
            Ok(done) => done,
            Err(_) => ended(pooling.not_made()),
        }
    }

    /// How many connections the pool of the statements has at most.
    // Hot path (every statement): no span.
    fn most(&self) -> usize {
        self.how.pooling.connections.max(2)
    }

    /// The same with other bounds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pooled(mut self, pooling: Pooling) -> StoreResult<MariadbDriver> {
        self.how.pooling = pooling;
        self.dial_with(self.credentials())?;
        Ok(self)
    }

    /// How many wait for one that is free.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        let now = self.pool.now();
        let metrics = now.pool.main.metrics();
        metrics.active_wait_requests.load(Ordering::Relaxed)
    }

    /// A connection that is no pool's, for the close.
    async fn own(&self) -> StoreResult<Conn> {
        let now = self.pool.now();
        let opts = Opts::from(self.how.opts(&now.with)?);
        let e = match Conn::new(opts).await {
            Ok(conn) => return Ok(conn),
            Err(e) => e,
        };
        // The password may have been changed since the last connection.
        match self.pool.instead_of(&now, login_refused(&e)).await {
            Some(next) => {
                let opts = Opts::from(self.how.opts(&next.with)?);
                Conn::new(opts).await.map_err(err)
            }
            None => Err(err(e)),
        }
    }

    /// Ends on the server what is still there of this process's connections,
    /// and waits until it has undone what they had open. How many there were.
    async fn end_in_hand(&self) -> StoreResult<usize> {
        let taken = self.in_hand.numbers();
        if taken.is_empty() {
            return Ok(0);
        }
        let mut conn = self.own().await?;
        // A server that was started again counts from one: a number from
        // before that may be somebody else's by now.
        let up: Option<(String, u64)> = conn
            .query_first("SHOW GLOBAL STATUS LIKE 'Uptime'")
            .await
            .map_err(err)?;
        let up = up.map_or(0, |(_, seconds)| seconds);
        let all: Vec<String> = taken
            .iter()
            .filter(|(_, ago)| ago.as_secs() < up)
            .map(|(id, _)| id.to_string())
            .collect();
        if all.is_empty() {
            conn.disconnect().await.map_err(err)?;
            return Ok(0);
        }
        let there = format!(
            "SELECT id FROM information_schema.processlist WHERE id IN ({})",
            all.join(", ")
        );
        let mut left: Vec<u64> = conn.query(&there).await.map_err(err)?;
        let ended = left.len();
        for id in &left {
            // One that has gone by itself is an error to nobody.
            if let Err(e) = conn.query_drop(format!("KILL {id}")).await {
                tracing::debug!("mariadb: connection {id} is not there: {e}");
            }
        }
        while !left.is_empty() {
            tokio::task::yield_now().await;
            left = conn.query(&there).await.map_err(err)?;
        }
        conn.disconnect().await.map_err(err)?;
        Ok(ended)
    }

    fn codec(&self) -> StoreResult<EntryCodec> {
        self.keys.codec()
    }

    fn entry_of(codec: &EntryCodec, row: &Row) -> Option<StoredEntry> {
        let attrs = json_of(row, "attrs")?;
        let key = text(row, "dn_key")?;
        let attributes = codec.open_attributes(&key, &attrs)?;
        let created = text(row, "created_at").filter(|c| !c.is_empty());
        Some(StoredEntry {
            dn: text(row, "dn").unwrap_or_default(),
            attributes,
            origin: text(row, "origin").filter(|o| !o.is_empty()),
            modified_at: text(row, "modified_at")
                .filter(|m| !m.is_empty())
                .or_else(|| created.clone()),
            created_at: created,
        })
    }

    /// `recordChanges()`: the transaction's rows in the change log, in
    /// order. No nudge: this engine is polled.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn record_changes(
        &self,
        tx: &mut Tx,
        rows: &Changes,
        txn: i64,
    ) -> StoreResult<()> {
        let origin = self.origin.id();
        for chunk in rows.0.chunks(CHANGE_ROWS_PER_STATEMENT) {
            let mut values = Vec::with_capacity(chunk.len() * 5);
            for (kind, realm, key) in chunk {
                values.push(Value::from(origin.as_str()));
                values.push(Value::from(*kind));
                values.push(Value::from(realm.as_str()));
                values.push(Value::from(key.as_str()));
                values.push(Value::from(txn));
            }
            let sql = format!(
                "INSERT INTO sts_changes ({}) VALUES {}",
                CHANGE_WRITE,
                vec!["(?, ?, ?, ?, ?)"; chunk.len()].join(", ")
            );
            tx.exec_drop(sql, values).await.map_err(err)?;
        }
        Ok(())
    }

    /// Locks and reads the rows at some keys, in key order.
    async fn lock_rows(
        tx: &mut Tx,
        keys: &[(String, String)],
    ) -> StoreResult<HashMap<(String, String), Row>> {
        let mut found = HashMap::new();
        for chunk in keys.chunks(500) {
            let mut values = Vec::new();
            for (r, k) in chunk {
                values.push(Value::from(r.as_str()));
                values.push(Value::from(k.as_str()));
            }
            let sql = format!(
                "SELECT {} FROM sts_ldap_entries WHERE (realm, dn_key) IN ({}) ORDER BY realm, dn_key FOR UPDATE",
                ENTRY_LOCK,
                vec!["(?, ?)"; chunk.len()].join(", ")
            );
            let rows: Vec<Row> = tx.exec(sql, values).await.map_err(err)?;
            for row in rows {
                found.insert(
                    (
                        text(&row, "realm").unwrap_or_default(),
                        text(&row, "dn_key").unwrap_or_default(),
                    ),
                    row,
                );
            }
        }
        Ok(found)
    }

    /// One entry written: replacing the row this transaction holds, or
    /// inserted where it holds none. `Ok(false)`: another node inserted
    /// the key since the lock.
    async fn put_entry(
        tx: &mut Tx,
        write: &EntryWrite,
        replace: bool,
    ) -> StoreResult<bool> {
        let mut sql = format!(
            "INSERT INTO sts_ldap_entries ({}) VALUES ({})",
            ENTRY_WRITE,
            marks(14)
        );
        if replace {
            sql.push_str(
                " ON DUPLICATE KEY UPDATE dn = VALUES(dn), attrs = VALUES(attrs), origin = VALUES(origin), \
                 created_at = VALUES(created_at), modified_at = VALUES(modified_at), name_keys = \
                 VALUES(name_keys), mail_keys = VALUES(mail_keys), uuid_keys = VALUES(uuid_keys), class_keys = \
                 VALUES(class_keys), value_keys = VALUES(value_keys), attr_names = VALUES(attr_names), dek_keys \
                 = VALUES(dek_keys)",
            );
        }
        match tx.exec_drop(sql, write.values.clone()).await {
            Ok(()) => Ok(true),
            Err(e) if !replace && is_duplicate(&e) => Ok(false),
            Err(e) => Err(err(e)),
        }
    }

    /// Every written or deleted entry's key rows replaced by its current
    /// ones (`rewriteKeys()`).
    async fn rewrite_keys(
        tx: &mut Tx,
        entries: &BTreeMap<(String, String), Vec<(String, String)>>,
    ) -> StoreResult<()> {
        let ids: Vec<&(String, String)> = entries.keys().collect();
        for chunk in ids.chunks(500) {
            let mut values = Vec::new();
            for (r, k) in chunk {
                values.push(Value::from(r.as_str()));
                values.push(Value::from(k.as_str()));
            }
            tx.exec_drop(
                format!(
                    "DELETE FROM sts_ldap_entry_keys WHERE {}",
                    keys_match(&["realm", "dn_key"], chunk.len())
                ),
                values,
            )
            .await
            .map_err(err)?;
        }
        let mut rows = Vec::new();
        for ((realm, key), keys) in entries {
            for (kind, k) in keys {
                rows.push([
                    realm.as_str(),
                    kind.as_str(),
                    k.as_str(),
                    key.as_str(),
                ]);
            }
        }
        for chunk in rows.chunks(KEY_ROWS_PER_STATEMENT) {
            let values: Vec<Value> = chunk
                .iter()
                .flat_map(|r| r.iter().map(|v| Value::from(*v)))
                .collect();
            tx.exec_drop(
                format!(
                    "INSERT INTO sts_ldap_entry_keys ({}) VALUES {}",
                    ENTRY_KEY_WRITE,
                    vec!["(?, ?, ?, ?)"; chunk.len()].join(", ")
                ),
                values,
            )
            .await
            .map_err(err)?;
        }
        Ok(())
    }

    /// The rows a fold adds to, made to exist OUTSIDE ITS TRANSACTION, so
    /// that the UPDATE is the only lock it takes on them, in key order with
    /// the rest.
    async fn count_rows_exist(
        side: &mut Conn,
        table: &str,
        write_columns: &str,
        rows: &[(Vec<String>, i64)],
        shard: i64,
    ) -> StoreResult<()> {
        for chunk in rows.chunks(COUNT_ROWS_PER_STATEMENT) {
            let mut values = Vec::new();
            for (k, _) in chunk {
                values.extend(k.iter().map(|v| Value::from(v.as_str())));
                values.push(Value::from(shard));
            }
            let row = format!("({}, 0)", marks(values.len() / chunk.len()));
            side.exec_drop(
                format!(
                    "INSERT IGNORE INTO {} ({}) VALUES {}",
                    table,
                    write_columns,
                    vec![row; chunk.len()].join(", ")
                ),
                values,
            )
            .await
            .map_err(err)?;
        }
        Ok(())
    }

    /// `foldInto()`: one table's changes into one shard, in key order, one
    /// UPDATE a chunk.
    async fn fold_into(
        tx: &mut Tx,
        table: &str,
        key_columns: &str,
        rows: &[(Vec<String>, i64)],
        shard: i64,
    ) -> StoreResult<()> {
        let columns: Vec<&str> = key_columns.split(", ").collect();
        let matching = key_columns
            .split(", ")
            .map(|c| format!("{} = ?", c))
            .collect::<Vec<_>>()
            .join(" AND ");
        for chunk in rows.chunks(COUNT_ROWS_PER_STATEMENT) {
            let keys: Vec<Value> = chunk
                .iter()
                .flat_map(|(k, _)| k.iter().map(|v| Value::from(v.as_str())))
                .collect();
            let mut values = Vec::new();
            let mut cases = Vec::new();
            for (k, n) in chunk {
                cases.push(format!("WHEN {} THEN ?", matching));
                values.extend(k.iter().map(|v| Value::from(v.as_str())));
                values.push(Value::from(*n));
            }
            values.push(Value::from(shard));
            values.extend(keys);
            tx.exec_drop(
                format!(
                    "UPDATE {} SET n = n + CASE {} ELSE 0 END WHERE shard = ? AND {}",
                    table,
                    cases.join(" "),
                    keys_match(&columns, chunk.len())
                ),
                values,
            )
            .await
            .map_err(err)?;
            if tx.affected_rows() != chunk.len() as u64 {
                return Err(StoreError::new(format!(
                    "{}directory_portable: {}: {} count row(s) vanished between their insert and the fold",
                    tag(codes::STS_STORE_0141),
                    table,
                    chunk.len() as u64 - tx.affected_rows()
                )));
            }
        }
        Ok(())
    }

    /// `foldTally()`: last, before COMMIT.
    async fn fold_tally(&self, tx: &mut Tx, tally: &Tally) -> StoreResult<()> {
        let counts: Vec<(Vec<String>, i64)> = tally
            .counts
            .iter()
            .filter(|((realm, _, _), n)| {
                **n != 0 && !tally.removed.contains(realm)
            })
            .map(|((r, b, a), n)| (vec![r.clone(), b.clone(), a.clone()], *n))
            .collect();
        let deks: Vec<(Vec<String>, i64)> = tally
            .deks
            .iter()
            .filter(|(_, n)| **n != 0)
            .map(|(id, n)| (vec![id.clone()], *n))
            .collect();
        if counts.is_empty() && deks.is_empty() {
            return Ok(());
        }
        let shard = sts_crypto::random::random_int(0, COUNT_SHARDS)
            .map_err(|e| StoreError::new(e.to_string()))?
            as i64;
        // BOTH TABLES' ROWS BEFORE EITHER IS LOCKED: a fold that holds a
        // count row waits for no connection, so whoever waits for that row
        // on one is let go.
        let mut side = self.side().await?;
        for (table, columns, rows) in [
            ("sts_ldap_counts", COUNT_WRITE, &counts),
            ("sts_ldap_dek_counts", DEK_COUNT_WRITE, &deks),
        ] {
            MariadbDriver::count_rows_exist(
                &mut side, table, columns, rows, shard,
            )
            .await?;
        }
        drop(side);
        for (table, columns, rows) in [
            ("sts_ldap_counts", COUNT_KEY, &counts),
            ("sts_ldap_dek_counts", DEK_COUNT_KEY, &deks),
        ] {
            MariadbDriver::fold_into(tx, table, columns, rows, shard).await?;
        }
        Ok(())
    }

    /// `removeRealm()`: what its rows hold under each data key subtracted, a
    /// locked page at a time, then its rows, key rows, counts, registry
    /// row and minted rows deleted.
    async fn remove_realm(
        tx: &mut Tx,
        realm: &str,
        tally: &mut Tally,
    ) -> StoreResult<()> {
        MariadbDriver::realm_off(tx, realm).await?;
        let mut after = String::new();
        loop {
            let rows: Vec<Row> = tx
                .exec(
                    "SELECT realm, dn_key, dek_keys FROM sts_ldap_entries WHERE realm = ? AND dn_key > ? ORDER BY \
                     dn_key LIMIT ? FOR UPDATE",
                    (realm, after.as_str(), PAGE as u64),
                )
                .await
                .map_err(err)?;
            for row in &rows {
                tally.contribute(
                    &EntryState {
                        realm: realm.to_string(),
                        key: text(row, "dn_key").unwrap_or_default(),
                        attr_names: Vec::new(),
                        dek_keys: json_of(row, "dek_keys"),
                    },
                    -1,
                );
            }
            if rows.len() < PAGE {
                break;
            }
            after = rows
                .last()
                .and_then(|r| text(r, "dn_key"))
                .unwrap_or_default();
        }
        tally.removed.insert(realm.to_string());
        for sql in [
            "DELETE FROM sts_ldap_entries WHERE realm = ?",
            "DELETE FROM sts_ldap_entry_keys WHERE realm = ?",
            "DELETE FROM sts_ldap_counts WHERE realm = ?",
        ] {
            tx.exec_drop(sql, (realm,)).await.map_err(err)?;
        }
        Ok(())
    }

    /// `checkSizes()`: keys MariaDB cannot hold refused before anything is
    /// written.
    fn check_sizes(change: &DirectoryChange) -> StoreResult<()> {
        for u in &change.upserts {
            if chars(&u.key) > DN_KEY_LIMIT || chars(&u.realm) > REALM_LIMIT {
                return Err(StoreError::of(Fault::Permanent, format!(
                    "{}the directory entry {}… in the \"{}\" realm cannot be stored on MariaDB: its DN key is {} \
                     characters (at most {}) or its realm over {}.",
                    tag(codes::STS_STORE_0140),
                    u.key.chars().take(80).collect::<String>(),
                    u.realm.chars().take(64).collect::<String>(),
                    chars(&u.key),
                    DN_KEY_LIMIT,
                    REALM_LIMIT
                )));
            }
        }
        Ok(())
    }

    /// One upsert merged against what the store holds and written, its
    /// key rows and counts noted. A row another node inserted since the
    /// lock is locked and merged against, once.
    async fn settle(
        codec: &EntryCodec,
        tx: &mut Tx,
        row: &DirectoryUpsert,
        mut old: Option<Row>,
        outcomes: &mut Vec<DirectoryOutcome>,
        tally: &mut Tally,
        keyed: &mut BTreeMap<(String, String), Vec<(String, String)>>,
    ) -> StoreResult<bool> {
        let base = row
            .base
            .as_deref()
            .and_then(|b| serde_json::from_str::<Json>(b).ok())
            .and_then(|b| crate::merge::entry_of_json(&b));
        for attempt in 0..2 {
            let theirs = match old.as_ref() {
                Some(r) => Some(MariadbDriver::entry_of(codec, r).ok_or_else(|| {
                    StoreError::new(format!(
                        "{}the directory entry {} in {} is sealed and does not open in this process",
                        tag(codes::STS_STORE_0072),
                        row.key,
                        row.realm
                    ))
                })?),
                None => None,
            };
            outcomes.retain(|o| !(o.realm == row.realm && o.key == row.key));
            let verdict =
                merge_entry(base.as_ref(), Some(&row.entry), theirs.as_ref());
            match verdict.outcome {
                Outcome::Theirs | Outcome::Deleted => {
                    outcomes.push(DirectoryOutcome {
                        realm: row.realm.clone(),
                        key: row.key.clone(),
                        outcome: verdict.outcome,
                        entry: verdict.entry,
                    });
                    return Ok(false);
                }
                Outcome::Merged => outcomes.push(DirectoryOutcome {
                    realm: row.realm.clone(),
                    key: row.key.clone(),
                    outcome: verdict.outcome,
                    entry: verdict.entry.clone(),
                }),
                Outcome::Mine => {}
            }
            let Some(entry) = verdict.entry.as_ref() else {
                return Ok(false);
            };
            let write = entry_write(codec, &row.realm, &row.key, entry)?;
            let replace = old.is_some();
            if MariadbDriver::put_entry(tx, &write, replace).await? {
                if let Some(o) = old.as_ref() {
                    tally.contribute(&state_of_row(o), -1);
                }
                tally.contribute(&write.state, 1);
                keyed.insert((row.realm.clone(), row.key.clone()), write.keys);
                return Ok(true);
            }
            if attempt == 1 {
                break;
            }
            // Another node inserted it since the lock was asked for: the
            // engine rolled back that statement alone; locked and merged
            // against what it wrote.
            old = MariadbDriver::lock_rows(
                tx,
                &[(row.realm.clone(), row.key.clone())],
            )
            .await?
            .remove(&(row.realm.clone(), row.key.clone()));
        }
        Err(StoreError::new(format!(
            "the directory entry {} in {} was inserted by another writer twice while this flush wrote it",
            row.key, row.realm
        )))
    }

    /// One `sts_sessions` row upserted.
    async fn index_session(
        tx: &mut Tx,
        realm: &str,
        key: &str,
        index: &SessionIndex,
    ) -> StoreResult<()> {
        let i = index.params();
        if chars(realm) > 64
            || chars(key) > 512
            || [
                &i.subject_key,
                &i.username_key,
                &i.rp_surface,
                &i.credential_key,
                &i.partner_relationship,
            ]
            .iter()
            .any(|v| chars(v) > 255)
            || chars(&i.parent_key) > 512
        {
            return Err(StoreError::of(Fault::Permanent, format!(
                "{}persistence: a minted flush holds an sts_sessions value longer than its MariaDB column; the \
                 flush is refused rather than truncated (realm {}).",
                tag(codes::STS_STORE_0120),
                realm
            )));
        }
        tx.exec_drop(
            format!(
                "INSERT INTO sts_sessions ({}) VALUES ({}) ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at), \
                 last_seen_at = VALUES(last_seen_at), started_at = VALUES(started_at), subject_key = \
                 VALUES(subject_key), username_key = VALUES(username_key), chosen = VALUES(chosen), authenticated \
                 = VALUES(authenticated), kind = VALUES(kind), rp_surface = VALUES(rp_surface), parent_key = \
                 VALUES(parent_key), backs_console = VALUES(backs_console), credential_key = \
                 VALUES(credential_key), partner_relationship = VALUES(partner_relationship)",
                SESSION_WRITE,
                marks(15)
            ),
            vec![
                Value::from(realm),
                Value::from(key),
                Value::from(i.expires_at),
                Value::from(i.last_seen_at),
                Value::from(i.started_at),
                Value::from(i.subject_key.as_str()),
                Value::from(i.username_key.as_str()),
                Value::from(i.chosen),
                Value::from(i.authenticated),
                Value::from(i.kind.as_str()),
                Value::from(i.rp_surface.as_str()),
                Value::from(i.parent_key.as_str()),
                Value::from(i.backs_console),
                Value::from(i.credential_key.as_str()),
                Value::from(i.partner_relationship.as_str()),
            ],
        )
        .await
        .map_err(err)
    }

    /// A row's index rows replaced: those filed again kept (their
    /// `sort_at` updated in place), the rest deleted.
    async fn refile(
        tx: &mut Tx,
        at: (&str, &str, &str),
        rows: &[IndexRow],
    ) -> StoreResult<()> {
        let (handle, realm, key) = at;
        let mut values =
            vec![Value::from(handle), Value::from(realm), Value::from(key)];
        let mut sql = "DELETE FROM sts_minted_index WHERE handle = ? AND realm = ? AND `key` = ?".to_string();
        if !rows.is_empty() {
            sql.push_str(&format!(
                " AND index_key NOT IN ({})",
                marks(rows.len())
            ));
            values
                .extend(rows.iter().map(|r| Value::from(r.index_key.as_str())));
        }
        tx.exec_drop(sql, values).await.map_err(err)?;
        if rows.is_empty() {
            return Ok(());
        }
        if rows.iter().any(|r| chars(&r.index_key) > 128)
            || chars(handle) > 64
            || chars(key) > 512
        {
            return Err(StoreError::of(Fault::Permanent, format!(
                "{}persistence: a minted flush holds an sts_minted_index value longer than its MariaDB column; \
                 the flush is refused rather than truncated (handle {}).",
                tag(codes::STS_STORE_0120),
                handle
            )));
        }
        let mut sorted: Vec<&IndexRow> = rows.iter().collect();
        sorted.sort();
        let values: Vec<Value> = sorted
            .iter()
            .flat_map(|r| {
                [
                    Value::from(r.handle.as_str()),
                    Value::from(r.realm.as_str()),
                    Value::from(r.index_key.as_str()),
                    Value::from(r.key.as_str()),
                    Value::from(r.sort_at),
                ]
            })
            .collect();
        tx.exec_drop(
            format!(
                "INSERT INTO sts_minted_index ({}) VALUES {} ON DUPLICATE KEY UPDATE sort_at = VALUES(sort_at)",
                INDEX_WRITE,
                vec!["(?, ?, ?, ?, ?)"; sorted.len()].join(", ")
            ),
            values,
        )
        .await
        .map_err(err)
    }

    /// One minted body written over whatever is there.
    async fn put_minted(
        tx: &mut Tx,
        at: (&str, &str, &str, &str),
        body: &str,
        expires: Option<i64>,
    ) -> StoreResult<()> {
        let (handle, realm, key, key_sealed) = at;
        tx.exec_drop(
            format!(
                "INSERT INTO sts_minted ({}) VALUES (?, ?, ?, ?, NOW(6), ?, ?) ON DUPLICATE KEY UPDATE body = \
                 VALUES(body), written_at = VALUES(written_at), expires_at = VALUES(expires_at), key_sealed = \
                 VALUES(key_sealed)",
                MINTED_WRITE
            ),
            vec![
                Value::from(handle),
                Value::from(realm),
                Value::from(key),
                Value::from(body),
                Value::from(expires),
                Value::from(key_sealed),
            ],
        )
        .await
        .map_err(err)
    }

    /// `reassertOrigin()`, by the reservation: by whoever asks, on the
    /// connection it has.
    async fn reassert_on(
        conn: &mut impl Queryable,
        claim: &OriginClaim,
    ) -> StoreResult<bool> {
        let update = format!(
            "UPDATE sts_cluster_claims SET expires_at = {} + ? WHERE \
             scope = ? AND realm = '' AND `key` = ? AND reservation = ?",
            NOW
        );
        let args = (
            claim.ttl_ms,
            ORIGIN_SCOPE,
            claim.key.as_str(),
            claim.reservation.as_str(),
        );
        let done = conn.exec_iter(update, args).await.map_err(err)?;
        let extended = done.affected_rows() > 0;
        done.drop_result().await.map_err(err)?;
        if extended {
            tracing::debug!(
                "persistence: the claim on origin {} had lapsed with nobody \
                 else taking it, and was extended.",
                claim.key
            );
        }
        Ok(extended)
    }

    /// A transaction this process may write in: begun, and its fence
    /// checked. Dropped before its commit, it is rolled back.
    // Hot path: no span.
    pub(crate) async fn fenced_transaction(&self) -> StoreResult<Held<Tx>> {
        let mut tx = self.begin().await?;
        self.check_origin_fence(&mut tx).await?;
        Ok(tx)
    }

    /// `checkOriginFence()` on this engine (`originFence()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn check_origin_fence(
        &self,
        tx: &mut Tx,
    ) -> StoreResult<()> {
        let Some(held) = self.origin.held() else {
            return Ok(());
        };
        let lock = fence_lock_name("origin", &held.key, &held.reservation);
        let locked: Option<i64> = tx
            .exec_first("SELECT 1 FROM sts_cluster_locks WHERE name = ? LOCK IN SHARE MODE", (lock,))
            .await
            .map_err(err)?;
        if locked.is_none() {
            return Err(self.origin.lost(fenced(&format!(
                "this process no longer holds its origin {} (its fence lock is gone, so another process took the \
                 claim), so it may not write.",
                held.key
            ))));
        }
        let live = format!(
            "SELECT 1 FROM sts_cluster_claims WHERE scope = ? AND realm = '' AND `key` = ? AND reservation = ? AND \
             expires_at > {}",
            NOW
        );
        let args = (ORIGIN_SCOPE, held.key.as_str(), held.reservation.as_str());
        if tx
            .exec_first::<i64, _, _>(live.as_str(), args)
            .await
            .map_err(err)?
            .is_some()
        {
            return Ok(());
        }
        // On this connection: with a transaction open, no second one is
        // waited for.
        if !MariadbDriver::reassert_on(tx, &held).await? {
            return Err(self.origin.lost(fenced(&format!(
                "this process no longer holds its origin {} (another process took it after the claim lapsed), \
                 so it may not write.",
                held.key
            ))));
        }
        if tx
            .exec_first::<i64, _, _>(live.as_str(), args)
            .await
            .map_err(err)?
            .is_none()
        {
            return Err(self.origin.lost(fenced(&format!(
                "this process no longer holds its origin {} (the claim was not live after it was extended), so \
                 it may not write.",
                held.key
            ))));
        }
        Ok(())
    }

    /// `installOriginLock()`.
    async fn install_origin_lock(
        tx: &mut Tx,
        claim: &OriginClaim,
    ) -> StoreResult<()> {
        let name = fence_lock_name("origin", &claim.key, &claim.reservation);
        let prefix = format!("fence:origin:{}:", claim.key);
        tx.exec_drop(
            format!(
                "INSERT IGNORE INTO sts_cluster_locks ({}) VALUES (?)",
                LOCK_WRITE
            ),
            (name.as_str(),),
        )
        .await
        .map_err(err)?;
        tx.exec_drop(
            "DELETE FROM sts_cluster_locks WHERE LEFT(name, CHAR_LENGTH(?)) = ? AND name <> ?",
            (prefix.as_str(), prefix.as_str(), name.as_str()),
        )
        .await
        .map_err(err)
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

    /// `claimsOfScope()` (#884).
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn claims_of_scope(
        &self,
        scope: &str,
    ) -> StoreResult<Vec<ScopeClaim>> {
        let rows: Vec<Row> = self
            .conn()
            .await?
            .exec(
                format!(
                    "SELECT scope, realm, `key`, reservation, origin FROM sts_cluster_claims WHERE scope = ? AND \
                     expires_at > {}",
                    NOW
                ),
                (scope,),
            )
            .await
            .map_err(err)?;
        Ok(rows
            .iter()
            .map(|r| ScopeClaim {
                scope: text(r, "scope").unwrap_or_default(),
                realm: text(r, "realm").unwrap_or_default(),
                key: text(r, "key").unwrap_or_default(),
                reservation: text(r, "reservation").unwrap_or_default(),
                origin: text(r, "origin").unwrap_or_default(),
            })
            .collect())
    }

    /// One page of a parent's children in key order after `after`
    /// (`directory_queries_mariadb.js`'s one-level `page`), opened.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn directory_children_page(
        &self,
        realm: &str,
        parent: &str,
        after: &str,
        limit: u64,
    ) -> StoreResult<Vec<StoredEntry>> {
        let rows: Vec<Row> = self
            .conn()
            .await?
            .exec(
                format!(
                    "SELECT {} FROM sts_ldap_entries AS e FORCE INDEX (sts_ldap_entries_parent) WHERE e.realm = ? \
                     AND e.parent_key = ? AND e.dn_key > ? ORDER BY e.dn_key LIMIT ?",
                    ENTRY_READ
                ),
                (realm, parent, after, limit.max(1)),
            )
            .await
            .map_err(err)?;
        let codec = self.codec()?;
        Ok(rows
            .iter()
            .filter_map(|r| MariadbDriver::entry_of(&codec, r))
            .collect())
    }

    /// How many entries are strictly under a base, '' for the realm
    /// (`count`): the kept counter rows, summed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn directory_count(
        &self,
        realm: &str,
        base: &str,
    ) -> StoreResult<i64> {
        let n: Option<i64> = self
            .conn()
            .await?
            .exec_first(
                "SELECT CAST(COALESCE(SUM(n), 0) AS SIGNED) AS n FROM sts_ldap_counts WHERE realm = ? AND base_key \
                 = ? AND attribute = ''",
                (realm, base),
            )
            .await
            .map_err(err)?;
        Ok(n.unwrap_or(0))
    }
}

fn minted_row(row: &Row) -> MintedRow {
    MintedRow {
        handle: text(row, "handle").unwrap_or_default(),
        realm: text(row, "realm").unwrap_or_default(),
        key: text(row, "key").unwrap_or_default(),
        key_sealed: text(row, "key_sealed").unwrap_or_default(),
        body: text(row, "body").unwrap_or_default(),
        written_at: int(row, "written_ms").unwrap_or(0),
        expires_at: int(row, "expires_at"),
    }
}

/// The epoch-millisecond form of `written_at` (`epochMs()`).
const WRITTEN_MS: &str =
    "CAST(ROUND(UNIX_TIMESTAMP(written_at) * 1000) AS SIGNED) AS written_ms";

impl Login for MariadbDriver {
    fn credentials(&self) -> Credentials {
        self.pool.now().with.clone()
    }

    fn dial_with(&self, next: Credentials) -> StoreResult<()> {
        let pools = self.how.pools(&next)?;
        // The one before goes with the last connection taken from it, which
        // `in_hand` knows of. After the close it gives this one's to nobody.
        self.pool.replace(next, pools, |_| {});
        Ok(())
    }

    fn bound_statements(&self, ms: u64) -> StoreResult<()> {
        self.how.bound.store(ms, Ordering::Release);
        self.dial_with(self.credentials())
    }

    fn try_login<'a>(&'a self, with: &'a Credentials) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let opts = Opts::from(self.how.opts(with)?);
            let mut conn = Conn::new(opts).await.map_err(err)?;
            conn.query_drop("SELECT 1").await.map_err(err)?;
            conn.disconnect().await.map_err(err)
        })
    }

    fn read_again_with(&self, read: ReadAgain) {
        self.pool.read_again_with(read);
    }
}

impl Driver for MariadbDriver {
    fn sealed_engine(&self) -> Option<&dyn crate::sealed_rows::SealedEngine> {
        Some(self)
    }

    fn login(&self) -> Option<&dyn Login> {
        Some(self)
    }

    fn name(&self) -> &'static str {
        "mariadb"
    }

    fn dialect(&self) -> Option<&'static dyn crate::dialect::Dialect> {
        Some(&crate::dialect::Mariadb)
    }

    fn adopt_data_keys(&self, keys: &Arc<crate::keystore::DataKeys>) {
        self.keys.adopt(keys);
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

    // `open_mariadb.js`: what exists asked of information_schema, the
    // change log's density checked, the schema version recorded. This
    // runtime creates nothing: a missing table or column is STS-STORE-0029.
    fn open(&self) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            let rows: Vec<(String, String)> = conn
                .query(
                    "SELECT CAST(TABLE_NAME AS CHAR), CAST(COLUMN_NAME AS CHAR) FROM information_schema.COLUMNS \
                     WHERE TABLE_SCHEMA = DATABASE()",
                )
                .await
                .map_err(err)?;
            let held: HashSet<(String, String)> = rows.into_iter().collect();
            // As the postgres driver does, and first for its reason.
            if held.contains(&("sts_schema".into(), "version".into())) {
                let stored: Option<i64> = conn
                    .query_first(
                        "SELECT CAST(COALESCE(MAX(version), 0) AS SIGNED) \
                         FROM sts_schema",
                    )
                    .await
                    .map_err(err)?;
                if let Some(why) = MARIADB.newer_than_known(stored.unwrap_or(0))
                {
                    return Err(StoreError::new(why));
                }
            }
            let missing = missing_of(&MARIADB, &held);
            if !missing.is_empty() {
                return Err(StoreError::new(format!(
                    "{}persistence: the mariadb store could not be opened — it is missing {}. This role may not \
                     create what is missing, which is how it is meant to be: build the schema once with \
                     mariadb/schema.sql, run by the database's owner.",
                    tag(codes::STS_STORE_0029),
                    missing.join(", ")
                )));
            }
            // THE CHANGE LOG MUST BE DENSE (rcbj on #677), refused on
            // evidence only.
            let dense: Option<(i64, i64)> = conn
                .query_first("SELECT @@auto_increment_increment, @@innodb_autoinc_lock_mode")
                .await
                .map_err(err)?;
            if let Some((increment, lockmode)) = dense {
                if increment != 1 || !(lockmode == 0 || lockmode == 1) {
                    return Err(StoreError::new(format!(
                        "{}the change log's sequence (sts_changes.seq, AUTO_INCREMENT) is not dense on this \
                         server: auto_increment_increment is {} and innodb_autoinc_lock_mode is {}. It must be \
                         auto_increment_increment = 1 and innodb_autoinc_lock_mode = 1 (or 0) in the server's \
                         configuration: an interleaved or stepped sequence leaves gaps every reader would wait \
                         for.",
                        tag(codes::STS_STORE_0091),
                        increment,
                        lockmode
                    )));
                }
            }
            conn.exec_drop(
                "INSERT IGNORE INTO sts_schema (version) VALUES (?)",
                (SCHEMA_VERSION,),
            )
            .await
            .map_err(err)?;
            tracing::info!(
                "persistence: the mariadb store is open; schema version {} is present and this process created \
                 none of it.",
                SCHEMA_VERSION
            );
            Ok(())
        })
    }

    fn close(&self) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            self.in_hand.end();
            let now = self.pool.close();
            let given_back = async {
                let (side, main, ()) = tokio::join!(
                    now.pool.side.clone().disconnect(),
                    now.pool.main.clone().disconnect(),
                    self.in_hand.given_back(),
                );
                main.and(side)
            };
            match tokio::time::timeout(PATIENCE, given_back).await {
                Ok(done) => {
                    done.map_err(err)?;
                    // Somebody who was dropped in the middle of a statement.
                    let ends = self.end_in_hand();
                    match tokio::time::timeout(PATIENCE, ends).await {
                        Ok(Ok(0)) => {}
                        Ok(Ok(n)) => told_of_ended(n),
                        Ok(Err(e)) => tracing::warn!(
                            "mariadb: nobody looked for statements that were \
                             left at the close: {e}"
                        ),
                        Err(_) => tracing::warn!(
                            "mariadb: the server did not answer in time \
                             which statements were left at the close"
                        ),
                    }
                }
                Err(_) => told_of_ended(self.end_in_hand().await?),
            }
            Ok(())
        })
    }

    // A PRIMARY-KEY PAGE AT A TIME, in key order (`loadRows()`).
    fn load_directory(&self) -> StoreFuture<'_, Option<Directory>> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            let codec = self.codec()?;
            let mut out = Directory::new();
            let mut any = false;
            let mut unreadable = 0;
            let mut after: Option<(String, String)> = None;
            loop {
                let rows: Vec<Row> = match after.as_ref() {
                    None => conn
                        .exec(
                            format!("SELECT {} FROM sts_ldap_entries ORDER BY realm, dn_key LIMIT ?", ENTRY_READ),
                            (PAGE as u64,),
                        )
                        .await,
                    Some((r, k)) => conn
                        .exec(
                            format!(
                                "SELECT {} FROM sts_ldap_entries WHERE realm > ? OR (realm = ? AND dn_key > ?) ORDER \
                                 BY realm, dn_key LIMIT ?",
                                ENTRY_READ
                            ),
                            (r.as_str(), r.as_str(), k.as_str(), PAGE as u64),
                        )
                        .await,
                }
                .map_err(err)?;
                for row in &rows {
                    any = true;
                    match MariadbDriver::entry_of(&codec, row) {
                        Some(entry) => out
                            .entry(text(row, "realm").unwrap_or_default())
                            .or_default()
                            .push(entry),
                        None => unreadable += 1,
                    }
                }
                if rows.len() < PAGE {
                    break;
                }
                after = rows.last().map(|r| {
                    (
                        text(r, "realm").unwrap_or_default(),
                        text(r, "dn_key").unwrap_or_default(),
                    )
                });
            }
            if unreadable > 0 {
                tracing::error!(
                    "{}persistence: {} directory entry/entries are sealed and did not open in this process, and were \
                     not restored.",
                    tag(codes::STS_STORE_0072),
                    unreadable
                );
            }
            Ok(any.then_some(out))
        })
    }

    fn load_realms(&self) -> StoreFuture<'_, Option<Vec<Json>>> {
        Box::pin(async move {
            let rows: Vec<Row> = self
                .conn()
                .await?
                .query(format!(
                    "SELECT {} FROM sts_realms ORDER BY (created_at IS NULL) DESC, created_at ASC, id ASC",
                    REALM_COLUMNS
                ))
                .await
                .map_err(err)?;
            if rows.is_empty() {
                return Ok(None);
            }
            Ok(Some(
                rows.iter()
                    .map(|r| {
                        json!({
                            "id": text(r, "id").unwrap_or_default(),
                            "name": text(r, "name"),
                            "description": text(r, "description"),
                            "domain": text(r, "domain").unwrap_or_default(),
                            "createdAt": int(r, "created_at"),
                            "overrides": json_of(r, "overrides").filter(Json::is_object).unwrap_or_else(|| json!({})),
                            "retiringSince": int(r, "retiring_at"),
                        })
                    })
                    .collect(),
            ))
        })
    }

    fn load_overrides(&self) -> StoreFuture<'_, Option<Map<String, Json>>> {
        Box::pin(async move {
            let rows: Vec<Row> = self
                .conn()
                .await?
                .query("SELECT `key`, value FROM sts_appconfig")
                .await
                .map_err(err)?;
            if rows.is_empty() {
                return Ok(None);
            }
            let mut out = Map::new();
            for r in &rows {
                let value = json_of(r, "value").unwrap_or(Json::Null);
                let raw = match value.get("raw") {
                    Some(raw) if value.is_object() => raw.clone(),
                    _ => value,
                };
                out.insert(text(r, "key").unwrap_or_default(), raw);
            }
            Ok(Some(out))
        })
    }

    // THE FLUSH IS ONE TRANSACTION (`flushBody()`): every row it touches
    // locked first in key order, each upsert merged and written, the
    // deletes, the key rows, the removed realms, the counts folded and the
    // change log last.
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

    fn save_together<'a>(
        &'a self,
        batch: &'a FlushBatch,
    ) -> StoreFuture<'a, FlushAnswer> {
        Box::pin(self.store(batch))
    }

    fn key_queue(&self) -> Option<&KeyQueue> {
        Some(&self.waiting_keys)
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

    fn follow_realms(&self, of: crate::realm_rows::RealmsOf) {
        self.asked.follow(of);
    }

    fn load_keys(&self) -> StoreFuture<'_, Vec<(String, String)>> {
        Box::pin(async move {
            let rows: Vec<(String, String)> = self
                .conn()
                .await?
                .query("SELECT realm, material FROM sts_keys")
                .await
                .map_err(err)?;
            Ok(rows)
        })
    }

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

    // FIRST WRITER WINS (`ensureSharedSecret()`): knex's `onConflict()
    // .ignore()` is `INSERT IGNORE` on this engine, and `created_at` is
    // `dialect.now()`'s milliseconds.
    fn ensure_shared_secret<'a>(
        &'a self,
        name: &'a str,
        material: &'a str,
    ) -> StoreFuture<'a, Option<crate::driver::SharedSecretRow>> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            let origin = self.origin.id();
            conn.exec_drop(
                format!(
                    "INSERT IGNORE INTO sts_cluster_secrets ({}) VALUES (?, ?, ?, \
                     CAST(ROUND(UNIX_TIMESTAMP(SYSDATE(6)) * 1000) AS SIGNED))",
                    SECRET_WRITE
                ),
                (name, material, origin.as_str()),
            )
            .await
            .map_err(err)?;
            let inserted = conn.affected_rows();
            let row: Option<(String, String, i64)> = conn
                .exec_first(
                    "SELECT material, created_by, created_at FROM \
                     sts_cluster_secrets WHERE name = ?",
                    (name,),
                )
                .await
                .map_err(err)?;
            Ok(row.map(|(material, created_by, created_at)| {
                crate::driver::SharedSecretRow {
                    material,
                    created_by,
                    created_at,
                    offered: inserted > 0,
                }
            }))
        })
    }

    // `mergeKeys()`: the row locked, the merge deciding; a row nobody has
    // yet inserted first-writer-wins and the loser goes round again.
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

    fn holds_used_assertions(&self) -> bool {
        true
    }

    // `claimUsedAssertion()`, the portable form (`store_portable.js`): an
    // expired row with the key deleted, the realm's live rows counted
    // against the cap, then an insert that does nothing on a duplicate key
    // — the primary key's lock is what makes it exactly once.
    fn claim_used_assertion<'a>(
        &'a self,
        row: &'a crate::driver::UsedAssertionRow,
        cap: i64,
        now_ms: i64,
    ) -> StoreFuture<'a, Option<crate::driver::UsedClaim>> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            conn.exec_drop(
                "DELETE FROM sts_used_assertions WHERE realm = ? AND `key` = ? \
                 AND expires_at < ?",
                (row.realm.as_str(), row.key.as_str(), now_ms),
            )
            .await
            .map_err(err)?;
            let held = used_live(&mut conn, &row.realm, now_ms).await?;
            let mut inserted = false;
            if held < cap {
                conn.exec_drop(
                    format!(
                        "INSERT IGNORE INTO sts_used_assertions ({}) VALUES \
                         (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        USED_WRITE
                    ),
                    vec![
                        Value::from(row.realm.as_str()),
                        Value::from(row.key.as_str()),
                        Value::from(row.format.as_str()),
                        Value::from(row.used_as.as_str()),
                        Value::from(row.issuer.as_str()),
                        Value::from(row.identifier.as_str()),
                        Value::from(row.client_id.as_str()),
                        Value::from(row.subject.as_str()),
                        Value::from(row.state.as_str()),
                        Value::from(row.reservation.as_str()),
                        Value::from(row.origin.as_str()),
                        Value::from(row.used_at),
                        Value::from(row.spent_at),
                        Value::from(row.expires_at),
                    ],
                )
                .await
                .map_err(err)?;
                inserted = conn.affected_rows() > 0;
            }
            if inserted {
                return Ok(Some(crate::driver::UsedClaim {
                    claimed: true,
                    ..Default::default()
                }));
            }
            let found: Option<Row> = conn
                .exec_first(
                    format!(
                        "SELECT {} FROM sts_used_assertions WHERE realm = ? \
                         AND `key` = ? AND expires_at >= ?",
                        USED_READ
                    ),
                    (row.realm.as_str(), row.key.as_str(), now_ms),
                )
                .await
                .map_err(err)?;
            let live = used_live(&mut conn, &row.realm, now_ms).await?;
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
            let mut conn = self.conn().await?;
            if spent {
                conn.exec_drop(
                    "UPDATE sts_used_assertions SET state = 'spent', \
                     spent_at = ? WHERE realm = ? AND `key` = ? AND \
                     reservation = ?",
                    (at_ms, realm, key, reservation),
                )
                .await
                .map_err(err)?;
            } else {
                conn.exec_drop(
                    "DELETE FROM sts_used_assertions WHERE realm = ? AND \
                     `key` = ? AND reservation = ? AND state = 'reserved'",
                    (realm, key, reservation),
                )
                .await
                .map_err(err)?;
            }
            Ok(conn.affected_rows())
        })
    }

    fn find_used_assertion<'a>(
        &'a self,
        realm: &'a str,
        key: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, Option<crate::driver::UsedAssertionRow>> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            let found: Option<Row> = conn
                .exec_first(
                    format!(
                        "SELECT {} FROM sts_used_assertions WHERE realm = ? \
                         AND `key` = ? AND expires_at >= ?",
                        USED_READ
                    ),
                    (realm, key, now_ms),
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
            let mut conn = self.conn().await?;
            const MATCHING: &str = "FROM sts_used_assertions WHERE realm = ? \
                AND expires_at >= ? AND (? = '' OR format = ?) AND (? = '' \
                OR used_as = ?) AND (? = '' OR state = ?)";
            let matching = || -> Vec<mysql_async::Value> {
                vec![
                    realm.into(),
                    asked.now_ms.into(),
                    asked.format.as_str().into(),
                    asked.format.as_str().into(),
                    asked.used_as.as_str().into(),
                    asked.used_as.as_str().into(),
                    asked.state.as_str().into(),
                    asked.state.as_str().into(),
                ]
            };
            let mut paged = matching();
            paged.extend([asked.limit.into(), asked.offset.into()]);
            let rows: Vec<Row> = conn
                .exec(
                    format!(
                        "SELECT `key`, {USED_READ} {MATCHING} ORDER BY \
                         used_at DESC LIMIT ? OFFSET ?"
                    ),
                    paged,
                )
                .await
                .map_err(err)?;
            let total: Option<i64> = conn
                .exec_first(format!("SELECT count(*) {MATCHING}"), matching())
                .await
                .map_err(err)?;
            let live = used_live(&mut conn, realm, asked.now_ms).await?;
            let rows = rows.iter().map(|r| {
                let key: String = r.get("key").unwrap_or_default();
                used_row_of(realm, &key, r)
            });
            Ok(crate::driver::UsedPage {
                rows: rows.collect(),
                total: total.unwrap_or(0),
                live,
            })
        })
    }

    fn purge_used_assertions(&self, now_ms: i64) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            conn.exec_drop(
                "DELETE FROM sts_used_assertions WHERE expires_at < ?",
                (now_ms,),
            )
            .await
            .map_err(err)?;
            Ok(conn.affected_rows())
        })
    }

    fn shares_counters(&self) -> bool {
        true
    }

    // `advanceCounter()`, the portable form (`cluster_portable.js`): raise
    // the row that is below the value, insert the one that is absent, and
    // raise once more where a row was inserted after the first look. Each is
    // one statement, so exactly one caller is told it advanced.
    fn advance_counter<'a>(
        &'a self,
        scope: &'a str,
        realm: &'a str,
        key: &'a str,
        value: i64,
    ) -> StoreFuture<'a, sts_core::counters::Raised> {
        Box::pin(async move {
            let origin = self.origin.id();
            let mut conn = self.conn().await?;
            let raise = format!(
                "UPDATE sts_cluster_counters SET value = ?, origin = ?, \
                 updated_at = {} WHERE scope = ? AND realm = ? AND `key` = ? \
                 AND value < ?",
                NOW
            );
            for attempt in 0..2 {
                conn.exec_drop(
                    raise.as_str(),
                    (value, origin.as_str(), scope, realm, key, value),
                )
                .await
                .map_err(err)?;
                let mut advanced = conn.affected_rows() > 0;
                if !advanced && attempt == 0 {
                    conn.exec_drop(
                        format!(
                            "INSERT IGNORE INTO sts_cluster_counters ({}) \
                             VALUES (?, ?, ?, ?, ?, {})",
                            COUNTER_WRITE, NOW
                        ),
                        (scope, realm, key, value, origin.as_str()),
                    )
                    .await
                    .map_err(err)?;
                    advanced = conn.affected_rows() > 0;
                }
                if advanced {
                    return Ok(sts_core::counters::Raised {
                        advanced: true,
                        highest: value,
                    });
                }
            }
            let held: Option<i64> = conn
                .exec_first(
                    "SELECT value FROM sts_cluster_counters WHERE scope = ? \
                     AND realm = ? AND `key` = ?",
                    (scope, realm, key),
                )
                .await
                .map_err(err)?;
            Ok(sts_core::counters::Raised {
                advanced: false,
                highest: held.unwrap_or(0),
            })
        })
    }

    fn shares_windows(&self) -> bool {
        true
    }

    // `countWindow()`, the portable form (`cluster_portable.js`): THE ROW
    // FIRST, outside the transaction, as an ENDED window (count 0, ending
    // now) — concurrent first counts of one key deadlocked InnoDB when each
    // inserted inside its own transaction — then a bump that only updates
    // a row that exists. `count` is assigned first: it reads the window's
    // OLD end, which the next assignment replaces.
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
            let mut conn = self.conn().await?;
            conn.exec_drop(
                format!(
                    "INSERT IGNORE INTO sts_cluster_windows ({}) VALUES (?, ?, \
                     ?, 0, {}, ?)",
                    WINDOW_WRITE, NOW
                ),
                (scope, realm, key, origin.as_str()),
            )
            .await
            .map_err(err)?;
            drop(conn);
            let mut tx = self.begin().await?;
            tx.exec_drop(
                format!(
                    "UPDATE sts_cluster_windows SET `count` = CASE WHEN \
                     window_ends_at <= {now} THEN 1 ELSE `count` + 1 END, \
                     window_ends_at = CASE WHEN window_ends_at <= {now} THEN \
                     ({now} + ?) ELSE window_ends_at END, origin = ? WHERE \
                     scope = ? AND realm = ? AND `key` = ?",
                    now = NOW
                ),
                (span, origin.as_str(), scope, realm, key),
            )
            .await
            .map_err(err)?;
            let row: Option<(i64, i64)> = tx
                .exec_first(
                    format!(
                        "SELECT `count`, window_ends_at - {} AS remaining \
                         FROM sts_cluster_windows WHERE scope = ? AND \
                         realm = ? AND `key` = ?",
                        NOW
                    ),
                    (scope, realm, key),
                )
                .await
                .map_err(err)?;
            tx.commit().await.map_err(err)?;
            let (count, remaining) = row.unwrap_or((0, 0));
            Ok(Some(crate::driver::WindowCount {
                count,
                remaining_ms: remaining.max(0),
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
            let mut conn = self.conn().await?;
            let row: Option<(i64, i64)> = conn
                .exec_first(
                    format!(
                        "SELECT `count`, window_ends_at - {now} AS remaining \
                         FROM sts_cluster_windows WHERE scope = ? AND \
                         realm = ? AND `key` = ? AND window_ends_at > {now}",
                        now = NOW
                    ),
                    (scope, realm, key),
                )
                .await
                .map_err(err)?;
            Ok(Some(match row {
                Some((count, remaining)) => crate::driver::WindowCount {
                    count,
                    remaining_ms: remaining.max(0),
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
            let mut conn = self.conn().await?;
            conn.exec_drop(
                "DELETE FROM sts_cluster_windows WHERE scope = ? AND \
                 realm = ? AND `key` = ?",
                (scope, realm, key),
            )
            .await
            .map_err(err)?;
            Ok(conn.affected_rows() > 0)
        })
    }

    fn purge_windows(&self) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            conn.query_drop(format!(
                "DELETE FROM sts_cluster_windows WHERE window_ends_at <= {}",
                NOW
            ))
            .await
            .map_err(err)?;
            Ok(conn.affected_rows())
        })
    }

    fn shares_claims(&self) -> bool {
        true
    }

    fn purge_claims(&self) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            conn.exec_drop(
                format!(
                    "DELETE FROM sts_cluster_claims WHERE expires_at <= {now} \
                     AND (scope <> ? OR expires_at <= {now} - ?)",
                    now = NOW
                ),
                (ORIGIN_SCOPE, ORIGIN_RETAIN_MS),
            )
            .await
            .map_err(err)?;
            Ok(conn.affected_rows())
        })
    }

    fn mints(&self) -> bool {
        true
    }

    fn load_minted(
        &self,
        filter: MintedFilter,
    ) -> StoreFuture<'_, Vec<MintedRow>> {
        Box::pin(async move {
            if filter.realms.is_empty() {
                return Ok(Vec::new());
            }
            let mut values: Vec<Value> = vec![Value::from(TOMBSTONE)];
            values
                .extend(filter.realms.iter().map(|r| Value::from(r.as_str())));
            values.push(Value::from(filter.now_ms));
            let mut sql = format!(
                "SELECT handle, realm, `key`, body, {}, expires_at, key_sealed FROM sts_minted WHERE body <> ? AND \
                 realm IN ({}) AND (expires_at IS NULL OR expires_at > ?)",
                WRITTEN_MS,
                marks(filter.realms.len())
            );
            if filter.stale_before > 0 && !filter.age_handles.is_empty() {
                sql.push_str(&format!(
                    " AND NOT (expires_at IS NULL AND handle IN ({}) AND written_at < FROM_UNIXTIME(? / 1000))",
                    marks(filter.age_handles.len())
                ));
                values.extend(
                    filter.age_handles.iter().map(|h| Value::from(h.as_str())),
                );
                values.push(Value::from(filter.stale_before));
            }
            if !filter.null_expiry_handles.is_empty() {
                sql.push_str(&format!(
                    " AND NOT (handle IN ({}) AND expires_at IS NOT NULL)",
                    marks(filter.null_expiry_handles.len())
                ));
                values.extend(
                    filter
                        .null_expiry_handles
                        .iter()
                        .map(|h| Value::from(h.as_str())),
                );
            }
            let rows: Vec<Row> =
                self.conn().await?.exec(sql, values).await.map_err(err)?;
            Ok(rows.iter().map(minted_row).collect())
        })
    }

    // ONE TRANSACTION, IN ONE ORDER BY PRIMARY KEY, upserts and deletes
    // interleaved; a tombstoned store's delete leaves TOMBSTONE behind and
    // an upsert of it is refused; the side tables follow each body written.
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

    fn read_minted_many(
        &self,
        refs: Vec<(String, String, String)>,
    ) -> StoreFuture<'_, Vec<MintedRow>> {
        Box::pin(async move {
            if refs.is_empty() {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            let mut conn = self.conn().await?;
            for chunk in refs.chunks(500) {
                let mut values: Vec<Value> = Vec::new();
                for (h, r, k) in chunk {
                    values.push(Value::from(h.as_str()));
                    values.push(Value::from(r.as_str()));
                    values.push(Value::from(k.as_str()));
                }
                values.push(Value::from(TOMBSTONE));
                let rows: Vec<Row> = conn
                    .exec(
                        format!(
                            "SELECT handle, realm, `key`, body, {}, expires_at, key_sealed FROM sts_minted WHERE \
                             (handle, realm, `key`) IN ({}) AND body <> ?",
                            WRITTEN_MS,
                            vec!["(?, ?, ?)"; chunk.len()].join(", ")
                        ),
                        values,
                    )
                    .await
                    .map_err(err)?;
                out.extend(rows.iter().map(minted_row));
            }
            Ok(out)
        })
    }

    // `minted_queries.js`'s MariaDB `minted.newest`: a plain JOIN, since
    // InnoDB walks `sts_minted_index_sort` and probes the primary key for
    // each of its rows either way.
    fn read_minted_newest<'a>(
        &'a self,
        handle: &'a str,
        realm: &'a str,
        now_ms: i64,
        limit: i64,
    ) -> StoreFuture<'a, Vec<MintedRow>> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            let rows: Vec<Row> = conn
                .exec(
                    "SELECT m.handle, m.realm, m.`key`, m.body, CAST(ROUND(UNIX_TIMESTAMP(m.written_at) * 1000) AS \
                     SIGNED) AS written_ms, m.expires_at, m.key_sealed FROM sts_minted_index i JOIN sts_minted m ON \
                     m.handle = i.handle AND m.realm = i.realm AND m.`key` = i.`key` WHERE i.handle = ? AND \
                     i.realm = ? AND i.sort_at IS NOT NULL AND m.body <> ? AND (m.expires_at IS NULL OR \
                     m.expires_at > ?) ORDER BY i.sort_at DESC, i.`key` DESC LIMIT ?",
                    (
                        handle,
                        realm,
                        TOMBSTONE,
                        now_ms,
                        crate::driver::newest_limit(limit),
                    ),
                )
                .await
                .map_err(err)?;
            Ok(rows.iter().map(minted_row).collect())
        })
    }

    fn purge_tombstones(&self, before_ms: i64) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            conn.exec_drop(
                "DELETE FROM sts_minted WHERE body = ? AND written_at < FROM_UNIXTIME(? / 1000)",
                (TOMBSTONE, before_ms),
            )
            .await
            .map_err(err)?;
            Ok(conn.affected_rows())
        })
    }

    // BOUNDED: MariaDB deletes with LIMIT (it refuses a LIMIT inside IN).
    fn purge_expired_minted(
        &self,
        kind: PurgeKind,
        limit: i64,
    ) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let limit = limit.max(1);
            let mut conn = self.conn().await?;
            match kind {
                PurgeKind::Expired { now_ms } => {
                    conn.exec_drop(
                        "DELETE FROM sts_minted WHERE expires_at IS NOT NULL AND expires_at <= ? LIMIT ?",
                        (now_ms, limit),
                    )
                    .await
                }
                PurgeKind::Orphan { default_realm, before_ms } => {
                    conn.exec_drop(
                        "DELETE FROM sts_minted WHERE realm <> '' AND realm <> ? AND written_at < FROM_UNIXTIME(? / \
                         1000) AND NOT EXISTS (SELECT 1 FROM sts_realms r WHERE r.id = sts_minted.realm) LIMIT ?",
                        (default_realm.as_str(), before_ms, limit),
                    )
                    .await
                }
                PurgeKind::Stale { handles, before_ms } => {
                    if handles.is_empty() || before_ms <= 0 {
                        return Ok(0);
                    }
                    let mut values: Vec<Value> = vec![Value::from(TOMBSTONE)];
                    values.extend(handles.iter().map(|h| Value::from(h.as_str())));
                    values.push(Value::from(before_ms));
                    values.push(Value::from(limit));
                    conn.exec_drop(
                        format!(
                            "DELETE FROM sts_minted WHERE expires_at IS NULL AND body <> ? AND handle IN ({}) AND \
                             written_at < FROM_UNIXTIME(? / 1000) LIMIT ?",
                            marks(handles.len())
                        ),
                        values,
                    )
                    .await
                }
            }
            .map_err(err)?;
            Ok(conn.affected_rows())
        })
    }

    fn purge_minted(&self, before_ms: i64) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            conn.exec_drop("DELETE FROM sts_minted WHERE written_at < FROM_UNIXTIME(? / 1000)", (before_ms,))
                .await
                .map_err(err)?;
            Ok(conn.affected_rows())
        })
    }
}

impl MariadbDriver {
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
    /// `saveTogether()`): run again when the engine undid it to break a
    /// deadlock, every merge in it included. What this engine cannot hold
    /// is refused before anything is written.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn store(&self, batch: &FlushBatch) -> StoreResult<FlushAnswer> {
        // Only entries are sealed here: a key row is written without.
        let codec = match &batch.directory {
            Some(_) => self.codec()?,
            None => EntryCodec::plain(),
        };
        if let Some(change) = batch.directory.as_ref() {
            MariadbDriver::check_sizes(change)?;
            // THE KEYS FIRST (`prepareKeys()`), as on PostgreSQL.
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
        MariadbDriver::check_minted(batch)?;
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
        let mut tx = self.begin().await?;
        let (answer, recorded) =
            match self.write_batch(codec, &mut tx, batch, txn).await {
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
        let backend = recorded.then(|| i64::from(tx.id()));
        let Err(e) = tx.commit().await else {
            return Ok(answer);
        };
        if !answer_lost(&e) {
            return Err(err(e));
        }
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
            |id| async move {
                let n: Option<i64> = self
                    .conn()
                    .await?
                    .exec_first(
                        "SELECT EXISTS (SELECT 1 FROM \
                         information_schema.PROCESSLIST WHERE ID = ?)",
                        (id,),
                    )
                    .await
                    .map_err(err)?;
                Ok(n == Some(1))
            },
            || async {
                let n: Option<i64> = self
                    .conn()
                    .await?
                    .exec_first(
                        "SELECT EXISTS (SELECT 1 FROM sts_changes WHERE \
                         origin = ? AND txn = ?)",
                        (origin.as_str(), txn),
                    )
                    .await
                    .map_err(err)?;
                Ok(n == Some(1))
            },
        )
        .await?;
        Ok(answer)
    }

    /// The five parts, in `saveTogether()`'s order, then the counts'
    /// changes and the change rows. Answers whether it recorded any.
    async fn write_batch(
        &self,
        codec: &EntryCodec,
        tx: &mut Tx,
        batch: &FlushBatch,
        txn: i64,
    ) -> StoreResult<(FlushAnswer, bool)> {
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
        let mut tally = Tally::default();
        if let Some(part) = &batch.realms {
            MariadbDriver::realms_on(tx, part, &mut changes).await?;
        }
        if let Some(part) = &batch.overrides {
            MariadbDriver::overrides_on(tx, &part.delta, &mut changes).await?;
        }
        for row in &batch.keys {
            let said = MariadbDriver::key_on(tx, row, &mut changes).await?;
            answer.keys.push(row.said(said)?);
        }
        if let Some(change) = &batch.directory {
            answer.outcomes = MariadbDriver::directory_on(
                codec,
                tx,
                change,
                &mut tally,
                &mut changes,
            )
            .await?;
        }
        answer.minted =
            MariadbDriver::minted_on(tx, batch, &mut changes).await?;
        // LAST, so the shard's rows are locked for as little as they can be.
        self.fold_tally(tx, &tally).await?;
        self.record_changes(tx, &changes, txn).await?;
        Ok((answer, !changes.0.is_empty()))
    }

    /// The realms of a batch the registry no longer has, or has as another
    /// realm; the rows of the others are held against a removal until this
    /// transaction ends, in one order on every node.
    async fn gone_realms(
        &self,
        tx: &mut Tx,
        batch: &FlushBatch,
    ) -> StoreResult<Vec<String>> {
        let (mut gone, ask) = self.asked.of(batch);
        if ask.is_empty() {
            return Ok(gone);
        }
        let ids: Vec<Value> =
            ask.keys().map(|id| Value::from(id.as_str())).collect();
        let rows: Vec<Row> = tx
            .exec(
                format!(
                    "SELECT r.id, r.created_at, (SELECT k.material FROM \
                     sts_keys k WHERE k.realm = CONCAT('dek:service:', r.id)) \
                     AS deks FROM sts_realms r WHERE r.id IN ({}) ORDER BY \
                     r.id LOCK IN SHARE MODE",
                    marks(ids.len())
                ),
                ids,
            )
            .await
            .map_err(err)?;
        let stored = rows
            .iter()
            .map(|r| (text(r, "id").unwrap_or_default(), int(r, "created_at")))
            .collect();
        let missing = crate::realm_rows::missing(&ask, &stored);
        let deks = rows
            .iter()
            .map(|r| {
                let row = text(r, "deks").unwrap_or_default();
                (text(r, "id").unwrap_or_default(), row)
            })
            .filter(|(id, _)| !missing.contains(id))
            .collect();
        crate::realm_rows::keyless(batch, &self.codec()?, &deks)?;
        gone.extend(missing);
        Ok(gone)
    }

    /// Everything a realm has but its directory: its registry row FIRST,
    /// which waits for whoever is writing rows of it and turns away whoever
    /// comes after, then its keys and its other rows.
    async fn realm_off(tx: &mut Tx, realm: &str) -> StoreResult<()> {
        tx.exec_drop("DELETE FROM sts_realms WHERE id = ?", (realm,))
            .await
            .map_err(err)?;
        tx.exec_drop(
            "DELETE FROM sts_keys WHERE realm = ? OR realm = \
             CONCAT('pki:', ?) OR (realm LIKE 'dek:%' AND \
             SUBSTRING_INDEX(realm, ':', -1) = ?)",
            (realm, realm, realm),
        )
        .await
        .map_err(err)?;
        for table in crate::realm_rows::REALM_TABLES {
            tx.exec_drop(
                format!("DELETE FROM {} WHERE realm = ?", table),
                (realm,),
            )
            .await
            .map_err(err)?;
        }
        Ok(())
    }

    /// `writeRealm()`: each row under its lock, as the native upsert writes
    /// it — the retiring mark, the domain and the creation time kept once
    /// set, the name and description replaced only when the delta says, the
    /// overrides replaced whole or merged with the cleared keys removed.
    async fn realms_on(
        tx: &mut Tx,
        part: &RealmsPart,
        changes: &mut Changes,
    ) -> StoreResult<()> {
        let whole = part.whole;
        let (removed, upserts) = part.delta.in_order();
        for id in removed {
            MariadbDriver::realm_off(tx, id).await?;
        }
        for one in upserts {
            let row = &one.row;
            let get =
                |k: &str| row.get(k).and_then(Json::as_str).map(str::to_string);
            let id = get("id").unwrap_or_default();
            if chars(&id) > REALM_LIMIT {
                return Err(StoreError::of(Fault::Permanent, format!(
                    "{}sts_realms.id is {} characters, and the MariaDB column holds {}",
                    tag(codes::STS_STORE_0120),
                    chars(&id),
                    REALM_LIMIT
                )));
            }
            let retiring = row
                .get("retiringSince")
                .and_then(Json::as_f64)
                .filter(|n| *n > 0.0)
                .map(|n| n as i64);
            let domain = get("domain").filter(|d| !d.is_empty());
            let created = row.get("createdAt").and_then(Json::as_i64);
            let mut inserted = false;
            for _ in 0..2 {
                let stored: Option<Row> = tx
                    .exec_first(
                        "SELECT name, description, created_at, overrides, domain, retiring_at FROM sts_realms WHERE \
                         id = ? FOR UPDATE",
                        (id.as_str(),),
                    )
                    .await
                    .map_err(err)?;
                if let Some(s) = stored {
                    let overrides = if whole {
                        row.get("overrides")
                            .cloned()
                            .unwrap_or_else(|| json!({}))
                    } else {
                        let mut held = json_of(&s, "overrides")
                            .and_then(|j| j.as_object().cloned())
                            .unwrap_or_default();
                        for k in &one.cleared {
                            held.remove(k);
                        }
                        for (k, v) in &one.set {
                            held.insert(k.clone(), v.clone());
                        }
                        Json::Object(held)
                    };
                    let mut sets = vec!["overrides = ?".to_string()];
                    let mut values: Vec<Value> =
                        vec![Value::from(overrides.to_string())];
                    if one.name {
                        sets.push("name = ?".into());
                        values.push(opt(get("name").as_deref()));
                    }
                    if one.description {
                        sets.push("description = ?".into());
                        values.push(opt(get("description").as_deref()));
                    }
                    if int(&s, "created_at").is_none() {
                        sets.push("created_at = ?".into());
                        values.push(Value::from(created));
                    }
                    if text(&s, "domain").is_none() {
                        sets.push("domain = ?".into());
                        values.push(opt(domain.as_deref()));
                    }
                    if int(&s, "retiring_at").is_none() {
                        sets.push("retiring_at = ?".into());
                        values.push(Value::from(retiring));
                    }
                    values.push(Value::from(id.as_str()));
                    tx.exec_drop(
                        format!(
                            "UPDATE sts_realms SET {} WHERE id = ?",
                            sets.join(", ")
                        ),
                        values,
                    )
                    .await
                    .map_err(err)?;
                    inserted = true;
                    break;
                }
                tx.exec_drop(
                    format!("INSERT IGNORE INTO sts_realms ({}) VALUES (?, ?, ?, ?, ?, ?, ?)", REALM_COLUMNS),
                    vec![
                        Value::from(id.as_str()),
                        opt(get("name").as_deref()),
                        opt(get("description").as_deref()),
                        Value::from(created),
                        Value::from(row.get("overrides").cloned().unwrap_or_else(|| json!({})).to_string()),
                        opt(domain.as_deref()),
                        Value::from(retiring),
                    ],
                )
                .await
                .map_err(err)?;
                if tx.affected_rows() > 0 {
                    inserted = true;
                    break;
                }
            }
            if !inserted {
                return Err(StoreError::new(format!(
                    "{}the \"{}\" row of sts_realms was inserted and removed by other writers while this one waited, \
                     twice; nothing was written.",
                    tag(codes::STS_STORE_0101),
                    id
                )));
            }
        }
        if !part.delta.upserts.is_empty() || !part.delta.removed.is_empty() {
            changes.add("realms", "", "");
        }
        Ok(())
    }

    /// The process-wide settings, in key order on every node.
    async fn overrides_on(
        tx: &mut Tx,
        delta: &AppconfigDelta,
        changes: &mut Changes,
    ) -> StoreResult<()> {
        if !delta.cleared.is_empty() {
            tx.exec_drop(
                format!(
                    "DELETE FROM sts_appconfig WHERE `key` IN ({})",
                    marks(delta.cleared.len())
                ),
                delta
                    .cleared
                    .iter()
                    .map(|k| Value::from(k.as_str()))
                    .collect::<Vec<_>>(),
            )
            .await
            .map_err(err)?;
        }
        for (key, value) in delta.in_order() {
            if chars(key) > 255 {
                return Err(StoreError::of(Fault::Permanent, format!(
                    "{}sts_appconfig.key is {} characters, and the MariaDB column holds 255",
                    tag(codes::STS_STORE_0120),
                    chars(key)
                )));
            }
            tx.exec_drop(
                format!(
                    "INSERT INTO sts_appconfig ({}) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)",
                    APPCONFIG_WRITE
                ),
                (key.as_str(), json!({ "raw": value }).to_string()),
            )
            .await
            .map_err(err)?;
        }
        if !delta.is_empty() {
            changes.add("appconfig", "", "");
        }
        Ok(())
    }

    /// One key row: locked, the merge deciding; a row nobody has yet
    /// inserted first-writer-wins, and the loser of that race merges against
    /// the winner's. The merge's own refusal is this row's answer and fails
    /// nothing else.
    async fn key_on(
        tx: &mut Tx,
        row: &KeyRow,
        changes: &mut Changes,
    ) -> StoreResult<KeyAnswer> {
        let realm = row.realm.as_str();
        if chars(realm) > REALM_LIMIT {
            return Ok(Err(format!(
                "{}sts_keys.realm is {} characters, and the MariaDB column \
                 holds {}",
                tag(codes::STS_STORE_0120),
                chars(realm),
                REALM_LIMIT
            )));
        }
        for _ in 0..2 {
            let current: Option<String> = tx
                .exec_first(
                    "SELECT material FROM sts_keys WHERE realm = ? FOR UPDATE",
                    (realm,),
                )
                .await
                .map_err(err)?;
            let next = match (row.merge)(current.as_deref()) {
                Ok(next) => next,
                Err(why) => return Ok(Err(why)),
            };
            let Some(next) = next.filter(|n| Some(n) != current.as_ref())
            else {
                return Ok(Ok(current));
            };
            if current.is_some() {
                tx.exec_drop(
                    "UPDATE sts_keys SET material = ?, written_at = NOW(6) \
                     WHERE realm = ?",
                    (next.as_str(), realm),
                )
                .await
                .map_err(err)?;
            } else {
                tx.exec_drop(
                    format!(
                        "INSERT IGNORE INTO sts_keys ({}) VALUES (?, ?, \
                         NOW(6))",
                        KEY_WRITE
                    ),
                    (realm, next.as_str()),
                )
                .await
                .map_err(err)?;
            }
            if tx.affected_rows() > 0 {
                changes.add("keys", realm, "");
                return Ok(Ok(Some(next)));
            }
        }
        Ok(Err(format!(
            "the \"{}\" key row was written by another process at the same \
             moment; try again",
            realm
        )))
    }

    /// The directory's rows, each merged with what the store holds.
    async fn directory_on(
        codec: &EntryCodec,
        tx: &mut Tx,
        change: &DirectoryChange,
        tally: &mut Tally,
        changes: &mut Changes,
    ) -> StoreResult<Vec<DirectoryOutcome>> {
        let id = |realm: &str, key: &str| format!("{}\n{}", realm, key);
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
        locking.dedup();
        let mut locked = MariadbDriver::lock_rows(tx, &locking).await?;
        let mut keyed = BTreeMap::new();
        let mut outcomes = Vec::new();
        // Each key once: its last upsert.
        let mut chosen: BTreeMap<String, &DirectoryUpsert> = BTreeMap::new();
        for u in &change.upserts {
            chosen.insert(id(&u.realm, &u.key), u);
        }
        for row in chosen.values() {
            let old = locked.remove(&(row.realm.clone(), row.key.clone()));
            if MariadbDriver::settle(
                codec,
                tx,
                row,
                old,
                &mut outcomes,
                tally,
                &mut keyed,
            )
            .await?
            {
                changes.add("directory", &row.realm, &row.key);
            }
        }
        // A ROW BEING DELETED is deleted only if this transaction holds
        // it: one the first lock did not find is read again under a
        // lock, so what is subtracted is what was removed.
        let mut misses: Vec<(String, String)> = change
            .deletes
            .iter()
            .map(|d| (d.realm.clone(), d.key.clone()))
            .filter(|k| !locked.contains_key(k))
            .collect();
        misses.sort_by_key(|(r, k)| id(r, k));
        let late = MariadbDriver::lock_rows(tx, &misses).await?;
        locked.extend(late);
        for d in &change.deletes {
            let at = (d.realm.clone(), d.key.clone());
            if let Some(row) = locked.remove(&at) {
                tx.exec_drop(
                    "DELETE FROM sts_ldap_entries WHERE realm = ? AND dn_key = ?",
                    (d.realm.as_str(), d.key.as_str()),
                )
                .await
                .map_err(err)?;
                tally.contribute(&state_of_row(&row), -1);
            }
            keyed.insert(at, Vec::new());
            changes.add("directory", &d.realm, &d.key);
        }
        MariadbDriver::rewrite_keys(tx, &keyed).await?;
        for realm in &change.removed_realms {
            MariadbDriver::remove_realm(tx, realm, tally).await?;
        }
        Ok(outcomes)
    }

    /// A minted key over its column's width, refused rather than truncated.
    fn check_minted(batch: &FlushBatch) -> StoreResult<()> {
        for row in batch.upserts.iter().chain(&batch.deletes) {
            for (column, limit) in MINTED_LIMITS {
                let value = match *column {
                    "handle" => &row.handle,
                    "realm" => &row.realm,
                    _ => &row.key,
                };
                if chars(value) > *limit {
                    return Err(StoreError::of(Fault::Permanent, format!(
                        "{}persistence: a minted flush holds a sts_minted.{} of {} characters, and the MariaDB \
                         column holds {}; the flush is refused rather than truncated (handle {}, realm {}).",
                        tag(codes::STS_STORE_0120),
                        column,
                        chars(value),
                        limit,
                        row.handle,
                        row.realm
                    )));
                }
            }
        }
        Ok(())
    }

    /// The minted rows, upserts and deletes in one lock order.
    async fn minted_on(
        tx: &mut Tx,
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
                    MariadbDriver::put_minted(
                        tx,
                        (&row.handle, &row.realm, &row.key, &row.key_sealed),
                        TOMBSTONE,
                        None,
                    )
                    .await?;
                } else {
                    tx.exec_drop(
                        "DELETE FROM sts_minted WHERE handle = ? AND realm = ? AND `key` = ?",
                        (row.handle.as_str(), row.realm.as_str(), row.key.as_str()),
                    )
                    .await
                    .map_err(err)?;
                }
                if row.handle == SESSIONS_HANDLE {
                    tx.exec_drop(
                        "DELETE FROM sts_sessions WHERE realm = ? AND `key` = ?",
                        (row.realm.as_str(), row.key.as_str()),
                    )
                    .await
                    .map_err(err)?;
                }
                if row.indexed {
                    MariadbDriver::refile(
                        tx,
                        (&row.handle, &row.realm, &row.key),
                        &[],
                    )
                    .await?;
                }
                changes.add(kind, &row.realm, &change_key);
                continue;
            }
            let guarded = row.tombstone || row.merge.is_some();
            let mut stored: Option<String> = None;
            if guarded {
                stored = tx
                    .exec_first(
                        "SELECT body FROM sts_minted WHERE handle = ? AND realm = ? AND `key` = ? FOR UPDATE",
                        (row.handle.as_str(), row.realm.as_str(), row.key.as_str()),
                    )
                    .await
                    .map_err(err)?;
            }
            if guarded && stored.as_deref() == Some(TOMBSTONE) {
                decided.refused.push((
                    row.handle.clone(),
                    row.realm.clone(),
                    row.journal_key.clone(),
                ));
                continue;
            }
            let mut taken: Option<MergedRow> = None;
            if let (Some(merge), Some(s)) = (
                row.merge.as_ref(),
                stored.as_ref().filter(|s| **s != row.body),
            ) {
                if let Some(merged) = merge(s).filter(|m| m.body != row.body) {
                    decided.merged.push((
                        row.handle.clone(),
                        row.realm.clone(),
                        row.journal_key.clone(),
                        merged.body.clone(),
                    ));
                    taken = Some(merged);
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
            if guarded && stored.is_none() {
                // A KEY NO ROW HELD AT THE LOCK: inserted or nothing,
                // and one another flush got to first judged by the rule
                // under its lock (`freshRun()`).
                tx.exec_drop(
                    format!("INSERT IGNORE INTO sts_minted ({}) VALUES (?, ?, ?, ?, NOW(6), ?, ?)", MINTED_WRITE),
                    vec![
                        Value::from(row.handle.as_str()),
                        Value::from(row.realm.as_str()),
                        Value::from(row.key.as_str()),
                        Value::from(body.as_str()),
                        Value::from(expires),
                        Value::from(row.key_sealed.as_str()),
                    ],
                )
                .await
                .map_err(err)?;
                if tx.affected_rows() == 0 {
                    let now: Option<String> = tx
                        .exec_first(
                            "SELECT body FROM sts_minted WHERE handle = ? AND realm = ? AND `key` = ? FOR UPDATE",
                            (row.handle.as_str(), row.realm.as_str(), row.key.as_str()),
                        )
                        .await
                        .map_err(err)?;
                    if now.as_deref() == Some(TOMBSTONE) {
                        decided.refused.push((
                            row.handle.clone(),
                            row.realm.clone(),
                            row.journal_key.clone(),
                        ));
                        continue;
                    }
                    MariadbDriver::put_minted(
                        tx,
                        (&row.handle, &row.realm, &row.key, &row.key_sealed),
                        body,
                        expires,
                    )
                    .await?;
                }
            } else {
                MariadbDriver::put_minted(
                    tx,
                    (&row.handle, &row.realm, &row.key, &row.key_sealed),
                    body,
                    expires,
                )
                .await?;
            }
            if row.handle == SESSIONS_HANDLE {
                if let Some(index) = session_index {
                    MariadbDriver::index_session(
                        tx, &row.realm, &row.key, index,
                    )
                    .await?;
                }
            }
            if let Some(lookups) = lookups {
                let rows =
                    filed(&row.handle, &row.realm, &row.key, lookups, sort_at);
                MariadbDriver::refile(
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

fn change_row(r: &Row) -> ChangeRow {
    ChangeRow {
        seq: int(r, "seq").unwrap_or(0),
        origin: text(r, "origin").unwrap_or_default(),
        kind: text(r, "kind").unwrap_or_default(),
        realm: text(r, "realm").unwrap_or_default(),
        key: text(r, "key").unwrap_or_default(),
    }
}

impl ChangeLog for MariadbDriver {
    fn origin(&self) -> String {
        self.origin.id()
    }

    fn latest_change_seq(&self) -> StoreFuture<'_, i64> {
        Box::pin(async move {
            let n: Option<i64> = self
                .conn()
                .await?
                .query_first("SELECT CAST(COALESCE(MAX(seq), 0) AS SIGNED) FROM sts_changes")
                .await
                .map_err(err)?;
            Ok(n.unwrap_or(0))
        })
    }

    fn changes_since(
        &self,
        after: i64,
        limit: i64,
    ) -> StoreFuture<'_, Vec<ChangeRow>> {
        Box::pin(async move {
            let rows: Vec<Row> = self
                .conn()
                .await?
                .exec(
                    format!("SELECT {} FROM sts_changes WHERE seq > ? ORDER BY seq ASC LIMIT ?", CHANGE_READ),
                    (after, limit.max(1)),
                )
                .await
                .map_err(err)?;
            Ok(rows.iter().map(change_row).collect())
        })
    }

    fn changes_at(&self, seqs: Vec<i64>) -> StoreFuture<'_, Vec<ChangeRow>> {
        Box::pin(async move {
            if seqs.is_empty() {
                return Ok(Vec::new());
            }
            let rows: Vec<Row> = self
                .conn()
                .await?
                .exec(
                    format!("SELECT {} FROM sts_changes WHERE seq IN ({}) ORDER BY seq", CHANGE_READ, marks(seqs.len())),
                    seqs.iter().map(|s| Value::from(*s)).collect::<Vec<_>>(),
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
            let row: Option<Row> = self
                .conn()
                .await?
                .exec_first(
                    format!("SELECT {} FROM sts_ldap_entries WHERE realm = ? AND dn_key = ?", ENTRY_READ),
                    (realm, key),
                )
                .await
                .map_err(err)?;
            match row {
                None => Ok(None),
                Some(r) => MariadbDriver::entry_of(&self.codec()?, &r)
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
            let mut found = crate::driver::EntriesRead::new();
            let mut conn = self.conn().await?;
            let codec = self.codec()?;
            for chunk in refs.chunks(500) {
                let values: Vec<Value> = chunk
                    .iter()
                    .flat_map(|(r, k)| [r.as_str().into(), k.as_str().into()])
                    .collect();
                let sql = format!(
                    "SELECT {} FROM sts_ldap_entries WHERE (realm, dn_key) IN ({})",
                    ENTRY_READ,
                    vec!["(?, ?)"; chunk.len()].join(", ")
                );
                let rows: Vec<Row> =
                    conn.exec(sql, values).await.map_err(err)?;
                for row in rows {
                    let at = (
                        text(&row, "realm").unwrap_or_default(),
                        text(&row, "dn_key").unwrap_or_default(),
                    );
                    let entry = MariadbDriver::entry_of(&codec, &row)
                        .ok_or_else(|| crate::driver::unopened(&at.1));
                    found.insert(at, entry);
                }
            }
            Ok(found)
        })
    }
}

impl ClusterStore for MariadbDriver {
    fn now(&self) -> BoxFuture<'_, Result<f64, String>> {
        self.pending(async move {
            let n: Option<i64> = self
                .conn()
                .await?
                .query_first(format!("SELECT {}", NOW))
                .await
                .map_err(err)?;
            Ok(n.unwrap_or(0) as f64)
        })
    }

    // JOINING (`joinCluster()` on this engine): the join serialised on a
    // row of `sts_cluster_locks` (`portable.serialize('cluster.join')`),
    // the dead swept, every live node of another mode a refusal
    // (STS-CLUSTER-0002), and the row inserted; the postgres driver's join
    // says the rest.
    fn join(
        &self,
        node: &str,
        ttl_ms: f64,
        info: Json,
    ) -> BoxFuture<'_, Result<(), String>> {
        let node = node.to_string();
        self.pending(async move {
            let field = |k: &str| info.get(k).and_then(Json::as_str).unwrap_or("").to_string();
            let (name, version) = (field("name"), field("version"));
            let mode = Some(field("mode")).filter(|m| !m.is_empty()).unwrap_or_else(|| "active-active".to_string());
            let mut tx = self.begin().await?;
            tx.exec_drop(format!("INSERT IGNORE INTO sts_cluster_locks ({}) VALUES (?)", LOCK_WRITE), ("cluster.join",))
                .await
                .map_err(err)?;
            tx.exec_drop("SELECT name FROM sts_cluster_locks WHERE name = ? FOR UPDATE", ("cluster.join",))
                .await
                .map_err(err)?;
            tx.exec_drop(
                format!("DELETE FROM sts_cluster_nodes WHERE expires_at < {} - ?", NOW),
                (crate::postgres::DEAD_NODE_RETENTION_MS,),
            )
            .await
            .map_err(err)?;
            let live: Vec<Row> = tx
                .exec(
                    format!(
                        "SELECT node_id, name, mode, version FROM sts_cluster_nodes WHERE left_at = 0 AND expires_at > \
                         {} AND node_id <> ?",
                        NOW
                    ),
                    (node.as_str(),),
                )
                .await
                .map_err(err)?;
            let differing: Vec<String> = live
                .iter()
                .filter(|r| text(r, "mode").as_deref() != Some(mode.as_str()))
                .map(|r| {
                    crate::postgres::differing_of(
                        &text(r, "name").unwrap_or_default(),
                        &text(r, "node_id").unwrap_or_default(),
                        &text(r, "mode").unwrap_or_default(),
                        &text(r, "version").unwrap_or_default(),
                    )
                })
                .collect();
            if !differing.is_empty() {
                tx.rollback().await.map_err(err)?;
                return Err(StoreError::new(crate::postgres::refused_join(&mode, &differing)));
            }
            tx.exec_drop(
                format!(
                    "INSERT INTO sts_cluster_nodes ({w}) VALUES (?, ?, ?, ?, '', {now}, {now}, {now} + ?, ?)",
                    w = NODE_WRITE,
                    now = NOW
                ),
                vec![
                    Value::from(node.as_str()),
                    Value::from(name.as_str()),
                    Value::from(mode.as_str()),
                    Value::from(version.as_str()),
                    Value::from(ttl_ms as i64),
                    Value::from(info.to_string()),
                ],
            )
            .await
            .map_err(err)?;
            tx.commit().await.map_err(err)?;
            tracing::info!("cluster: node {} ({}) joined in {} mode; {} other live node(s).", node, name, mode, live.len());
            Ok(())
        })
    }

    // Three bounded statements, not one transaction: wrapping them would
    // put the heartbeat behind a lock it holds itself (`heartbeat()`).
    fn heartbeat(
        &self,
        node: &str,
        ttl_ms: f64,
    ) -> BoxFuture<'_, Result<Renewal, String>> {
        let node = node.to_string();
        self.pending(async move {
            let bound = std::time::Duration::from_millis(crate::postgres::renewal_bound_ms(ttl_ms));
            let ttl = ttl_ms as i64;
            let work = async {
                let mut conn = self.conn().await?;
                conn.exec_drop(
                    format!(
                        "UPDATE sts_cluster_nodes SET heartbeat_at = {now}, expires_at = {now} + ? WHERE node_id = ? \
                         AND left_at = 0 AND expires_at > {now}",
                        now = NOW
                    ),
                    (ttl, node.as_str()),
                )
                .await
                .map_err(err)?;
                if conn.affected_rows() == 0 {
                    return Ok(Renewal { alive: false, leases: Vec::new() });
                }
                conn.exec_drop(
                    format!(
                        "UPDATE sts_cluster_leases SET expires_at = {now} + ? WHERE holder = ? AND expires_at > {now}",
                        now = NOW
                    ),
                    (ttl, node.as_str()),
                )
                .await
                .map_err(err)?;
                let held: Vec<(String, i64)> = conn
                    .exec(
                        format!(
                            "SELECT name, token FROM sts_cluster_leases WHERE holder = ? AND expires_at > {} ORDER BY \
                             name",
                            NOW
                        ),
                        (node.as_str(),),
                    )
                    .await
                    .map_err(err)?;
                Ok::<Renewal, StoreError>(Renewal {
                    alive: true,
                    leases: held.into_iter().map(|(n, t)| (n, t.max(0) as u64)).collect(),
                })
            };
            tokio::time::timeout(bound, work).await.map_err(|_| {
                err(format!("the heartbeat did not finish within its bound of {} ms", bound.as_millis()))
            })?
        })
    }

    // Kept by the same holder within its lifetime, otherwise a new token;
    // the SET writes `holder` LAST, because MariaDB's later assignments
    // read the earlier ones' new values.
    fn acquire_lease(
        &self,
        name: &str,
        node: &str,
        ttl_ms: f64,
    ) -> BoxFuture<'_, Result<LeaseAnswer, String>> {
        let (name, node) = (name.to_string(), node.to_string());
        self.pending(async move {
            let ttl = ttl_ms as i64;
            let mut tx = self.begin().await?;
            let live = format!(
                "SELECT 1 FROM sts_cluster_nodes WHERE node_id = ? AND left_at = 0 AND expires_at > {}",
                NOW
            );
            tx.exec_drop(
                format!(
                    "UPDATE sts_cluster_leases SET token = CASE WHEN holder = ? AND expires_at > {now} THEN token ELSE \
                     token + 1 END, acquired_at = CASE WHEN holder = ? AND expires_at > {now} THEN acquired_at ELSE \
                     {now} END, expires_at = {now} + ?, holder = ? WHERE name = ? AND (expires_at <= {now} OR holder = \
                     ?) AND EXISTS ({live})",
                    now = NOW,
                    live = live
                ),
                vec![
                    Value::from(node.as_str()),
                    Value::from(node.as_str()),
                    Value::from(ttl),
                    Value::from(node.as_str()),
                    Value::from(name.as_str()),
                    Value::from(node.as_str()),
                    Value::from(node.as_str()),
                ],
            )
            .await
            .map_err(err)?;
            if tx.affected_rows() == 0 {
                let alive: Option<i64> = tx.exec_first(live.as_str(), (node.as_str(),)).await.map_err(err)?;
                if alive.is_some() {
                    tx.exec_drop(
                        format!(
                            "INSERT IGNORE INTO sts_cluster_leases ({}) VALUES (?, ?, 1, {now}, {now} + ?)",
                            LEASE_WRITE,
                            now = NOW
                        ),
                        (name.as_str(), node.as_str(), ttl),
                    )
                    .await
                    .map_err(err)?;
                }
            }
            let row: Option<(String, i64)> = tx
                .exec_first("SELECT holder, token FROM sts_cluster_leases WHERE name = ?", (name.as_str(),))
                .await
                .map_err(err)?;
            tx.commit().await.map_err(err)?;
            Ok(match row {
                Some((holder, token)) if holder == node => {
                    LeaseAnswer { held: true, token: token.max(0) as u64, holder }
                }
                Some((holder, token)) => LeaseAnswer { held: false, token: token.max(0) as u64, holder },
                None => LeaseAnswer { held: false, token: 0, holder: String::new() },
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
            let mut conn = self.conn().await?;
            conn.exec_drop(
                "UPDATE sts_cluster_leases SET expires_at = 0 WHERE name = ? AND holder = ? AND token = ?",
                (name.as_str(), node.as_str(), token as i64),
            )
            .await
            .map_err(err)?;
            Ok(conn.affected_rows() > 0)
        })
    }

    fn leave(&self, node: &str) -> BoxFuture<'_, Result<(), String>> {
        let node = node.to_string();
        self.pending(async move {
            let mut conn = self.conn().await?;
            // `expires_at` before `left_at`: MariaDB reads a later
            // assignment's new value, and neither reads the other column.
            conn.exec_drop(
                format!(
                    "UPDATE sts_cluster_nodes SET expires_at = LEAST(expires_at, {now}), left_at = {now} WHERE node_id \
                     = ?",
                    now = NOW
                ),
                (node.as_str(),),
            )
            .await
            .map_err(err)?;
            conn.exec_drop("UPDATE sts_cluster_leases SET expires_at = 0 WHERE holder = ?", (node.as_str(),))
                .await
                .map_err(err)
        })
    }

    // The expired row deleted, then insert-or-nothing, then the row.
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
            let mut conn = self.conn().await?;
            conn.exec_drop(
                format!(
                    "DELETE FROM sts_cluster_claims WHERE scope = ? AND realm = ? AND `key` = ? AND expires_at <= {}",
                    NOW
                ),
                (scope.as_str(), realm.as_str(), key.as_str()),
            )
            .await
            .map_err(err)?;
            conn.exec_drop(
                format!(
                    "INSERT IGNORE INTO sts_cluster_claims ({}) VALUES (?, ?, ?, ?, ?, {now}, {now} + ?)",
                    CLAIM_WRITE,
                    now = NOW
                ),
                vec![
                    Value::from(scope.as_str()),
                    Value::from(realm.as_str()),
                    Value::from(key.as_str()),
                    Value::from(reservation.as_str()),
                    Value::from(origin.as_str()),
                    Value::from(ttl_ms.max(1.0) as i64),
                ],
            )
            .await
            .map_err(err)?;
            let won = conn.affected_rows() > 0;
            let row: Option<Row> = conn
                .exec_first(
                    "SELECT origin, reservation, claimed_at, expires_at FROM sts_cluster_claims WHERE scope = ? AND \
                     realm = ? AND `key` = ?",
                    (scope.as_str(), realm.as_str(), key.as_str()),
                )
                .await
                .map_err(err)?;
            Ok(match row {
                Some(r) if won && text(&r, "reservation").as_deref() == Some(reservation.as_str()) => {
                    ClaimAnswer::Claimed { claimed_at: int(&r, "claimed_at").unwrap_or(0) as f64 }
                }
                Some(r) => ClaimAnswer::Used {
                    origin: text(&r, "origin").unwrap_or_default(),
                    claimed_at: int(&r, "claimed_at").unwrap_or(0) as f64,
                    expires_at: int(&r, "expires_at").unwrap_or(0) as f64,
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
            let mut conn = self.conn().await?;
            conn.exec_drop(
                "DELETE FROM sts_cluster_claims WHERE scope = ? AND realm = ? AND `key` = ? AND reservation = ?",
                (scope.as_str(), realm.as_str(), key.as_str(), reservation.as_str()),
            )
            .await
            .map_err(err)?;
            Ok(conn.affected_rows() > 0)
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
            let mut conn = self.conn().await?;
            let held: Option<Row> = conn
                .exec_first(
                    format!(
                        "SELECT 1 AS held FROM sts_cluster_claims WHERE \
                         scope = ? AND realm = ? AND `key` = ? AND \
                         expires_at > {}",
                        NOW
                    ),
                    (scope.as_str(), realm.as_str(), key.as_str()),
                )
                .await
                .map_err(err)?;
            Ok(held.is_some())
        })
    }
}

impl OriginEngine for MariadbDriver {
    fn claim_origin<'a>(
        &'a self,
        claim: &'a OriginClaim,
        holder: &'a str,
    ) -> StoreFuture<'a, Result<(), Holder>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            tx.exec_drop(
                format!(
                    "DELETE FROM sts_cluster_claims WHERE scope = ? AND realm = '' AND `key` = ? AND expires_at <= {}",
                    NOW
                ),
                (ORIGIN_SCOPE, claim.key.as_str()),
            )
            .await
            .map_err(err)?;
            tx.exec_drop(
                format!(
                    "INSERT IGNORE INTO sts_cluster_claims ({}) VALUES (?, '', ?, ?, ?, {now}, {now} + ?)",
                    CLAIM_WRITE,
                    now = NOW
                ),
                (ORIGIN_SCOPE, claim.key.as_str(), claim.reservation.as_str(), holder, claim.ttl_ms),
            )
            .await
            .map_err(err)?;
            let won = tx.affected_rows() > 0;
            let row: Option<Row> = tx
                .exec_first(
                    "SELECT origin, reservation, expires_at FROM sts_cluster_claims WHERE scope = ? AND realm = '' AND \
                     `key` = ?",
                    (ORIGIN_SCOPE, claim.key.as_str()),
                )
                .await
                .map_err(err)?;
            let mine = won
                && row.as_ref().and_then(|r| text(r, "reservation")).as_deref()
                    == Some(claim.reservation.as_str());
            if mine {
                MariadbDriver::install_origin_lock(&mut tx, claim).await?;
            }
            tx.commit().await.map_err(err)?;
            if mine {
                return Ok(Ok(()));
            }
            Ok(Err(row.map_or_else(Holder::default, |r| Holder {
                origin: text(&r, "origin").unwrap_or_default(),
                expires_at: int(&r, "expires_at").unwrap_or(0),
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
            let mut tx = self.begin().await?;
            let row: Option<(Option<String>, String)> = tx
                .exec_first(
                    "SELECT origin, reservation FROM sts_cluster_claims WHERE scope = ? AND realm = '' AND `key` = ? FOR \
                     UPDATE",
                    (ORIGIN_SCOPE, claim.key.as_str()),
                )
                .await
                .map_err(err)?;
            let Some((origin, old)) = row else {
                tx.commit().await.map_err(err)?;
                return Ok(false);
            };
            let origin = origin.unwrap_or_default();
            let named =
                origin.split_once('@').map_or("", |(_, n)| n).to_string();
            if named.is_empty() || named == node_id {
                tx.commit().await.map_err(err)?;
                return Ok(false);
            }
            let gone: Option<i64> = tx
                .exec_first(
                    format!(
                        "SELECT 1 FROM sts_cluster_nodes WHERE node_id = ? AND (left_at > 0 OR expires_at <= {})",
                        NOW
                    ),
                    (named.as_str(),),
                )
                .await
                .map_err(err)?;
            if gone.is_none() {
                tx.commit().await.map_err(err)?;
                return Ok(false);
            }
            tx.exec_drop(
                format!(
                    "UPDATE sts_cluster_claims SET reservation = ?, origin = ?, claimed_at = {now}, expires_at = {now} \
                     + ? WHERE scope = ? AND realm = '' AND `key` = ? AND reservation = ?",
                    now = NOW
                ),
                vec![
                    Value::from(claim.reservation.as_str()),
                    Value::from(holder),
                    Value::from(claim.ttl_ms),
                    Value::from(ORIGIN_SCOPE),
                    Value::from(claim.key.as_str()),
                    Value::from(old.as_str()),
                ],
            )
            .await
            .map_err(err)?;
            if tx.affected_rows() == 0 {
                tx.commit().await.map_err(err)?;
                return Ok(false);
            }
            MariadbDriver::install_origin_lock(&mut tx, claim).await?;
            tx.commit().await.map_err(err)?;
            Ok(true)
        })
    }

    fn renew_live<'a>(
        &'a self,
        claim: &'a OriginClaim,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            conn.exec_drop(
                format!(
                    "UPDATE sts_cluster_claims SET expires_at = {now} + ? WHERE scope = ? AND realm = '' AND `key` = ? \
                     AND reservation = ? AND expires_at > {now}",
                    now = NOW
                ),
                (claim.ttl_ms, ORIGIN_SCOPE, claim.key.as_str(), claim.reservation.as_str()),
            )
            .await
            .map_err(err)?;
            Ok(conn.affected_rows() > 0)
        })
    }

    fn reassert<'a>(&'a self, claim: &'a OriginClaim) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            MariadbDriver::reassert_on(&mut *conn, claim).await
        })
    }

    fn release<'a>(&'a self, claim: &'a OriginClaim) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            tx.exec_drop(
                "DELETE FROM sts_cluster_claims WHERE scope = ? AND realm = '' AND `key` = ? AND reservation = ?",
                (ORIGIN_SCOPE, claim.key.as_str(), claim.reservation.as_str()),
            )
            .await
            .map_err(err)?;
            let n = tx.affected_rows();
            if n > 0 {
                tx.exec_drop(
                    "DELETE FROM sts_cluster_locks WHERE name = ?",
                    (fence_lock_name("origin", &claim.key, &claim.reservation),),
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
            let n: Option<i64> = self
                .conn()
                .await?
                .query_first(format!("SELECT {}", NOW))
                .await
                .map_err(err)?;
            Ok(n.unwrap_or(0))
        })
    }
}

#[cfg(test)]
#[path = "mariadb_session_tests.rs"]
mod session_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_asking_for_the_clear_is_refused() {
        assert!(Dial::parse("mariadb://u:p@h/db?ssl=false", false).is_err());
        assert!(Dial::parse("mysql://u:p@h/db?sslmode=disable", false).is_err());
        assert!(Dial::parse("postgres://u@h/db", false).is_err());
        let d = Dial::parse("mariadb://sts%40x:p%3Aw@db.example:3307/sts_store?sslmode=verify-ca", false).unwrap();
        assert_eq!((d.user.as_str(), d.password.as_str()), ("sts@x", "p:w"));
        assert_eq!(
            (d.host.as_str(), d.port, d.database.as_str()),
            ("db.example", 3307, "sts_store")
        );
        assert!(d.verify_chain && !d.verify_hostname);
        let v = Dial::parse("mariadb://u@h/db", true).unwrap();
        assert!(v.verify_chain && v.verify_hostname);
    }

    #[test]
    fn the_bases_and_keys_are_node_s() {
        assert_eq!(
            bases_of("ou=users,dc=x"),
            vec!["ou=users,dc=x", "dc=x", ""]
        );
        assert_eq!(bases_of(""), vec![""]);
        assert_eq!(table_key("short"), "short");
        let long = "é".repeat(345);
        assert!(table_key(&long).starts_with('#'));
        assert_eq!(table_key(&long).len(), 65);
        assert_eq!(parent_of("uid=a,ou=users,dc=x"), "ou=users,dc=x");
    }

    /// `keysMatch()`'s text, byte for byte (`tests/directory_portable.js`
    /// A6's pattern).
    #[test]
    fn keys_match_is_node_text() {
        assert_eq!(
            keys_match(&["realm", "dn_key"], 2),
            "((realm = ? AND dn_key = ?) OR (realm = ? AND dn_key = ?))"
        );
        assert_eq!(keys_match(&["a"], 1), "((a = ?))");
        assert_eq!(keys_match(&["a", "b"], 0), "(1 = 0)");
    }
}
