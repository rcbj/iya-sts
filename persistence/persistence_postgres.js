// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence/persistence_postgres.js
//
// ---------------------------------------------------------------------------
// THE SHARED STORE, AND THE FIRST HALF OF THE SCALABILITY WORK.
//
// `persistence.mode=postgres`. Three tables, one connection pool, and a
// transaction per flush. What it is FOR is two things at once, and it is worth
// keeping them apart because only the first of them is finished:
//
//   1. PERSISTENCE. This process's directory, realms and runtime appconfig
//      overrides survive a restart. Done, and it is the whole of what was
//      asked for.
//   2. COORDINATION. Several processes sharing one directory. NOT done, and
//      deliberately: see THE SEAM below. Pointing two copies of this service at
//      one database today gives you two copies that each write to it and
//      neither of which sees the other's writes until it restarts.
//
// **WHY POSTGRES AND NOT A DIRECTORY.** The obvious answer to "make LDAP
// persistent" is slapd, and `persistence.js`'s header argues at length why that
// would end this service rather than extend it. The second obvious answer is a
// key-value store, and JSONB is what makes Postgres the better one here: an
// entry is `{attributename: [values]}` with no schema, which is a document, and
// Postgres will index into a document (`attrs -> 'uid'`) while still giving a
// primary key, a transaction, and a `DELETE` that means it. Redis would be
// faster and would make every search a client-side scan; Mongo would match the
// shape exactly and is a heavier thing to put in a mock's compose file.
//
// ---------------------------------------------------------------------------
// THE SCHEMA, AND THE TWO COLUMN DECISIONS THAT ARE NOT OBVIOUS.
//
//   sts_ldap_entries(realm, dn_key, dn, attrs, origin, created_at, modified_at)
//   sts_realms(id, name, description, created_at, overrides, domain,
//              retiring_at)
//   sts_appconfig(key, value)
//
// **THE PRIMARY KEY IS (realm, dn_key) AND dn_key IS THE NORMALISED DN.** Not
// the DN as written. Two clients may spell one DN four ways — `UID=Alice,
// OU=Users` and `uid=alice,ou=users` name one entry — and `ldap_server.js`'s
// `normalizeDn()` is the single function in this service that decides that. The
// written spelling is kept beside it in `dn`, because it is what a client sees
// in a search result and losing it would mean every restored entry came back
// lower-cased.
//
// **created_at AND modified_at ARE text, NOT timestamptz.** They hold an RFC
// 4517 generalized time — `20260827192200Z` — which is what LDAP puts in
// `createTimestamp`, and a round trip through `timestamptz` would re-render it
// in whatever format the driver felt like and in whatever timezone the session
// had. The values are also already IN `attrs` as the two operational
// attributes; these columns exist so that a human or a report can `ORDER BY`
// them without digging into JSONB, and their being redundant is the reason they
// must be byte-identical rather than merely equivalent.
//
// ---------------------------------------------------------------------------
// A FLUSH IS ONE TRANSACTION, AND THAT IS THE WHOLE DURABILITY STORY.
//
// `persistence.js` hands this driver a diff — the upserts and deletes that take
// the last written state to the current one. They go in one `BEGIN … COMMIT`,
// so another reader of this database sees the whole of one change or none of
// it, and a failure rolls back to a state this process still has an accurate
// shadow of. There is no partial write to recover from, which is why the retry
// on the other side can be as simple as "leave the dirty bit on".
//
// ---------------------------------------------------------------------------
// THE SEAM IS CLOSED (2026-09-06). THIS DRIVER COORDINATES PROCESSES NOW, AND
// THE SHAPE OF IT IS THE ONE SENTENCE WORTH REMEMBERING: **THE CHANGE LOG IS
// THE CONTRACT AND THE NOTIFICATION IS ONLY LATENCY.**
//
// This section used to be a checklist of what a later phase would need. Every
// item on it is done, and the design that closed it is not the obvious one, so
// what it says now is why.
//
// `sts_changes` is a monotonic log — `seq bigserial`, an origin, a kind, a
// realm and a key — WRITTEN INSIDE THE SAME TRANSACTION AS THE DATA. A process
// remembers the highest `seq` it has applied and asks for everything after it.
// That single fact is what makes every hard part of this easy:
//
//   * A PROCESS THAT WAS NOT LISTENING MISSES NOTHING. `NOTIFY` is
//     at-most-once and connection-scoped — a listener that drops for four
//     seconds loses every notification in that window and cannot tell that it
//     did. A log it reads by sequence number has no such window.
//   * THE 8000-BYTE PAYLOAD LIMIT STOPS MATTERING, because the payload is a
//     POINTER and never the row. The receiver re-reads what the log named.
//   * AND THE DATABASE CAN RESTART UNDER IT. The listener reconnects, asks for
//     everything after its own high-water mark, and is correct again.
//
// So `NOTIFY` stays exactly what it was — a nudge that wakes the poll early —
// and it is allowed to be lossy because losing it costs latency and never
// correctness. **THAT IS THE SAME ARGUMENT `xacml-pep/` MAKES ABOUT ITS OWN
// PULL**, which is the strongest reason to trust it: this repository has run
// that trade in production shape once already, in the one place where the
// alternative was a push nobody could guarantee.
//
// The rest of the old checklist, as it was answered:
//   * The `LISTEN` is on a connection of its own, because a pooled client
//     cannot hold one — the pool would hand it to somebody else.
//   * The change is applied to the in-memory Map rather than reloading the
//     realm, inside `realms.run()` so the ambient realm is right.
//   * A process ignores its own rows, by the origin id that was already in
//     this payload for exactly that reason.
//   * `ldap.maxEntries` is still a ceiling on what THIS PROCESS holds, and it
//     is reported as such.
//   * **AND THE LAST ITEM IS REVERSED.** It read "nothing about tokens,
//     sessions or codes, which are not in this database and are not going to
//     be". They are, in product mode, since `sts_minted` — and they replicate
//     through this same log, because a design that coordinated the directory
//     and not the sessions would be a service where two processes agree about
//     who exists and disagree about who is signed in.
// ---------------------------------------------------------------------------

// A LEAF with no requires: the failure codes on the log lines and the startup
// refusals below. It reaches for no setting and no store, so this driver still
// reaches for nothing.
const ModelTables = require('../common/model_tables');
const OnlineIndexes = require('./online_indexes');
const errorCodes = require('../common/error_codes');
// The process origin's UUID, a jitter and a reservation are drawn from
// `common/crypto.js` (#453), required where each is drawn rather than here,
// as `indexSealedEntries()` does: requiring this driver loads no setting,
// so an out-of-process tool (`risk/risk_install.ts`) may load it.
// A LEAF with no requires: the three-way merge a directory upsert is written
// through when another node has changed the row (#46 section 3).
const directoryMerge = require('./directory_merge');
// A merge into an entry of a removed realm, superseded rather than failing
// the flush (#2597).
const removedRealmRows = require('./removed_realm_rows');
// The engines this store's SQL is compiled for (#677). A LEAF; Knex is
// required lazily inside its create().
const sqlDialect = require('./sql_dialect');
const gapWriters = require('./change_gap_writers');
// The cluster's statements without PostgreSQL's features (#677). A LIBRARY,
// built in create() only when they are used.
const clusterPortable = require('./cluster_portable');
// The smaller tables' statements and the change log's, the same way (#677).
// A LIBRARY, built in create() only when they are used.
const storePortable = require('./store_portable');
// What a flush, a minted write and a key row cost the store (#1590 P0).
const storeMetrics = require('./store_metrics');
// What this service mints, in statements a second engine runs (#677, 3b).
// A LIBRARY, built in create() only when it is used.
const mintedPortable = require('./minted_portable');
// The embedded directory's store on MariaDB (#677, phase 3b). A LIBRARY, built
// in create() only when the engine is not PostgreSQL.
const directoryPortable = require('./directory_portable');
// The one-time `grantinggroup` key backfill's walk (#1311): a library this
// driver hands its statements to (`indexGrantingKeys()`). A leaf here.
const grantingBackfill = require('./granting_index_backfill');
// The second walk's (#1395): its handle, keys and candidates, a leaf too.
const foldBackfill = require('./fold_index_backfill');
// The risk engine's statements on MariaDB (#677). A LIBRARY, built in
// create() only on an engine that is not PostgreSQL.
const riskPortable = require('./risk_portable');
const riskOwed = require('./risk_owed');
// THE AUDIT LOG'S STATEMENTS ON MARIADB (#1616): `audit_portable.js`.
const auditPortable = require('./audit_portable');
// The transaction registry (#2447), both engines. A library, built in
// create() on every engine: the redeem is one conditional UPDATE and
// MariaDB answers it with an affected-row count.
const transactionsPortable = require('./transactions_portable');
// The directory's lookups as SQL (#349): one builder for this driver and the
// bridge's thread. A leaf.
const directoryQueries = require('./directory_queries');
// The table of what active-active mode depends on (#46). A LEAF but for bunyan
// and config, and it reads no setting at require time. The two rows this
// driver provides are provided at the foot of this file.
const capabilities = require('../cluster/cluster_capabilities');

// HOW MANY CONNECTIONS EACH PROCESS'S POOL HOLDS (2026-09-27): twice the
// number of request workers a node runs (workers.requestCount plus
// workers.surfaceCount), and never fewer than four. It was four everywhere,
// and at 11:00:07 in the cluster mode the front process — which alone runs
// the scheduler, LDAPS, Kerberos and every path never sent to a worker —
// had all four taken and every other caller refused after the pool's five
// second wait. `persistence.js` computes it from the two settings and hands
// it to create() (this module reads no setting); every process of a node
// therefore holds the same size.
//
// **WHAT IT COSTS THE SERVER**: each process opens up to this many, plus its
// LISTEN connection and its LIVENESS connection (#351, `liveQuery()` below),
// so a node holds up to (1 + workers) * (poolMax() + 2).
// The local cluster mode — two nodes of one front process and four workers
// — is 2 * 5 * 9 = 90, which is why the test stacks' postgres runs with
// max_connections=200. A deployment sizes the server's max_connections for
// its own node and worker counts. Idle connections are closed after 30 s,
// so this is the ceiling under load, not the steady state.
//
// **FOUR IS STILL THE FLOOR AFTER #351, AND WHY WRITERS DO NOT GET MORE.**
// What starved on testidp was the origin renewal, which shared these four with
// the writes; it has a connection of its own now, with the heartbeat and the
// leases, so a full pool delays a write and can no longer end the process.
// The writes themselves do not scale with connections: a process flushes its
// directory one transaction at a time and its minted rows at most two at a
// time, and only for keys the other minted flush does not hold (#877,
// `persistence.js`, `persistence_minted.js`), so a writer holds at most three
// connections however many requests are waiting, and the rest are the
// change-log pull, claims and reads. A bigger pool per process would multiply
// the server's connections by every process on every node — the cost above —
// to buy concurrency the flush does not use. A write that still cannot get a
// connection within the pool's wait now answers its request 503 rather than
// being acknowledged and lost (`cluster/cluster_barrier.js`, rule 2).
const PersistenceProperties = require('./properties');
const POOL_FLOOR = PersistenceProperties.POOL_FLOOR;
// THE POOL'S WAITS, WHERE THE CALLER NAMES NONE (#2220): the connect
// timeout and the wait for a free connection were both 5 s and an idle
// connection was closed after 30 s, fixed. `persistence.connectTimeoutMs`,
// `persistence.poolWaitMs` and `persistence.idleTimeoutMs` set them now,
// passed in by `persistence.js` (this driver reads no setting), and these
// are their defaults — the numbers it always had.
const CONNECT_TIMEOUT_MS = PersistenceProperties.CONNECT_TIMEOUT_MS;
const IDLE_TIMEOUT_MS = PersistenceProperties.IDLE_TIMEOUT_MS;

// A PURE FUNCTION of the node's request-worker count, so the scheduler's cap
// (cluster/scheduler.ts, maxConcurrentRuns()) and the pool agree. No log
// line: this module's logger arrives with create().
/**
 * Returns how many connections each process's pool holds.
 *
 * Twice the node's request-worker count, and never fewer than four, so the
 * scheduler's cap and the pool agree — unless `size` names one
 * (`persistence.poolSize`, #2220), which is then the size, never below two:
 * the flush and the change-log pull each need one.
 * @param workers - the node's request workers (`workers.requestCount` plus
 * `workers.surfaceCount`)
 * @param [size] - the configured size; 0 or absent for the automatic one
 * @returns the pool size
 */
function poolMax(workers, size) {
  const configured = Math.floor(Number(size) || 0);
  if (configured > 0) {
    return Math.max(2, configured);
  }
  const n = Math.max(0, Number(workers) || 0);
  return Math.max(POOL_FLOOR, 2 * n);
}

// A CHANNEL NAME AND A SCHEMA VERSION, both spelt once here.
/**
 * The LISTEN/NOTIFY channel a committed change is announced on.
 */
const CHANNEL = 'sts_ldap_change';
// THE NUDGE'S WINDOW (#630): at most one `pg_notify` per process this often,
// sent after the commits it announces. 25 ms is inside the ticket's 20–50:
// short beside the poll it shortens (`persistence.pollInterval`, 5 s), and
// long enough that a busy process's notifies — each of which takes the
// server's notify-queue lock through a WAL flush — fall from one per
// transaction to forty a second at most.
const NOTIFY_COALESCE_MS = 25;
// How many change-log rows go in one INSERT. Five bind parameters a row since
// `txn` (#1590 P5), and the protocol's limit is 65,535, so 5,000 leaves room
// and still makes a large flush a handful of statements. See recordChanges().
const CHANGE_ROWS_PER_STATEMENT =
  PersistenceProperties.CHANGE_ROWS_PER_STATEMENT;
// 2 SINCE 2026-09-06, when `sts_keys` joined the three tables this driver has
// always had. Nothing reads this yet — it is here so that a future change has
// something to look at other than the shape of the tables — but leaving it at 1
// over a different schema would make the one thing it is for useless. 4 SINCE
// 2026-09-13, for `sts_used_assertions`. 5 SINCE 2026-09-14, for the four
// `sts_cluster_*` tables (#46) — see their block below. 6 SINCE 2026-09-18,
// for `sts_realms.domain` — a realm's DNS domain, fixed at creation — which is
// the first COLUMN this schema has added to a table that already existed, and
// so the first that `CREATE TABLE IF NOT EXISTS` cannot add: see
// SCHEMA_COLUMNS below. 7 SINCE 2026-09-22, for the thirteen `sts_risk_*`
// tables of risk scoring (#62) — see their block in SCHEMA_OBJECTS. 8 SINCE
// 2026-09-23, for `sts_risk_terms_acceptances`, the record of who accepted
// which dataset provider's terms (the second licence review on #62). 10 SINCE
// 2026-09-26, for `sts_realms.retiring_at` (#262): the mark
// `realms.retire()` sets before it ends anything, which every process reads
// to refuse new sign-ins in a realm being removed. 11 SINCE 2026-09-28, for
// `sts_node_snapshots` (#332): each cluster node's latest snapshot of
// Monitoring → Worker Pools and → Node Health, one row per node NAME. 12
// SINCE 2026-09-28, for `sts_minted.expires_at` and its partial index (#333):
// a minted row's own expiry, so a start reads only live rows.
// `sts_cell_routing` (#98): where each person is homed, in the global tier.
// 13 SINCE 2026-09-29, for the six generated lookup columns of
// `sts_ldap_entries` and their indexes (#349): what a request worker holding
// the directory as a window asks the store instead of an index in memory.
// 12 IS #333's (`sts_minted.expires_at`), and this merged after it.
/**
 * The version of the schema this driver creates, recorded in `sts_schema`.
 */
// 14 IS #222's: `sts_minted.key_sealed`, the name beside its digest.
// 15 SINCE 2026-10-03, for `sts_cluster_budgets` (#432 phase 5): a budget
// spent against a limit, one conditional upsert per spend.
// 16 SINCE 2026-10-14, for `sts_ldap_counts`, `sts_ldap_count_deltas` and
// the triggers that keep them (#618): the directory's counts kept rather
// than counted.
// 17 SINCE 2026-10-14, for `sts_ldap_entries.dek_keys` and its two indexes,
// and `sts_ldap_dek_counts`, `sts_ldap_dek_deltas` and the triggers that
// keep them (#623): which data keys each entry holds values under, so the
// re-encryption job and the data-key count never open the directory.
// 18 SINCE 2026-10-14, for the two narrowed directory indexes (#618 phase
// 2): `sts_ldap_entries_asked_names` (the attribute names a holder question
// asks, an expression of `attr_names`) and `sts_ldap_entries_group_classes`
// (`class_keys`, which holds the group classes only), both PARTIAL, in place
// of `sts_ldap_entries_attr_names` and `sts_ldap_entries_classes`, which
// indexed every name and every class of every entry (SCHEMA_RETIRED).
// 19 SINCE 2026-10-14 (#630): the counters SHARDED
// (`shard` in both counter tables' keys, folded by the `_sharded` routines),
// `sts_minted_written_brin` in place of the btree `sts_minted_written`, and
// the storage parameters of SCHEMA_UPGRADES.
// 20 SINCE 2026-10-15 (#639): `sts_ldap_entries.parent_key`'s `n_distinct`
// set by hand (SCHEMA_UPGRADES' `sts_ldap_entries_parent_ndistinct`), which
// ANALYZE's sample cannot estimate once one container holds nearly every
// row.
// 21 SINCE 2026-10-18 (#350): `sts_sessions`, the index of a live session,
// written in the same transaction as the sealed body. Not a column of
// `sts_minted` — `expires_at` there stays NULL for a session.
// 22 SINCE 2026-10-20 (#754): `sts_sessions_surface`, the partial index
// `session.surface` reads. It was a scan of the realm's sessions, asked
// twice per password change (each hosted surface answering the CAEP
// `credential-change` it receives).
// 23 SINCE 2026-10-20 (`/portal/delegate`'s search): the `pg_trgm`
// extension and `sts_ldap_entries_uid_trgm`, a trigram GIN over the
// `rdn_value` of the children of each realm's `ou=users`.
// 24 SINCE 2026-10-21 (#820): `sts_minted_index`, an on-demand store's
// index rows.
// 25 SINCE 2026-10-22 (#820): `sts_minted_index.sort_at` and the partial
// index `sts_minted_index_sort`, a store's `sortBy` value on one more index
// row per stored row, which `minted.newest` walks instead of sorting the
// store by `written_at` (only a BRIN, #630).
// 26 SINCE 2026-10-25 (#956): `sts_report_artifacts`, the bytes of a
// finished report. Definitions and job rows stay in the realm maps.
// 27 SINCE 2026-10-27 (#1024): `sts_ldap_entries_asked_names` rebuilt with
// `stsbackupcodes` among the asked names, so the reports application's
// recovery-codes mechanism reads its holders through the index rather than
// a scan. The index's expression changed, so an existing one is dropped
// and built again (an advisory upgrade, the owner's to run on a large
// store; `postgres/schema.sql` carries it).
// 28 SINCE 2026-10-27 (#1028, rcbj: "index unencrypted fields that can be
// used as filters"): two B-trees, `sts_ldap_entries_created` and
// `sts_ldap_entries_modified`, on (realm, parent_key, created_at |
// modified_at), so a report's date range reads the span and nothing else;
// and `pwdaccountlockedtime` among the asked names, so `status equals
// locked` is a holders read. The asked index is rebuilt again (the same
// advisory step, now looking for the newest name).
// 29 SINCE 2026-10-27 (#1045): `sts_report_artifact_pieces`, a finished
// report's sealed pieces, so a report is never one value in any process's
// heap. A row of `sts_report_artifacts` written before it still holds its
// whole body and is still read.
// 30 SINCE 2026-11-03 (#677): `sts_cluster_locks`, a row per named lock,
// locked FOR UPDATE by the portable cluster statements in place of
// `pg_advisory_xact_lock` (`persistence/cluster_portable.js`). Since #770
// the native fence share-locks rows of it too (`fence:lease:<name>:<token>`,
// `fence:origin:<key>:<reservation>`); `cluster/CLAUDE.md` argues why the
// lease and claim rows themselves are no longer the rows that are shared.
// 31 SINCE 2026-11-03 (#1290): `sts_ldap_entries_asked_names` rebuilt with
// `stsassertionkeypair` and `stssamlassertionkeypair` among the asked names
// in place of `stsassertionjwks` and `stssamlassertioncertificate`: a
// person's RFC 7523 and RFC 7522 key pairs are several records per profile
// now, and `person_assertions.js` asks for their holders by the new names.
// The same advisory step as 27 and 28, looking for the newest name.
// 32 SINCE 2026-11-12 (#882): `sts_sessions_started`, the partial index
// the console's newest-first live session pages walk (`ORDER BY
// started_at DESC, key`, `WHERE chosen`). `started_at` is set once, so
// the index does not newly make an update non-HOT. How a large store
// builds it is in `postgres/CLAUDE.md`.
// 33 SINCE 2026-11-24 (#1616, ASVS 5.0.0 16.4.2): `sts_audit`, the audit
// log as one sealed row per event, where the application role holds INSERT
// and SELECT and nothing else, and the two SECURITY DEFINER functions rows
// leave it through (`sts_audit_retain`, `sts_audit_purge_realm`). The table
// is created here like any other, which only a role that could also alter
// it can do — so `auditPrivileges()` reports whether this role can change
// it, and `/admin/mode` says so. `postgres/upgrade-1.1.0.sql` builds it on a
// 1.1.x store; the rows the ring held move in at the first start.
// 34 SINCE 2026-12-01 (#1328): `sts_ldap_entries_asked_names` rebuilt with
// `stslocalizedclaims` among the asked names, so a holder scan of a
// language document reads the index. The same advisory step as 27, 28 and
// 31, looking for the newest name; `postgres/upgrade-1.1.0.sql` takes it on
// a 1.1.x store and records 34 (#2662), since the application role never
// does.
// 35 SINCE 2026-12-14 (#1590 P5): `sts_changes.txn`, the writing
// transaction's number, nullable, added through SCHEMA_COLUMNS (the model's
// `added`) and by `postgres/upgrade-1.1.0.sql`. See THE COMMIT WHOSE ANSWER
// WAS LOST, at `transactionOn()`.
const SCHEMA_VERSION = PersistenceProperties.SCHEMA_VERSION;
// How many times a directory flush re-reads the data-key rows and tries
// again when a locked row is sealed under a key this process does not hold
// yet, and the pause between tries (2026-10-27; saveDirectory()).
const SEALED_FLUSH_RETRIES = PersistenceProperties.SEALED_FLUSH_RETRIES;
const SEALED_FLUSH_RETRY_PAUSE_MS =
  PersistenceProperties.SEALED_FLUSH_RETRY_PAUSE_MS;
// THE COMMIT WHOSE ANSWER WAS LOST (#1590 P5): how often it is asked about,
// and how far apart, while the server process that ran it is still there.
// A second in all: a COMMIT the server is finishing takes milliseconds,
// and one still pending after that is in doubt.
const COMMIT_RESOLVE_TRIES = PersistenceProperties.COMMIT_RESOLVE_TRIES;
const COMMIT_RESOLVE_PAUSE_MS =
  PersistenceProperties.COMMIT_RESOLVE_PAUSE_MS;

// THE DATABASE'S CLOCK, in the milliseconds every cluster table stores. See the
// cluster block in SCHEMA_OBJECTS for why no process's own clock is used.
// `clock_timestamp()` and not `now()`: `now()` is the START of the transaction,
// and a lease checked late in a long transaction must be checked against when
// the check ran. ONE copy since #677: the dialect module holds each
// engine's statement clock, and this is PostgreSQL's, spliced into the
// hand-written statements as it always was.
const DB_NOW = sqlDialect.NOW.postgres;

// ---------------------------------------------------------------------------
// GIVING CLAIMS BACK, SEVERAL AT ONCE (#628, 2026-10-14): each row pinned to
// its own reservation, as `releaseClaim()` pins one. One statement for a
// directory create's DN and username, sent on its own by `releaseClaims()`
// for a create that was refused, and INSIDE the transaction that writes the
// created entry by `saveDirectory()` for one that succeeded — so the entry
// and the release commit together, and a create waiting on the name sees the
// entry exactly when the claim is gone.
// ---------------------------------------------------------------------------
const RELEASE_CLAIMS_SQL =
  'DELETE FROM sts_cluster_claims c USING unnest($1::text[], $2::text[], ' +
  '$3::text[], $4::text[]) AS r(scope, realm, key, reservation) WHERE ' +
  'c.scope = r.scope AND c.realm = r.realm AND c.key = r.key AND ' +
  'c.reservation = r.reservation';

// ---------------------------------------------------------------------------
// A CLAIM STATEMENT OF ITS OWN COMMITS WITHOUT WAITING FOR THE WAL FLUSH
// (#628, 2026-10-14) — `synchronous_commit = off` for that statement's own
// implicit transaction, set by `set_config(…, true)` in a CTE the statement
// reads (the transaction is the statement, so the setting is LOCAL to it and
// in force at its commit; `SET LOCAL` would need a BEGIN and a COMMIT round
// trip of its own). Measured on 8081 the same day: the claim INSERTs and
// DELETEs were about 60% of the WAL-flush waits under a bulk load, and a
// replay with them asynchronous went from 120 to 318 adds a second.
//
// **WHY IT IS SAFE.** An asynchronous commit is visible to every other
// session at once — what the claim decides, it decides at commit, flushed or
// not. What it gives up is durability across a CRASH of the database inside
// the flush delay, and both directions of that are already survived: the
// create's own entry commit is synchronous and flushes all the WAL before
// it, the claim's included, so no created entry stands on a claim that could
// be lost; a lost DELETE only leaves the claim until its lifetime; a lost
// INSERT is a claim whose create had not committed either. (A failover to a
// standby that had not received the record is the same crash.)
//
// **NOT THE RELEASE INSIDE THE FLUSH**: `saveDirectory()` sends
// RELEASE_CLAIMS_SQL in the entry's own transaction, whose commit must stay
// synchronous, and it costs no flush of its own. `claimMany()` and the
// standalone `releaseClaims()` are asynchronous. `claimOnce()` is too, only
// when the caller passes `noFlushWait` (#886): the refresh spend, whose
// later synchronous minted commit flushes this record before the response
// is sent. Every other `claimOnce()`, and `releaseClaim()`, stay
// synchronous. A claim that is the only write of its request must not pass
// the flag — nothing later would flush it.
// ---------------------------------------------------------------------------
const NO_FLUSH_WAIT =
  'quiet AS (SELECT set_config(\'synchronous_commit\', \'off\', ' +
  'true) AS was)';

// RELEASE_CLAIMS_SQL as a statement of its own, committed without waiting for
// the WAL flush (above).
const RELEASE_CLAIMS_ALONE_SQL =
  'WITH ' + NO_FLUSH_WAIT + ' DELETE FROM sts_cluster_claims c USING ' +
  'unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS r(scope, ' +
  'realm, key, reservation), quiet WHERE c.scope = r.scope AND c.realm = ' +
  'r.realm AND c.key = r.key AND c.reservation = r.reservation';

// The sentence `claimMany()` aborts a partial claim with, and recognises.
const PARTIAL_CLAIM = 'sts_cluster_claims: a partial claim';

// The advisory lock two joining nodes serialise on, so that "is every live
// node configured the same as me" and "write my row" are one decision. An
// advisory lock needs no privilege, which is why it is usable by `sts_app`.
const JOIN_LOCK = PersistenceProperties.JOIN_LOCK;

// ---------------------------------------------------------------------------
// WHAT AN ENDED MINTED ROW LEAVES BEHIND (2026-09-14, #46 section 3).
//
// A session ended on node A was a DELETE, and node B — holding the session in
// memory, a moment behind — wrote its copy back on the next request that
// touched it (`noteSessionUsed()` stamps `lastSeenAt` and re-sets the row), so
// the session somebody had signed out of came back on every node. Nothing in
// the store said the key had ever been ended.
//
// So a store that declares `tombstone: true` has its deletes written as a row
// whose body is this marker, and an upsert of a key holding it does nothing
// (`… DO UPDATE … WHERE sts_minted.body <> $tombstone`). Every reader here
// treats a tombstone as absent. `$` is not in the sealed form's alphabet
// (`$aesgcm$2$…` is the only shape `keystore.seal()` writes and a body is
// always one), and this is not that shape, so no sealed row can be mistaken
// for one. It expires with `persistence.mintedRetention` — `purgeTombstones()`.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// FINDING A SEALED VALUE BY THE DATA ENCRYPTION KEY IT NAMES (#391 P2). The
// LIKE pattern for a DEK id, escaped (`_` is LIKE's wildcard), and the text
// of a row with every value sealed under a stale DEK re-sealed by `reseal()`
// — which answers null for a value already under its current DEK. Null when
// nothing in the text changed.
// ---------------------------------------------------------------------------
// Either envelope: AES-256-GCM (`$aesgcm$`) or AES-256-SIV (`$aessiv$`).
// And either version: 2, or 3 for a value bound to its record, whose
// digest field sits after the data key. A node older than 1.2.0 counts and
// re-seals version 2 only; keystore.js writes no version 3 while one is
// live (its cluster version gate), so no value escapes an older node's count.
const SEALED_VALUE = /\$aes(?:gcm|siv)\$(?:2\$[A-Za-z0-9_.-]+|3\$[A-Za-z0-9_.-]+\$[A-Za-z0-9_-]{43})\$[A-Za-z0-9+/=]*\$[A-Za-z0-9+/=]*\$[A-Za-z0-9+/=]*/g;

const TOMBSTONE = '$tombstone$1';

// `sts_sessions` (#350), written in the same transaction as the sealed body.
// One row of a minted flush. Entering/Leaving on sessionIndexParams() would
// drown the log.
const SESSION_INDEX_UPSERT =
  'INSERT INTO sts_sessions (realm, key, expires_at, last_seen_at, ' +
  'started_at, subject_key, username_key, chosen, authenticated, kind, ' +
  'rp_surface, parent_key, backs_console, credential_key, ' +
  'partner_relationship) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, ' +
  '$10, $11, $12, $13, $14, $15) ON CONFLICT (realm, key) DO UPDATE SET ' +
  'expires_at = EXCLUDED.expires_at, ' +
  'last_seen_at = EXCLUDED.last_seen_at, ' +
  'started_at = EXCLUDED.started_at, ' +
  'subject_key = EXCLUDED.subject_key, ' +
  'username_key = EXCLUDED.username_key, ' +
  'chosen = EXCLUDED.chosen, ' +
  'authenticated = EXCLUDED.authenticated, ' +
  'kind = EXCLUDED.kind, ' +
  'rp_surface = EXCLUDED.rp_surface, ' +
  'parent_key = EXCLUDED.parent_key, ' +
  'backs_console = EXCLUDED.backs_console, ' +
  'credential_key = EXCLUDED.credential_key, ' +
  'partner_relationship = EXCLUDED.partner_relationship';

const SESSION_INDEX_DELETE =
  'DELETE FROM sts_sessions WHERE realm = $1 AND key = $2';

// AN ON-DEMAND STORE'S INDEX ROWS (#820): a set of them filed, ordered by the
// primary key, so two writers take the rows' locks in one order. A minted
// flush writes and deletes them inside MINTED_FLUSH (2026-10-22).
// The row that says a store's index is complete (#820): realm '' and a key
// no digest can be ('$' is not in base64url).
const MINTED_INDEX_MARK = '$index-complete$';
// `sort_at` (schema version 25, 2026-10-22) is NULL on every index row
// but a row's SORT row (`minted_queries.SORT_INDEX_KEY`), which carries the
// store's `sortBy` value for `minted.newest`.
const MINTED_INDEX_INSERT =
  'INSERT INTO sts_minted_index (handle, realm, index_key, key, sort_at) ' +
  'SELECT u.h, u.r, u.i, u.k, u.s FROM unnest($1::text[], $2::text[], ' +
  '$3::text[], $4::text[], $5::bigint[]) AS u(h, r, i, k, s) ' +
  'ORDER BY u.h, u.r, u.i, u.k ON CONFLICT DO NOTHING';

// One index row's `sort_at`: a whole number, or null for every row that is
// not a sort row. Hot path (every index row a flush writes): no
// Entering/Leaving pair.
function sortAtParam(one) {
  const n = one && one.sortAt;
  return typeof n === 'number' && Number.isFinite(n) ? Math.trunc(n) : null;
}

// Not a session. `$` is not in a keyed digest, and '' is not a realm id, so
// the partial indexes do not see it. It commits with the last backfill page;
// until that row exists the next start walks again (#350).
const SESSION_INDEX_MARK_REALM = '';
const SESSION_INDEX_MARK_KEY = '$session-index-complete$';
const SESSION_INDEX_MARK = {
  expiresAt: null, lastSeenAt: 0, startedAt: 0,
  subjectKey: '', usernameKey: '', chosen: false, authenticated: false,
  kind: '', rpSurface: '', parentKey: '', backsConsole: false,
  credentialKey: '', partnerRelationship: ''
};

// `expiresAt` null stays SQL NULL. `Number(null)` is 0, which would publish
// a session as already expired.
function sessionIndexParams(realm, key, index) {
  const expires = index ? index.expiresAt : null;
  let expiresAt = null;
  if (expires !== null && expires !== undefined) {
    const ms = Number(expires);
    if (Number.isFinite(ms) && ms > 0) {
      expiresAt = Math.floor(ms);
    }
  }
  const lastSeen = Number(index && index.lastSeenAt);
  const started = Number(index && index.startedAt);
  return [
    String(realm),
    String(key),
    expiresAt,
    Number.isFinite(lastSeen) ? Math.max(0, Math.floor(lastSeen)) : 0,
    Number.isFinite(started) ? Math.max(0, Math.floor(started)) : 0,
    String((index && index.subjectKey) || ''),
    String((index && index.usernameKey) || ''),
    !index || index.chosen !== false,
    !index || index.authenticated !== false,
    String((index && index.kind) || ''),
    String((index && index.rpSurface) || ''),
    String((index && index.parentKey) || ''),
    !!(index && index.backsConsole === true),
    String((index && index.credentialKey) || ''),
    String((index && index.partnerRelationship) || '')
  ];
}

// One index row as it is held, for `writeSessionIndex()`'s comparison.
const SESSION_INDEX_READ =
  'SELECT expires_at, last_seen_at, started_at, subject_key, username_key, ' +
  'chosen, authenticated, kind, rp_surface, parent_key, backs_console, ' +
  'credential_key, partner_relationship FROM sts_sessions ' +
  'WHERE realm = $1 AND key = $2';

// Whether a held index row says what `sessionIndexParams()` would write: the
// thirteen columns after realm and key, numbers compared as numbers (a
// bigint arrives as a string). A repair's hot path: no Entering/Leaving pair.
function sessionIndexRowMatches(held, wanted) {
  const number = function (value) {
    return value === null || value === undefined ? null : Number(value);
  };
  return number(held.expires_at) === number(wanted[2]) &&
    number(held.last_seen_at) === number(wanted[3]) &&
    number(held.started_at) === number(wanted[4]) &&
    String(held.subject_key) === wanted[5] &&
    String(held.username_key) === wanted[6] &&
    !!held.chosen === wanted[7] &&
    !!held.authenticated === wanted[8] &&
    String(held.kind) === wanted[9] &&
    String(held.rp_surface) === wanted[10] &&
    String(held.parent_key) === wanted[11] &&
    !!held.backs_console === wanted[12] &&
    String(held.credential_key) === wanted[13] &&
    String(held.partner_relationship) === wanted[14];
}

// One row of a minted flush. Entering/Leaving on upsertSessionIndex() would
// drown the log.
function upsertSessionIndex(client, realm, key, index) {
  return client.query(SESSION_INDEX_UPSERT,
                      sessionIndexParams(realm, key, index));
}

// One row of a minted flush. Entering/Leaving on deleteSessionIndexRow()
// would drown the log.
function deleteSessionIndexRow(client, realm, key) {
  return client.query(SESSION_INDEX_DELETE, [realm, key]);
}

// How long a node row is kept after it expired, for `/admin/cluster` to show a
// node that went away. A join purges older ones.
const DEAD_NODE_RETENTION_MS = PersistenceProperties.DEAD_NODE_RETENTION_MS;

// The schema, created if it is not there. `IF NOT EXISTS` throughout rather
// than a migration table, and that is a decision rather than laziness: this is
// a mock identity service, the schema is seven tables, and a migration
// framework would be a larger dependency than the feature. If a column ever has
// to change, the honest answer for a service like this one is to say so in the
// release note and let an operator drop the tables.
//
// ---------------------------------------------------------------------------
// EACH STATEMENT IS PAIRED WITH THE OBJECT IT CREATES, AND SINCE 2026-09-06
// THAT PAIRING IS LOAD-BEARING RATHER THAN DOCUMENTATION.
//
// `open()` PROBES for the object and issues the statement only when it is
// missing, instead of running the whole list and letting `IF NOT EXISTS` sort
// it out. The reason is a permission check that happens in an order almost
// nobody expects:
//
//   **`CREATE TABLE IF NOT EXISTS` CHECKS CREATE ON THE SCHEMA BEFORE IT
//   CHECKS WHETHER THE TABLE EXISTS.** PostgreSQL's own parse_utilcmd.c says
//   so in a comment on the line that does it ("this also checks permissions on
//   the creation namespace, possibly causing a permission failure before the
//   IF NOT EXISTS test is performed"). `CREATE INDEX IF NOT EXISTS` is the
//   same shape one step worse: it takes the table's OWNERSHIP first.
//
// So a role that may read and write the rows and may not change the schema —
// which is what `postgres/schema.sql` creates, and what docker-compose.yml
// now dials with — was refused on every single start by six statements that
// had nothing to do. Probing first is what lets the two halves be separate:
// an OWNER builds the schema once, and this service's own role never issues a
// CREATE against a database that already has one.
//
// **THE CREATES ARE STILL HERE AND MUST STAY.** A run against an empty
// database with a privileged role — `node server.js` against a local postgres,
// which is what the default connection string is for — has no script to have
// been run and creates its own schema exactly as it always did. What changed
// is only that it no longer does so when there is nothing to create.
//
// `postgres/schema.sql` holds the same statements for the owner to run, and
// `tests/postgres_schema.js` fails if the two lists disagree.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE DIRECTORY'S GIN INDEXES TAKE EVERY INSERT DIRECTLY (#618 phase 2,
// schema version 18): `fastupdate = off`.
//
// With PostgreSQL's default a GIN insert goes to the index's PENDING LIST,
// which is merged into the tree only when it reaches
// `gin_pending_list_limit` (4 MB) or a vacuum runs — and EVERY SEARCH READS
// THE WHOLE PENDING LIST, whatever it asks. On 8081 under the bulk load the
// lists of the names, uuids, mails and values indexes each held about
// 205,000 tuples (503 pages), so every `byName()` and `byUuid()` probe —
// a login, a uniqueness check, a holder's subject — scanned 500 buffers and
// took 8.9–17.6 ms where the RDN branch beside it took 0.02 ms; when
// autovacuum flushed them, the add rate went from 45 to 73 a second and the
// database CPU per add halved. With the list off, an insert pays its GIN
// entries at once (about 0.04 ms a person on the 1.2M-entry copy for the
// four, 20,000 inserts alternated) and a probe reads only the tree: 4
// buffers and 0.008 ms against 152 and 2.1 ms behind a 60,000-tuple list.
// The two partial indexes of version 18 take it too: a person writes
// nothing to either, so the list buys nothing there and would only be read.
// An existing index is switched by SCHEMA_RELOPTIONS and its list flushed.
// ---------------------------------------------------------------------------
const GIN_DIRECT = 'WITH (fastupdate = off)';

/**
 * Every table and index of the schema, each `{ name, statement }`.
 *
 * Each is probed by name before its CREATE is issued, so a role that may not
 * change the schema is not refused on every start; `postgres/schema.sql`
 * holds the same statements for an owner to run.
 */
// The tables and indexes are written in models/persistence/persistence.tsp
// (#1390). Each is `{ name, statement }` and, where they apply, `afterColumns`
// and `extension`.
const SCHEMA_OBJECTS = ModelTables.file('persistence.postgres.json').objects;

// OBJECTS A LATER VERSION REPLACED (#618 phase 2, schema version 18). An
// index that is no longer read is still WRITTEN on every insert, which is the
// cost version 18 exists to remove, so leaving one behind on an older
// database would keep the cost and lose the reason. Each is probed by name
// like SCHEMA_OBJECTS and dropped where present — by `postgres/schema.sql`,
// which the owner runs for the version, and by this driver when its role may
// (a local database it built itself); the least-privileged role finds none to
// drop once the script has run. `tests/postgres_schema.js` holds the script
// to this list.
/**
 * The objects a later schema version replaced, each `{ name, statement }`,
 * dropped where they are still present.
 */
const SCHEMA_RETIRED = [
  // Every attribute name of every entry: `sts_ldap_entries_asked_names`.
  { name: 'sts_ldap_entries_attr_names', statement:
  'DROP INDEX IF EXISTS sts_ldap_entries_attr_names' },
  // Every object class of every entry: `sts_ldap_entries_group_classes`.
  { name: 'sts_ldap_entries_classes', statement:
  'DROP INDEX IF EXISTS sts_ldap_entries_classes' }
];

// AN INDEX'S STORAGE PARAMETER, SET ON ONE THAT ALREADY EXISTS (#618 phase
// 2, schema version 18). `CREATE INDEX IF NOT EXISTS` does nothing to an
// index that is there, so the four GIN indexes an older store built with the
// pending list on are switched by these, and the list they hold is flushed
// once (`gin_clean_pending_list()`): turning it off stops it growing and
// does not empty it, and every search goes on reading what is in it.
// `open()` probes `pg_class.reloptions` and issues them only where the
// option is missing; `postgres/schema.sql` carries the same statements.
/**
 * The storage parameters set on existing indexes, each `{ name, statement,
 * flush }`, issued where `pg_class.reloptions` lacks the option.
 */
const SCHEMA_RELOPTIONS = ['names', 'mails', 'uuids', 'values',
                           'asked_names', 'group_classes'].map(
  function (suffix) {
    const name = 'sts_ldap_entries_' + suffix;
    return { name: name, option: 'fastupdate=off',
             statement: 'ALTER INDEX ' + name + ' SET (fastupdate = off)',
             flush: 'SELECT gin_clean_pending_list(\'' + name +
                    '\'::regclass)' };
  });

// COLUMNS ADDED TO A TABLE THAT MAY ALREADY EXIST (2026-09-18). A table in
// SCHEMA_OBJECTS is created whole when it is missing, and `CREATE TABLE IF NOT
// EXISTS` does nothing to one that is there — so a column added later reaches
// a new database and never an old one. Each row here is probed by name in
// `information_schema.columns`, which needs no privilege beyond seeing the
// table, and added where it is missing. The least-privileged role cannot
// ALTER, and is refused with STS-STORE-0029's sentence naming
// `postgres/schema.sql`, which carries the same `ADD COLUMN IF NOT EXISTS`.
/**
 * The columns added to tables that may already exist, each `{ table, column,
 * statement }`, probed in `information_schema.columns` and added where
 * missing.
 */
// Written in models/persistence/persistence.tsp: a column marked `added` was
// put on a table after the table first shipped, so an existing database is
// given it here (#1390).
const SCHEMA_COLUMNS = ModelTables.file('persistence.postgres.json').added;

// ---------------------------------------------------------------------------
// WHAT A STORE BUILT BY AN EARLIER VERSION NEEDS DONE TO IT BEYOND A MISSING
// OBJECT OR COLUMN (#630, schema version 19): a primary key that takes in a
// new column, routines replaced under new names, an index retired, and
// storage parameters. Each step is `{ name, table, when, statements,
// advisory?, issue? }` (`issue` the ticket the warning names, #630's when
// none): `when` is a boolean SQL expression, true while the step is
// still owed, probed for every step in one query, so a store already level
// — one `postgres/schema.sql` built or upgraded — issues none of it. Run
// after the columns (a key over `shard` needs the column) and before the
// routines (the old fold triggers go before the new ones arrive), in the
// one transaction of open(), so no other connection ever sees a store with
// both folds or neither.
//
// A REQUIRED step owed to a role that may not take it fails the open with
// STS-STORE-0029, as a missing object does: the counts would be wrong. An
// ADVISORY step (`advisory: true` — the storage parameters and the retired
// btree) is a cost and never a wrong answer, so a role that does not own
// the table is told (STS-STORE-0083) and the open goes on. The script
// carries every statement and every condition; `tests/postgres_schema.js`
// holds the two together.
// ---------------------------------------------------------------------------
// Whether a table's primary key holds `shard`. No Entering/Leaving pair: it
// builds statement text at load, where this module has no logger.
const KEY_LACKS_SHARD = function (table) {
  return 'NOT EXISTS (SELECT 1 FROM pg_index i JOIN pg_attribute a ON ' +
    'a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey) WHERE ' +
    'i.indrelid = to_regclass(\'' + table + '\') AND i.indisprimary AND ' +
    'a.attname = \'shard\')';
};
// Whether a table's storage parameters lack any of `options` (`name=value`,
// as `pg_class.reloptions` spells them). Load-time text, as above.
const RELOPTIONS_LACK = function (table, options) {
  return 'NOT coalesce((SELECT c.reloptions FROM pg_class c WHERE c.oid = ' +
    'to_regclass(\'' + table + '\')), \'{}\'::text[]) @> ARRAY[' +
    options.map(function (one) {
      return '\'' + one + '\'';
    }).join(', ') + ']::text[]';
};
// Whether a column's attribute options lack any of `options`, as
// `pg_attribute.attoptions` spells them. Load-time text, as above.
const ATTOPTIONS_LACK = function (table, column, options) {
  return 'NOT coalesce((SELECT a.attoptions FROM pg_attribute a WHERE ' +
    'a.attrelid = to_regclass(\'' + table + '\') AND a.attname = \'' +
    column + '\'), \'{}\'::text[]) @> ARRAY[' +
    options.map(function (one) {
      return '\'' + one + '\'';
    }).join(', ') + ']::text[]';
};
/**
 * The upgrades a store from an earlier schema version is owed beyond a
 * missing object or column, each `{ name, table, when, statements,
 * advisory?, issue? }`, probed by `when` and run where it is true.
 */
const SCHEMA_UPGRADES = [
  // The counters' keys take in `shard` (#630). Two statements, as the
  // script's DO block runs them: the new key takes the old one's name.
  { name: 'sts_ldap_counts_shard_key', table: 'sts_ldap_counts',
    when: KEY_LACKS_SHARD('sts_ldap_counts'), statements: [
      'ALTER TABLE sts_ldap_counts DROP CONSTRAINT sts_ldap_counts_pkey',
      'ALTER TABLE sts_ldap_counts ADD PRIMARY KEY (realm, base_key, ' +
      'attribute, shard)'] },
  { name: 'sts_ldap_dek_counts_shard_key', table: 'sts_ldap_dek_counts',
    when: KEY_LACKS_SHARD('sts_ldap_dek_counts'), statements: [
      'ALTER TABLE sts_ldap_dek_counts DROP CONSTRAINT ' +
      'sts_ldap_dek_counts_pkey',
      'ALTER TABLE sts_ldap_dek_counts ADD PRIMARY KEY (dek_id, shard)'] },
  // The unsharded folds (#618, #623), replaced by the `_sharded` routines:
  // left in place, each would fold a transaction's deltas into a key the
  // table no longer has, or race the new one for them.
  { name: 'sts_ldap_count_deltas_fold', table: 'sts_ldap_count_deltas',
    when: 'EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = ' +
          'to_regclass(\'sts_ldap_count_deltas\') AND t.tgname = ' +
          '\'sts_ldap_count_deltas_fold\')', statements: [
      'DROP TRIGGER IF EXISTS sts_ldap_count_deltas_fold ON ' +
      'sts_ldap_count_deltas'] },
  { name: 'sts_ldap_count_fold', table: 'sts_ldap_count_deltas',
    when: 'to_regprocedure(\'sts_ldap_count_fold()\') IS NOT NULL',
    statements: ['DROP FUNCTION IF EXISTS sts_ldap_count_fold()'] },
  { name: 'sts_ldap_dek_deltas_fold', table: 'sts_ldap_dek_deltas',
    when: 'EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = ' +
          'to_regclass(\'sts_ldap_dek_deltas\') AND t.tgname = ' +
          '\'sts_ldap_dek_deltas_fold\')', statements: [
      'DROP TRIGGER IF EXISTS sts_ldap_dek_deltas_fold ON ' +
      'sts_ldap_dek_deltas'] },
  { name: 'sts_ldap_dek_fold', table: 'sts_ldap_dek_deltas',
    when: 'to_regprocedure(\'sts_ldap_dek_fold()\') IS NOT NULL',
    statements: ['DROP FUNCTION IF EXISTS sts_ldap_dek_fold()'] },
  // The btree the BRIN replaced (`sts_minted_written_brin` above): while it
  // is there, no update of `sts_minted` is HOT.
  { name: 'sts_minted_written', table: 'sts_minted', advisory: true,
    when: 'to_regclass(\'sts_minted_written\') IS NOT NULL',
    statements: ['DROP INDEX IF EXISTS sts_minted_written'] },
  // Room on each page for a row's next version, so an update stays HOT:
  // `sts_minted` is upserted about twice an add and its rows are rewritten
  // in place. Applies to pages written from now on.
  { name: 'sts_minted_fillfactor', table: 'sts_minted', advisory: true,
    when: RELOPTIONS_LACK('sts_minted', ['fillfactor=80']), statements: [
      'ALTER TABLE sts_minted SET (fillfactor=80)'] },
  // THE CHANGE LOG'S AUTOVACUUM: the trim deletes its tail continuously,
  // and at the default 20% a vacuum waited for hundreds of thousands of
  // dead rows (287,263 on 8081) and then sat in `VacuumDelay` at the
  // default cost limit. 2% and ten times the limit.
  { name: 'sts_changes_autovacuum', table: 'sts_changes', advisory: true,
    when: RELOPTIONS_LACK('sts_changes', [
      'autovacuum_vacuum_scale_factor=0.02',
      'autovacuum_vacuum_cost_limit=2000']), statements: [
      'ALTER TABLE sts_changes SET (autovacuum_vacuum_scale_factor=0.02, ' +
      'autovacuum_vacuum_cost_limit=2000)'] },
  // THE DIRECTORY'S INSERT VACUUM: an insert-only load is vacuumed (its
  // pages set all-visible, its GIN pending lists cleaned) every 20% of the
  // table by default — about 600,000 inserts at 2.9M entries. 1%.
  { name: 'sts_ldap_entries_autovacuum', table: 'sts_ldap_entries',
    advisory: true,
    when: RELOPTIONS_LACK('sts_ldap_entries', [
      'autovacuum_vacuum_insert_scale_factor=0.01']), statements: [
      'ALTER TABLE sts_ldap_entries SET ' +
      '(autovacuum_vacuum_insert_scale_factor=0.01)'] },
  // HOW MANY PARENTS THE DIRECTORY HAS, SAID RATHER THAN SAMPLED (#639,
  // schema version 20). ANALYZE reads about 30,000 rows; with 50M of 50.2M
  // entries under one `ou=users` its sample held one `parent_key`, so
  // `n_distinct` was 1 and a parent the planner could not see — a LATERAL's,
  // a generic plan's — was estimated as the whole realm. A constant is
  // judged by the most-common-values list instead, and was never wrong.
  // 100,000: the parents are containers, which do not grow with the people,
  // so the figure is absolute, not a fraction of the rows; it is large, so a
  // parameter's estimate is a container's worth of rows (502 at 50.2M, a
  // handful below a million) and the parent index wins every such plan;
  // and above the true count — hundreds, a few per realm — on purpose,
  // since what it decides is how SMALL an unknown parent is, and every
  // unknown parent a statement here reads is a resident container or the
  // base of a page. The value the owner set by hand on 2026-10-15 and
  // measured: Index Cond on `(realm, parent_key)`, 502 rows estimated. The
  // ANALYZE of the one column makes it take effect now rather than at the
  // next autovacuum analyze; an advisory step, because the statements a
  // start runs no longer depend on it (`directory_queries.js`,
  // `childrenRange()`).
  { name: 'sts_ldap_entries_parent_ndistinct', table: 'sts_ldap_entries',
    advisory: true, issue: '#639',
    when: ATTOPTIONS_LACK('sts_ldap_entries', 'parent_key', [
      'n_distinct=100000']), statements: [
      'ALTER TABLE sts_ldap_entries ALTER COLUMN parent_key SET ' +
      '(n_distinct=100000)',
      'ANALYZE sts_ldap_entries (parent_key)'] },
  // THE ASKED-NAMES INDEX LEARNED A NAME (#1024, schema version 27): its
  // expression and predicate spell every asked name, so an index built
  // before `stsbackupcodes` joined them answers "nobody" for that name
  // through the index. Where the definition lacks the name, the index is
  // dropped and built again from SCHEMA_OBJECTS' statement. Advisory: on a
  // large store the build takes minutes and locks writes, which is the
  // owner's call (`postgres/schema.sql`), not a start-up's.
  // And again for #1290 (schema version 31), whose names replace two: a
  // definition still spelling `stsassertionjwks` answers "nobody" for the
  // new key pair records. And again for #1328 (schema version 34):
  // `stslocalizedclaims` joined them.
  { name: 'sts_ldap_entries_asked_names_v31', table: 'sts_ldap_entries',
    advisory: true, issue: '#1290',
    when: 'EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = ' +
          '\'sts_ldap_entries_asked_names\' AND (position(\'stsbackupcodes\' ' +
          'in indexdef) = 0 OR position(\'pwdaccountlockedtime\' in ' +
          'indexdef) = 0 OR position(\'stsassertionkeypair\' in ' +
          'indexdef) = 0 OR position(\'stslocalizedclaims\' in ' +
          'indexdef) = 0))',
    statements: ['DROP INDEX IF EXISTS sts_ldap_entries_asked_names',
      SCHEMA_OBJECTS.filter(function (object) {
        return object.name === 'sts_ldap_entries_asked_names';
      })[0].statement] }
];

// THE STATEMENTS ALONE, which is what this module exported before the pairing
// above existed and what `tests/postgres_schema.js` compares against
// `postgres/schema.sql`. Derived rather than written twice, so the two cannot
// come apart.
/**
 * The schema's CREATE statements alone, derived from `SCHEMA_OBJECTS`.
 */
const SCHEMA =
    SCHEMA_OBJECTS.map(function (object) { return object.statement; });

// ---------------------------------------------------------------------------
// THE FUNCTIONS AND TRIGGERS THAT KEEP `sts_ldap_counts` (#618, schema
// version 16) — see the two tables in SCHEMA_OBJECTS for the design. A
// function or a trigger is not a relation, so `to_regclass()` cannot probe
// it: `open()` asks `pg_proc` and `pg_trigger` by name instead, and creates
// only what is missing, for the reason SCHEMA_OBJECTS gives.
// `postgres/schema.sql` holds the same statements (a constraint trigger has
// no `OR REPLACE`, so the script drops it first), and
// `tests/postgres_schema.js` compares them.
//
//   * `sts_ldap_count_bases(parent)`: the bases a row with that parent is
//     STRICTLY under — the parent, each suffix of it after a comma, and ''
//     (the realm). `normalizeDn()`'s simplification, as `parent_key`'s.
//   * `sts_ldap_count_note()`: each statement's net per (realm, parent):
//     rows, and rows whose `attr_names` hold `userpassword`, appended to the
//     deltas; the transaction's first delta also appends the one row whose
//     `fold` arms the commit-time fold. The count over a TRANSITION table is
//     of the statement's own rows, never the directory's.
//   * `sts_ldap_count_fold_sharded()`: at COMMIT, the transaction's deltas
//     deleted and added to the counters, expanded to every base, in key
//     order, into this connection's shard (#630; `sts_ldap_count_fold()`
//     until then, without the shard).
//   * `sts_ldap_count_truncate()`: a TRUNCATE (an owner's; the service's role
//     has none) fires no row trigger, so it empties the counters too.
//
// THE ATTRIBUTES COUNTED are written into the functions, and
// `directory_queries.COUNTED_ATTRIBUTES` names the same list; the test holds
// them together. `userpassword` is the only one asked today — the
// credential tiles' "has a password" (#610); every other holder question is
// answered by the holders themselves (`withAttribute`), not a count.
// ---------------------------------------------------------------------------
const COUNT_BASES_FUNCTION =
  'CREATE OR REPLACE FUNCTION sts_ldap_count_bases(parent text) ' +
  'RETURNS SETOF text LANGUAGE sql IMMUTABLE AS $$ ' +
  'SELECT parent ' +
  'UNION ALL SELECT substr(parent, i + 1) FROM generate_series(1, ' +
  'length(parent)) AS i WHERE substr(parent, i, 1) = \',\' ' +
  'UNION ALL SELECT \'\' WHERE parent <> \'\' $$';

const COUNT_NOTE_FUNCTION =
  'CREATE OR REPLACE FUNCTION sts_ldap_count_note() RETURNS trigger ' +
  'LANGUAGE plpgsql AS $$ ' +
  'DECLARE added bigint; ' +
  'BEGIN ' +
  'IF TG_OP = \'INSERT\' THEN ' +
  'INSERT INTO sts_ldap_count_deltas (realm, parent_key, n, holding) ' +
  'SELECT realm, parent_key, count(*), count(*) FILTER (WHERE attr_names ? ' +
  '\'userpassword\') FROM new_rows GROUP BY realm, parent_key; ' +
  'ELSIF TG_OP = \'DELETE\' THEN ' +
  'INSERT INTO sts_ldap_count_deltas (realm, parent_key, n, holding) ' +
  'SELECT realm, parent_key, -count(*), -count(*) FILTER (WHERE attr_names ' +
  '? \'userpassword\') FROM old_rows GROUP BY realm, parent_key; ' +
  'ELSE ' +
  'INSERT INTO sts_ldap_count_deltas (realm, parent_key, n, holding) ' +
  'SELECT realm, parent_key, sum(n), sum(h) FROM (' +
  'SELECT realm, parent_key, 1 AS n, CASE WHEN attr_names ? ' +
  '\'userpassword\' THEN 1 ELSE 0 END AS h FROM new_rows ' +
  'UNION ALL SELECT realm, parent_key, -1, CASE WHEN attr_names ? ' +
  '\'userpassword\' THEN -1 ELSE 0 END FROM old_rows) AS c ' +
  'GROUP BY realm, parent_key HAVING sum(n) <> 0 OR sum(h) <> 0; ' +
  'END IF; ' +
  'GET DIAGNOSTICS added = ROW_COUNT; ' +
  'IF added > 0 AND NOT EXISTS (SELECT 1 FROM sts_ldap_count_deltas WHERE ' +
  'txid = pg_current_xact_id() AND fold) THEN ' +
  'INSERT INTO sts_ldap_count_deltas (realm, parent_key, n, holding, fold) ' +
  'VALUES (\'\', \'\', 0, 0, true); ' +
  'END IF; ' +
  'RETURN NULL; ' +
  'END $$';

// THE SHARD A FOLD ADDS TO (#630): this connection's, by its server
// process id. See `sts_ldap_counts` in SCHEMA_OBJECTS. Sixteen, the
// replay's figure: a busy node opens a few tens of connections, and two
// committing at one instant meet on a row one time in sixteen.
const COUNT_SHARDS = PersistenceProperties.COUNT_SHARDS;
const SHARD_OF_THIS_CONNECTION =
  '(pg_backend_pid() % ' + COUNT_SHARDS + ')::smallint';

// The folds under NAMES OF THEIR OWN since #630, the shard in the key: the
// routines are probed by name, so a new body under `sts_ldap_count_fold`
// would never reach a store that has the old one — whose ON CONFLICT names a
// key the table no longer has. The old names are SCHEMA_UPGRADES' to drop.
const COUNT_FOLD_FUNCTION =
  'CREATE OR REPLACE FUNCTION sts_ldap_count_fold_sharded() RETURNS ' +
  'trigger LANGUAGE plpgsql AS $$ ' +
  'BEGIN ' +
  'WITH folded AS (DELETE FROM sts_ldap_count_deltas WHERE txid = ' +
  'pg_current_xact_id() RETURNING realm, parent_key, n, holding), ' +
  'bases AS (SELECT f.realm, b.base_key, sum(f.n) AS n, sum(f.holding) AS ' +
  'holding FROM folded AS f CROSS JOIN LATERAL ' +
  'sts_ldap_count_bases(f.parent_key) AS b(base_key) WHERE f.n <> 0 OR ' +
  'f.holding <> 0 GROUP BY f.realm, b.base_key) ' +
  'INSERT INTO sts_ldap_counts AS c (realm, base_key, attribute, shard, ' +
  'n) SELECT realm, base_key, attribute, ' + SHARD_OF_THIS_CONNECTION +
  ', n FROM (' +
  'SELECT realm, base_key, \'\' AS attribute, n FROM bases WHERE n <> 0 ' +
  'UNION ALL SELECT realm, base_key, \'userpassword\', holding FROM bases ' +
  'WHERE holding <> 0) AS d ORDER BY realm, base_key, attribute ' +
  'ON CONFLICT (realm, base_key, attribute, shard) DO UPDATE SET n = c.n + ' +
  'EXCLUDED.n; ' +
  'RETURN NULL; ' +
  'END $$';

const COUNT_TRUNCATE_FUNCTION =
  'CREATE OR REPLACE FUNCTION sts_ldap_count_truncate() RETURNS trigger ' +
  'LANGUAGE plpgsql AS $$ ' +
  'BEGIN ' +
  'DELETE FROM sts_ldap_counts; ' +
  'DELETE FROM sts_ldap_count_deltas; ' +
  'RETURN NULL; ' +
  'END $$';

// ---------------------------------------------------------------------------
// THE FUNCTIONS AND TRIGGERS THAT KEEP `sts_ldap_dek_counts` (#623, schema
// version 17): per data key, the values the directory holds under it — the
// sum of every entry's `dek_keys` entry for the key. #618's arrangement
// exactly, and for its reason: each statement's net per key appended to
// `sts_ldap_dek_deltas` (insert only — every write of a realm adds to its
// `directory` key's row, and a lock on that row held to the commit would
// serialise the realm's flushes), and one deferred constraint trigger
// folding the transaction's deltas in at COMMIT, in key order. Names of
// their own rather than more statements in #618's functions: the routines
// are probed by NAME, so a changed body under an old name would never reach
// a store that already has it.
//
// An entry whose `dek_keys` is NULL (written before the column) adds
// nothing; `indexSealed()` setting it is an UPDATE like any other, and adds
// its keys then. A value that is not a JSON object is read as no keys.
// ---------------------------------------------------------------------------
// The keys of one row's `dek_keys`, as a set-returning call. No Entering/
// Leaving pair: it builds statement text at load, where this module has no
// logger (the driver's is `create()`'s), as `poolMax()` above.
const DEK_KEYS_OF = function (alias) {
  return 'jsonb_each_text(CASE WHEN jsonb_typeof(' + alias + '.dek_keys) = ' +
         '\'object\' THEN ' + alias + '.dek_keys END)';
};

const DEK_NOTE_FUNCTION =
  'CREATE OR REPLACE FUNCTION sts_ldap_dek_note() RETURNS trigger ' +
  'LANGUAGE plpgsql AS $$ ' +
  'DECLARE added bigint; ' +
  'BEGIN ' +
  'IF TG_OP = \'INSERT\' THEN ' +
  'INSERT INTO sts_ldap_dek_deltas (dek_id, n) ' +
  'SELECT d.key, sum(d.value::bigint) FROM new_rows AS r CROSS JOIN ' +
  'LATERAL ' + DEK_KEYS_OF('r') + ' AS d GROUP BY d.key; ' +
  'ELSIF TG_OP = \'DELETE\' THEN ' +
  'INSERT INTO sts_ldap_dek_deltas (dek_id, n) ' +
  'SELECT d.key, -sum(d.value::bigint) FROM old_rows AS r CROSS JOIN ' +
  'LATERAL ' + DEK_KEYS_OF('r') + ' AS d GROUP BY d.key; ' +
  'ELSE ' +
  'INSERT INTO sts_ldap_dek_deltas (dek_id, n) ' +
  'SELECT k, sum(n) FROM (' +
  'SELECT d.key AS k, d.value::bigint AS n FROM new_rows AS r CROSS JOIN ' +
  'LATERAL ' + DEK_KEYS_OF('r') + ' AS d ' +
  'UNION ALL SELECT d.key, -d.value::bigint FROM old_rows AS r CROSS JOIN ' +
  'LATERAL ' + DEK_KEYS_OF('r') + ' AS d) AS c ' +
  'GROUP BY k HAVING sum(n) <> 0; ' +
  'END IF; ' +
  'GET DIAGNOSTICS added = ROW_COUNT; ' +
  'IF added > 0 AND NOT EXISTS (SELECT 1 FROM sts_ldap_dek_deltas WHERE ' +
  'txid = pg_current_xact_id() AND fold) THEN ' +
  'INSERT INTO sts_ldap_dek_deltas (dek_id, n, fold) VALUES (\'\', 0, ' +
  'true); ' +
  'END IF; ' +
  'RETURN NULL; ' +
  'END $$';

// Sharded and renamed for COUNT_FOLD_FUNCTION's reasons (#630).
const DEK_FOLD_FUNCTION =
  'CREATE OR REPLACE FUNCTION sts_ldap_dek_fold_sharded() RETURNS trigger ' +
  'LANGUAGE plpgsql AS $$ ' +
  'BEGIN ' +
  'WITH folded AS (DELETE FROM sts_ldap_dek_deltas WHERE txid = ' +
  'pg_current_xact_id() RETURNING dek_id, n) ' +
  'INSERT INTO sts_ldap_dek_counts AS c (dek_id, shard, n) ' +
  'SELECT dek_id, ' + SHARD_OF_THIS_CONNECTION + ', sum(n) FROM folded ' +
  'WHERE dek_id <> \'\' GROUP BY dek_id ' +
  'HAVING sum(n) <> 0 ORDER BY dek_id ' +
  'ON CONFLICT (dek_id, shard) DO UPDATE SET n = c.n + EXCLUDED.n; ' +
  'RETURN NULL; ' +
  'END $$';

const DEK_TRUNCATE_FUNCTION =
  'CREATE OR REPLACE FUNCTION sts_ldap_dek_truncate() RETURNS trigger ' +
  'LANGUAGE plpgsql AS $$ ' +
  'BEGIN ' +
  'DELETE FROM sts_ldap_dek_counts; ' +
  'DELETE FROM sts_ldap_dek_deltas; ' +
  'RETURN NULL; ' +
  'END $$';

/**
 * The functions and triggers that keep the directory's counts (#618) and
 * its per-data-key counts (#623), each `{ kind, name, table?, statement,
 * counts? }`, probed by name and created where missing, functions first.
 * `counts` names the counters a created trigger starts: `entries` (#618's
 * COUNTS_BACKFILL) or `deks` (#623's DEK_COUNTS_BACKFILL).
 */
const SCHEMA_ROUTINES = [
  { kind: 'function', name: 'sts_ldap_count_bases',
    statement: COUNT_BASES_FUNCTION },
  { kind: 'function', name: 'sts_ldap_count_note',
    statement: COUNT_NOTE_FUNCTION },
  { kind: 'function', name: 'sts_ldap_count_fold_sharded',
    statement: COUNT_FOLD_FUNCTION },
  { kind: 'function', name: 'sts_ldap_count_truncate',
    statement: COUNT_TRUNCATE_FUNCTION },
  { kind: 'function', name: 'sts_ldap_dek_note',
    statement: DEK_NOTE_FUNCTION },
  { kind: 'function', name: 'sts_ldap_dek_fold_sharded',
    statement: DEK_FOLD_FUNCTION },
  { kind: 'function', name: 'sts_ldap_dek_truncate',
    statement: DEK_TRUNCATE_FUNCTION },
  { kind: 'trigger', name: 'sts_ldap_entries_count_insert',
    table: 'sts_ldap_entries', statement:
    'CREATE OR REPLACE TRIGGER sts_ldap_entries_count_insert AFTER INSERT ' +
    'ON sts_ldap_entries REFERENCING NEW TABLE AS new_rows FOR EACH ' +
    'STATEMENT EXECUTE FUNCTION sts_ldap_count_note()' },
  { kind: 'trigger', name: 'sts_ldap_entries_count_update',
    table: 'sts_ldap_entries', statement:
    'CREATE OR REPLACE TRIGGER sts_ldap_entries_count_update AFTER UPDATE ' +
    'ON sts_ldap_entries REFERENCING OLD TABLE AS old_rows NEW TABLE AS ' +
    'new_rows FOR EACH STATEMENT EXECUTE FUNCTION sts_ldap_count_note()' },
  { kind: 'trigger', name: 'sts_ldap_entries_count_delete',
    table: 'sts_ldap_entries', statement:
    'CREATE OR REPLACE TRIGGER sts_ldap_entries_count_delete AFTER DELETE ' +
    'ON sts_ldap_entries REFERENCING OLD TABLE AS old_rows FOR EACH ' +
    'STATEMENT EXECUTE FUNCTION sts_ldap_count_note()' },
  { kind: 'trigger', name: 'sts_ldap_entries_count_truncate',
    table: 'sts_ldap_entries', statement:
    'CREATE OR REPLACE TRIGGER sts_ldap_entries_count_truncate AFTER ' +
    'TRUNCATE ON sts_ldap_entries FOR EACH STATEMENT EXECUTE FUNCTION ' +
    'sts_ldap_count_truncate()' },
  { kind: 'trigger', name: 'sts_ldap_count_deltas_fold_sharded',
    table: 'sts_ldap_count_deltas', statement:
    'CREATE CONSTRAINT TRIGGER sts_ldap_count_deltas_fold_sharded AFTER ' +
    'INSERT ON sts_ldap_count_deltas DEFERRABLE INITIALLY DEFERRED FOR EACH ' +
    'ROW WHEN (NEW.fold) EXECUTE FUNCTION sts_ldap_count_fold_sharded()' },
  { kind: 'trigger', name: 'sts_ldap_entries_dek_insert', counts: 'deks',
    table: 'sts_ldap_entries', statement:
    'CREATE OR REPLACE TRIGGER sts_ldap_entries_dek_insert AFTER INSERT ' +
    'ON sts_ldap_entries REFERENCING NEW TABLE AS new_rows FOR EACH ' +
    'STATEMENT EXECUTE FUNCTION sts_ldap_dek_note()' },
  { kind: 'trigger', name: 'sts_ldap_entries_dek_update', counts: 'deks',
    table: 'sts_ldap_entries', statement:
    'CREATE OR REPLACE TRIGGER sts_ldap_entries_dek_update AFTER UPDATE ' +
    'ON sts_ldap_entries REFERENCING OLD TABLE AS old_rows NEW TABLE AS ' +
    'new_rows FOR EACH STATEMENT EXECUTE FUNCTION sts_ldap_dek_note()' },
  { kind: 'trigger', name: 'sts_ldap_entries_dek_delete', counts: 'deks',
    table: 'sts_ldap_entries', statement:
    'CREATE OR REPLACE TRIGGER sts_ldap_entries_dek_delete AFTER DELETE ' +
    'ON sts_ldap_entries REFERENCING OLD TABLE AS old_rows FOR EACH ' +
    'STATEMENT EXECUTE FUNCTION sts_ldap_dek_note()' },
  { kind: 'trigger', name: 'sts_ldap_entries_dek_truncate', counts: 'deks',
    table: 'sts_ldap_entries', statement:
    'CREATE OR REPLACE TRIGGER sts_ldap_entries_dek_truncate AFTER ' +
    'TRUNCATE ON sts_ldap_entries FOR EACH STATEMENT EXECUTE FUNCTION ' +
    'sts_ldap_dek_truncate()' },
  { kind: 'trigger', name: 'sts_ldap_dek_deltas_fold_sharded',
    counts: 'deks', table: 'sts_ldap_dek_deltas', statement:
    'CREATE CONSTRAINT TRIGGER sts_ldap_dek_deltas_fold_sharded AFTER ' +
    'INSERT ON sts_ldap_dek_deltas DEFERRABLE INITIALLY DEFERRED FOR EACH ' +
    'ROW WHEN (NEW.fold) EXECUTE FUNCTION sts_ldap_dek_fold_sharded()' }
];

// ---------------------------------------------------------------------------
// THE ONE PLACE THE DIRECTORY IS COUNTED: once, when the counters start
// (#618). Run under a lock that keeps every writer out — `CREATE TRIGGER`
// takes SHARE ROW EXCLUSIVE on the table, and `LOCK_FOR_BACKFILL` says so
// out loud for a run where the triggers were already there — so no write can
// fall between the count and the first trigger. Only when the counters hold
// nothing: a second run, a second process, or the script after the driver,
// adds nothing. Linear in the rows, ONCE: at 200M a long first start, said
// in `docs/v1.3.x/postgres-schema.md`.
// ---------------------------------------------------------------------------
const LOCK_FOR_BACKFILL =
  'LOCK TABLE sts_ldap_entries IN SHARE ROW EXCLUSIVE MODE';
// The per-data-key counters started from the rows already there (#623),
// under the same lock and on the same condition: only when they hold
// nothing. On the start that ADDS `dek_keys` every row reads NULL and this
// adds nothing; the rows join the counters as `indexSealed()` reaches them.
const DEK_COUNTS_BACKFILL =
  'INSERT INTO sts_ldap_dek_counts (dek_id, n) ' +
  'SELECT d.key, sum(d.value::bigint) FROM sts_ldap_entries AS e ' +
  'CROSS JOIN LATERAL ' + DEK_KEYS_OF('e') + ' AS d ' +
  'WHERE NOT EXISTS (SELECT 1 FROM sts_ldap_dek_counts) ' +
  'GROUP BY d.key';
const COUNTS_BACKFILL =
  'INSERT INTO sts_ldap_counts (realm, base_key, attribute, n) ' +
  'SELECT e.realm, b.base_key, a.attribute, count(*) ' +
  'FROM sts_ldap_entries AS e ' +
  'CROSS JOIN LATERAL sts_ldap_count_bases(e.parent_key) AS b(base_key) ' +
  'CROSS JOIN LATERAL (SELECT \'\' AS attribute UNION ALL SELECT ' +
  '\'userpassword\' WHERE e.attr_names ? \'userpassword\') AS a ' +
  'WHERE NOT EXISTS (SELECT 1 FROM sts_ldap_counts) ' +
  'GROUP BY e.realm, b.base_key, a.attribute';


// ===========================================================================
// THE METRICS PROBES (2026-09-11), FOR `/admin/database`.
//
// **EVERY ONE OF THEM IS A `SELECT` AGAINST A CATALOG VIEW AND NOTHING HERE
// TOUCHES A ROW THIS SERVICE WROTE.** That is the whole safety argument for
// running arbitrary-looking SQL from a console page: the statements are
// DECLARED here, in a table, and none of them is composed from anything a
// request carries. There is no query box on that page and there must never be
// one — this service's database role can write, so a console that could send
// it a statement would be a console that could empty the directory.
//
// ---------------------------------------------------------------------------
// `SELECT *` IS DELIBERATE, AND IT IS THIS REPOSITORY'S OWN RULE ONE LAYER
// OUT.
//
// `crypto_metadata.js` reads an algorithm table from the module that PERFORMS
// the algorithm rather than writing it down, so a page cannot go on looking
// complete while being wrong. The same argument applies to a statistics view:
// **the columns of `pg_stat_*` are the SERVER's and they move between major
// versions**, sharply. Measured on the two this repository has met:
//
//   * `pg_stat_bgwriter` has ELEVEN columns on PostgreSQL 16 and FOUR on 17
//     and later, because the checkpoint counters moved to
//     `pg_stat_checkpointer` — a view that does not exist before 17;
//   * `pg_stat_wal` arrived in 14, `pg_stat_database.session_time` in 14,
//     `pg_stat_user_tables.total_vacuum_time` in 18.
//
// A page naming its columns would therefore be a page that is wrong on every
// server but the one it was written against, and wrong SILENTLY — a missing
// column reads as a blank cell. So each probe takes the whole row and the
// renderer draws the keys it was given. **"Pull everything available" is a
// property of the query rather than a list somebody maintains.**
//
// ---------------------------------------------------------------------------
// EVERY PROBE FAILS ON ITS OWN, AND THAT IS THE DESIGN RATHER THAN CAUTION.
//
// The role this service dials with is `sts_app`, which holds SELECT, INSERT,
// UPDATE and DELETE on seven tables and USAGE — not CREATE — on one schema. It
// is NOT `pg_monitor`. Most of these views are readable by anybody and a few
// are not, and which few depends on the server's version and on how the
// operator set it up. A page that ran all of this as one statement, or that
// let one rejection throw, would show NOTHING because of one view — so each
// probe is run, timed and caught separately, and a probe that failed is drawn
// as a row saying which one and why.
//
// **THE VERSION-GATED PROBES ARE NOT GUARDED BY A VERSION TEST.** Asking the
// server whether it is at least 17 and then asking for `pg_stat_checkpointer`
// is two round trips and a second thing to get wrong; asking for the view and
// reporting `relation does not exist` is one round trip and says the same
// thing more honestly. `expected` marks the ones whose absence is ORDINARY, so
// the page can draw them differently from a probe that failed for a reason
// somebody should look at.
// ===========================================================================
/**
 * The catalog-view probes `/admin/database` draws, each `{ id, group, shape,
 * what, sql }`.
 *
 * Every one is a SELECT against a catalog view, declared here and never
 * composed from a request, and each is run and caught on its own.
 */
const METRIC_PROBES = [
  // -------------------------------------------------------------------------
  // WHAT THIS SERVER IS.
  // -------------------------------------------------------------------------
  { id: 'server', group: 'Server', shape: 'row',
    what: 'Which PostgreSQL this is, who this service is connected AS, and ' +
          'how long the server has been up.',
    sql: 'SELECT version() AS version,        ' +
         'current_setting(\'server_version_num\') AS version_num,        ' +
         'current_database() AS database,        current_user AS ' +
         'connected_as,        session_user AS session_user,        ' +
         'current_schema() AS search_schema,        pg_backend_pid() AS ' +
         'backend_pid,        pg_postmaster_start_time() AS ' +
         'started_at,        date_trunc(\'second\', now() - ' +
         'pg_postmaster_start_time())::text AS uptime,        ' +
         'pg_conf_load_time() AS config_loaded_at,        ' +
         'pg_is_in_recovery() AS in_recovery,        ' +
         'current_setting(\'server_encoding\') AS server_encoding,        ' +
         'current_setting(\'TimeZone\') AS timezone' },

  // THE SIZE, as a number AND as a string. `pg_size_pretty` is what a person
  // reads and the raw byte count is what anything comparing two of these
  // needs; computing the pretty form here rather than in the renderer means
  // one answer to "how big is this" rather than this service's own rounding
  // beside postgres's.
  { id: 'size', group: 'Server', shape: 'row',
    what: 'How much disk this database occupies.',
    sql: 'SELECT pg_database_size(current_database()) AS bytes,        ' +
         'pg_size_pretty(pg_database_size(current_database())) AS pretty' },

  // -------------------------------------------------------------------------
  // WHAT IT HAS DONE. `pg_stat_database` is the densest view here — thirty
  // columns on PostgreSQL 18 — and every one of them is drawn.
  // -------------------------------------------------------------------------
  { id: 'database', group: 'Activity', shape: 'row',
    what: 'Every counter PostgreSQL keeps for this database: commits and ' +
          'rollbacks, blocks read against blocks found in cache, tuples in ' +
          'every direction, deadlocks, temp files, and the I/O and session ' +
          'timings where the server collects them.',
    sql: 'SELECT * FROM pg_stat_database WHERE datname = current_database()' },

  { id: 'conflicts', group: 'Activity', shape: 'row',
    what: 'Queries cancelled by recovery conflicts. All zero on a server ' +
          'that is not a standby, which is the ordinary case here.',
    sql: 'SELECT * FROM pg_stat_database_conflicts ' +
         'WHERE datname = current_database()' },

  // -------------------------------------------------------------------------
  // WHO IS CONNECTED.
  //
  // **THIS IS THE ONE PROBE WHOSE ANSWER IS NARROWED BY THE ROLE, AND THE
  // PAGE SAYS SO RATHER THAN UNDER-REPORTING QUIETLY.** A backend belonging
  // to another role is VISIBLE — it is a row — but `state`, `query`,
  // `client_addr` and `wait_event` are withheld: `state` comes back NULL and
  // `query` comes back as the literal string `<insufficient privilege>`,
  // which is a value and not an error and would be drawn as somebody's SQL by
  // anything that did not know. Granting `pg_monitor` to the application role
  // is what fills them in, and this service does not ask for it.
  //
  // So the counts are taken in SQL with that in mind: `visible` is every row,
  // `readable` is the ones this role may actually see the state of.
  // -------------------------------------------------------------------------
  { id: 'connections', group: 'Activity', shape: 'row',
    what: 'How many backends this database has, against the server\'s limit.',
    sql: 'SELECT count(*) AS visible,        count(state) AS ' +
         'readable,        count(*) FILTER (WHERE state = \'active\') AS ' +
         'active,        count(*) FILTER (WHERE state = \'idle\') AS ' +
         'idle,        count(*) FILTER (WHERE state = \'idle in ' +
         'transaction\')          AS idle_in_transaction,        count(*) ' +
         'FILTER (WHERE wait_event IS NOT NULL) AS waiting,        ' +
         'current_setting(\'max_connections\')::int AS ' +
         'max_connections,        (SELECT count(*) FROM pg_stat_activity) AS ' +
         'server_wide FROM pg_stat_activity WHERE datname = ' +
         'current_database()' },

  { id: 'backends', group: 'Activity', shape: 'rows',
    what: 'One row per backend on this database. A backend belonging to ' +
          'another role shows as a row with its state and its query ' +
          'withheld, which is what a non-monitoring role is shown.',
    sql: 'SELECT pid, usename, application_name, client_addr, ' +
         'backend_type,        state, wait_event_type, wait_event,        ' +
         'date_trunc(\'second\', now() - backend_start)::text AS ' +
         'connected_for,        date_trunc(\'second\', now() - ' +
         'state_change)::text AS in_state_for,        CASE WHEN xact_start ' +
         'IS NULL THEN NULL             ELSE date_trunc(\'second\', now() - ' +
         'xact_start)::text END          AS transaction_age FROM ' +
         'pg_stat_activity WHERE datname = current_database() ORDER BY ' +
         'backend_start' },

  { id: 'locks', group: 'Activity', shape: 'rows',
    what: 'Locks held and waited for, by mode. A waiting lock here is ' +
          'almost always this service contending with itself across the ' +
          'request-worker pool.',
    sql: 'SELECT mode, granted, count(*) AS count FROM pg_locks WHERE ' +
         'database IS NULL OR database =       (SELECT oid FROM pg_database ' +
         'WHERE datname = current_database()) GROUP BY mode, granted ORDER ' +
         'BY granted, mode' },

  // -------------------------------------------------------------------------
  // THE BACKGROUND MACHINERY. Four views, three of them version-dependent,
  // and every one of them `SELECT *`.
  // -------------------------------------------------------------------------
  { id: 'bgwriter', group: 'Background', shape: 'row',
    what: 'The background writer. ELEVEN columns before PostgreSQL 17 and ' +
          'FOUR from 17, when the checkpoint counters moved out of it — ' +
          'which is why this asks for all of them rather than naming any.',
    sql: 'SELECT * FROM pg_stat_bgwriter' },

  { id: 'checkpointer', group: 'Background', shape: 'row', expected: 17,
    what: 'The checkpointer. A view of its own since PostgreSQL 17; before ' +
          'that these counters are the tail of pg_stat_bgwriter above.',
    sql: 'SELECT * FROM pg_stat_checkpointer' },

  { id: 'wal', group: 'Background', shape: 'row', expected: 14,
    what: 'Write-ahead log generation. PostgreSQL 14 and later.',
    sql: 'SELECT * FROM pg_stat_wal' },

  { id: 'archiver', group: 'Background', shape: 'row',
    what: 'WAL archiving. All zero unless archive_mode is on, which it is ' +
          'not in any stack this repository ships.',
    sql: 'SELECT * FROM pg_stat_archiver' },

  { id: 'replication', group: 'Background', shape: 'rows',
    what: 'Standbys streaming from this server. EMPTY is the ordinary ' +
          'answer, and it is also what a role without pg_monitor is shown ' +
          'when there ARE standbys — so an empty table here is two different ' +
          'facts and the page says which one it cannot tell apart.',
    // `SELECT *` like every other view whose SHAPE is the server's. The
    // first version of this named seven columns and `tests/database_metrics.js`
    // caught it: `pg_stat_replication` gains columns between major versions
    // like the rest of them, so a named list here would have been the one
    // place on this page where "everything available" quietly meant "the
    // seven somebody thought of".
    sql: 'SELECT * FROM pg_stat_replication' },

  // -------------------------------------------------------------------------
  // THE SCHEMA THIS SERVICE OWNS.
  //
  // **EVERY ONE OF THESE IS SCOPED TO `current_schema()` AND NOT TO A NAME
  // WRITTEN DOWN HERE.** There is no setting for the schema: it is chosen by
  // the `search_path` in the connection string — `postgres/schema.sql` takes
  // it as a psql variable and `docker-compose.yml` puts it in the URL — or by
  // the database's own default. So a probe naming `sts` would answer about
  // somebody else's tables, or about nothing, for any operator who moved it,
  // and `current_schema()` is the only reading that is right by construction:
  // it is the same resolution every other statement in this driver uses.
  // -------------------------------------------------------------------------
  { id: 'tables', group: 'Schema', shape: 'rows',
    what: 'Every counter PostgreSQL keeps per table: sequential and index ' +
          'scans, tuples in every direction, live and dead rows, and when ' +
          'each was last vacuumed and analysed.',
    sql: 'SELECT * FROM pg_stat_user_tables ' +
         'WHERE schemaname = current_schema() ORDER BY relname' },

  { id: 'tableIo', group: 'Schema', shape: 'rows',
    what: 'Per-table block I/O: how much came out of the buffer cache and ' +
          'how much off disk, for the heap, its indexes and its TOAST.',
    sql: 'SELECT * FROM pg_statio_user_tables ' +
         'WHERE schemaname = current_schema() ORDER BY relname' },

  // THE SIZES, WITH THE PLANNER'S ROW ESTIMATE BESIDE THEM.
  //
  // **`reltuples` IS `-1` FOR A TABLE THAT HAS NEVER BEEN ANALYSED**, which is
  // the state of every table in a database this service has just built — and
  // a page that printed it would report minus one row. It is normalised to
  // NULL here, in SQL, so that one answer reaches every reader rather than
  // each renderer remembering.
  { id: 'sizes', group: 'Schema', shape: 'rows',
    what: 'How much disk each table occupies, split into the heap, its ' +
          'indexes and its TOAST, with the planner\'s row estimate.',
    sql: 'SELECT c.relname AS relname,        pg_total_relation_size(c.oid) ' +
         'AS total_bytes,        ' +
         'pg_size_pretty(pg_total_relation_size(c.oid)) AS total,        ' +
         'pg_size_pretty(pg_relation_size(c.oid)) AS heap,        ' +
         'pg_size_pretty(pg_indexes_size(c.oid)) AS indexes,        CASE ' +
         'WHEN c.reltoastrelid = 0 THEN NULL             ELSE ' +
         'pg_size_pretty(pg_total_relation_size(c.reltoastrelid))        END ' +
         'AS toast,        CASE WHEN c.reltuples < 0 THEN NULL             ' +
         'ELSE c.reltuples::bigint END AS estimated_rows,        (SELECT ' +
         'count(*) FROM pg_index i WHERE i.indrelid = c.oid)          AS ' +
         'index_count FROM pg_class c WHERE c.relnamespace = ' +
         'current_schema()::regnamespace   AND c.relkind = \'r\' ORDER BY ' +
         'pg_total_relation_size(c.oid) DESC' },

  // THE INDEXES, AND THE ONES NOTHING HAS EVER USED. `idx_scan = 0` on a
  // database that has been running is the most actionable number on this
  // page — an index nothing reads is write cost and disk for nothing — and
  // on a database that has just started it means only that nothing has
  // queried yet. The page draws the distinction; the probe just reports.
  { id: 'indexes', group: 'Schema', shape: 'rows',
    what: 'Every index, how often it has been scanned, how big it is, and ' +
          'whether it is a primary key or unique.',
    sql: 'SELECT s.relname AS table_name, s.indexrelname AS index_name, ' +
         '       s.idx_scan, s.idx_tup_read, s.idx_tup_fetch, ' +
         '       pg_relation_size(s.indexrelid) AS bytes, ' +
         '       pg_size_pretty(pg_relation_size(s.indexrelid)) AS size, ' +
         '       i.indisprimary AS is_primary, i.indisunique AS is_unique, ' +
         '       pg_get_indexdef(s.indexrelid) AS definition ' +
         'FROM pg_stat_user_indexes s ' +
         'JOIN pg_index i ON i.indexrelid = s.indexrelid ' +
         'WHERE s.schemaname = current_schema() ' +
         'ORDER BY s.relname, s.indexrelname' },

  { id: 'columns', group: 'Schema', shape: 'rows',
    what: 'Every column of every table this service owns, with its type, ' +
          'whether it may be null, and its default.',
    sql: 'SELECT table_name, ordinal_position, column_name, ' +
         '       data_type, is_nullable, column_default ' +
         'FROM information_schema.columns ' +
         'WHERE table_schema = current_schema() ' +
         'ORDER BY table_name, ordinal_position' },

  { id: 'constraints', group: 'Schema', shape: 'rows',
    what: 'Primary keys, unique constraints, foreign keys and checks.',
    sql: 'SELECT rel.relname AS table_name, con.conname AS name, ' +
         '       CASE con.contype WHEN \'p\' THEN \'primary key\' ' +
         '                        WHEN \'u\' THEN \'unique\' ' +
         '                        WHEN \'f\' THEN \'foreign key\' ' +
         '                        WHEN \'c\' THEN \'check\' ' +
         '                        ELSE con.contype::text END AS kind, ' +
         '       pg_get_constraintdef(con.oid) AS definition ' +
         'FROM pg_constraint con ' +
         'JOIN pg_class rel ON rel.oid = con.conrelid ' +
         'WHERE con.connamespace = current_schema()::regnamespace ' +
         'ORDER BY rel.relname, con.conname' },

  // -------------------------------------------------------------------------
  // HOW IT IS CONFIGURED.
  //
  // **THE SETTINGS ARE THE ONES AN OPERATOR CHANGED, plus a named handful.**
  // There are 375 of them on PostgreSQL 18 and a page that drew all of them
  // would be a page nobody reads — which is the `audit.js` argument about a
  // list long enough to scroll. `source NOT IN ('default', 'override')` is
  // postgres's own answer to "what did somebody set", so the list is the
  // server's judgement rather than this file's.
  // -------------------------------------------------------------------------
  { id: 'settings', group: 'Configuration', shape: 'rows',
    what: 'Every setting an operator has changed from its built-in default, ' +
          'and where it was set — plus the handful that matter whether or ' +
          'not anybody touched them.',
    sql: 'SELECT name, setting, unit, source, boot_val, pending_restart FROM ' +
         'pg_settings WHERE source NOT IN (\'default\', \'override\')    OR ' +
         'name IN (\'max_connections\', \'shared_buffers\',                ' +
         '\'work_mem\', \'maintenance_work_mem\',                ' +
         '\'effective_cache_size\', \'wal_level\',                ' +
         '\'synchronous_commit\', \'fsync\',                ' +
         '\'full_page_writes\', \'autovacuum\',                ' +
         '\'checkpoint_timeout\', \'max_wal_size\',                \'ssl\', ' +
         '\'data_checksums\',                ' +
         '\'default_transaction_isolation\',                ' +
         '\'statement_timeout\', \'idle_in_transaction_session_timeout\') ' +
         'ORDER BY name' },

  { id: 'extensions', group: 'Configuration', shape: 'rows',
    what: 'Extensions installed in this database.',
    sql: 'SELECT extname AS name, extversion AS version, ' +
         '       n.nspname AS schema ' +
         'FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace ' +
         'ORDER BY extname' }
];

// The claim scope a stable origin is held under (`adoptOrigin()`).
const ORIGIN_SCOPE = 'persistence.origin';

// The fence's share-lock row (#770). `kind` is `lease` or `origin`, `id`
// the lease name or the origin key, `identity` the token or the
// reservation. The identity is IN the name: a takeover deletes this row,
// and a one-statement flush that locked it then finds it gone. A stable
// name would still be there, and READ COMMITTED would keep the stale
// holder. No Entering/Leaving pair: every fenced write and every minted
// flush calls it, and the line would drown the log.
function fenceLockName(kind, id, identity) {
  return 'fence:' + kind + ':' + String(id) + ':' + String(identity);
}

// How long a renewal may wait on a lock before it is a failed beat rather
// than a hung one (#770). A third of the lifetime, and never more than two
// seconds: the next beat is already armed, and this one has to come back
// in time to be retried inside what remains. No Entering/Leaving pair, for
// fenceLockName()'s reason — every heartbeat and every origin renewal.
function renewalBoundMs(ttlMs) {
  const ttl = Math.max(1000, Number(ttlMs) || 30000);
  return Math.max(250, Math.min(2000, Math.floor(ttl / 3)));
}

// ---------------------------------------------------------------------------
// A MINTED FLUSH IS ONE STATEMENT (2026-10-22, #820).
//
// It was BEGIN, the fence (one to three statements), the lock, up to seven
// writes, the change log and COMMIT: about eleven round trips, each an
// event-loop turn on a request worker that is ~85% busy, while every
// writing request waits for the commit. On 8081 `saveMinted()` took 23 ms
// at the median for about ten rows, of which `pg_stat_statements` counted
// about 5 ms of statements. So the whole flush is one statement with
// data-modifying CTEs over unnest()ed arrays, sent outside a transaction
// (a single statement is its own transaction). The fence, the lock, every
// write and the change log commit together or not at all, as before.
//
// THE ORDER INSIDE ONE STATEMENT. PostgreSQL runs a statement's CTEs as
// their rows are asked for, in no order it promises; what it does promise
// is that a CTE runs before a row that reads it is produced. So the order
// is made of DATA DEPENDENCIES, each a scalar subquery the planner makes a
// one-time filter (an InitPlan read before the first row is fetched):
//
//   1. `fence`: the origin's and the leases' rows of `sts_cluster_locks`
//      (FOR SHARE), then the claim, the membership and the leases read
//      with no lock — `checkFence()`'s questions (#770). The lock's NAME
//      carries the reservation or the token, so a takeover that deletes
//      the old name fails this statement closed after the wait: READ
//      COMMITTED rechecks only the locked row, and a lock row that is
//      gone is not a stale holder still matching. The heartbeat and the
//      origin renewal update the data rows and do not touch these, so
//      they do not queue behind the flush. `lk` reads `fence`, so nothing
//      is written by a fenced flush.
//   2. `lk`: EVERY existing row the flush touches, locked FOR UPDATE in
//      ORDER BY handle, realm, key, before any write — the one lock order
//      every flush takes (2026-09-12). `lkn` counts it, which reads it to
//      the end; `ok` reads `lkn`, and every write reads `ok`. So no row is
//      written until every existing row is locked.
//   3. `ins` (every upsert, the tombstone writes among them, in that same
//      ORDER BY) and `del`. `done` counts both, so they finish first.
//   4. The side tables — `sts_sessions`, `sts_minted_index` — and the
//      change log, which read `done`, and which write only for a row
//      `ins` returned (a body the tombstone guard refused writes none).
//
// WHY TWO FLUSHES CANNOT DEADLOCK ON ROWS THAT EXIST: each takes its
// existing minted rows' locks in one total order (step 2) and only then
// writes; a write to a row it locked waits for nobody. A side-table row
// is keyed by its minted row and written only after the flush holds that
// row (its upsert came back from `ins`, or its tombstone was written), so
// two flushes reach one side row only one after the other.
//
// AND ON A KEY NO ROW HOLDS YET: an INSERT of a new key waits only on
// another transaction's uncommitted insert of the SAME key. All of a
// flush's inserts are one INSERT in one ORDER BY, after all of its locks
// — so two flushes inserting overlapping new keys meet them in the same
// order, and the first to reach a key makes the other wait without
// holding anything the first needs later in that order. (Until this, the
// guarded, plain and tombstone writes were three INSERTs, so a key could
// be inserted in the first by one flush and the third by another.)
// What is NOT proven, here or in the statements this replaced: a key that
// exists for one flush's lock and is new to another's (a third
// transaction committed it between their snapshots) is locked by the
// first in step 2 and by the second only at its insert, so the two
// orders can cross. And a hard delete of a minted row that is already
// gone still deletes its side rows without holding it. Both need three
// transactions or an orphaned side row at once; PostgreSQL answers the
// cycle with 40P01, the statement rolls back whole, and it is run again
// (`retryingConflicts()`), as a deadlocked transaction always was.
// Advisory locks on every key would close the first and were refused:
// a flush of thousands of rows (a store that failed for a while) would
// take thousands of entries of the shared lock table.
//
// A STORE THAT MERGES (`mergeRow`) needs the stored body to merge with,
// and the merge is JavaScript (open, merge, seal: this driver holds no
// key). It is a COMPARE-AND-SET, not a second transaction: the flush says
// which body it merged with (`cas_*`), `chk` compares that with the row
// `lk` locked, and a flush whose expectation was wrong writes nothing and
// answers each stored body (`current`), merges again and is sent again.
// What it expects is the body this process last committed for the key,
// or no row — the case of a session just made — so the usual flush is
// still one round trip. Under the lock the merge is exactly the one the
// read-then-write transaction made. See `saveMinted()`.
//
// THE PARAMETERS ARE A TABLE (MINTED_FLUSH_LAYOUT) and the statement takes
// its `$n` from it, so the two cannot drift; `tests/tools/
// minted_flush_double.js` reads the same table to play the statement.
// Every parameter is present in every flush (an empty array, or NULL for
// no claim or no fence), so this is ONE statement text.
// ---------------------------------------------------------------------------
const MINTED_FLUSH_LAYOUT = [
  // The fence: an origin claim and its reservation, or NULL; the node's
  // membership id, or NULL; the leases the write needs, with tokens.
  ['claim_key', 'text'], ['claim_reservation', 'text'],
  ['node_id', 'text'], ['lease_names', 'text[]'],
  ['lease_tokens', 'bigint[]'],
  // Every row the flush touches, to lock.
  ['lock_h', 'text[]'], ['lock_r', 'text[]'], ['lock_k', 'text[]'],
  // A merging row's expected stored body (NULL: no row is expected).
  ['cas_h', 'text[]'], ['cas_r', 'text[]'], ['cas_k', 'text[]'],
  ['cas_body', 'text[]'],
  // Every upsert, the tombstone writes included.
  ['up_h', 'text[]'], ['up_r', 'text[]'], ['up_k', 'text[]'],
  ['up_body', 'text[]'], ['up_expires', 'bigint[]'],
  ['up_sealed', 'text[]'],
  // The upserts no tombstone may refuse (a store that keeps none).
  ['plain_h', 'text[]'], ['plain_r', 'text[]'], ['plain_k', 'text[]'],
  ['tombstone', 'text'],
  // The deletes that leave no tombstone.
  ['del_h', 'text[]'], ['del_r', 'text[]'], ['del_k', 'text[]'],
  // `sts_sessions` (#350): SESSION_INDEX_UPSERT's fifteen columns.
  ['ses_realm', 'text[]'], ['ses_key', 'text[]'],
  ['ses_expires', 'bigint[]'], ['ses_last_seen', 'bigint[]'],
  ['ses_started', 'bigint[]'], ['ses_subject', 'text[]'],
  ['ses_username', 'text[]'], ['ses_chosen', 'boolean[]'],
  ['ses_authenticated', 'boolean[]'], ['ses_kind', 'text[]'],
  ['ses_rp_surface', 'text[]'], ['ses_parent', 'text[]'],
  ['ses_backs_console', 'boolean[]'], ['ses_credential', 'text[]'],
  ['ses_partner', 'text[]'],
  ['sesdel_realm', 'text[]'], ['sesdel_key', 'text[]'],
  // `sts_minted_index` (#820): an upserted row's index rows are replaced
  // (if it was written), a deleted row's go, and the new set is filed.
  ['ixup_h', 'text[]'], ['ixup_r', 'text[]'], ['ixup_k', 'text[]'],
  ['ixgone_h', 'text[]'], ['ixgone_r', 'text[]'], ['ixgone_k', 'text[]'],
  ['ixnew_h', 'text[]'], ['ixnew_r', 'text[]'], ['ixnew_i', 'text[]'],
  ['ixnew_k', 'text[]'], ['ixnew_s', 'bigint[]'],
  // The change log: a row per key, and for an upsert the row it describes
  // (written only if that row was), NULL for a delete.
  ['origin', 'text'], ['chg_kind', 'text[]'], ['chg_realm', 'text[]'],
  ['chg_key', 'text[]'], ['chg_h', 'text[]'], ['chg_r', 'text[]'],
  ['chg_k', 'text[]']
];

// `$n::type` of a parameter of MINTED_FLUSH, by name. Used to build the
// statement once, at load; it throws for a name the layout lacks. Run at
// require time, before `create()` is handed the driver's logger, so it has
// no Entering/Leaving pair (`common/config_file.js`'s reason).
function flushParam(name) {
  for (let i = 0; i < MINTED_FLUSH_LAYOUT.length; i++) {
    if (MINTED_FLUSH_LAYOUT[i][0] === name) {
      return '$' + (i + 1) + '::' + MINTED_FLUSH_LAYOUT[i][1];
    }
  }
  throw new Error('MINTED_FLUSH_LAYOUT has no parameter ' + name);
}

// The statement, built once from the layout. `{name}` is that parameter.
// Run at require time, for `flushParam()`'s reason no Entering/Leaving.
function buildMintedFlush() {
  const p = function (text) {
    return text.replace(/\{([a-z_]+)\}/g, function (all, name) {
      return flushParam(name);
    });
  };
  // A minted row named by three columns of an alias, against `ins`.
  const written = function (alias) {
    return 'EXISTS (SELECT 1 FROM ins WHERE ins.handle = ' + alias +
      '.h AND ins.realm = ' + alias + '.r AND ins.key = ' + alias + '.k)';
  };
  const after = '(SELECT go FROM ok) AND (SELECT n FROM done) >= 0';
  const text = p(
    '/* sts:minted-flush */ ' +
    'WITH ocl AS MATERIALIZED (SELECT 1 FROM sts_cluster_locks WHERE ' +
    '{claim_key} IS NOT NULL AND name = \'fence:origin:\' || ' +
    '{claim_key} || \':\' || {claim_reservation} FOR SHARE), ' +
    'oc AS MATERIALIZED (SELECT 1 FROM sts_cluster_claims WHERE ' +
    '{claim_key} IS NOT NULL AND scope = \'' + ORIGIN_SCOPE + '\' AND ' +
    'realm = \'\' AND key = {claim_key} AND ' +
    'reservation = {claim_reservation} AND expires_at > ' + DB_NOW + '), ' +
    'nd AS MATERIALIZED (SELECT 1 FROM sts_cluster_nodes WHERE ' +
    '{node_id} IS NOT NULL AND node_id = {node_id} AND left_at = 0 AND ' +
    'expires_at > ' + DB_NOW + '), ' +
    'lsl AS MATERIALIZED (SELECT l.name FROM sts_cluster_locks l ' +
    'JOIN unnest({lease_names}, {lease_tokens}) AS w(name, token) ' +
    'ON l.name = \'fence:lease:\' || w.name || \':\' || w.token::text ' +
    'WHERE {node_id} IS NOT NULL FOR SHARE OF l), ' +
    'ls AS MATERIALIZED (SELECT l.name FROM sts_cluster_leases l ' +
    'JOIN unnest({lease_names}, {lease_tokens}) AS w(name, token) ' +
    'ON l.name = w.name AND l.token = w.token WHERE ' +
    '{node_id} IS NOT NULL AND l.holder = {node_id} AND l.expires_at > ' +
    DB_NOW + '), ' +
    'fence AS MATERIALIZED (SELECT ({claim_key} IS NULL OR ' +
    '(EXISTS (SELECT 1 FROM ocl) AND EXISTS (SELECT 1 FROM oc))) AND ' +
    '({node_id} IS NULL OR (EXISTS (SELECT 1 FROM nd) AND ' +
    '(SELECT count(*) FROM ls) = cardinality({lease_names}) AND ' +
    '(SELECT count(*) FROM lsl) = cardinality({lease_names}))) AS ok), ' +
    'lk AS MATERIALIZED (SELECT handle, realm, key, body FROM sts_minted ' +
    'WHERE (handle, realm, key) IN (SELECT u.h, u.r, u.k FROM ' +
    'unnest({lock_h}, {lock_r}, {lock_k}) AS u(h, r, k)) AND ' +
    '(SELECT ok FROM fence) ORDER BY handle, realm, key FOR UPDATE), ' +
    'lkn AS MATERIALIZED (SELECT count(*) AS n FROM lk), ' +
    'chk AS MATERIALIZED (SELECT count(*) AS bad FROM ' +
    'unnest({cas_h}, {cas_r}, {cas_k}, {cas_body}) AS e(h, r, k, b) ' +
    'LEFT JOIN lk ON lk.handle = e.h AND lk.realm = e.r AND ' +
    'lk.key = e.k WHERE lk.body IS DISTINCT FROM e.b), ' +
    'ok AS MATERIALIZED (SELECT f.ok AND c.bad = 0 AND l.n >= 0 AS go ' +
    'FROM fence f CROSS JOIN chk c CROSS JOIN lkn l), ' +
    'ins AS (INSERT INTO sts_minted (handle, realm, key, body, ' +
    'written_at, expires_at, key_sealed) SELECT u.h, u.r, u.k, u.b, ' +
    'now(), u.e, u.s FROM unnest({up_h}, {up_r}, {up_k}, {up_body}, ' +
    '{up_expires}, {up_sealed}) AS u(h, r, k, b, e, s) WHERE ' +
    '(SELECT go FROM ok) ORDER BY u.h, u.r, u.k ' +
    'ON CONFLICT (handle, realm, key) DO UPDATE SET ' +
    'body = EXCLUDED.body, written_at = now(), ' +
    'expires_at = EXCLUDED.expires_at, key_sealed = EXCLUDED.key_sealed ' +
    'WHERE sts_minted.body <> {tombstone} OR ' +
    'EXCLUDED.body = {tombstone} OR (EXCLUDED.handle, EXCLUDED.realm, ' +
    'EXCLUDED.key) IN (SELECT q.h, q.r, q.k FROM unnest({plain_h}, ' +
    '{plain_r}, {plain_k}) AS q(h, r, k)) RETURNING handle, realm, key), ' +
    'del AS (DELETE FROM sts_minted WHERE (handle, realm, key) IN ' +
    '(SELECT u.h, u.r, u.k FROM unnest({del_h}, {del_r}, {del_k}) AS ' +
    'u(h, r, k)) AND (SELECT go FROM ok) RETURNING handle), ' +
    'done AS MATERIALIZED (SELECT (SELECT count(*) FROM ins) + ' +
    '(SELECT count(*) FROM del) AS n), ' +
    'ses AS (INSERT INTO sts_sessions (realm, key, expires_at, ' +
    'last_seen_at, started_at, subject_key, username_key, chosen, ' +
    'authenticated, kind, rp_surface, parent_key, backs_console, ' +
    'credential_key, partner_relationship) SELECT s.realm, s.key, ' +
    's.expires_at, s.last_seen_at, s.started_at, s.subject_key, ' +
    's.username_key, s.chosen, s.authenticated, s.kind, s.rp_surface, ' +
    's.parent_key, s.backs_console, s.credential_key, ' +
    's.partner_relationship FROM unnest({ses_realm}, {ses_key}, ' +
    '{ses_expires}, {ses_last_seen}, {ses_started}, {ses_subject}, ' +
    '{ses_username}, {ses_chosen}, {ses_authenticated}, {ses_kind}, ' +
    '{ses_rp_surface}, {ses_parent}, {ses_backs_console}, ' +
    '{ses_credential}, {ses_partner}) AS s(realm, key, expires_at, ' +
    'last_seen_at, started_at, subject_key, username_key, chosen, ' +
    'authenticated, kind, rp_surface, parent_key, backs_console, ' +
    'credential_key, partner_relationship) WHERE ' + after + ' AND ' +
    'EXISTS (SELECT 1 FROM ins WHERE ins.handle = \'authn.sessions\' ' +
    'AND ins.realm = s.realm AND ins.key = s.key) ' +
    'ORDER BY s.realm, s.key ' +
    SESSION_INDEX_UPSERT.slice(SESSION_INDEX_UPSERT.indexOf('ON CONFLICT')) +
    ' RETURNING 1), ' +
    'sdel AS (DELETE FROM sts_sessions WHERE (realm, key) IN (SELECT ' +
    'u.r, u.k FROM unnest({sesdel_realm}, {sesdel_key}) AS u(r, k)) ' +
    'AND ' + after + ' RETURNING 1), ' +
    'ixd AS (DELETE FROM sts_minted_index AS x WHERE (x.handle, x.realm, ' +
    'x.key) IN (SELECT u.h, u.r, u.k FROM unnest({ixup_h}, {ixup_r}, ' +
    '{ixup_k}) AS u(h, r, k) WHERE ' + written('u') + ' UNION ALL ' +
    'SELECT g.h, g.r, g.k FROM unnest({ixgone_h}, {ixgone_r}, ' +
    '{ixgone_k}) AS g(h, r, k)) AND NOT EXISTS (SELECT 1 FROM ' +
    'unnest({ixnew_h}, {ixnew_r}, {ixnew_i}, {ixnew_k}) AS ' +
    'f(h, r, i, k) WHERE f.h = x.handle AND f.r = x.realm AND ' +
    'f.i = x.index_key AND f.k = x.key) AND ' + after + ' RETURNING 1), ' +
    // An index row the flush files again is KEPT by `ixd`, not deleted and
    // re-inserted, so a sort row (schema version 25) whose `sort_at` moved
    // is updated in place here, and an unchanged row is left alone.
    'ixi AS (INSERT INTO sts_minted_index (handle, realm, index_key, ' +
    'key, sort_at) SELECT f.h, f.r, f.i, f.k, f.s FROM unnest({ixnew_h}, ' +
    '{ixnew_r}, {ixnew_i}, {ixnew_k}, {ixnew_s}) AS f(h, r, i, k, s) ' +
    'WHERE ' + after + ' AND ' + written('f') + ' ORDER BY f.h, f.r, f.i, ' +
    'f.k ON CONFLICT (handle, realm, index_key, key) DO UPDATE SET ' +
    'sort_at = EXCLUDED.sort_at WHERE sts_minted_index.sort_at IS ' +
    'DISTINCT FROM EXCLUDED.sort_at RETURNING 1), ' +
    'chg AS (INSERT INTO sts_changes (origin, kind, realm, key) SELECT ' +
    '{origin}, c.kind, c.realm, c.key FROM unnest({chg_kind}, ' +
    '{chg_realm}, {chg_key}, {chg_h}, {chg_r}, {chg_k}) WITH ORDINALITY ' +
    'AS c(kind, realm, key, h, r, k, ord) WHERE ' + after + ' AND ' +
    '(c.h IS NULL OR ' + written('c') + ') ORDER BY c.ord RETURNING 1) ' +
    'SELECT f.ok AS fence_ok, c.bad AS cas_bad, o.go AS go, ' +
    '(SELECT count(*) FROM chg) AS changes, ' +
    '(SELECT count(*) FROM ses) + (SELECT count(*) FROM sdel) + ' +
    '(SELECT count(*) FROM ixd) + (SELECT count(*) FROM ixi) AS side, ' +
    '(SELECT json_agg(json_build_array(u.h, u.r, u.k)) FROM ' +
    'unnest({up_h}, {up_r}, {up_k}) AS u(h, r, k) WHERE NOT ' +
    written('u') + ') AS unwritten, ' +
    'CASE WHEN c.bad > 0 THEN (SELECT json_agg(json_build_array(e.h, ' +
    'e.r, e.k, lk.body)) FROM unnest({cas_h}, {cas_r}, {cas_k}) AS ' +
    'e(h, r, k) LEFT JOIN lk ON lk.handle = e.h AND lk.realm = e.r AND ' +
    'lk.key = e.k) END AS current ' +
    'FROM fence f CROSS JOIN chk c CROSS JOIN ok o');
  return text;
}

const MINTED_FLUSH = buildMintedFlush();

// ---------------------------------------------------------------------------
// MINTED_FLUSH IS A NAMED (PREPARED) STATEMENT. Measured on postgres 18 for
// ten rows: planned afresh at every flush it took 3–4 ms, most of it
// planning thirteen CTEs; prepared on the connection, the server keeps a
// generic plan after five runs and the statement took 0.6 ms. The generic
// plan was read off `EXPLAIN (GENERIC_PLAN)` against 8081's own statistics
// (9.8M minted rows): every table is reached through its primary key or
// `sts_minted_index_key`, no sequential scan of a large table. The name is
// per connection, so each pooled connection prepares it once.
// ---------------------------------------------------------------------------
const MINTED_FLUSH_NAME = 'sts_minted_flush_v1';

// MINTED_FLUSH as a query (`{ name, text, values }`), its arrays in the
// layout's order from an object naming them. A name the object lacks is an
// empty array, or NULL for a scalar. Hot path (every minted flush): no
// Entering/Leaving pair.
function mintedFlushQuery(named) {
  return {
    name: MINTED_FLUSH_NAME,
    text: MINTED_FLUSH,
    values: MINTED_FLUSH_LAYOUT.map(function (one) {
      const value = named[one[0]];
      if (value !== undefined) {
        return value;
      }
      return /\[\]$/.test(one[1]) ? [] : null;
    })
  };
}

// A minted row's identity in a flush: handle, realm and key. Hot path (every
// row of every minted flush): no Entering/Leaving pair.
function mintedIdOf(row) {
  return String(row.handle) + '\n' + String(row.realm) + '\n' +
    String(row.key);
}

// Compared as code units rather than with `localeCompare()`, because the
// order has to be the same in every process whatever its locale (the
// statement sorts again in the database's own order, which is the order the
// locks are taken in). Hot path: no Entering/Leaving pair.
function byMintedId(a, b) {
  const left = mintedIdOf(a);
  const right = mintedIdOf(b);
  return left < right ? -1 : left > right ? 1 : 0;
}

// ---------------------------------------------------------------------------
// WHAT A FLUSH WILL WRITE, BEFORE ANY MERGE (2026-10-22, #820): one row per
// key (ON CONFLICT cannot touch a row twice; a journal names each key once,
// so this is belt and braces), and each row's kind:
//
//   * `merging` — an upsert of a store with `mergeRow`, written through the
//     merge with the stored body (`resolveMerges()`), guarded by the
//     tombstone;
//   * `guarded` — an upsert of a store that keeps tombstones: an upsert of
//     a key holding one does nothing and is reported refused;
//   * `plain` — any other upsert;
//   * `tombs` — a delete of a store that keeps tombstones, written as one;
//   * `dels` — any other delete.
//
// `saved` holds a merging row's columns as `persistence_minted.js` built
// them: a merge writes the MERGED record's expiry, index and lookups onto
// the row, and a merge done again from another stored body must start from
// these. Hot path (every minted flush): no Entering/Leaving pair.
// ---------------------------------------------------------------------------
function planMintedFlush(upserts, deletes) {
  const plan = { upserts: upserts, deletes: deletes, touched: [],
                 merging: [], guarded: [], plain: [], tombs: [], dels: [],
                 saved: new Map() };
  const seen = new Set();
  upserts.map(function (row) {
    return { row: row, upsert: true };
  }).concat(deletes.map(function (row) {
    return { row: row, upsert: false };
  })).sort(function (a, b) {
    return byMintedId(a.row, b.row);
  }).forEach(function (one) {
    const row = one.row;
    const id = mintedIdOf(row);
    if (seen.has(id)) {
      return;
    }
    seen.add(id);
    plan.touched.push(row);
    if (one.upsert && typeof row.merge === 'function') {
      plan.merging.push(row);
      plan.saved.set(row, { expiresAt: row.expiresAt, index: row.index,
                            lookups: row.lookups, sortAt: row.sortAt });
    } else if (one.upsert && row.tombstone) {
      plan.guarded.push(row);
    } else if (one.upsert) {
      plan.plain.push(row);
    } else if (row.tombstone) {
      plan.tombs.push(row);
    } else {
      plan.dels.push(row);
    }
  });
  return plan;
}

// ---------------------------------------------------------------------------
// THE MERGING ROWS AGAINST THE STORED BODIES `stored` NAMES (an id to a
// body; an id it lacks is no row): the rule the flush has applied since
// 2026-09-14 (#46 section 3), unchanged. A stored tombstone refuses the
// upsert; a stored body that is not this copy's is handed to the store's
// merge, and what comes back is written and reported in `merged`. Each row
// starts from the columns `persistence_minted.js` built (`plan.saved`), so a
// merge done again from a newer body is the merge that body asks for. Hot
// path (every minted flush): no Entering/Leaving pair.
// ---------------------------------------------------------------------------
function resolveMerges(plan, stored) {
  const out = { writes: [], refused: [], merged: [] };
  plan.merging.forEach(function (row) {
    const saved = plan.saved.get(row);
    row.expiresAt = saved.expiresAt;
    row.index = saved.index;
    row.lookups = saved.lookups;
    row.sortAt = saved.sortAt;
    const found = stored.get(mintedIdOf(row));
    if (found === TOMBSTONE) {
      out.refused.push(row);
      return;
    }
    let body = row.body;
    if (found !== undefined && found !== row.body) {
      const answer = row.merge(found);
      if (answer && answer !== row.body) {
        body = answer;
        out.merged.push({ handle: row.handle, realm: row.realm,
                          key: row.key, journalKey: row.journalKey,
                          body: answer });
      }
    }
    out.writes.push({ row: row, body: body });
  });
  return out;
}

// ---------------------------------------------------------------------------
// A CHANGE-LOG ROW PER MINTED KEY, upserts and deletes alike — the receiver
// re-reads `sts_minted` for each and applies what it finds, or removes what
// it does not, so the two cases need no distinction here. A change row names
// ONE key and a minted row is identified by the PAIR, so the two are packed
// into it.
//
// **THE SEPARATOR WAS A LITERAL NUL UNTIL 2026-09-07, AND `sts_changes.key`
// IS `text`.** PostgreSQL refuses a NUL in text, so this INSERT failed — and
// it is in the minted flush, which means the sealed rows written with it
// were rolled back too. Every minted flush was lost, reported once as
// `invalid byte sequence for encoding "UTF8": 0x00` and then as "the service
// is unaffected", which it was: it went on answering from memory, alone,
// which is exactly what a request worker pool cannot do. This is the same
// mistake `storedKey()` made and the second place it was made.
//
// base64url both halves, joined with '.', which is not in that alphabet —
// same encoding as `storedKey()`, for the same reason, and nothing to
// migrate because no row in the old shape was ever committed.
//
// `minted-own` IS A SECOND KIND AND NOT A FLAG, because the only thing that
// reads it is a `WHERE kind <> …` on the barrier's target — see
// latestBlockingChangeSeq(). A column would have had to be added to
// `sts_changes` and indexed; a kind is already there and already selected on.
// THE NAME, SEALED, where the row carries one (#222): the key column is a
// digest, and a reader needs the NAME — to drop it from its own store on a
// delete, which no digest can tell it. A sealed value is not base64url (it
// holds '$'), so a reader tells the two forms apart. Hot path (every row of
// every minted flush): no Entering/Leaving pair.
// ---------------------------------------------------------------------------
function mintedChangeRow(row) {
  return { kind: row.own ? 'minted-own' : 'minted', realm: row.realm,
           key: Buffer.from(String(row.handle), 'utf8')
                      .toString('base64url') +
                '.' +
                (row.keySealed ? String(row.keySealed)
                  : Buffer.from(String(row.key), 'utf8')
                      .toString('base64url')) };
}

// `expires_at` (#333) is the store's own answer for the record, or NULL; see
// `expiresAt` in common/realms.js. Hot path: no Entering/Leaving pair.
function mintedExpiresOf(row) {
  return Number(row.expiresAt) > 0 ? Math.floor(Number(row.expiresAt))
                                   : null;
}

// ---------------------------------------------------------------------------
// MINTED_FLUSH'S WRITES, NAMED (MINTED_FLUSH_LAYOUT), for a plan whose merges
// are `resolved`. A merging row the tombstone refused is written nowhere and
// logged nowhere; every row is still LOCKED (`lock_*`), as each row the flush
// touches always was. The fence and the compare-and-set are the caller's.
// Hot path (every minted flush): no Entering/Leaving pair.
// ---------------------------------------------------------------------------
function mintedFlushWrites(plan, resolved, origin) {
  const named = {};
  const column = function (rows, read) {
    return rows.map(read);
  };
  const handles = function (rows) {
    return column(rows, function (row) { return String(row.handle); });
  };
  const realmsOf = function (rows) {
    return column(rows, function (row) { return String(row.realm); });
  };
  const keys = function (rows) {
    return column(rows, function (row) { return String(row.key); });
  };
  named.lock_h = handles(plan.touched);
  named.lock_r = realmsOf(plan.touched);
  named.lock_k = keys(plan.touched);
  // Every upsert in one statement, in one order: the guarded ones (merged
  // or not), the plain ones and the tombstones written.
  const kept = plan.guarded.map(function (row) {
    return { row: row, body: row.body };
  }).concat(resolved.writes);
  const writes = kept.concat(plan.plain.map(function (row) {
    return { row: row, body: row.body };
  }), plan.tombs.map(function (row) {
    return { row: { handle: row.handle, realm: row.realm, key: row.key,
                    expiresAt: null, keySealed: row.keySealed },
             body: TOMBSTONE };
  })).sort(function (a, b) {
    return byMintedId(a.row, b.row);
  });
  const written = writes.map(function (w) { return w.row; });
  named.up_h = handles(written);
  named.up_r = realmsOf(written);
  named.up_k = keys(written);
  named.up_body = writes.map(function (w) { return w.body; });
  named.up_expires = written.map(mintedExpiresOf);
  named.up_sealed = written.map(function (row) {
    return String(row.keySealed || '');
  });
  named.plain_h = handles(plan.plain);
  named.plain_r = realmsOf(plan.plain);
  named.plain_k = keys(plan.plain);
  named.tombstone = TOMBSTONE;
  named.del_h = handles(plan.dels);
  named.del_r = realmsOf(plan.dels);
  named.del_k = keys(plan.dels);
  // THE SESSION INDEX (#350), after the bodies, as each row's index write
  // followed its body before: a body a tombstone refused writes none (the
  // statement writes an index row only for a body `ins` returned).
  const upserted = kept.map(function (w) {
    return w.row;
  }).concat(plan.plain);
  const indexed = upserted.filter(function (row) {
    return row.handle === 'authn.sessions' && row.index &&
      typeof row.index === 'object';
  }).sort(byMintedId);
  const sessionColumns = ['ses_realm', 'ses_key', 'ses_expires',
    'ses_last_seen', 'ses_started', 'ses_subject', 'ses_username',
    'ses_chosen', 'ses_authenticated', 'ses_kind', 'ses_rp_surface',
    'ses_parent', 'ses_backs_console', 'ses_credential', 'ses_partner'];
  sessionColumns.forEach(function (name) {
    named[name] = [];
  });
  indexed.forEach(function (row) {
    sessionIndexParams(row.realm, row.key, row.index)
      .forEach(function (value, i) {
        named[sessionColumns[i]].push(value);
      });
  });
  const gone = plan.tombs.concat(plan.dels);
  const goneSessions = gone.filter(function (row) {
    return row.handle === 'authn.sessions';
  });
  named.sesdel_realm = realmsOf(goneSessions);
  named.sesdel_key = keys(goneSessions);
  // AN ON-DEMAND STORE'S INDEX (#820, schema version 24), on the session
  // index's rule. A row carrying `lookups` (an array, possibly empty) has
  // its index rows replaced; a deleted row of an indexed store loses them.
  const looked = upserted.filter(function (row) {
    return Array.isArray(row.lookups);
  });
  named.ixup_h = handles(looked);
  named.ixup_r = realmsOf(looked);
  named.ixup_k = keys(looked);
  const unindexed = gone.filter(function (row) {
    return row.indexed === true;
  });
  named.ixgone_h = handles(unindexed);
  named.ixgone_r = realmsOf(unindexed);
  named.ixgone_k = keys(unindexed);
  const filed = [];
  looked.forEach(function (row) {
    Array.from(new Set(row.lookups.map(String))).forEach(function (indexKey) {
      filed.push({ handle: String(row.handle), realm: String(row.realm),
                   indexKey: indexKey, key: String(row.key) });
    });
    // THE ROW'S SORT ROW (2026-10-22, #820), replaced with the others: one
    // more index row whose `sort_at` is the store's `sortBy` value, what
    // `minted.newest` orders by. A row with no value has none.
    if (sortAtParam(row) !== null) {
      filed.push({ handle: String(row.handle), realm: String(row.realm),
                   indexKey: require('./minted_queries').SORT_INDEX_KEY,
                   key: String(row.key), sortAt: row.sortAt });
    }
  });
  named.ixnew_h = filed.map(function (one) { return one.handle; });
  named.ixnew_r = filed.map(function (one) { return one.realm; });
  named.ixnew_i = filed.map(function (one) { return one.indexKey; });
  named.ixnew_k = filed.map(function (one) { return one.key; });
  named.ixnew_s = filed.map(sortAtParam);
  // THE CHANGE LOG, upserts then deletes as before; an upsert's row is
  // written only if its body was (a refused upsert changed nothing, so it
  // tells nobody anything).
  const refused = new Set(resolved.refused);
  const changes = plan.upserts.filter(function (row) {
    return !refused.has(row);
  }).map(function (row) {
    return { change: mintedChangeRow(row), row: row };
  }).concat(plan.deletes.map(function (row) {
    return { change: mintedChangeRow(row), row: null };
  }));
  named.origin = origin;
  named.chg_kind = changes.map(function (one) { return one.change.kind; });
  named.chg_realm = changes.map(function (one) {
    return String(one.change.realm || '');
  });
  named.chg_key = changes.map(function (one) {
    return String(one.change.key || '');
  });
  named.chg_h = changes.map(function (one) {
    return one.row ? String(one.row.handle) : null;
  });
  named.chg_r = changes.map(function (one) {
    return one.row ? String(one.row.realm) : null;
  });
  named.chg_k = changes.map(function (one) {
    return one.row ? String(one.row.key) : null;
  });
  return named;
}

// What MINTED_FLUSH answered: one row, always, from a database. `known` is
// false for an answer with no row, which only a test's double gives. Hot
// path (every minted flush): no Entering/Leaving pair.
function mintedFlushAnswer(result) {
  const row = (result && result.rows && result.rows[0]) || null;
  const truth = function (value) {
    return value === true || value === 't' || value === 'true';
  };
  const list = function (value) {
    const parsed = typeof value === 'string' ? JSON.parse(value) : value;
    return Array.isArray(parsed) ? parsed : [];
  };
  const unwritten = new Set(list(row && row.unwritten).map(function (one) {
    return mintedIdOf({ handle: one[0], realm: one[1], key: one[2] });
  }));
  let current = null;
  if (row && row.current) {
    current = new Map();
    list(row.current).forEach(function (one) {
      if (one[3] !== null && one[3] !== undefined) {
        current.set(mintedIdOf({ handle: one[0], realm: one[1],
                                 key: one[2] }), String(one[3]));
      }
    });
  }
  return { known: !!row, fenceOk: !!row && truth(row.fence_ok),
           go: !!row && truth(row.go),
           casBad: row ? Number(row.cas_bad) || 0 : 0,
           unwritten: unwritten, current: current };
}

// ---------------------------------------------------------------------------
// A LAPSED ORIGIN CLAIM IS NOT PURGED WITH THE OTHERS (2026-09-29, #351).
//
// `purgeClaims()` deleted every expired claim, and an origin claim that had
// lapsed — a renewal starved past its 30 s — went with it at the next purge.
// The owner's renewal then matched no row, which `reassertOrigin()` can only
// read as "another process took it", and the process EXITED on a claim nobody
// held (STS-STORE-0061) — the one outcome the lapse-is-not-taken rule of
// 2026-09-21 exists to prevent, reintroduced by a housekeeping job on another
// node. A taker REPLACES the reservation in place, so a lapsed origin row is
// the evidence that nobody took it; it is kept for ORIGIN_RETAIN_MS past its
// expiry, one row per node name and slot, and only then swept. A process
// whose claim has been lapsed for a day has been gone for a day.
// ---------------------------------------------------------------------------
const ORIGIN_RETAIN_MS = PersistenceProperties.ORIGIN_RETAIN_MS;

// ---------------------------------------------------------------------------
// HOW A CONNECTION STRING BECOMES WHAT `pg` IS GIVEN — the one place, shared
// by this driver's writer pool, its LISTEN client, its read pool and, since
// #98's conversion tool (`persistence/cell_convert.js`), a process that is
// not the service and dials the same databases. `create()` argues the two
// decisions it holds: the connection is ALWAYS TLS, and the `sslmode`
// parameter is STRIPPED so that `pg`'s own reading of it cannot disagree with
// the `ssl` option built here.
//
// **NEVER IN THE CLEAR, IN EVERY MODE (#273, 2026-10-07).** Until then TLS
// was used only when `sslmode` asked for it, so a string with none — the
// default `persistence.databaseUrl` among them — connected in the clear with
// a warning, and only a database that refuses plaintext (the compose
// stack's) stopped it. Now a string with no `sslmode` is TLS (`require`),
// `prefer` is TLS too (libpq's `prefer` would fall back to plaintext, which
// is the thing refused), and `disable` or `allow` is REFUSED. So is a libpq
// keyword/value string: it cannot be edited safely, so whether `pg` would
// dial it in the clear cannot be told here — write it as a URL. A Unix
// socket has no TLS; postgres answers the TLS request on one with "N", and
// the connection fails, which is the same refusal said by the server.
//
// **`verify-ca` AND `verify-full` VERIFY, WHATEVER THE SETTING SAYS (rcbj,
// #543 round 2, 2026-10-12).** Until then the parameter was stripped and
// `persistence.databaseTlsRejectUnauthorized` alone decided whether the
// server's certificate was believed, so a string that said `verify-full`
// and a setting left at its default (off) dialled an UNAUTHENTICATED
// server while the string an operator wrote said the opposite — the very
// "connection string says one thing, the client does another" shape #273
// removed for encryption, left standing for authentication. Now the two
// verify modes mean what libpq means by them:
//
//   * `verify-ca`   — the chain is verified against this process's trust
//     anchors and the host name is NOT checked (libpq's verify-ca checks
//     only that the certificate was issued by a trusted CA);
//   * `verify-full` — the chain AND the host name are verified.
//
// For no sslmode, `require` and `prefer` the setting still decides, both
// halves together, as it always did. The setting can only ADD verification
// to those; it can never take it away from a verify mode. A verify mode
// whose certificate does not verify is a connection `pg` refuses, and at
// start that is `persistence.start()`'s fatal open, STS-STORE-0006, with
// node's own reason ("self-signed certificate", "Hostname/IP does not match
// certificate's altnames") in the message.
//
// **THE TRUST ANCHORS MAY BE THE DATABASE'S OWN (2026-10-12).** `ca`, the
// PEM text of `persistence.databaseTlsCaFile` (`persistence.databaseTlsCa()`
// reads and checks it), goes on the `ssl` option as node's `ca`, which
// REPLACES the default trust store for this connection and no other — so
// the compose stack's self-signed certificate is trusted by the database
// pools and by nothing else this process dials. Empty leaves node's default
// store (with NODE_EXTRA_CA_CERTS). It is text, so it crosses to the
// directory bridge's thread as it is.
//
// `verify-ca` needs a `checkServerIdentity` that checks nothing, because
// node verifies the host name whenever it verifies the chain. A function
// cannot cross to a thread, so the directory bridge's options carry
// `hostnameUnchecked` instead and `common/sync_query_thread.ts` puts the
// function back (`bridgeConnection()`, below).
//
// **AN ADDRESS IS CHECKED AS THAT ADDRESS (#951).** `pg` sets `servername`
// only when the host is not an IP, and it passes no `host` to
// `tls.connect`. The default check then runs against `localhost`, so a
// certificate that names `localhost` was accepted for every address. When
// the host name IS checked, the hook calls `tls.checkServerIdentity` with
// the host from the connection string and ignores the name it was given.
// An IPv6 literal is that address without the brackets `URL.hostname`
// keeps. The function is read at the handshake, so the process-wide check
// (`outbound_tls`, once installed) is what runs, against that host. The
// bridge cannot be posted a function, so the same host goes as `checkHost`
// and the thread puts this hook back.
//
// A PURE FUNCTION with no log line, for `poolMax()`'s reason: this module's
// logger arrives with create(). `refused` carries why a string cannot be
// dialled, and each caller throws it, tagged, on its own logger.
// ---------------------------------------------------------------------------
/**
 * Returns what `pg` is given to dial a connection string the way this driver
 * does.
 *
 * @param url - the connection string
 * @param verifyTls - whether the server's certificate is verified where the
 * string's `sslmode` does not decide it (none, `require`, `prefer`)
 * @param [ca] - PEM text of the certificates trusted for this connection in
 * place of node's default store, or '' for that store
 * @param [engine] - 'postgres' (the default) or 'mariadb' (#677)
 * @param [client] - `{ cert, key }`, the PEM client certificate (chain) and
 * its private key this connection presents (#2254), or null for none
 * @returns `{ connectionString, ssl, refused, verifyChain, verifyHostname }`;
 * `refused` is '' or why the string is not dialled (it would be in the
 * clear, or cannot be told); `verifyChain` and `verifyHostname` say what is
 * checked of the server's certificate
 */
function dialOptions(url, verifyTls, ca, engine, client) {
  const raw = String(url || '');
  const mariadb = engine === 'mariadb';
  // A MariaDB string spells "no TLS" as `ssl=false` or `ssl-mode=DISABLED`
  // (#677); refused for the reason `sslmode=disable` is.
  if (/(^|[?&\s])sslmode\s*=\s*(disable|allow)\b/i.test(raw) ||
      (mariadb &&
       /(^|[?&\s])(ssl\s*=\s*(false|0)|ssl-mode\s*=\s*disabled)\b/i
         .test(raw))) {
    return { connectionString: '', ssl: undefined,
             refused: 'its sslmode asks for a connection in the clear, ' +
                      'which this service never opens; use ' +
                      'sslmode=require, or leave sslmode out',
             verifyChain: false, verifyHostname: false };
  }
  let parsed = null;
  try {
    parsed = new URL(raw);
  } catch (e) {
    // Not a URL: see the header. Carried on the answer rather than logged,
    // because there is no logger here.
    return { connectionString: '', ssl: undefined,
             refused: 'it is not a postgres:// URL (' +
                      (String((e && e.message) || e) || 'not a URL') +
                      '), so whether it would be dialled in the clear ' +
                      'cannot be told; write it as a URL',
             verifyChain: false, verifyHostname: false };
  }
  if (mariadb && !/^(mariadb|mysql):$/i.test(parsed.protocol)) {
    return { connectionString: '', ssl: undefined,
             refused: 'persistence.mode is mariadb and it is not a ' +
                      'mariadb:// URL (' + parsed.protocol + ')',
             verifyChain: false, verifyHostname: false };
  }
  if (!mariadb && !/^postgres(ql)?:$/i.test(parsed.protocol)) {
    return { connectionString: '', ssl: undefined,
             refused: 'it is not a postgres:// URL (' + parsed.protocol +
                      '), so whether it would be dialled in the clear ' +
                      'cannot be told; write it as a URL',
             verifyChain: false, verifyHostname: false };
  }
  // Read before it is stripped: the verify modes decide verification
  // themselves (the header). Lower-cased as the refusal above matches.
  const sslmode = String(parsed.searchParams.get('sslmode') || '')
    .toLowerCase();
  parsed.searchParams.delete('sslmode');
  parsed.searchParams.delete('ssl');
  parsed.searchParams.delete('ssl-mode');
  const verifyChain = sslmode === 'verify-ca' || sslmode === 'verify-full' ||
    !!verifyTls;
  const verifyHostname = sslmode === 'verify-ca' ? false : verifyChain;
  /**
   * @type {{ rejectUnauthorized: boolean, ca?: string,
   *          checkServerIdentity?: Function, checkHost?: string,
   *          cert?: string, key?: string }}
   */
  // `stsOutboundVariant`: the store's row of the outbound gate (#1360,
  // `common/certificate_trust.ts`); node ignores a member it does not know.
  const ssl = /** @type {any} */ ({ rejectUnauthorized: verifyChain,
                                    stsOutboundVariant: 'store' });
  if (ca) {
    // The database's own trust anchors, in place of the default store for
    // this connection only (the header).
    ssl.ca = String(ca);
  }
  if (client && client.cert && client.key) {
    // THE CLIENT CERTIFICATE THIS CONNECTION PRESENTS (#2254): node's own
    // `cert` and `key`, which `pg` and `mysql2` both hand to `tls.connect`
    // as they are. Text, so it crosses to the directory bridge's thread as
    // the trust anchors do. With it the database may authenticate the
    // connection by its certificate alone (pg_hba's `cert`, MariaDB's
    // `REQUIRE X509`), or by the certificate AND the password in the string
    // (`clientcert=verify-full`); which is the database's choice, and the
    // string is dialled as written either way.
    ssl.cert = String(client.cert);
    ssl.key = String(client.key);
  }
  if (verifyChain && !verifyHostname) {
    // libpq's verify-ca: the chain, and no host name. Node checks the host
    // name through this hook whenever it verifies the chain, so answering
    // "no error" is how the check is left out — and only that check. The
    // hook is `knex_store.js`'s, the one the bridge's thread puts back.
    ssl.checkServerIdentity = require('./knex_store').chainOnlyCheck();
  } else if (verifyHostname && parsed.hostname) {
    // The name in the string, not the one `pg` leaves node (#951, above).
    // Anonymous: this module has no logger yet, and the hook runs on the
    // driver's handshake. `_presented` is `localhost` for an address.
    // Brackets are the URL's, not the address a certificate names.
    let host = parsed.hostname;
    if (host.charAt(0) === '[' && host.charAt(host.length - 1) === ']') {
      host = host.slice(1, -1);
    }
    ssl.checkHost = host;
    // `knex_store.js`'s hook, which the bridge's thread is handed back
    // from the same function (#951's review): one place says how the
    // database's name is checked, in every process and thread.
    ssl.checkServerIdentity = require('./knex_store').hostCheck(host);
  }
  return {
    connectionString: parsed.toString(),
    ssl: ssl,
    refused: '',
    verifyChain: verifyChain,
    verifyHostname: verifyHostname
  };
}

// ---------------------------------------------------------------------------
// THE CHANGE LOG'S SEQUENCE MUST BE DENSE (#677, rcbj 2026-11-03).
//
// The pull treats a number it stepped over as a transaction still
// committing and asks for it again for ten minutes
// (`persistence_replication.js`, HOLE_SPAN_LIMIT). That is right for what a
// sequence of INCREMENT 1 and CACHE 1 leaves — one burnt number per
// rollback — and wrong for one that leaves gaps by design: an increment
// above one makes every row a hole, and a cache above one hands each
// session a block it commits out of order, so a reader steps over numbers
// another session will not use for minutes. Neither corrupts the store
// (every applier reads the current row); both turn the pull's hole list
// into noise in which a real late commit is eventually given up on.
//
// So open() REFUSES such a store (STS-STORE-0091), on EVIDENCE only:
// `pg_sequence` is a catalog every role may read, and an answer with no
// row (a server that does not say) is not a reason to refuse.
// `postgres/schema.sql` and SCHEMA_OBJECTS both create `bigserial`, which
// is INCREMENT 1 CACHE 1. Module level, handed the driver's logger, so
// `tests/change_log_jump.js` can ask it of a catalog double.
// ---------------------------------------------------------------------------
function checkChangeLogDense(client, log) {
  log.debug("Entering checkChangeLogDense().");
  log.debug("Leaving checkChangeLogDense().");
  return client.query(
    'SELECT s.seqincrement AS increment, s.seqcache AS cache FROM ' +
    'pg_sequence s WHERE s.seqrelid = ' +
    'to_regclass(pg_get_serial_sequence(\'sts_changes\', \'seq\'))'
  ).then(function (result) {
    const row = ((result && result.rows) || [])[0];
    if (!row) {
      return null;
    }
    const increment = Number(row.increment);
    const cache = Number(row.cache);
    // A row that names neither number is no evidence either: it opens, as
    // no row does. directory_counts' and directory_queries' pg doubles
    // answer every query with a row of their own shape, and NaN was read
    // as a sparse sequence (2026-11-03).
    if (!Number.isFinite(increment) || !Number.isFinite(cache)) {
      return null;
    }
    if (increment === 1 && cache <= 1) {
      return null;
    }
    throw errorCodes.mark(new Error(errorCodes.tag('STS-STORE-0091') +
      'the change log\'s sequence (sts_changes.seq) is INCREMENT ' +
      increment + ' CACHE ' + cache + ', which leaves gaps every reader ' +
      'would wait for. It must be INCREMENT 1 CACHE 1, as ' +
      'postgres/schema.sql creates it: ALTER SEQUENCE ' +
      'sts_changes_seq_seq INCREMENT 1 CACHE 1, as the owner.'),
      'STS-STORE-0091');
  });
}

/**
 * Creates the database persistence driver: PostgreSQL, or (#677) MariaDB
 * with `options.engine` 'mariadb'.
 *
 * A connection pool, a transaction per flush, the change log that several
 * processes coordinate through, and the minted, key, cluster and risk tables.
 * Every connection is TLS; a string whose `sslmode` would dial in the clear
 * is refused (`dialOptions()`, #273).
 * @param options - `url`, the connection string; `log`, the logger;
 * `verifyTls`, whether the server certificate is verified; `tlsCa`, the PEM
 * trust anchors for it or ''; `poolMax`, the pool size; `engine`,
 * 'postgres' (the default) or 'mariadb'; `sqlDialect`, 'native' or
 * 'portable'
 * @returns the driver object, with the methods the persistence contract names
 */
function create(options) {
  const url = options.url;
  const log = options.log;
  // A block claim's fence (#884). Only the driver that writes the status
  // row holds it: the one driver, or the global tier. The cell tier must
  // not treat a lock it does not store as lost, or every publish fails.
  const claimFenceOwner = !!options.claimFenceOwner;
  const claimFences = claimFenceOwner &&
    typeof options.claimFences === 'function' ? options.claimFences : null;

  // The four parameter arrays of RELEASE_CLAIMS_SQL (above, at module level),
  // for `[{ scope, realm, key, reservation }]` (#628). Here for the driver's
  // logger.
  function releaseClaimsParams(rows) {
    log.debug("Entering releaseClaimsParams().");
    const pick = function (name) {
      return rows.map(function (row) {
        return String(row[name] || '');
      });
    };
    log.debug("Leaving releaseClaimsParams().");
    return [pick('scope'), pick('realm'), pick('key'), pick('reservation')];
  }

  // The two helpers of SEALED_VALUE (above, at module level), here for the
  // driver's logger.
  function sealedLike(dekId) {
    log.debug("Entering sealedLike().");
    log.debug("Leaving sealedLike().");
    // `$aes___$`: LIKE's `_` matches either envelope's three letters, and
    // `$_$` either version (2, or 3 for a value bound to its record).
    return '%$aes___$_$' + String(dekId).replace(/[\\%_]/g, '\\$&') + '$%';
  }

  function resealText(text, reseal) {
    log.debug("Entering resealText().");
    let changed = false;
    const out = String(text || '').replace(SEALED_VALUE, function (value) {
      const next = reseal(value);
      if (next) {
        changed = true;
        return next;
      }
      return value;
    });
    log.debug("Leaving resealText().");
    return changed ? out : null;
  }

  // ---------------------------------------------------------------------------
  // MORE COLUMNS THAT HOLD SEALED VALUES (#222), counted and re-sealed beside
  // the four the re-encryption job always walked. A column that holds a
  // sealed value and is NOT on one of these lists is a column whose data key
  // the job counts as unused and destroys — with the value still in it. So a
  // new one joins here in the same change that starts sealing into it.
  //
  //   `table`, the key columns that find one row, the sealed `column`, whether
  //   it is `jsonb`, and the change-log row a re-seal records so that every
  //   process reads the row again.
  // ---------------------------------------------------------------------------
  const EXTRA_SEALED = [
    { table: 'sts_appconfig', keys: ['key'], column: 'value', jsonb: true,
      change: { kind: 'appconfig' } },
    { table: 'sts_realms', keys: ['id'], column: 'overrides', jsonb: true,
      change: { kind: 'realms' } },
    // THE USED-ASSERTION HISTORY's four text columns (`used_assertions.js`):
    // read from the table at every use, so no change-log row is needed.
    { table: 'sts_used_assertions', keys: ['realm', 'key'], column: 'issuer',
      jsonb: false, change: null },
    { table: 'sts_used_assertions', keys: ['realm', 'key'],
      column: 'identifier', jsonb: false, change: null },
    { table: 'sts_used_assertions', keys: ['realm', 'key'],
      column: 'client_id', jsonb: false, change: null },
    { table: 'sts_used_assertions', keys: ['realm', 'key'], column: 'subject',
      jsonb: false, change: null },
    // A MINTED ROW'S NAME, sealed beside its digest key, and the change-log
    // rows that carry it (#222). Only the restore and a change's reader open
    // them, so a re-seal records nothing; the change log is trimmed long
    // before a key is destroyed, and is re-sealed here anyway so that no
    // row ever names a destroyed key.
    { table: 'sts_minted', keys: ['handle', 'realm', 'key'],
      column: 'key_sealed', jsonb: false, change: null },
    { table: 'sts_changes', keys: ['seq'], column: 'key', jsonb: false,
      change: null },
    // THE APPEND-ONLY AUDIT LOG (#1616): COUNTED, NEVER RE-SEALED. This role
    // may not UPDATE `sts_audit`, by design (ASVS 5.0.0 16.4.2), so a row
    // keeps the data key it was sealed under — and because a key is
    // destroyed only on a count of zero (`data_key_rotation.ts`), counting
    // these is what keeps a retired key while an audit row still names it,
    // until retention has aged those rows out (rcbj's decision 6).
    { table: 'sts_audit', keys: ['realm', 'origin', 'seq'], column: 'body',
      jsonb: false, change: null, countOnly: true }
  ];

  // The column as text, for LIKE and for the regular expression.
  function textOf(one) {
    log.debug("Entering textOf().");
    log.debug("Leaving textOf().");
    return one.jsonb ? one.column + '::text' : one.column;
  }

  // Re-seals the rows of one extra column holding values under a DEK, compare
  // and swap per row; resolves how many rows changed.
  function resealExtra(one, like, limit, reseal, tally) {
    log.debug("Entering resealExtra(). " + one.table);
    const keyList = one.keys.join(', ');
    log.debug("Leaving resealExtra().");
    return maintenanceQuery('the re-encryption pass',
                      'SELECT ' + keyList + ', ' + textOf(one) + ' AS v ' +
                      'FROM ' + one.table + ' WHERE ' + textOf(one) +
                      ' LIKE $1 ESCAPE \'\\\' LIMIT $2', [like, limit]
    ).then(function (r) {
      return (r.rows || []).reduce(function (c, row) {
        return c.then(function () {
          const next = resealText(row.v, reseal);
          if (!next) {
            tally.skipped += 1;
            return null;
          }
          const where = one.keys.map(function (k, i) {
            return k + ' = $' + (i + 1);
          }).join(' AND ');
          const n = one.keys.length;
          const cast = one.jsonb ? '::jsonb' : '';
          return maintenanceTransaction('the re-encryption pass',
                                        function (client) {
            return client.query(
              'UPDATE ' + one.table + ' SET ' + one.column + ' = $' +
              (n + 1) + cast + ' WHERE ' + where + ' AND ' + one.column +
              ' = $' + (n + 2) + cast,
              one.keys.map(function (k) { return row[k]; })
                .concat([next, row.v])
            ).then(function (u) {
              if (!u.rowCount) {
                return null;
              }
              tally.other = (tally.other || 0) + 1;
              return one.change
                ? recordChanges(client, [Object.assign({}, one.change)])
                : null;
            });
          });
        });
      }, Promise.resolve());
    });
  }


  // ---------------------------------------------------------------------------
  // THE DIRECTORY'S ENTRIES ARE SEALED (#391 phase 6): `directory_codec.js`
  // turns attributes into the `attrs` blob and the six lookup columns, and
  // back. `entryTier` is the data-key tier this driver's entries are sealed
  // under — `service` for a cell's global database, `cell` otherwise (the
  // service's own key where no cell key is held). The codec reaches the
  // keystore lazily; a driver used where nothing durable seals writes the
  // attributes as they are and the lookups in their keyless form.
  // ---------------------------------------------------------------------------
  const entryCodec = require('./directory_codec').codecFor(
    options.entryTier === 'service' ? 'service' : 'cell');

  // The thirteen values an entry is written with: the seven columns it
  // always had, `attrs` now the sealed blob, then the six lookups.
  // The fourteenth, `dek_keys` (#623): the data keys the row holds values
  // under, from the attributes as written and the blob they were sealed in
  // — so every writer of an entry keeps the re-encryption job's index.
  function entryParams(realmId, dnKey, entry) {
    log.debug("Entering entryParams().");
    const attrs = (entry && entry.attributes) || {};
    const index = entryCodec.index(attrs);
    const sealed = entryCodec.sealAttributes(realmId, dnKey, attrs);
    log.debug("Leaving entryParams().");
    return [realmId, dnKey, entry.dn, JSON.stringify(sealed),
            entry.origin || null, entry.createdAt || null,
            entry.modifiedAt || null,
            JSON.stringify(index.nameKeys), JSON.stringify(index.mailKeys),
            JSON.stringify(index.uuidKeys), JSON.stringify(index.classKeys),
            JSON.stringify(index.valueKeys), JSON.stringify(index.attrNames),
            JSON.stringify(entryCodec.dekKeys(attrs, sealed))];
  }

  // ---------------------------------------------------------------------------
  // THE DIRECTORY FLUSH'S SET-BASED WRITES (2026-10-21): `saveDirectory()`'s
  // entries as fourteen parallel arrays, `entryParams()`'s columns, so one
  // statement carries a whole chunk. Every column is text, the jsonb ones
  // cast in the statement.
  // ---------------------------------------------------------------------------
  const ENTRY_UNNEST =
    'unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], ' +
    '$6::text[], $7::text[], $8::text[], $9::text[], $10::text[], ' +
    '$11::text[], $12::text[], $13::text[], $14::text[]) ' +
    'AS u(r, k, dn, attrs, origin, created, modified, nk, mk, uk, ck, vk, ' +
    'an, dk)';

  function entryColumns(items) {
    log.debug("Entering entryColumns().");
    const columns = [];
    for (let c = 0; c < 14; c++) {
      columns.push([]);
    }
    items.forEach(function (item) {
      const one = entryParams(item.row.realm, item.row.key, item.entry);
      for (let c = 0; c < 14; c++) {
        columns[c].push(one[c] === undefined ? null : one[c]);
      }
    });
    log.debug("Leaving entryColumns().");
    return columns;
  }

  // Merged entries another node already holds, every row of them locked by
  // the flush: one UPDATE per chunk, so order cannot matter.
  function updateEntries(client, items, moved) {
    log.debug("Entering updateEntries(). " + items.length);
    let chain = Promise.resolve();
    for (let at = 0; at < items.length; at += CHANGE_ROWS_PER_STATEMENT) {
      const chunk = items.slice(at, at + CHANGE_ROWS_PER_STATEMENT);
      chain = chain.then(function () {
        chunk.forEach(function (item) {
          moved.push({ realm: item.row.realm, dn: item.row.key, op: 'put' });
        });
        return client.query(
          'UPDATE sts_ldap_entries AS t SET dn = u.dn, ' +
          'attrs = u.attrs::jsonb, origin = u.origin, ' +
          'created_at = u.created, modified_at = u.modified, ' +
          'name_keys = u.nk::jsonb, mail_keys = u.mk::jsonb, ' +
          'uuid_keys = u.uk::jsonb, class_keys = u.ck::jsonb, ' +
          'value_keys = u.vk::jsonb, attr_names = u.an::jsonb, ' +
          'dek_keys = u.dk::jsonb FROM ' + ENTRY_UNNEST + ' ' +
          'WHERE t.realm = u.r AND t.dn_key = u.k', entryColumns(chunk));
      });
    }
    log.debug("Leaving updateEntries().");
    return chain;
  }

  // New entries and blind ones in ONE INSERT per chunk, ordered by key, so
  // the rows nobody has locked yet are locked in one order. A blind row
  // that meets a stored one replaces it; a merged one that does is not
  // written, and is answered in the promise's list. The flush merges it
  // after COMMIT, in a transaction that locks only that row (#447).
  function insertEntries(client, items, moved) {
    log.debug("Entering insertEntries(). " + items.length);
    const lost = [];
    let chain = Promise.resolve();
    for (let at = 0; at < items.length; at += CHANGE_ROWS_PER_STATEMENT) {
      const chunk = items.slice(at, at + CHANGE_ROWS_PER_STATEMENT);
      chain = chain.then(function () {
        const params = entryColumns(chunk);
        params.push(chunk.filter(function (item) {
          return item.blind;
        }).map(function (item) {
          return String(item.row.realm) + '\n' + String(item.row.key);
        }));
        return client.query(
          'INSERT INTO sts_ldap_entries ' +
          '  (realm, dn_key, dn, attrs, origin, created_at, modified_at, ' +
          '   name_keys, mail_keys, uuid_keys, class_keys, value_keys, ' +
          '   attr_names, dek_keys) ' +
          'SELECT u.r, u.k, u.dn, u.attrs::jsonb, u.origin, u.created, ' +
          'u.modified, u.nk::jsonb, u.mk::jsonb, u.uk::jsonb, u.ck::jsonb, ' +
          'u.vk::jsonb, u.an::jsonb, u.dk::jsonb FROM ' + ENTRY_UNNEST + ' ' +
          'ORDER BY u.r, u.k ' +
          'ON CONFLICT (realm, dn_key) DO UPDATE SET ' +
          '  dn = EXCLUDED.dn, attrs = EXCLUDED.attrs, ' +
          '  origin = EXCLUDED.origin, created_at = EXCLUDED.created_at, ' +
          '  modified_at = EXCLUDED.modified_at, ' +
          '  name_keys = EXCLUDED.name_keys, ' +
          '  mail_keys = EXCLUDED.mail_keys, ' +
          '  uuid_keys = EXCLUDED.uuid_keys, ' +
          '  class_keys = EXCLUDED.class_keys, ' +
          '  value_keys = EXCLUDED.value_keys, ' +
          '  attr_names = EXCLUDED.attr_names, ' +
          '  dek_keys = EXCLUDED.dek_keys ' +
          'WHERE sts_ldap_entries.realm || E\'\\n\' || ' +
          'sts_ldap_entries.dn_key = ANY($15::text[]) ' +
          'RETURNING realm, dn_key', params
        ).then(function (r) {
          const written = new Set((r && r.rows || []).map(function (one) {
            return String(one.realm) + '\n' + String(one.dn_key);
          }));
          chunk.forEach(function (item) {
            const id = String(item.row.realm) + '\n' + String(item.row.key);
            // **`row.key` AND NOT `row.entry.dn` (2026-09-07)**: a change
            // row is a pointer the receiver dereferences by the NORMALISED
            // dn, which is the key.
            if (item.blind || written.has(id)) {
              moved.push({ realm: item.row.realm, dn: item.row.key,
                           op: 'put' });
            } else {
              lost.push(item.row);
            }
          });
        });
      });
    }
    log.debug("Leaving insertEntries().");
    return chain.then(function () {
      return lost;
    });
  }

  // -----------------------------------------------------------------------
  // WHETHER THE STORE LISTS A REALM AS REMOVED (#2621): no `sts_realms` row
  // and a tombstone in `sts_audit_realm_gone`. `removed_realm_rows.js`
  // argues why both, and why it is asked only for a merged row that does
  // not open and a realm this process still holds live.
  //
  // ON THE FLUSH'S OWN CONNECTION, inside its transaction, under a
  // SAVEPOINT: a statement that fails in PostgreSQL aborts the whole
  // transaction, and a store without the table (an older schema, a role
  // that cannot read it) must cost the probe, never the flush. A failure
  // answers false — the row then throws STS-STORE-0072 as before.
  //
  // `registryProbe`, when set, is asked instead (`setRegistryProbe()`): the
  // tiered driver sets it on the CELL driver, whose own `sts_realms` is not
  // the registry, to ask the global one.
  // -----------------------------------------------------------------------
  let registryProbe = null;

  function realmGoneInStore(client, realmId) {
    log.debug("Entering realmGoneInStore(). " + realmId);
    if (registryProbe) {
      log.debug("Leaving realmGoneInStore(). Asking the registry's driver.");
      return Promise.resolve(registryProbe(String(realmId)));
    }
    let gone = false;
    log.debug("Leaving realmGoneInStore().");
    return client.query('SAVEPOINT sts_realm_gone').then(function () {
      return client.query(removedRealmRows.REGISTRY_GONE_SQL.postgres,
                          [String(realmId)]);
    }).then(function (r) {
      gone = removedRealmRows.goneOfRow((r && r.rows || [])[0]);
      return client.query('RELEASE SAVEPOINT sts_realm_gone');
    }).then(function () {
      return gone;
    }, function (e) {
      log.debug("Caught in realmGoneInStore(): " + ((e && e.message) || e));
      return client.query('ROLLBACK TO SAVEPOINT sts_realm_gone')
        .then(function () {
          return false;
        }, function (again) {
          // The transaction is then lost anyway; the row's own throw is
          // what the caller reports, and the flush is retried as before.
          log.debug("Caught in realmGoneInStore(): " +
                    ((again && again.message) || again));
          return false;
        });
    });
  }

  // -----------------------------------------------------------------------
  // A MERGED INSERT THAT LOST, MERGED AFTER THE FLUSH HAS COMMITTED (#447).
  //
  // The flush's transaction already holds every other row it locked, in
  // primary-key order. Locking this row in there takes a lock out of that
  // order. The 2026-10-05 single-node run deadlocked a flush's ordered
  // `SELECT … ORDER BY realm, dn_key FOR UPDATE` against this single-row
  // statement: each held a row the other was waiting to lock. This
  // transaction holds nothing else. It locks this one row, merges, and
  // writes. One row is an order, and a transaction that waits only on it
  // holds nothing a flush needs while that flush waits on another row.
  //
  // A row that is gone is inserted. One that appears between the look and
  // the insert is written as this process has it — the second look the
  // per-row path took, so a row that keeps moving cannot loop — and that
  // write is still the only directory row this transaction locks.
  // -----------------------------------------------------------------------
  function mergeLostRow(client, row, outcomes) {
    log.debug("Entering mergeLostRow().");
    const updateSql = 'UPDATE sts_ldap_entries SET dn = $3, attrs = ' +
      '$4::jsonb, origin = $5, created_at = $6, modified_at = $7, ' +
      'name_keys = $8::jsonb, mail_keys = $9::jsonb, uuid_keys = ' +
      '$10::jsonb, class_keys = $11::jsonb, value_keys = $12::jsonb, ' +
      'attr_names = $13::jsonb, dek_keys = $14::jsonb ' +
      'WHERE realm = $1 AND dn_key = $2';
    return client.query(
      'SELECT realm, dn_key, dn, attrs, origin, created_at, ' +
      'modified_at FROM sts_ldap_entries ' +
      'WHERE realm = $1 AND dn_key = $2 FOR UPDATE',
      [row.realm, row.key]
    ).then(function (found) {
      const now = (found.rows || [])[0];
      // A REMOVED REALM'S ROW IS SUPERSEDED, not a failure (#2597): its
      // data key went with the realm and the removal deletes it — removed
      // here, or in the store before this process heard (#2621), asked on
      // this transaction, which holds the row's lock.
      return (now ? removedRealmRows.openOrSuperseded(entryFromRow, now,
        removedRealmRows.storeAsker(function (realmId) {
          return realmGoneInStore(client, realmId);
        })) : Promise.resolve(null)).then(function (opened) {
        return { now: now, theirs: opened };
      }, function (e) {
        // The row does not open (STS-STORE-0072). saveDirectory() reads
        // the data keys again and retries the flush once. This transaction
        // rolls back with the throw, which is the whole result.
        log.debug("Caught in mergeLostRow(): " + ((e && e.message) || e));
        log.debug("Leaving mergeLostRow(). The row does not open.");
        throw e;
      });
    }).then(function (read) {
      const theirs = read.theirs;
      let base = null;
      try {
        base = row.base ? JSON.parse(row.base) : null;
      } catch (e) {
        // The flush's own base does not parse: thrown, as it always was,
        // and this transaction rolls back with it.
        log.debug("Caught in mergeLostRow(): " + ((e && e.message) || e));
        log.debug("Leaving mergeLostRow(). The base does not parse.");
        throw e;
      }
      // The flush may have recorded a merge against an empty row. Forget
      // it: the row that committed is the one this merge is about.
      for (let i = outcomes.length - 1; i >= 0; i--) {
        if (outcomes[i].realm === row.realm &&
            outcomes[i].key === row.key) {
          outcomes.splice(i, 1);
        }
      }
      if (theirs === removedRealmRows.SUPERSEDED) {
        log.debug("Leaving mergeLostRow(). Its realm was removed.");
        return null;
      }
      const verdict = directoryMerge.mergeEntry(base, row.entry, theirs,
                                                row.guard);
      if (verdict.outcome === 'theirs' || verdict.outcome === 'deleted') {
        outcomes.push({ realm: row.realm, key: row.key,
                        outcome: verdict.outcome, entry: verdict.entry,
                        conflicts: verdict.conflicts });
        log.debug("Leaving mergeLostRow(). The stored row stands.");
        return null;
      }
      if (verdict.outcome === 'merged') {
        outcomes.push({ realm: row.realm, key: row.key,
                        outcome: 'merged', entry: verdict.entry,
                        conflicts: verdict.conflicts });
      }
      // After the two outcomes that do not write: a deleted verdict has no
      // entry, and entryParams() reads entry.dn.
      const values = entryParams(row.realm, row.key, verdict.entry);
      let written = null;
      if (theirs) {
        written = client.query(updateSql, values);
      } else {
        written = client.query(
          'INSERT INTO sts_ldap_entries ' +
          '  (realm, dn_key, dn, attrs, origin, created_at, modified_at, ' +
          '   name_keys, mail_keys, uuid_keys, class_keys, value_keys, ' +
          '   attr_names, dek_keys) ' +
          'VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8::jsonb, ' +
          '$9::jsonb, $10::jsonb, $11::jsonb, $12::jsonb, $13::jsonb, ' +
          '$14::jsonb) ON CONFLICT (realm, dn_key) DO NOTHING',
          values
        ).then(function (r) {
          if (r && r.rowCount) {
            return null;
          }
          return client.query(updateSql, values);
        });
      }
      return written.then(function () {
        return recordChanges(client, [{ kind: 'directory',
                                        realm: row.realm, key: row.key }]);
      }).then(function () {
        log.debug("Leaving mergeLostRow().");
        return null;
      });
    });
  }

  // A stored row's entry, its attributes opened. THROWS where the blob does
  // not open: an entry this process cannot read must not be taken for one
  // that is absent — the applier would remove it, and a merge would write
  // over it.
  function entryFromRow(row) {
    log.debug("Entering entryFromRow().");
    const attrs = entryCodec.openAttributes(row.dn_key, row.attrs);
    if (attrs === null) {
      log.debug("Leaving entryFromRow(). Does not open.");
      throw errorCodes.mark(new Error(errorCodes.tag('STS-STORE-0072') +
        'the directory entry ' + row.dn_key + ' in the "' + row.realm +
        '" realm is sealed and does not open in this process.'),
        'STS-STORE-0072');
    }
    log.debug("Leaving entryFromRow().");
    return {
      dn: row.dn,
      attributes: attrs,
      origin: row.origin || undefined,
      createdAt: row.created_at || null,
      modifiedAt: row.modified_at || row.created_at || null
    };
  }

  // ---------------------------------------------------------------------------
  // WHAT A SEALED ENTRY HOLDS UNDER WHICH DATA KEY, which SQL cannot see
  // (#391 phase 6): an entry's blob is under the realm's `directory` key, and
  // INSIDE it are the per-attribute values sealed under their own keys (a
  // TOTP secret, Kerberos keys, a client secret). Until #623 the directory
  // was WALKED for it — every row, opened on the front process, twice an
  // hour while any key was superseded. Since #623 (schema version 17) every
  // writer records the keys beside the blob, in `dek_keys`, and the counts
  // are kept by triggers; what is left to open is a row written before the
  // column existed (`dek_keys IS NULL`), once, a bounded batch at a time.
  // ---------------------------------------------------------------------------
  // How many rows one statement of the index's catch-up, or of a re-seal,
  // reads.
  const SEALED_PAGE = 500;
  // -------------------------------------------------------------------------
  // THE MAINTENANCE PASSES WAIT FOR A CONNECTION RATHER THAN FAIL (2026-10-02).
  // The pool's five-second wait is for a REQUEST, which is answered 503 rather
  // than left hanging (POOL_FLOOR's note). The re-encryption pass and the
  // data-key count are scheduler jobs walking every sealed row, and one query
  // that met a full pool failed the whole pass: in single-node, with the bulk
  // loads flushing thousands of entries through the front process beside it,
  // `keys.data-key-reencrypt` ran 36 s and then failed on "timeout exceeded
  // when trying to connect" (sts_data_keys, locally and in CI run
  // 36967212793). A connect timeout is retried here, four times, one, two,
  // three and four seconds apart; any other error is the caller's at once.
  // Since #326 the pool is Knex's and the wait that ran out is its
  // `KnexTimeoutError` ("Timeout acquiring a connection"); `knex_store.js`'s
  // `timedOutWaiting()` is the one place that knows its spelling.
  // Safe to repeat: every write these passes make is a compare-and-swap on
  // the value it read. A bounded loop inside one operation, not a timer that
  // re-arms (tests/no_periodic_timers.js).
  // -------------------------------------------------------------------------
  const MAINTENANCE_CONNECT_RETRIES = 4;
  // How many of one maintenance pass's queries may be in flight at once.
  const MAINTENANCE_CONCURRENCY = 2;

  // `items` through `fn`, at most `width` at a time, the answers in order.
  async function inTurns(items, width, fn) {
    log.debug("Entering inTurns(). " + items.length);
    const out = new Array(items.length);
    let next = 0;
    const lanes = [];
    for (let lane = 0; lane < Math.max(1, width); lane++) {
      lanes.push((async function () {
        while (next < items.length) {
          const at = next++;
          out[at] = await fn(items[at], at);
        }
      })());
    }
    await Promise.all(lanes);
    log.debug("Leaving inTurns().");
    return out;
  }

  function connectTimedOut(e) {
    log.debug("Entering connectTimedOut().");
    log.debug("Leaving connectTimedOut().");
    return knexStore.timedOutWaiting(e);
  }

  async function maintenance(what, fn) {
    log.debug("Entering maintenance(). " + what);
    for (let attempt = 0; ; attempt++) {
      try {
        const out = await fn();
        log.debug("Leaving maintenance().");
        return out;
      } catch (e) {
        log.debug("Caught in maintenance(): " + ((e && e.message) || e));
        if (!connectTimedOut(e) || attempt >= MAINTENANCE_CONNECT_RETRIES) {
          log.debug("Leaving maintenance(). Failed.");
          throw e;
        }
        log.info('persistence: ' + what + ' waited for a database ' +
                 'connection and got none; trying again in ' +
                 (attempt + 1) + ' s.');
        await new Promise(function (resolve) {
          setTimeout(resolve, 1000 * (attempt + 1));
        });
      }
    }
  }

  function maintenanceQuery(what, sql, params) {
    log.debug("Entering maintenanceQuery().");
    log.debug("Leaving maintenanceQuery().");
    return maintenance(what, function () {
      return pool.query(sql, params);
    });
  }

  function maintenanceTransaction(what, fn) {
    log.debug("Entering maintenanceTransaction().");
    log.debug("Leaving maintenanceTransaction().");
    return maintenance(what, function () {
      return withTransaction(fn);
    });
  }

  // The text of a stored row's attributes, its blob opened (#623), for
  // `dek_keys`. A blob that does not open counts for its own key only — it
  // is still sealed under it, and what is inside cannot be known here —
  // which is what the walk this replaced counted.
  // Null where the blob does not open, so the caller may first read the
  // data-key rows again (a realm created a moment ago elsewhere).
  function openedOfRow(row) {
    log.debug("Entering openedOfRow().");
    const crypto = require('../common/crypto');
    const keystore = require('../common/keystore');
    const stored = row.attrs;
    if (typeof stored === 'string' && crypto.isEncryptedWithKek(stored)) {
      const text = keystore.open(stored, 'directory');
      log.debug("Leaving openedOfRow(). Sealed.");
      return text === undefined ? null : text;
    }
    log.debug("Leaving openedOfRow(). Plain.");
    return JSON.stringify(stored || {});
  }

  // Whether any entry's data keys are not yet known: one probe of the
  // partial index, whatever the directory's size. ORDER BY the index's own
  // key and LIMIT 1, not EXISTS: the planner drops an EXISTS's ordering, and
  // with statistics from before the catch-up (most rows NULL) it chose a
  // sequential scan — which, once none is NULL, reads the whole table.
  function unindexedRemain() {
    log.debug("Entering unindexedRemain().");
    if (directoryStore) {
      // No MariaDB entry was ever written without its keys
      // (`directory_portable.js`), and asking would be a scan.
      log.debug("Leaving unindexedRemain(). MariaDB.");
      return Promise.resolve(false);
    }
    log.debug("Leaving unindexedRemain().");
    return maintenanceQuery('the data-key index',
      'SELECT 1 AS remain FROM sts_ldap_entries WHERE dek_keys IS NULL ' +
      'ORDER BY realm, dn_key LIMIT 1', []).then(function (r) {
      return ((r && r.rows) || []).length > 0;
    });
  }

  // ---------------------------------------------------------------------------
  // THE DATA-KEY INDEX CAUGHT UP (#623): the entries written before
  // `dek_keys` existed, read through the partial index in key order, opened,
  // and given their keys — a page at a time, yielding to the event loop
  // between pages, until the page is short or `budgetMs` is spent. Every
  // entry written since has its keys already, so on a store built at
  // version 17 this is one probe; on an older store it is the walk the jobs
  // did every hour, done ONCE, spread over a few passes.
  //
  // COMPARE AND SET: a row is given its keys only while it still reads NULL
  // and still holds the blob they were read from — a writer that changed
  // it in between has written its own keys (or, an older build of this
  // service, a blob these keys do not describe), and wins.
  // ---------------------------------------------------------------------------
  async function indexSealedEntries(budgetMs) {
    log.debug("Entering indexSealedEntries().");
    if (directoryStore) {
      // Nothing to catch up on MariaDB (unindexedRemain()).
      log.debug("Leaving indexSealedEntries(). MariaDB.");
      return { indexed: 0, remaining: false };
    }
    const started = Date.now();
    const budget = Math.max(0, Number(budgetMs) || 0);
    let afterRealm = '';
    let afterKey = '';
    let indexed = 0;
    let more = true;
    let reread = false;
    while (more && Date.now() - started < budget) {
      const r = await maintenanceQuery('the data-key index',
        'SELECT realm, dn_key, attrs FROM sts_ldap_entries WHERE dek_keys ' +
        'IS NULL AND (realm, dn_key) > ($1, $2) ORDER BY realm, dn_key ' +
        'LIMIT $3', [afterRealm, afterKey, SEALED_PAGE]);
      const rows = (r && r.rows) || [];
      more = rows.length === SEALED_PAGE;
      if (!rows.length) {
        break;
      }
      const last = rows[rows.length - 1];
      afterRealm = last.realm;
      afterKey = last.dn_key;
      let opened = rows.map(openedOfRow);
      if (opened.indexOf(null) >= 0 && !reread) {
        // A blob that does not open may be under a data key this process
        // has not read yet; read them once a pass, and try again.
        reread = true;
        await require('../common/keystore').refreshDekRows();
        opened = rows.map(openedOfRow);
      }
      const u = await maintenanceQuery('the data-key index',
        'UPDATE sts_ldap_entries AS e SET dek_keys = u.k::jsonb FROM ' +
        'unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS ' +
        'u(r, d, a, k) WHERE e.realm = u.r AND e.dn_key = u.d AND ' +
        'e.dek_keys IS NULL AND e.attrs = u.a::jsonb',
        [rows.map(function (row) { return String(row.realm); }),
         rows.map(function (row) { return String(row.dn_key); }),
         rows.map(function (row) { return JSON.stringify(row.attrs); }),
         rows.map(function (row, i) {
           return JSON.stringify(entryCodec.dekKeys(opened[i], row.attrs));
         })]);
      indexed += Number(u && u.rowCount) || 0;
      // The opening above is this process's CPU: a page, then the event
      // loop, so a request is never behind more than one page of it.
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
    }
    const remaining = await unindexedRemain();
    if (indexed) {
      log.info('persistence: the directory\'s data-key index caught up ' +
               indexed + ' entr' + (indexed === 1 ? 'y' : 'ies') +
               ' written before it existed (#623)' +
               (remaining ? '; more remain for the next pass.' : '; it is ' +
                'complete.'));
    }
    log.debug("Leaving indexSealedEntries(). " + indexed + ".");
    return { indexed: indexed, remaining: remaining };
  }

  // ---------------------------------------------------------------------------
  // THE `grantinggroup` KEYS OF ENTRIES WRITTEN BEFORE #1306, ONCE (#1311):
  // `granting_index_backfill.js` is the walk and its argument; these are
  // PostgreSQL's statements for it (MariaDB's are `directory_portable.js`'s).
  // A page is the next rows by the primary key, the sealed attributes and
  // the held `value_keys` handed back only for a row whose clear
  // `attr_names` names a granting attribute; a write is compare-and-set on
  // the blob read, `value_keys` only, and logs no change.
  // ---------------------------------------------------------------------------
  // ONE SET OF STATEMENTS PER WALK (#1395): `walker` is the walk's module —
  // its handle, mark and cursor keys, candidate attributes and label
  // (`granting_index_backfill.js`, `fold_index_backfill.js`).
  function backfillOps(walker) {
    log.debug("Entering backfillOps(). " + walker.HANDLE);
    const step = walker.LABEL;
    log.debug("Leaving backfillOps().");
    return {
      label: walker.LABEL,
      skippedCode: walker.SKIPPED_CODE,
      readState: function () {
        log.debug("Entering grantingOps.readState().");
        log.debug("Leaving grantingOps.readState().");
        return maintenanceQuery(step,
          'SELECT index_key, key FROM sts_minted_index WHERE handle = $1 AND ' +
          'realm = \'\' AND index_key = ANY($2::text[])',
          [walker.HANDLE,
           [walker.MARK_KEY, walker.CURSOR_KEY]]
        ).then(function (r) {
          const rows = (r && r.rows) || [];
          const mark = rows.some(function (row) {
            return row.index_key === walker.MARK_KEY;
          });
          const at = rows.filter(function (row) {
            return row.index_key === walker.CURSOR_KEY;
          })[0];
          return { done: mark,
                   cursor: at ? grantingBackfill.cursorOf(at.key) : null };
        });
      },
      readPage: function (cursor, limit) {
        log.debug("Entering grantingOps.readPage().");
        log.debug("Leaving grantingOps.readPage().");
        return maintenanceQuery(step,
          'SELECT realm, dn_key, CASE WHEN attr_names ?| $3::text[] THEN ' +
          'attrs END AS attrs, CASE WHEN attr_names ?| $3::text[] THEN ' +
          'value_keys END AS value_keys FROM sts_ldap_entries WHERE ' +
          '(realm, dn_key) > ($1, $2) ORDER BY realm, dn_key LIMIT $4',
          [cursor ? cursor.realm : '', cursor ? cursor.dnKey : '',
           walker.ATTRIBUTES.slice(), limit]
        ).then(function (r) {
          return (r && r.rows) || [];
        });
      },
      writeKeys: function (items) {
        log.debug("Entering grantingOps.writeKeys(). " + items.length);
        log.debug("Leaving grantingOps.writeKeys().");
        return maintenanceQuery(step,
          'UPDATE sts_ldap_entries AS e SET value_keys = u.v::jsonb FROM ' +
          'unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS ' +
          'u(r, d, a, v) WHERE e.realm = u.r AND e.dn_key = u.d AND ' +
          'e.attrs = u.a::jsonb',
          [items.map(function (one) { return one.realm; }),
           items.map(function (one) { return one.dnKey; }),
           items.map(function (one) { return JSON.stringify(one.attrs); }),
           items.map(function (one) { return JSON.stringify(one.valueKeys); })]
        ).then(function (u) {
          return Number(u && u.rowCount) || 0;
        });
      },
      saveCursor: function (realmId, dnKey) {
        log.debug("Entering grantingOps.saveCursor().");
        log.debug("Leaving grantingOps.saveCursor().");
        return maintenanceTransaction(step,
                                      function (client) {
          return client.query(
            'DELETE FROM sts_minted_index WHERE handle = $1 AND realm = \'\' ' +
            'AND index_key = $2',
            [walker.HANDLE, walker.CURSOR_KEY]
          ).then(function () {
            return client.query(
              'INSERT INTO sts_minted_index (handle, realm, index_key, key) ' +
              'VALUES ($1, \'\', $2, $3) ON CONFLICT DO NOTHING',
              [walker.HANDLE, walker.CURSOR_KEY,
               grantingBackfill.cursorValue(realmId, dnKey)]);
          });
        });
      },
      saveDone: function () {
        log.debug("Entering grantingOps.saveDone().");
        log.debug("Leaving grantingOps.saveDone().");
        return maintenanceTransaction(step,
                                      function (client) {
          return client.query(
            'INSERT INTO sts_minted_index (handle, realm, index_key, key) ' +
            'VALUES ($1, \'\', $2, $2) ON CONFLICT DO NOTHING',
            [walker.HANDLE, walker.MARK_KEY]
          ).then(function () {
            return client.query(
              'DELETE FROM sts_minted_index WHERE handle = $1 AND realm = ' +
              '\'\' AND index_key = $2',
              [walker.HANDLE, walker.CURSOR_KEY]);
          });
        });
      },
      open: function (row) {
        log.debug("Entering grantingOps.open().");
        log.debug("Leaving grantingOps.open().");
        return entryCodec.openAttributes(row.dn_key, row.attrs);
      }
    };
  }
  const grantingOps = backfillOps(grantingBackfill);
  const foldOps = backfillOps(foldBackfill);

  // ---------------------------------------------------------------------------
  // WHAT THE DIRECTORY HOLDS UNDER EACH DATA KEY, READ (#623): the counters
  // the triggers keep, for the keys asked (`wanted`, a Set) or every key.
  // REFUSED while any entry's keys are not known: a count missing them
  // could read 0 for a key still in use, and a key is destroyed on 0.
  // ---------------------------------------------------------------------------
  function directoryDekCounts(wanted) {
    log.debug("Entering directoryDekCounts().");
    if (directoryStore) {
      log.debug("Leaving directoryDekCounts(). MariaDB.");
      return directoryStore.directoryDekCounts(wanted);
    }
    const ids = wanted ? Array.from(wanted).map(String) : null;
    log.debug("Leaving directoryDekCounts().");
    return unindexedRemain().then(function (remain) {
      if (remain) {
        log.debug("directoryDekCounts(): entries are not yet indexed.");
        throw errorCodes.mark(new Error(errorCodes.tag('STS-STORE-0080') +
          'the directory holds entries whose data keys are not yet known ' +
          '(written before schema version 17); they are being indexed, and ' +
          'until they are, what is sealed under a data key is not counted.'),
          'STS-STORE-0080');
      }
      return maintenanceQuery('the data-key count',
        // A key's shards SUMMED (#630): one shard alone is not a count.
        ids ? 'SELECT dek_id, sum(n) AS n FROM sts_ldap_dek_counts WHERE ' +
              'dek_id = ANY($1::text[]) GROUP BY dek_id'
            : 'SELECT dek_id, sum(n) AS n FROM sts_ldap_dek_counts GROUP BY ' +
              'dek_id',
        ids ? [ids] : []);
    }).then(function (r) {
      const counts = {};
      ((r && r.rows) || []).forEach(function (row) {
        counts[String(row.dek_id)] = Number(row.n) || 0;
      });
      return counts;
    }, function (e) {
      if (errorCodes.codeOf(e) !== 'STS-STORE-0080') {
        log.error(errorCodes.tag('STS-STORE-0073') + 'persistence: the ' +
                  'directory\'s data-key counts could not be read: ' +
                  ((e && e.message) || e));
      }
      throw e;
    });
  }

  // RISK ROWS (#62) in the shapes `risk/risk_store.ts` works in: camelCase,
  // times as numbers, an `inet` as its text.
  function riskDatasetFrom(r) {
    log.debug("Entering riskDatasetFrom().");
    log.debug("Leaving riskDatasetFrom().");
    return { realm: r.realm, dataset: r.dataset, kind: r.kind,
             activeVersion: r.active_version,
             previousVersion: r.previous_version, state: r.state,
             updatedAt: Number(r.updated_at) || 0 };
  }

  function riskVersionFrom(r) {
    log.debug("Entering riskVersionFrom().");
    log.debug("Leaving riskVersionFrom().");
    return { realm: r.realm, dataset: r.dataset, version: r.version,
             format: r.format, provider: r.provider, licence: r.licence,
             attribution: r.attribution, source: r.source,
             sourceUri: r.source_uri, sha256: r.sha256,
             byteCount: Number(r.byte_count) || 0,
             rowCount: Number(r.row_count) || 0,
             parameters: r.parameters || {},
             verification: r.verification,
             publishedAt: Number(r.published_at) || 0,
             nextUpdateAt: Number(r.next_update_at) || 0,
             fetchedAt: Number(r.fetched_at) || 0,
             loadedAt: Number(r.loaded_at) || 0,
             activatedAt: Number(r.activated_at) || 0,
             supersededAt: Number(r.superseded_at) || 0,
             rowsDeletedAt: Number(r.rows_deleted_at) || 0,
             state: r.state, refusal: r.refusal, errorCode: r.error_code,
             origin: r.origin };
  }

  function riskRangeFrom(kind, r) {
    log.debug("Entering riskRangeFrom(). kind=" + kind);
    const out = { start: String(r.range_start), end: String(r.range_end) };
    if (kind === 'geo') {
      Object.assign(out, {
        locationId: Number(r.location_id) || 0, continent: r.continent,
        country: r.country, subdivision: r.subdivision, city: r.city,
        registeredCountry: r.registered_country,
        latitude: r.latitude === null ? null : Number(r.latitude),
        longitude: r.longitude === null ? null : Number(r.longitude),
        accuracyKm: Number(r.accuracy_km) || 0,
        anonymousProxy: !!r.anonymous_proxy, satellite: !!r.satellite });
    } else if (kind === 'asn') {
      Object.assign(out, { asn: Number(r.asn) || 0, asOrg: r.as_org,
                           asDomain: r.as_domain });
    } else {
      Object.assign(out, { category: r.category, note: r.note });
    }
    log.debug("Leaving riskRangeFrom().");
    return out;
  }

  function riskFailureFrom(r) {
    log.debug("Entering riskFailureFrom().");
    log.debug("Leaving riskFailureFrom().");
    return { id: String(r.id), realm: r.realm, at: Number(r.at) || 0,
             door: r.door, subject: r.subject, nameHmac: r.name_hmac,
             addressSealed: r.address_sealed,
             addressPrefix: String(r.address_prefix),
             asn: Number(r.asn) || 0, errorCode: r.error_code,
             origin: r.origin };
  }

  // A stored used-assertion row in the shape `common/used_assertions.js` works
  // in. `bigint` columns arrive from `pg` as STRINGS, because a 64-bit integer
  // does not fit a double in general; every time here does, so they are
  // numbers from here on.
  function usedRowFrom(row) {
    log.debug("Entering usedRowFrom().");
    log.debug("Leaving usedRowFrom().");
    return {
      format: row.format, use: row.used_as, issuer: row.issuer,
      identifier: row.identifier, clientId: row.client_id,
      subject: row.subject, state: row.state, origin: row.origin,
      usedAt: Number(row.used_at) || 0, spentAt: Number(row.spent_at) || 0,
      expiresAt: Number(row.expires_at) || 0
    };
  }

  if (!url) {
    // ---------------------------------------------------------------------
    // ONLY REACHABLE BY SETTING IT EMPTY ON PURPOSE, since 2026-08-27.
    //
    // `persistence.databaseUrl` has a default now — the local development
    // string that matches this repository's docker-compose.yml — so the
    // ordinary "I turned postgres on and configured nothing" run no longer
    // arrives here; it attempts a connection to localhost and reports what
    // that says, with persistence.js naming this setting on the way past.
    // See the block above that row in common/config.js for why the empty
    // default was the wrong call and what replacing it cost.
    //
    // The check is KEPT because an operator can still write `databaseUrl: ''`
    // or `STS_DATABASE_URL=`, and "postgres mode with no connection string" is
    // a clearer thing to be told than whatever `pg` makes of an empty one.
    // Thrown from create() rather than open(), so persistence.js's one catch
    // reports it before anything has been restored.
    // ---------------------------------------------------------------------
    throw new Error(errorCodes.tag('STS-STORE-0027') +
                    'persistence.mode is "postgres" but ' +
                    'persistence.databaseUrl is empty — it has been set to ' +
                    'nothing explicitly, since it has a default. Set it, or ' +
                    'STS_DATABASE_URL, to a connection string ' +
                    '(postgres://user:password@host:5432/database), or unset ' +
                    'it to fall back to the local development default.');
  }

  // THE ONE DOOR (#326): every connection below is made by Knex, in
  // `knex_store.js`, which is the only module that loads `knex` and the only
  // way `pg` (Knex's driver) is reached. REQUIRED HERE, in create(), and
  // `knex_store.js` loads Knex lazily in its turn: a person running
  // `persistence.mode=ldif` — or the default memory mode, which is everybody
  // who has not asked for any of this — must not be stopped by the absence of
  // either package. A missing one is STS-STORE-0028, thrown by the first
  // `openPool()` below, inside create(), where it always was.
  const knexStore = require('./knex_store');

  // THE DIALECT (#677): ordinary statements are built ONCE with the Knex
  // query builder and compiled here for this engine; the engine's own
  // pieces (the statement clock, a JSON cast) are its fragments. A compiled
  // statement is text and values, sent on the same connections and inside
  // the same held-connection transactions as every hand-written statement.
  // `persistence/sql_dialect.js` argues it.
  // THE ENGINE (#677): PostgreSQL, or MariaDB — one driver, the statements
  // compiled for it (`sql_dialect.js`) and the coordination that needs
  // PostgreSQL's features in its portable form (`cluster_portable.js`).
  const engine = options.engine === 'mariadb' ? 'mariadb' : 'postgres';
  const dialect = sqlDialect.forEngine(engine);
  const kx = dialect.kx;

  // ---------------------------------------------------------------------
  // TLS, AND THE TWO HALVES OF IT THAT LIVE IN DIFFERENT PLACES.
  //
  // ENCRYPTION is ALWAYS ON (#273): `dialOptions()` dials every string over
  // TLS and refuses one whose `sslmode` says `disable` or `allow`, or that
  // it cannot read. The compose stack's database refuses a plaintext
  // connection as well, because every `host` rule in its pg_hba.conf is
  // `hostssl`, but it is no longer the only thing that does.
  //
  // TRUST is not expressible in a connection string as far as `pg` is
  // concerned: `rejectUnauthorized` is a TLS option. So it is a setting, and
  // it is applied HERE rather than pushed into the URL, where it would be
  // silently ignored.
  //
  // `sslmode=disable` is REFUSED rather than overridden: passing `ssl` to
  // `pg` would turn TLS on whatever the URL said, and a connection string
  // saying one thing while the client does another is the shape of bug this
  // whole change exists to remove — so the string is not dialled at all, and
  // the start fails saying why (persistence.start() is the one fatal open).
  // `dialOptions()`, above create(), is the one reading of it (#98): this
  // driver's pools and an out-of-process tool dial the same way.
  const tlsCa = String(options.tlsCa || '');
  // The client certificate and key (#2254), PEM, or null: `let`, because a
  // renewed pair replaces it (`useClientCertificate()`).
  let tlsClient = options.tlsClient && options.tlsClient.cert &&
    options.tlsClient.key
    ? { cert: String(options.tlsClient.cert),
        key: String(options.tlsClient.key) } : null;
  const dial = dialOptions(url, options.verifyTls, tlsCa, engine, tlsClient);
  if (dial.refused) {
    throw new Error(errorCodes.tag('STS-STORE-0078') +
                    'persistence: the database connection string is not ' +
                    'dialled: ' + dial.refused + ' (#273).');
  }
  // The SETTING, passed on to the read pool's own dialOptions() below; what
  // is actually checked is the dial's, because a verify-mode sslmode
  // verifies whatever the setting says (the header above dialOptions()).
  const verify = !!options.verifyTls;
  const anchors = tlsCa
    ? 'the certificates in persistence.databaseTlsCaFile'
    : 'this process\'s default trust store';
  if (dial.verifyChain) {
    log.info('persistence: the database connection is TLS, and the server ' +
             'certificate is ' +
             (dial.verifyHostname
               ? 'VERIFIED, chain and host name, against ' + anchors + '.'
               : 'VERIFIED against ' + anchors + ', and its host name is ' +
                 'not checked (sslmode=verify-ca, as libpq reads it).'));
  } else {
    // LOUDLY (2026-10-12): verification is on by default, so reaching this
    // line is an operator's choice, and it is the one that leaves every row
    // this service keeps readable and writable by whatever answers at the
    // database's address.
    log.warn('persistence: the database connection is TLS, but the server ' +
             'certificate is NOT VERIFIED — ' +
             'persistence.databaseTlsRejectUnauthorized is off and the ' +
             'connection string asks for no verify mode, so the database ' +
             'server is UNAUTHENTICATED: anything that can answer at its ' +
             'address can impersonate it and read and write every row ' +
             'this service keeps. The connection is encrypted, and that is ' +
             'all.');
  }

  // ONE DECIDER, AND A FAILED CONNECTION IS WHY.
  //
  // `pg` parses `sslmode` out of the connection string ITSELF and builds an
  // `ssl` config from it — so a string carrying `sslmode=require` and an
  // explicit `ssl: { rejectUnauthorized: false }` beside it are two answers to
  // one question, and the string's won: the first run of this against the
  // compose stack died with `self-signed certificate` despite the option
  // saying not to verify.
  //
  // So the `sslmode` parameter is STRIPPED before the string reaches `pg`, and
  // this driver configures the TLS. The parameter is still what the connection
  // string SAYS — it is read above to decide whether TLS is wanted at all, and
  // it is what an operator writes — but there is exactly one place that turns
  // it into a socket option, which is what stops the two disagreeing again.
  // That place is `dialOptions()` since #98, so a process that is not the
  // service dials the same way.
  // `let` since #2220: a password read again replaces it
  // (`useConnectionString()`).
  let dialled = dial.connectionString;
  // `let` since #2254: a client certificate read again replaces it
  // (`useClientCertificate()`).
  let dialSsl = dial.ssl;
  if (tlsClient) {
    log.info('persistence: the database connection presents a client ' +
             'certificate (persistence.databaseTlsClientCertFile).');
  }
  // The connect timeout, the wait for a free connection and the idle close
  // (#2220): the caller's, or the numbers this driver always had.
  const connectMs = Number(options.connectTimeoutMs) > 0
    ? Number(options.connectTimeoutMs) : CONNECT_TIMEOUT_MS;
  const waitMs = Number(options.poolWaitMs) > 0
    ? Number(options.poolWaitMs) : connectMs;
  const idleMs = Number(options.idleTimeoutMs) > 0
    ? Number(options.idleTimeoutMs) : IDLE_TIMEOUT_MS;

  // ONE PLACE THE CONNECTION IS DESCRIBED, because the pool and the change
  // listener have to dial the same database the same way — and a listener that
  // quietly used different TLS settings from the pool would be a second,
  // weaker connection to the same store that nothing would ever report. Since
  // #326 it is said once more structurally: the pool's Knex instance is built
  // from these options, and the LISTEN and liveness connections are that
  // instance's (`pool.dedicated()`), so they cannot be dialled any other way.
  function clientOptions() {
    log.debug("Entering clientOptions().");
    log.debug("Leaving clientOptions().");
    return {
      engine: engine,
      connectionString: dialled,
      ssl: dialSsl,
      connectionTimeoutMillis: connectMs
    };
  }

  // Knex's pool over the writer (#326; `knex_store.js` argues the shape).
  // A mock must not hang waiting for a database that is not there: the
  // failure has to arrive as a logged error and a service that keeps
  // answering, which needs the connection attempt to give up — the connect
  // timeout in `clientOptions()` bounds the dial and `waitMs` the wait for a
  // free slot (5 s each by default; `persistence.connectTimeoutMs` and
  // `persistence.poolWaitMs` since #2220).
  const pool = knexStore.openPool(clientOptions(), {
    // Small on purpose. The directory flush is one transaction at a time
    // (persistence.js). At most two minted flushes of non-overlapping keys
    // may run beside it (#877), so a writer holds at most three of these
    // connections. The floor of four leaves one for the change-log pull.
    // A mock does not need a connection per core.
    max: Number(options.poolMax) > 0 ? Number(options.poolMax)
      : POOL_FLOOR,
    idleTimeoutMillis: idleMs,
    acquireTimeoutMillis: waitMs
  });

  // -------------------------------------------------------------------------
  // THE KEY ROWS WAITING IN THIS PROCESS GO TO THE STORE IN ONE TRANSACTION
  // (#1590 P4a part 2 (b), 2026-12-18).
  //
  // `mergeKeys()` was a transaction per `sts_keys` row, about ten round
  // trips each (BEGIN, the fence, the locking read, the write, the change
  // row, COMMIT), holding a pooled connection for all of them while the row
  // lock was waited for. In the fuzz run on 39c8248c8 several of them queued
  // on one hot row until a flush could not get a connection within 5 s
  // (STS-STORE-0002) and its requests were answered 503 (STS-STORE-0066).
  // From 2026-11-10 to this change a cap (`withKeyWriteSlot()`, `pool size -
  // 2` at once) kept two connections free for everything else.
  //
  // **NOW THERE IS ONE QUEUE, AND AT MOST ONE KEY TRANSACTION AT A TIME.**
  // A merge is queued and answered after the COMMIT that carried it. What is
  // waiting when the queue's transaction starts goes in it, in realm order
  // (the same order on every node, so two nodes' groups cannot deadlock on
  // each other), and what arrives while it runs waits for the next one: a
  // CA rebuild's dozen rows, which used to be a dozen transactions, is one
  // or two. **A flush takes what is waiting into its own transaction**
  // (`saveTogether()`, after the realms and the settings and before the
  // directory), so a flush that has key rows to carry costs no second
  // transaction for them. Key rows therefore never hold more than one
  // connection beside the flush's, and the cap had nothing left to do.
  //
  // **ONE ROW CANNOT FAIL THE OTHERS.** A merge that throws, or a row
  // inserted and removed under us twice (STS-STORE-0050), is that row's
  // answer, and the rest commit. A statement that fails aborts the whole
  // transaction on PostgreSQL, so a group that fails is sent again ONE ROW
  // PER TRANSACTION, which is what it was before: a poison row then fails
  // alone. A merge must be pure, because a retry of the transaction (a
  // deadlock, a data key read again) calls it again (`keystore.js` makes
  // it so, P3).
  // -------------------------------------------------------------------------
  const keyQueue = [];
  let keyDrain = null;
  let keyDrainAsked = false;
  const keyGroupStats = { groups: 0, rows: 0, inFlush: 0, alone: 0 };

  // One row's merge on a transaction the caller holds: the native
  // statements, or the portable ones (`store_portable.js`).
  function mergeKeyRowOn(client, id, merge) {
    log.debug("Entering mergeKeyRowOn(). realm=" + id);
    if (small) {
      log.debug("Leaving mergeKeyRowOn(). Portable.");
      return small.mergeKeysOn(client, id, merge);
    }
    function lockAndMerge() {
      log.debug("Entering lockAndMerge().");
      log.debug("Leaving lockAndMerge().");
      return client.query(
        'SELECT material FROM sts_keys WHERE realm = $1 FOR UPDATE', [id]
      ).then(function (r) {
        const row = (r.rows || [])[0] || null;
        const current = row ? row.material : null;
        const next = merge(current);
        if (!next || next === current) {
          return { written: false, inserted: false, material: current };
        }
        if (row) {
          return client.query(
            'UPDATE sts_keys SET material = $2, written_at = now() ' +
            'WHERE realm = $1', [id, next]
          ).then(function () {
            return recordChanges(client, [{ kind: 'keys', realm: id }]);
          }).then(function () {
            return { written: true, inserted: false, material: next };
          });
        }
        // NO ROW TO LOCK. The INSERT is the arbiter here: of two
        // transactions reaching this line for one realm, the second waits
        // on the first's uncommitted row and then inserts nothing — and is
        // sent round again, where the row now exists and is locked.
        return client.query(
          'INSERT INTO sts_keys (realm, material, written_at) VALUES ' +
          '($1, $2, now()) ON CONFLICT (realm) DO NOTHING', [id, next]
        ).then(function (inserted) {
          if (!inserted.rowCount) {
            return null;
          }
          return recordChanges(client, [{ kind: 'keys', realm: id }])
            .then(function () {
              return { written: true, inserted: true, material: next };
            });
        });
      });
    }
    log.debug("Leaving mergeKeyRowOn().");
    return lockAndMerge().then(function (first) {
      return first || lockAndMerge();
    }).then(function (second) {
      if (!second) {
        throw new Error(errorCodes.tag('STS-STORE-0050') + 'the "' + id +
                        '" row of sts_keys was inserted and removed by ' +
                        'other writers while this one waited, twice; ' +
                        'nothing was written.');
      }
      return second;
    });
  }

  // What is waiting, taken in realm order. The sort is stable, so two
  // merges of one row keep the order they were asked in, and the second
  // reads what the first wrote in the same transaction.
  function takeKeyRows() {
    log.debug("Entering takeKeyRows().");
    const taken = keyQueue.splice(0, keyQueue.length);
    taken.sort(function (x, y) {
      return x.id < y.id ? -1 : (x.id > y.id ? 1 : 0);
    });
    log.debug("Leaving takeKeyRows(). " + taken.length);
    return taken;
  }

  // The taken rows' merges on the caller's transaction. Each row's answer
  // is recorded on it; a merge that throws is that row's answer and writes
  // nothing. Run again from the start by a retry of the transaction, so
  // what an attempt that rolled back recorded is forgotten here.
  function keyRowsOn(client, taken) {
    log.debug("Entering keyRowsOn(). " + taken.length);
    let chain = Promise.resolve();
    taken.forEach(function (one) {
      one.answer = null;
      one.failure = null;
      chain = chain.then(function () {
        // A MERGE THAT THROWS is a JavaScript error, not a statement's: the
        // transaction is still good, so it is that row's answer, nothing is
        // written for it, and the others go on.
        let threw = null;
        return mergeKeyRowOn(client, one.id, function (current) {
          try {
            return one.merge(current);
          } catch (e) {
            log.debug("Caught in keyRowsOn(): " + ((e && e.message) || e));
            threw = e;
            return null;
          }
        }).then(function (answer) {
          if (threw) {
            one.failure = threw;
          } else {
            one.answer = answer;
          }
        }, function (e) {
          if (!e || errorCodes.codeOf(e) !== 'STS-STORE-0050') {
            // A statement failed: on PostgreSQL the transaction is aborted
            // and nothing after it can run, so the whole group fails.
            throw e;
          }
          log.debug("Caught in keyRowsOn(): " + ((e && e.message) || e));
          one.failure = e;
        });
      });
    });
    log.debug("Leaving keyRowsOn().");
    return chain;
  }

  // After the COMMIT that carried them: each caller gets its row's answer.
  function settleKeyRows(taken) {
    log.debug("Entering settleKeyRows(). " + taken.length);
    taken.forEach(function (one) {
      if (one.failure) {
        one.reject(one.failure);
      } else {
        one.resolve(one.answer);
      }
    });
    log.debug("Leaving settleKeyRows().");
  }

  // A group that could not commit: one row alone fails with the error; a
  // group is sent again one row per transaction, so a row that fails does
  // not take the others with it.
  function keyRowsAlone(taken, err) {
    log.debug("Entering keyRowsAlone(). " + taken.length);
    if (taken.length === 1) {
      taken[0].reject(err);
      log.debug("Leaving keyRowsAlone(). One row; it fails.");
      return Promise.resolve();
    }
    let chain = Promise.resolve();
    taken.forEach(function (one) {
      chain = chain.then(function () {
        keyGroupStats.alone += 1;
        return withTransaction(function (client) {
          return keyRowsOn(client, [one]);
        }).then(function () {
          settleKeyRows([one]);
        }, function (e) {
          log.debug("Caught in keyRowsAlone(): " + ((e && e.message) || e));
          one.reject(e);
        });
      });
    });
    log.debug("Leaving keyRowsAlone().");
    return chain;
  }

  // The queue's own transaction, when no flush took the rows first. One at
  // a time; what arrives meanwhile waits for the next.
  function drainKeyRows() {
    log.debug("Entering drainKeyRows().");
    keyDrainAsked = false;
    if (keyDrain || !keyQueue.length) {
      log.debug("Leaving drainKeyRows(). " +
                (keyDrain ? 'One is running.' : 'Nothing waits.'));
      return;
    }
    const taken = takeKeyRows();
    keyGroupStats.groups += 1;
    keyGroupStats.rows += taken.length;
    keyDrain = withTransaction(function (client) {
      return keyRowsOn(client, taken);
    }).then(function () {
      settleKeyRows(taken);
    }, function (err) {
      log.debug("Caught in drainKeyRows(): " + ((err && err.message) || err));
      return keyRowsAlone(taken, err);
    }).finally(function () {
      keyDrain = null;
      askKeyDrain();
    });
    log.debug("Leaving drainKeyRows(). " + taken.length + " row(s).");
  }

  // A drain on the next microtask, so merges asked in one turn share one
  // transaction. Not a timer: nothing repeats (no_periodic_timers).
  function askKeyDrain() {
    log.debug("Entering askKeyDrain().");
    if (!keyDrainAsked && keyQueue.length) {
      keyDrainAsked = true;
      Promise.resolve().then(drainKeyRows);
    }
    log.debug("Leaving askKeyDrain().");
  }

  // A merge, queued: answered after the COMMIT that carries it.
  function queueKeyRow(id, merge) {
    log.debug("Entering queueKeyRow(). realm=" + id);
    log.debug("Leaving queueKeyRow().");
    return new Promise(function (resolve, reject) {
      keyQueue.push({ id: id, merge: merge, resolve: resolve,
                      reject: reject, answer: null, failure: null });
      askKeyDrain();
    });
  }

  // -------------------------------------------------------------------------
  // THE READ POOL (#98, 2026-09-28). The global tier of a service deployed as
  // cells has ONE writer and a read replica in every cell; `options.readUrl`
  // is this cell's replica, and every statement that only reads — the
  // restore at start, every pull of the change log, the row a change points
  // at — goes to it, so a cell far from the writer reads at local latency.
  // Everything that writes, locks or claims stays on `pool`.
  //
  // **A READ AND THE CHANGE LOG ROW IT FOLLOWS COME FROM THE SAME REPLICA**,
  // which is what keeps this correct: a replica replays the writer's commits
  // whole and in order, so a change row visible there has its data row
  // visible there too. Mixing the two — the log from the replica and the row
  // from the writer, or the reverse — is the one arrangement that could read
  // a pointer to something not yet there, and nothing here does it.
  //
  // Without `readUrl` it IS `pool`: every other store — a cell's own
  // database, single-cell mode, ldif's neighbour — has one database and
  // reads where it writes, exactly as before.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // THE TALLY POOL (2026-10-22, #820): writes that are counters, not
  // records — the shared rate-limit windows and the risk engine's counts,
  // assessments and subjects — commit with `synchronous_commit = off`.
  // Postgres flushes its log ONE fsync at a time, and on 8081 a sign-in made
  // about eleven committing transactions, half of them these: 187 fsyncs a
  // second at 3.5 ms each held the log flush two thirds of the time, and
  // that was the sign-in rate's ceiling. Committed this way a write is
  // visible at once and durable within the WAL writer's next flush
  // (`wal_writer_delay`, 200 ms); a crash of POSTGRES (not of this service)
  // can lose the last fraction of a second of them. What is lost is a few
  // attempts uncounted, or a statistic one sign-in short — rcbj's call on
  // 2026-10-22. Sessions, codes, tokens, every minted row, and a directory
  // batch that changed anything but an application's authentication counts
  // stay on `pool`, durable at commit. A directory batch that is ONLY those
  // counts uses this pool (#878): the same crash can lose the last fraction
  // of a second of `appAuthentications` and the session and user counts. A
  // batch that also changed a record rides the durable transaction instead.
  // -------------------------------------------------------------------------
  const tallyPool = knexStore.openPool(
    Object.assign({}, clientOptions(),
                  { options: '-c synchronous_commit=off' }),
    { max: 2, idleTimeoutMillis: idleMs, acquireTimeoutMillis: waitMs });
  tallyPool.on('error', function (err) {
    log.error(errorCodes.tag('STS-STORE-0030') +
              'persistence: an idle postgres client of the tally pool ' +
              'errored: ' + err.message + '. The pool will make a new one ' +
              'on the next write.');
  });

  // changeGapsGone(): how many runs of missing numbers one statement asks
  // about. changeGapsBelow(): how far below the head a start looks for them,
  // well more than the transactions open at one time can hold.
  const GAPS_PER_STATEMENT = PersistenceProperties.CHANGE_GAPS_PER_STATEMENT;
  // A reader row whose position its process vouched for: see
  // reportChangeReader().
  const VOUCHED = 'started_at = -applied - 1';

  // The sum of an entry's numbers as it was read, a decimal string; '0' for
  // one read with no row in it.
  function sumOf(gap) {
    log.debug("Entering sumOf().");
    const text = String(gap.presentSum === undefined || gap.presentSum === null
      ? '0' : gap.presentSum);
    log.debug("Leaving sumOf().");
    return /^[0-9]+$/.test(text) ? text : '0';
  }

  // One entry's part of the statement changeGapsGone() and changeGapsMoved()
  // send, its five values ending at `n`: its index when the rows from `lo`
  // to `hi` are (`same`) or are not the `present` of them adding up to
  // `presentSum`.
  function rowsOf(postgres, n, same) {
    log.debug("Entering rowsOf().");
    const test = same ? ' WHERE x.n = %c AND x.s = %s'
      : ' WHERE x.n <> %c OR x.s <> %s';
    log.debug("Leaving rowsOf().");
    if (postgres) {
      return 'SELECT $' + (n - 4) + '::int AS run FROM (SELECT count(*) AS ' +
        'n, COALESCE(sum(seq), 0) AS s FROM sts_changes WHERE seq BETWEEN $' +
        (n - 3) + '::bigint AND $' + (n - 2) + '::bigint) x' +
        test.replace('%c', '$' + (n - 1) + '::bigint')
          .replace('%s', '$' + n + '::numeric');
    }
    return 'SELECT ? AS run FROM (SELECT COUNT(*) AS n, COALESCE(SUM(seq), ' +
      '0) AS s FROM sts_changes WHERE seq BETWEEN ? AND ?) x' +
      test.replace('%c', '?').replace('%s', 'CAST(? AS DECIMAL(65, 0))');
  }
  const GAP_START_SPAN = PersistenceProperties.CHANGE_GAP_START_SPAN;
  const readUrl = String(options.readUrl || '').trim();
  // The read pool's connection options when it is a pool of its own, for
  // the bridge's thread (#349) — `readClientOptions()` below.
  let readOptions = null;
  const readPool = (function () {
    if (!readUrl || readUrl === url) {
      return pool;
    }
    const readDial = dialOptions(readUrl, verify, tlsCa, engine, tlsClient);
    if (readDial.refused) {
      throw new Error(errorCodes.tag('STS-STORE-0078') +
                      'persistence: the read database connection string is ' +
                      'not dialled: ' + readDial.refused + ' (#273).');
    }
    readOptions = {
      engine: engine,
      connectionString: readDial.connectionString,
      ssl: readDial.ssl,
      connectionTimeoutMillis: connectMs
    };
    const made = knexStore.openPool(readOptions, {
      max: Number(options.poolMax) > 0 ? Number(options.poolMax)
        : POOL_FLOOR,
      idleTimeoutMillis: idleMs,
      acquireTimeoutMillis: waitMs
    });
    made.on('error', function (err) {
      log.error(errorCodes.tag('STS-STORE-0030') +
                'persistence: an idle postgres client of the read replica ' +
                'errored: ' + err.message + '. The pool will make a new one ' +
                'on the next read.');
    });
    log.info('persistence: reads of this store go to its read replica; ' +
             'writes go to its writer.');
    return made;
  })();

  // The options a client of the READ side dials with: the replica's when
  // there is one, the writer's otherwise (#349's bridge thread).
  function readClientOptions() {
    log.debug("Entering readClientOptions().");
    log.debug("Leaving readClientOptions().");
    return readOptions ? Object.assign({}, readOptions) : clientOptions();
  }

  pool.on('error', function (err) {
    // A pooled client that died while idle. Logged rather than thrown — an
    // unhandled 'error' on a Pool was a process exit, and a mock identity
    // service must not exit because a database restarted. Knex's dialect
    // listens on every connection it makes, so since #326 it cannot be one;
    // the report is kept, and Knex discards the connection at the next
    // acquire.
    log.error(errorCodes.tag('STS-STORE-0030') +
              'persistence: an idle postgres client errored: ' + err.message +
              '. The pool will make a new one on the next write.');
  });

  // -------------------------------------------------------------------------
  // THE LIVENESS CONNECTION (2026-09-29, #351).
  //
  // The origin-claim renewal went through `pool`, and on testidp a SCIM Bulk
  // load held all four of a worker's connections for longer than the claim
  // lives: the renewal could not get one, the claim lapsed, and the worker
  // exited (STS-STORE-0061) with acknowledged writes still in memory. The
  // lease that keeps a process writing must not queue behind the writes.
  //
  // So the statements that keep this process ALIVE in the store — the origin
  // renewal and its re-assertion, the cluster heartbeat, a lease acquired,
  // released or given up when leaving — go through a `Client` of their own,
  // like the LISTEN connection (a pooled client cannot be reserved). pg
  // queues a client's queries in order, which is what one heartbeat and one
  // renewal every few seconds want. Opened on first use and again after it
  // drops — no timer, the next statement reconnects. A statement that finds
  // it cannot CONNECT goes through the pool instead, once, and says so
  // (STS-STORE-0070): a server at `max_connections` refuses a new connection
  // while a pooled one may be free, and a renewal that could run must.
  //
  // **A TRANSACTION'S FENCE STAYS IN ITS TRANSACTION**, on its client,
  // held to COMMIT — but what it share-locks is a row of `sts_cluster_locks`
  // named with the token or the reservation, not the lease or the claim
  // (#770, `cluster/CLAUDE.md`). The heartbeat and `renewOrigin()` update
  // those data rows and do not touch the lock rows, so a fence cannot
  // queue them. A lapse re-assertion is a short autocommit on THIS
  // connection, bounded, not an exclusive lock held to the write's COMMIT.
  //
  // NOTHING SENDS A STATEMENT HERE OUTSIDE `liveExclusive()`. Once any
  // caller BEGINs, node-postgres would otherwise queue the next statement
  // into that transaction. A transaction is only `liveTransact()`, which
  // holds the mutex until COMMIT or ROLLBACK, and the function it runs
  // queries the client directly — a nested `liveQuery()` would deadlock
  // on the mutex. A bounded renewal (`liveBounded()`) is the same shape
  // for one statement: BEGIN, the timeout, the statement, COMMIT.
  // -------------------------------------------------------------------------
  let liveClient = null;
  let liveConnecting = null;
  let liveClosed = false;
  // THE ONLINE INDEXES (#876, #882): the background build's connection, so
  // close() can end it, and the promise its settlement is.
  const onlineBuild = { client: null };
  let onlineSettled = Promise.resolve({ built: [], told: [] });
  const liveStats = { queries: 0, connects: 0, drops: 0, viaPool: 0 };

  function liveConnection() {
    log.debug("Entering liveConnection().");
    if (liveClient) {
      log.debug("Leaving liveConnection(). Open.");
      return Promise.resolve(liveClient);
    }
    if (liveConnecting) {
      log.debug("Leaving liveConnection(). Connecting.");
      return liveConnecting;
    }
    // The pool's own Knex instance dials it, outside the pool (#326).
    const client = pool.dedicated();
    client.on('error', function (err) {
      // A dropped connection: the next statement opens another. An 'error'
      // with no listener on a Client was a process exit (Knex's dialect
      // listens too since #326).
      liveStats.drops += 1;
      log.warn(errorCodes.tag('STS-STORE-0070') + 'persistence: the ' +
               'liveness connection dropped (' + err.message + '); the ' +
               'next renewal or heartbeat opens another.');
      if (liveClient === client) {
        liveClient = null;
      }
      Promise.resolve(client.end()).catch(function (e) {
        log.debug("Caught in a callback in liveConnection(): " +
                  ((e && e.message) || e));
      });
    });
    liveConnecting = Promise.resolve(client.connect()).then(function () {
      liveConnecting = null;
      if (liveClosed) {
        Promise.resolve(client.end()).catch(function (e) {
          log.debug("Caught in a callback in liveConnection(): " +
                    ((e && e.message) || e));
        });
        throw new Error('the store is closed');
      }
      liveStats.connects += 1;
      liveClient = client;
      return client;
    }, function (err) {
      liveConnecting = null;
      throw err;
    });
    log.debug("Leaving liveConnection(). Connecting.");
    return liveConnecting;
  }

  // One liveness caller at a time. The tail always settles, so a rejected
  // statement does not stall every renewal behind it. No Entering/Leaving
  // pair: it wraps every heartbeat.
  let liveTail = Promise.resolve();
  function liveExclusive(fn) {
    const run = liveTail.then(function () {
      return fn();
    }, function () {
      return fn();
    });
    liveTail = run.then(function () {
      return null;
    }, function () {
      return null;
    });
    return run;
  }

  // A timeout is digits only. The value is concatenated into SET, and a
  // caller's string must not be able to ride along.
  function boundDigits(ms) {
    const n = Math.floor(Number(ms) || 2000);
    return String(Math.max(1, Math.min(60000, n)));
  }

  function dropLive(client) {
    log.debug("Entering dropLive().");
    if (liveClient === client) {
      liveClient = null;
    }
    Promise.resolve(client.end()).catch(function (e) {
      log.debug("Caught in dropLive(): " + ((e && e.message) || e));
    });
    log.debug("Leaving dropLive().");
  }

  function rollbackLive(client, err) {
    log.debug("Entering rollbackLive().");
    log.debug("Leaving rollbackLive().");
    return client.query('ROLLBACK').then(function () {
      throw err;
    }, function (rollbackErr) {
      log.warn(errorCodes.tag('STS-STORE-0032') + 'persistence: a ' +
               'liveness rollback failed (' + ((rollbackErr &&
               rollbackErr.message) || rollbackErr) + '); the connection ' +
               'is being discarded.');
      dropLive(client);
      throw err;
    });
  }

  // A server setting read back and written into SET must be a number.
  function numericSetting(value, fallback) {
    log.debug("Entering numericSetting().");
    const text = String(value == null ? '' : value);
    log.debug("Leaving numericSetting().");
    return /^[0-9]+(\.[0-9]+)?$/.test(text) ? text : fallback;
  }

  // MariaDB's statement and lock-wait limits are SESSION, so they outlive
  // the statement. Read the SESSION's values, set, run `work`, put them
  // back; a restore that fails drops the connection so the next renewal
  // dials a clean one. It read @@GLOBAL until 2026-11-13 and wrote those
  // back into the session, which is the same number only while nothing
  // set the session's own (#770's review): a restore leaves the session
  // as it found it.
  function mariadbWithBound(client, ms, work) {
    log.debug("Entering mariadbWithBound().");
    const seconds = String(Math.max(1, Math.ceil(Number(ms) / 1000)));
    log.debug("Leaving mariadbWithBound().");
    return client.query(
      'SELECT @@SESSION.max_statement_time AS stmt, ' +
      '@@SESSION.innodb_lock_wait_timeout AS lockwait'
    ).then(function (read) {
      const row = (read.rows && read.rows[0]) || {};
      const stmt = numericSetting(row.stmt, '0');
      const lockwait = numericSetting(row.lockwait, '50');
      const restore = function () {
        return client.query('SET SESSION max_statement_time = ' + stmt)
          .then(function () {
            return client.query(
              'SET SESSION innodb_lock_wait_timeout = ' + lockwait);
          });
      };
      return client.query('SET SESSION max_statement_time = ' + seconds)
        .then(function () {
          return client.query(
            'SET SESSION innodb_lock_wait_timeout = ' + seconds);
        }).then(function () {
          return work();
        }).then(function (result) {
          return restore().then(function () {
            return result;
          }, function (err) {
            log.debug("Caught in mariadbWithBound(): " +
                      ((err && err.message) || err));
            dropLive(client);
            return result;
          });
        }, function (err) {
          return restore().then(function () {
            throw err;
          }, function (restoreErr) {
            log.debug("Caught in mariadbWithBound(): " +
                      ((restoreErr && restoreErr.message) || restoreErr));
            dropLive(client);
            throw err;
          });
        });
    });
  }

  // One statement under mariadbWithBound().
  function mariadbBounded(client, sql, params, ms) {
    log.debug("Entering mariadbBounded().");
    log.debug("Leaving mariadbBounded().");
    return mariadbWithBound(client, ms, function () {
      return client.query(sql, params);
    });
  }

  // A lock or statement wait that ran out on the liveness connection: a
  // bounded statement's own timeout, on either engine. PostgreSQL answers
  // 55P03 (lock_timeout) or 57014 (statement_timeout); MariaDB 1205
  // (innodb_lock_wait_timeout) or 1969 (max_statement_time).
  function isBoundTimeout(err) {
    log.debug("Entering isBoundTimeout().");
    const code = err && err.code;
    log.debug("Leaving isBoundTimeout().");
    return code === '55P03' || code === '57014' ||
      code === 'ER_LOCK_WAIT_TIMEOUT' || code === 'ER_STATEMENT_TIMEOUT' ||
      (!!err && (err.errno === 1205 || err.errno === 1969));
  }

  // One autocommit statement with lock_timeout and statement_timeout.
  // PostgreSQL's SET LOCAL dies with the transaction. A timeout REJECTS
  // (55P03, 57014): the caller logs STS-CLUSTER-0003. It is not a dead
  // membership, which would exit the process. Connect failure falls back
  // to the pool unbounded, as an unbounded statement does — the incident
  // was a lock wait on an open connection, not a failure to dial.
  function liveBounded(sql, params, boundMs) {
    log.debug("Entering liveBounded().");
    const ms = boundDigits(boundMs);
    log.debug("Leaving liveBounded().");
    return Promise.resolve().then(liveConnection).then(function (client) {
      if (engine === 'mariadb') {
        return mariadbBounded(client, sql, params, ms);
      }
      return client.query('BEGIN').then(function () {
        return client.query('SET LOCAL lock_timeout = ' + ms);
      }).then(function () {
        return client.query('SET LOCAL statement_timeout = ' + ms);
      }).then(function () {
        return client.query(sql, params);
      }).then(function (result) {
        return client.query('COMMIT').then(function () {
          return result;
        });
      }, function (err) {
        return rollbackLive(client, err);
      });
    }, function (err) {
      liveStats.viaPool += 1;
      log.warn(errorCodes.tag('STS-STORE-0070') + 'persistence: the ' +
               'liveness connection could not be opened (' + err.message +
               '); this statement goes through the pool.');
      return pool.query(sql, params);
    });
  }

  /**
   * Runs one liveness statement on the liveness connection, or through the
   * pool when that connection cannot be opened. `boundMs` caps the lock
   * and statement wait (#770); omitted, the statement waits as before.
   * @param sql - the statement
   * @param params - its parameters
   * @param [boundMs] - the lock and statement timeout, milliseconds
   * @returns the query's result
   */
  function liveQuery(sql, params, boundMs) {
    log.debug("Entering liveQuery().");
    liveStats.queries += 1;
    log.debug("Leaving liveQuery().");
    return liveExclusive(function () {
      if (boundMs > 0) {
        return liveBounded(sql, params, boundMs);
      }
      return Promise.resolve().then(liveConnection).then(function (client) {
        return client.query(sql, params);
      }, function (err) {
        liveStats.viaPool += 1;
        log.warn(errorCodes.tag('STS-STORE-0070') + 'persistence: the ' +
                 'liveness connection could not be opened (' +
                 err.message + '); this statement goes through the pool.');
        return pool.query(sql, params);
      });
    });
  }

  // BEGIN…COMMIT on the liveness connection, holding the mutex for the
  // whole of it. `fn` queries the runner, never `liveQuery()`.
  //
  // `boundMs` caps every lock and statement wait inside it (#770's review,
  // 2026-11-13): a lease taken over or given up deletes fence lock rows,
  // and that DELETE waits for every write still share-locking them — a
  // write that can last thirty seconds. Unbounded, the wait held this
  // connection, and every heartbeat queued behind it in `liveExclusive()`
  // where its own bound had not started; the beat never settled and the
  // node fenced itself (STS-CLUSTER-0004) in the middle of a takeover. A
  // timeout rolls the whole transaction back and rejects (`isBoundTimeout()`),
  // and the caller asks again on its next beat. PostgreSQL's SET LOCAL dies
  // with the transaction; MariaDB's limits are the session's and are put
  // back after it (`mariadbWithBound()`).
  function liveTransact(fn, boundMs) {
    log.debug("Entering liveTransact().");
    const ms = boundMs > 0 ? boundDigits(boundMs) : '';
    log.debug("Leaving liveTransact().");
    return liveExclusive(function () {
      return Promise.resolve().then(liveConnection).then(function (client) {
        const runner = {
          query: function (text, values) {
            return client.query(text, values);
          }
        };
        const transact = function () {
          return client.query('BEGIN').then(function () {
            if (!ms || engine === 'mariadb') {
              return null;
            }
            return client.query('SET LOCAL lock_timeout = ' + ms)
              .then(function () {
                return client.query('SET LOCAL statement_timeout = ' + ms);
              });
          }).then(function () {
            return fn(runner);
          }).then(function (result) {
            return client.query('COMMIT').then(function () {
              return result;
            });
          }, function (err) {
            return rollbackLive(client, err);
          });
        };
        if (ms && engine === 'mariadb') {
          return mariadbWithBound(client, ms, transact);
        }
        return transact();
      }, function (err) {
        liveStats.viaPool += 1;
        log.warn(errorCodes.tag('STS-STORE-0070') + 'persistence: the ' +
                 'liveness connection could not be opened (' +
                 err.message + '); this transaction goes through the pool.');
        return poolTransact(fn, ms);
      });
    });
  }

  // A short transaction on the pool that is NOT a fenced write: an origin
  // claim's lock row has to commit with the claim, and `withTransaction()`
  // would re-enter the fence. `ms`, digits or empty, is the liveness
  // transaction's bound carried here when that connection could not be
  // opened; PostgreSQL's SET LOCAL ends with the transaction. On MariaDB the
  // limits are the SESSION's and a pooled connection is somebody else's
  // next, so the fallback there is unbounded, as `liveBounded()`'s is.
  function poolTransact(fn, ms) {
    log.debug("Entering poolTransact().");
    log.debug("Leaving poolTransact().");
    return pool.connect().then(function (client) {
      return client.query('BEGIN').then(function () {
        if (!ms || engine === 'mariadb') {
          return null;
        }
        return client.query('SET LOCAL lock_timeout = ' + ms)
          .then(function () {
            return client.query('SET LOCAL statement_timeout = ' + ms);
          });
      }).then(function () {
        return fn(client);
      }).then(function (result) {
        return client.query('COMMIT').then(function () {
          client.release();
          return result;
        });
      }, function (err) {
        return client.query('ROLLBACK').then(function () {
          client.release();
          throw err;
        }, function (rollbackErr) {
          log.warn(errorCodes.tag('STS-STORE-0032') + 'persistence: a ' +
                   'rollback failed (' + ((rollbackErr &&
                   rollbackErr.message) || rollbackErr) + '); the ' +
                   'connection is being discarded.');
          client.release(rollbackErr);
          throw err;
        });
      });
    });
  }

  // The runner a bounded renewal is given. Each statement is its own
  // autocommit with the timeout; three of them are three beats' worth of
  // waiting, not one wait of three times.
  function boundedRunner(ttlMs) {
    const ms = renewalBoundMs(ttlMs);
    return {
      query: function (text, values) {
        return liveQuery(text, values, ms);
      }
    };
  }

  // The origin's fence lock, written in the same transaction as the claim
  // and cleared of every other reservation of this key. Native only: the
  // portable statements build the same pair.
  function swapOriginLock(client, key, reservation) {
    log.debug("Entering swapOriginLock().");
    const name = fenceLockName('origin', key, reservation);
    const prefix = 'fence:origin:' + String(key) + ':';
    log.debug("Leaving swapOriginLock().");
    return client.query(
      'INSERT INTO sts_cluster_locks (name) VALUES ($1) ON CONFLICT ' +
      '(name) DO NOTHING', [name]
    ).then(function () {
      return client.query(
        'DELETE FROM sts_cluster_locks WHERE left(name, ' +
        'char_length($1)) = $1 AND name <> $2', [prefix, name]);
    });
  }

  // The runner `reassertOrigin()` is given outside a transaction.
  const liveRunner = { query: liveQuery };

  // WHO THIS PROCESS IS. It is stamped on every `sts_changes` row and on every
  // notification, and it does ONE job: letting a process skip its own writes
  // instead of applying its own work back over itself.
  //
  // **A RANDOM UUID SINCE 2026-09-14 (#46), AND THE PID IS KEPT ONLY AS A
  // PREFIX FOR A PERSON READING THE LOG.** It was `pid-Date.now()`, which was
  // written against "two containers can hold the same pid" and did not finish
  // the thought: identical containers start the same processes in the same
  // order, so they DO hold the same pids, and two started in the same
  // millisecond would share an origin. That failure is silent and permanent —
  // `changesSince()`'s callers skip "their own" rows, so each would drop the
  // other's writes for ever, and `merge: 'own'` counters would overwrite each
  // other under one key. A UUID makes it unreachable rather than unlikely.
  //
  // **A PROCESS THAT RESTARTS UNDER A STABLE NAME TAKES ITS ORIGIN BACK
  // (2026-09-18)** — see `adoptOrigin()` below. The random value here is what
  // a process uses when it has no stable name, or when the name is still held
  // by a live process, which is exactly the case the paragraph above guards.
  let processId = String(process.pid) + '-' +
    require('../common/crypto').randomUuid();
  // The claim this process holds on a stable origin, or null.
  let originClaim = null;

  // ---------------------------------------------------------------------
  // THE PORTABLE CLUSTER STATEMENTS (#677), or null for PostgreSQL's own.
  //
  // On an engine that is not PostgreSQL they are the only ones there are.
  // On PostgreSQL they replace the native statements when
  // `persistence.sqlDialect` is `portable` — which is how the suite proves
  // MariaDB's coordination on the reference engine (rcbj on #677): the same
  // claims, leases, counters, windows, budgets, fences, join lock, heartbeat
  // and change-log trim, written in statements both engines run.
  // `persistence/cluster_portable.js` argues each contract.
  // ---------------------------------------------------------------------
  const portable = (dialect.engine !== 'postgres' ||
                    options.sqlDialect === 'portable')
    ? clusterPortable.forDriver({
        dialect: dialect, pool: pool, tallyPool: tallyPool,
        live: liveRunner, liveTransact: liveTransact,
        boundQuery: function (text, values, ttl) {
          return liveQuery(text, values, renewalBoundMs(ttl));
        },
        // A lease taken or given up is a bounded liveness transaction
        // (#770's review), and its timeout is told apart from a failure.
        boundTransact: function (fn, ttl) {
          return liveTransact(fn, renewalBoundMs(ttl));
        },
        isBoundTimeout: isBoundTimeout,
        originScope: ORIGIN_SCOPE,
        processId: function () {
          return processId;
        }
      })
    : null;

  // THE SMALLER TABLES' PORTABLE STATEMENTS (#677), or null for
  // PostgreSQL's own, under the same rule as `portable` above: the realm
  // registry and settings, the keys, the change rows and the change log's
  // own reads and purge, the node snapshots, the used assertions and the
  // report artifacts. They run inside this driver's own transactions
  // (`withTransaction()`, `transactionOnce()`) and record their change rows
  // through `recordChanges()`. `persistence/store_portable.js` argues each.
  const small = (dialect.engine !== 'postgres' ||
                 options.sqlDialect === 'portable')
    ? storePortable.forDriver({
        dialect: dialect, pool: pool, readPool: readPool,
        withTransaction: withTransaction, transactionOnce: transactionOnce,
        recordChanges: recordChanges,
        processId: function () {
          return processId;
        }
      })
    : null;

  // THE TRANSACTION REGISTRY (#2447), on both engines. Always attached:
  // `clusterStore()` is this object, and a request worker that cannot find
  // `redeemTransaction` fails closed rather than consulting a map of its own.
  // `persistence/transactions_portable.js` argues the statements.
  const transactions = transactionsPortable.forDriver({
    dialect: dialect, pool: pool,
    processId: function () {
      return processId;
    }
  });

  // THE RISK ENGINE'S STATEMENTS ON MARIADB (#677), or null for
  // PostgreSQL's own. NOT under `persistence.sqlDialect=portable`: they are
  // written for MariaDB's INET6, prefix text and JSON lists, which are not
  // PostgreSQL's `inet`, `cidr` and `text[]`, so on PostgreSQL this family
  // keeps its native text. `persistence/risk_portable.js` argues each.
  const riskLib = dialect.engine !== 'postgres'
    ? riskPortable.forDriver({
        dialect: dialect, pool: pool, tallyPool: tallyPool,
        withTransaction: withTransaction, recordChanges: recordChanges,
        processId: function () {
          return processId;
        },
        shapes: { dataset: riskDatasetFrom, version: riskVersionFrom,
                  range: riskRangeFrom, failure: riskFailureFrom }
      })
    : null;

  // THE AUDIT LOG ON MARIADB (#1616), or null for PostgreSQL's own
  // statements below: INSERT IGNORE for an INSERT that may meet its own row,
  // the two definer procedures by CALL, and information_schema for the
  // privilege probe.
  const auditLib = dialect.engine !== 'postgres'
    ? auditPortable.forDriver({ dialect: dialect, pool: pool })
    : null;

  // ---------------------------------------------------------------------
  // THE PORTABLE MINTED STATEMENTS (#677, phase 3b), or null for
  // PostgreSQL's own: the minted rows, their index and the session index,
  // and the minted flush as a transaction rather than MINTED_FLUSH. Built
  // where the cluster's are, for the same two cases — every statement runs
  // against PostgreSQL's schema unchanged, so `persistence.sqlDialect=
  // portable` proves it on the reference engine. `persistence/
  // minted_portable.js` argues each contract.
  // ---------------------------------------------------------------------
  const mintedStatements = portable
    ? mintedPortable.forDriver({
        dialect: dialect, pool: pool, readPool: readPool,
        tombstone: TOMBSTONE, indexMark: MINTED_INDEX_MARK,
        sessionMark: { realm: SESSION_INDEX_MARK_REALM,
                       key: SESSION_INDEX_MARK_KEY }
      })
    : null;

  // ---------------------------------------------------------------------
  // THE DIRECTORY'S STORE ON MARIADB (#677, phase 3b), or null for
  // PostgreSQL's own statements. ONLY WHEN THE ENGINE IS NOT POSTGRESQL, and
  // not under `persistence.sqlDialect=portable`: it writes
  // `sts_ldap_entry_keys`, which PostgreSQL's schema has not got. It runs in
  // this driver's transactions (`withTransaction()`, the fence first), records
  // its change rows through `recordChanges()`, and gives the creates' claims
  // back through the portable cluster statements.
  // `persistence/directory_portable.js` argues each contract.
  // ---------------------------------------------------------------------
  const directoryStore = dialect.engine !== 'postgres'
    ? directoryPortable.forDriver({
        dialect: dialect, pool: pool, readPool: readPool,
        ensurePool: tallyPool,
        entryCodec: entryCodec, entryFromRow: entryFromRow,
        openedOfRow: openedOfRow, withTransaction: withTransaction,
        recordChanges: recordChanges, maintenance: maintenance,
        extraSealed: EXTRA_SEALED, sealedLike: sealedLike,
        resealText: resealText,
        releaseClaims: function (client, rows) {
          return portable.releaseClaims(client, rows);
        },
        // Read at each question, so a probe set later is honoured (#2621).
        registryProbe: function () {
          return registryProbe;
        }
      })
    : null;

  // ---------------------------------------------------------------------
  // THE FENCE (2026-09-14, #46), installed by `cluster/cluster.js`.
  //
  // A function answering `{ nodeId, leases: [{ name, token }] }` for the write
  // about to happen, or null for "no cluster". When it answers, EVERY
  // transaction this driver opens checks it before running anything else:
  // the node's row must still be live, and every named lease must still be
  // held by this node AT THAT TOKEN — under a SHARE lock on the lease row, so a
  // takeover cannot commit between the check and this transaction's COMMIT.
  //
  // `onFenced` is what happens when the check fails, and cluster.js makes it
  // an exit: a process that has lost its right to write and keeps running is a
  // process that will try again on the next change, and the one after.
  // ---------------------------------------------------------------------
  let fence = null;
  let onFenced = null;
  // What to do when the ORIGIN fence fails outside a cluster (a cluster's
  // `onFenced` decides it inside one). Installed by persistence.js.
  let onOriginLost = null;

  // `reason` is `node` (the membership is gone — fatal for every process of
  // the node) or `lease` (one role was lost — fatal only to the write that
  // needed it, unless the role is the service itself). cluster.js decides.
  function fenced(reason, message, lost) {
    log.debug("Entering fenced().");
    const err = /** @type {any} */ (
      new Error(errorCodes.tag('STS-CLUSTER-0001') + message));
    err.fenced = true;
    err.reason = reason;
    err.lost = lost || [];
    log.debug("Leaving fenced().");
    return err;
  }

  // ---------------------------------------------------------------------
  // AN ORIGIN CLAIM TAKEN OVER FROM A MEMBERSHIP THAT HAS GONE (#617) — see
  // `adoptOrigin()`. One statement: the row is replaced only while it still
  // names, after its `@`, a membership other than `nodeId` whose row in
  // `sts_cluster_nodes` has left or expired by the database's clock, under
  // the row lock a concurrent claimant or a fenced write also takes. True
  // when this process now holds the claim.
  // ---------------------------------------------------------------------
  function takeOverFromGone(key, reservation, holder, nodeId, ttlMs) {
    log.debug("Entering takeOverFromGone().");
    if (portable) {
      log.debug("Leaving takeOverFromGone(). Portable.");
      return portable.takeOverFromGone(key, reservation, holder, nodeId,
                                       ttlMs);
    }
    log.debug("Leaving takeOverFromGone().");
    // The lock row moves in the same transaction as the reservation. A
    // fence that share-locks the old name waits, then finds it gone.
    return poolTransact(function (client) {
      return client.query(
        'UPDATE sts_cluster_claims c SET reservation = $3, origin = $4, ' +
        'claimed_at = ' + DB_NOW + ', expires_at = ' + DB_NOW + ' + $5 ' +
        'WHERE c.scope = $1 AND c.realm = \'\' AND c.key = $2 ' +
        'AND position(\'@\' in c.origin) > 0 ' +
        'AND split_part(c.origin, \'@\', 2) <> $6 ' +
        'AND EXISTS (SELECT 1 FROM sts_cluster_nodes n WHERE n.node_id = ' +
        'split_part(c.origin, \'@\', 2) AND (n.left_at > 0 OR ' +
        'n.expires_at <= ' + DB_NOW + ')) RETURNING c.claimed_at',
        [ORIGIN_SCOPE, key, reservation, holder,
         Math.max(1000, Number(ttlMs) || 30000), nodeId]
      ).then(function (r) {
        if (!((r.rowCount || 0) > 0)) {
          return false;
        }
        return swapOriginLock(client, key, reservation).then(function () {
          return true;
        });
      });
    });
  }

  // ---------------------------------------------------------------------
  // THE ORIGIN FENCE (2026-09-18). A process that ADOPTED a stable origin
  // holds a claim on it (`adoptOrigin()`), and every transaction checks the
  // claim is still its own, so a successor cannot take the origin between
  // the check and the write. That is what makes a shared origin safe: a
  // process paused past its claim's lifetime wakes to find its writes
  // refused, rather than overwriting the rows its successor has taken over.
  //
  // THE SHARE LOCK IS A ROW OF `sts_cluster_locks` NAMED WITH THE
  // RESERVATION, not the claim row (#770). Two statements, in this order:
  // the lock, then a plain read of the claim. After the lock wait, READ
  // COMMITTED rechecks the locked row and the next statement takes a new
  // snapshot, so a takeover that committed while we waited — and deleted
  // this name — is either still holding the lock (we see the new claim) or
  // has removed the name (we fence). A missing lock is a fence, not a
  // re-assertion: the successor already replaced the reservation. A lock
  // we hold whose claim has lapsed with our reservation is extended by a
  // short bounded autocommit on the liveness connection, not by an UPDATE
  // that would pin the claim row until this write commits.
  // ---------------------------------------------------------------------
  function readOriginFence(client, held) {
    log.debug("Entering readOriginFence().");
    if (portable) {
      log.debug("Leaving readOriginFence(). Portable.");
      return portable.originFence(client, held);
    }
    const lockName = fenceLockName('origin', held.key, held.reservation);
    log.debug("Leaving readOriginFence().");
    return client.query(
      'SELECT 1 FROM sts_cluster_locks WHERE name = $1 FOR SHARE',
      [lockName]
    ).then(function (locked) {
      if (!((locked.rowCount || 0) > 0)) {
        return { lock: false, claim: false };
      }
      return client.query(
        'SELECT 1 FROM sts_cluster_claims WHERE scope = $1 AND realm = ' +
        '\'\' AND key = $2 AND reservation = $3 AND expires_at > ' +
        DB_NOW, [ORIGIN_SCOPE, held.key, held.reservation]
      ).then(function (claim) {
        return { lock: true, claim: (claim.rowCount || 0) > 0 };
      });
    });
  }

  function checkOriginFence(client) {
    log.debug("Entering checkOriginFence().");
    if (!originClaim) {
      log.debug("Leaving checkOriginFence(). No claim.");
      return Promise.resolve();
    }
    const held = originClaim;
    log.debug("Leaving checkOriginFence().");
    return readOriginFence(client, held).then(function (seen) {
      if (seen.lock && seen.claim) {
        return null;
      }
      if (!seen.lock) {
        throw fenced('origin', 'this process no longer holds its origin ' +
                     held.key + ' (its fence lock is gone, so another ' +
                     'process took the claim), so it may not write.');
      }
      // -------------------------------------------------------------------
      // LAPSED IS NOT TAKEN (2026-09-21). The claim's time ran out, but that
      // alone does not mean another process holds it: a process that TAKES
      // the claim replaces its reservation, and with it the lock's name. So
      // when the lock is still ours nobody wrote under this origin in
      // between, and extending the claim is exactly as safe as the renewal
      // that should have happened. Only a reservation that is somebody
      // else's is fenced.
      //
      // Found in the suite's first product-mode run: a single process under
      // the SCIM bulk load could not get one of its 4 pooled connections
      // for two renewals in a row, the claim lapsed with nobody else
      // anywhere, the next write was fenced, and the process EXITED saying
      // another process held its origin (STS-STORE-0061) — which killed the
      // service for the last three jobs.
      //
      // THE EXTENSION IS NOT HELD TO THIS COMMIT (#770). It used to be an
      // UPDATE on this client, so the exclusive lock on the claim row lasted
      // as long as the write did, and the renewal queued behind it. It is a
      // bounded autocommit on the liveness connection, then a fresh read.
      // -------------------------------------------------------------------
      return reassertOrigin(boundedRunner(held.ttlMs), held)
        .then(function (still) {
          if (!still) {
            throw fenced('origin', 'this process no longer holds its ' +
                         'origin ' + held.key + ' (another process took it ' +
                         'after the claim lapsed), so it may not write.');
          }
          return client.query(
            'SELECT 1 FROM sts_cluster_claims WHERE scope = $1 AND ' +
            'realm = \'\' AND key = $2 AND reservation = $3 AND ' +
            'expires_at > ' + DB_NOW,
            [ORIGIN_SCOPE, held.key, held.reservation]
          ).then(function (again) {
            if (!((again.rowCount || 0) > 0)) {
              throw fenced('origin', 'this process no longer holds its ' +
                           'origin ' + held.key + ' (the claim was not ' +
                           'live after it was extended), so it may not ' +
                           'write.');
            }
            return null;
          });
        });
    });
  }

  // The claim extended while the row still carries this process's
  // reservation, lapsed or not: true when it did, false when another process
  // has taken the claim (and so replaced the reservation). One statement, so a
  // claimant racing it either wins first (and this matches nothing) or finds
  // a live claim and is refused. `runner` is a client inside a transaction, or
  // the liveness connection (#351).
  function reassertOrigin(runner, held) {
    log.debug("Entering reassertOrigin().");
    log.debug("Leaving reassertOrigin().");
    return runner.query(
      'UPDATE sts_cluster_claims SET expires_at = ' + DB_NOW + ' + $4 ' +
      'WHERE scope = $1 AND realm = \'\' AND key = $2 AND reservation = $3',
      [ORIGIN_SCOPE, held.key, held.reservation,
       Math.max(1000, Number(held.ttlMs) || 30000)]
    ).then(function (r) {
      // DEBUG, by rcbj's rule (2026-09-21): it is only reached for a claim
      // that really lapsed, which says renewals are running late — worth
      // having when somebody asks for the whole record, not at info.
      if (r.rowCount) {
        log.debug('persistence: the claim on origin ' + held.key +
                  ' had lapsed with nobody else taking it, and was extended.');
      }
      return r.rowCount > 0;
    });
  }

  function checkFence(client) {
    log.debug("Entering checkFence().");
    log.debug("Leaving checkFence().");
    return checkOriginFence(client).then(function () {
      return checkClusterFence(client);
    });
  }

  function checkClusterFence(client) {
    log.debug("Entering checkClusterFence().");
    const wanted = fence ? fence() : null;
    if (!wanted || !wanted.nodeId) {
      log.debug("Leaving checkClusterFence(). No fence.");
      return Promise.resolve();
    }
    const leases = (wanted.leases || []).filter(function (one) {
      return one && one.name;
    });
    log.debug("Leaving checkClusterFence(). The node and " + leases.length +
              " lease(s).");
    // THE MEMBERSHIP FIRST, unlocked: a node row is only ever renewed by its
    // own heartbeat, so there is no takeover of it to race.
    return (portable
      ? portable.nodeFence(client, wanted.nodeId).then(function (isLive) {
        return { rowCount: isLive ? 1 : 0 };
      })
      : client.query(
        'SELECT 1 FROM sts_cluster_nodes WHERE node_id = $1 AND ' +
        'left_at = 0 AND expires_at > ' + DB_NOW, [wanted.nodeId])
    ).then(function (r) {
      if (!r.rowCount) {
        throw fenced('node', 'this node\'s membership row (' +
                     wanted.nodeId + ') has expired or been left, so it may ' +
                     'not write.');
      }
      if (!leases.length) {
        return null;
      }
      // THE SHARE LOCK IS THE LOCK ROW, held to COMMIT (#770). A takeover
      // deletes that name in the same transaction as it changes the token,
      // so it waits for this transaction. The lease row is read by the NEXT
      // statement, which takes a new snapshot: locking it in the same
      // statement as the data would keep a stale holder after the wait.
      return (portable
        ? portable.leaseFence(client, wanted.nodeId, leases)
        : client.query(
          'SELECT l.name FROM sts_cluster_locks l WHERE l.name = ' +
          'ANY($1::text[]) FOR SHARE',
          [leases.map(function (one) {
            return fenceLockName('lease', one.name, one.token);
          })]
        ).then(function (locked) {
          const heldLocks = {};
          (locked.rows || []).forEach(function (row) {
            heldLocks[row.name] = true;
          });
          return client.query(
            'SELECT l.name, l.token FROM sts_cluster_leases l ' +
            'JOIN unnest($2::text[], $3::bigint[]) AS w(name, token) ' +
            '  ON l.name = w.name AND l.token = w.token ' +
            'WHERE l.holder = $1 AND l.expires_at > ' + DB_NOW,
            [wanted.nodeId,
             leases.map(function (one) { return String(one.name); }),
             leases.map(function (one) { return String(one.token); })]
          ).then(function (data) {
            return (data.rows || []).filter(function (row) {
              return heldLocks[fenceLockName('lease', row.name, row.token)];
            }).map(function (row) {
              return row.name;
            });
          });
        })
      ).then(function (names) {
        const lost = leases.filter(function (one) {
          return names.indexOf(one.name) < 0;
        });
        if (lost.length) {
          throw fenced('lease', 'this node (' + wanted.nodeId + ') no ' +
                       'longer holds ' + lost.map(function (one) {
                         return one.name + '@' + one.token;
                       }).join(', ') + ', so it may not write.', lost);
        }
        return null;
      });
    });
  }

  // ---------------------------------------------------------------------
  // THE CHANGE LOG, WRITTEN INSIDE SOMEBODY ELSE'S TRANSACTION.
  //
  // It takes the CLIENT rather than using the pool, and that is the whole
  // point: the log row and the data row commit together or neither does. A
  // helper that used the pool would open a second connection outside the
  // transaction, and the two would be able to disagree in the one direction
  // that matters — a committed change with no log entry is a change no other
  // process will ever hear about.
  //
  // **THE NOTIFY GOES OUT AFTER THE COMMIT, AND AT MOST ONE A WINDOW
  // (#630).** It went out in the same transaction until 2026-10-14, which
  // looked free — Postgres holds a notify until commit, so a rolled-back
  // transaction woke nobody — and was not: a transaction that has notified
  // takes the notify queue's lock at COMMIT and holds it through its WAL
  // flush, so every writing transaction of every process committed one at a
  // time behind it. On 8081 under the LDAP bulk load that lock
  // (`Lock:object`) held 0.34–0.58 backends on average, and in a replay
  // moving `pg_notify` out of the writing transaction took 42 adds/s to 108.
  // So a transaction's kinds are held against its client, like its row
  // count, and handed to `announce()` once COMMIT has returned: a rolled-back
  // transaction still wakes nobody, and one notify a NOTIFY_COALESCE_MS
  // window carries every commit in it. Correctness does not move — the
  // change log is the contract, written in the transaction as before, and
  // the poll is the backstop for a nudge that never comes (a process that
  // dies between its COMMIT and its notify is exactly a lost nudge).
  // ---------------------------------------------------------------------
  // HOW MANY CHANGE ROWS THIS PROCESS HAS WRITTEN. A local counter and not a
  // query: `common/request_worker.ts` needs to know whether its flush actually
  // wrote anything, and asking the database that after every request is a round
  // trip for a question this process already knows the answer to.
  //
  // **COUNTED AT COMMIT, NOT AT INSERT (2026-09-13).** It was `written +=
  // rows.length` here, before the INSERT was even sent — so a transaction
  // still open, or one about to roll back, had already moved the count. Two
  // readers depend on it meaning COMMITTED and both were wrong by it: a worker
  // reads it either side of its flush to say whether it `wrote`, and one that
  // waited on another transaction's commit could find the count already moved
  // before it sampled and report `wrote: false` for a write it had just
  // waited for; and `request_pool.js`'s noteLocalWrites() moved the read
  // generation for rows no other process could fetch yet. So a transaction's
  // rows are held against its CLIENT and added only once COMMIT has returned.
  let written = 0;
  const uncommittedRows = new WeakMap();
  // The KINDS each open transaction recorded, announced once it commits
  // (#630). Keyed by the client, set and removed with `uncommittedRows`.
  const uncommittedKinds = new WeakMap();

  // -------------------------------------------------------------------------
  // THE COMMIT WHOSE ANSWER WAS LOST (#1590 P5, ASVS 5.0.0 2.3.3).
  //
  // Every transaction is given a NUMBER, written as `txn` on each change row
  // it records. It is origin-local: a counter that starts at this process's
  // start time in microseconds and rises by one per transaction, so it does
  // not repeat under one origin. An origin taken up again after a restart
  // starts above anything it wrote before, unless the earlier process ran
  // more than a thousand transactions a millisecond for its whole life.
  //
  // A COMMIT that fails without a SQLSTATE saying the transaction was
  // rolled back — the connection was lost, the server shut down, the
  // statement was cancelled — may have committed. Until P5 it was taken as
  // rolled back, and the operation answered "failed" about writes that may
  // be in the store. Now it is resolved BY READING, on another connection,
  // for this transaction's change row (`commitOutcome()`):
  //   * found: it committed, and is settled exactly as a commit is;
  //   * not found, and the server process that held the connection is gone:
  //     it rolled back, and the original error goes on as it always did;
  //   * not found while that process is still there (its COMMIT may still be
  //     finishing): asked again after a pause, COMMIT_RESOLVE_TRIES times;
  //   * unreadable, still undecided, or a transaction that recorded no
  //     change row to read: IN DOUBT (STS-STORE-0206). The error is marked
  //     `inDoubt` and goes on as a failure, so the flush keeps its rows in
  //     memory and writes them again (#351), which a flush's writes allow:
  //     each is an upsert of the value now held.
  // -------------------------------------------------------------------------
  // A NUMBER NO EARLIER RUN UNDER THIS ORIGIN HAS IN THE LOG (#1590 P5
  // review): a stable origin is taken back after a restart, and a counter
  // from the clock could repeat a number still in the log on a host whose
  // clock went back, and a lost COMMIT would then be settled as committed
  // on the earlier run's row. So the high bits are a random epoch drawn at
  // each start (`TXN_EPOCHS`) and the low 32 bits count from it: two runs
  // whose rows are both in the log share a number once in a million starts
  // of the origin, and a run would need four billion transactions to reach
  // the next epoch. The total stays below 2^53.
  let txnCounter = require('../common/crypto').randomInt(0,
    PersistenceProperties.TXN_EPOCHS) * PersistenceProperties.TXN_EPOCH_SIZE;
  // Each open transaction's `{ txn, origin, recorded }`, keyed by its client
  // and removed on both endings, as `uncommittedRows` is.
  const uncommittedTxn = new WeakMap();
  const commitOutcomes = { asked: 0, committed: 0, rolledBack: 0,
                           inDoubt: 0 };

  // -------------------------------------------------------------------------
  // THE NUDGE, COALESCED (#630): at most one `pg_notify` per process per
  // NOTIFY_COALESCE_MS. The first commit after a quiet window is announced at
  // once (a lone write reaches the other processes as promptly as before);
  // every commit inside the window joins ONE notify sent when it closes,
  // carrying the union of their kinds and the sum of their rows. A timer
  // here is a debounce, which the scheduler rule leaves alone (root
  // CLAUDE.md, *Anything periodic is a scheduler job*): it is armed by a
  // commit and never re-arms itself.
  //
  // Sent on the pool, outside every transaction, and every failure is a
  // debug line: the notify is lossy by design (the header), so a database
  // gone between a commit and its nudge costs latency and nothing else.
  // `notifiesSent` counts what went, for `tests/notify_after_commit.js` and
  // the replication page's reader.
  // -------------------------------------------------------------------------
  let notifyPending = null;
  let notifyTimer = null;
  let notifyLastAt = 0;
  let notifyClosed = false;
  let notifiesSent = 0;

  function sendNotify() {
    log.debug("Entering sendNotify().");
    notifyTimer = null;
    const pending = notifyPending;
    notifyPending = null;
    if (!pending || notifyClosed) {
      log.debug("Leaving sendNotify(). Nothing to send.");
      return Promise.resolve();
    }
    notifyLastAt = Date.now();
    notifiesSent += 1;
    log.debug("Leaving sendNotify().");
    return pool.query('SELECT pg_notify($1, $2)', [CHANNEL,
      JSON.stringify({ from: processId, kinds: pending.kinds,
                       rows: pending.rows })]).then(function () {
      return null;
    }, function (e) {
      // Lossy by design: the poll converges without it (see above).
      log.debug("Caught in sendNotify(): " + ((e && e.message) || e));
      return null;
    });
  }

  function announce(kinds, rows) {
    log.debug("Entering announce().");
    if (portable) {
      log.debug("Leaving announce(). No nudge where the statements are " +
                "portable (#677).");
      return;
    }
    if (notifyClosed || !kinds || !kinds.length) {
      log.debug("Leaving announce(). Nothing to announce.");
      return;
    }
    if (!notifyPending) {
      notifyPending = { kinds: [], rows: 0 };
    }
    kinds.forEach(function (kind) {
      if (notifyPending.kinds.indexOf(kind) < 0) {
        notifyPending.kinds.push(kind);
      }
    });
    notifyPending.rows += Number(rows) || 0;
    if (notifyTimer) {
      log.debug("Leaving announce(). Joins the notify already due.");
      return;
    }
    const wait = notifyLastAt + NOTIFY_COALESCE_MS - Date.now();
    if (wait <= 0) {
      sendNotify();
      log.debug("Leaving announce(). Sent at once.");
      return;
    }
    notifyTimer = setTimeout(sendNotify, wait);
    if (notifyTimer.unref) {
      notifyTimer.unref();
    }
    log.debug("Leaving announce(). Due in " + wait + " ms.");
  }

  // -------------------------------------------------------------------------
  // AND WHAT KIND OF ROWS THEY WERE, COUNTED AT THE SAME COMMIT (#626).
  //
  // `request_pool.js` lets a dispatched LDAP write skip the read barrier's
  // change-log pull when everything the target worker has not caught up on
  // is a DIRECTORY row it can re-read by key — and only this process knows
  // what it committed. So beside `written`, and moved at the same moment:
  //
  //   * `otherWritten`: committed rows of every kind but `directory` and
  //     `minted-own`. Any of them makes the next announcement "shared", and
  //     the pool sends the next write through the whole barrier.
  //     `minted-own` is left out for the reason latestBlockingChangeSeq()
  //     leaves it out of the barrier's own target: per-process tallies that
  //     nobody's correctness waits on.
  //   * `directoryWritten` and `committedDirectory`: every committed
  //     directory row's realm and key, the last COMMITTED_DIRECTORY_LIMIT of
  //     them kept. A reader whose mark has fallen off the front is told
  //     "unknown" (null) and treats it as shared.
  //
  // Nothing here decides which keys are windowed — that is the directory's
  // rule (`persistence.js`'s committedChangesSince() asks it).
  // -------------------------------------------------------------------------
  const COMMITTED_DIRECTORY_LIMIT = 4096;
  let otherWritten = 0;
  let directoryWritten = 0;
  const committedDirectory = [];

  // A transaction's rows, before COMMIT: how many, how many of another kind,
  // and the directory rows' realm and key.
  function freshUncommitted() {
    log.debug("Entering freshUncommitted().");
    log.debug("Leaving freshUncommitted().");
    return { rows: 0, other: 0, directory: [] };
  }

  // Adds a batch of rows to `into` (a transaction's record), or — with
  // `into` null — to the committed counts at once.
  function classifyRows(into, rows) {
    log.debug("Entering classifyRows().");
    const target = into || freshUncommitted();
    rows.forEach(function (row) {
      target.rows += 1;
      if (row.kind === 'directory') {
        target.directory.push({ realm: String(row.realm || ''),
                                key: String(row.key || '') });
      } else if (row.kind !== 'minted-own') {
        target.other += 1;
      }
    });
    if (!into) {
      commitClassified(target);
    }
    log.debug("Leaving classifyRows().");
  }

  // A transaction's rows, now COMMITTED: added to every count together.
  function commitClassified(held) {
    log.debug("Entering commitClassified().");
    if (!held) {
      log.debug("Leaving commitClassified(). Nothing held.");
      return;
    }
    written += held.rows;
    otherWritten += held.other;
    held.directory.forEach(function (one) {
      committedDirectory.push(one);
      directoryWritten += 1;
    });
    if (committedDirectory.length > COMMITTED_DIRECTORY_LIMIT) {
      committedDirectory.splice(0, committedDirectory.length -
                                   COMMITTED_DIRECTORY_LIMIT);
    }
    log.debug("Leaving commitClassified().");
  }

  function recordChanges(client, rows) {
    log.debug("Entering recordChanges().");
    if (!rows || !rows.length) {
      log.debug("Leaving recordChanges().");
      return Promise.resolve();
    }
    // THE NUDGE'S KINDS. It carries the origin and the kinds and NOT the
    // rows — the receiver reads `sts_changes` for what actually moved, so it
    // can be lossy, coalesced and missed entirely without costing anything
    // but latency. See the header.
    const kinds = [];
    rows.forEach(function (row) {
      if (kinds.indexOf(row.kind) < 0) {
        kinds.push(row.kind);
      }
    });
    const inTransaction = uncommittedRows.has(client);
    // The transaction's number (#1590 P5), or null outside one. The origin
    // it is read back under is the one written on its rows.
    const open = uncommittedTxn.get(client) || null;
    const txn = open ? open.txn : null;
    if (open && txn !== null) {
      open.recorded = true;
      open.origin = processId;
    }
    if (inTransaction) {
      classifyRows(uncommittedRows.get(client), rows);
      const held = uncommittedKinds.get(client) || [];
      kinds.forEach(function (kind) {
        if (held.indexOf(kind) < 0) {
          held.push(kind);
        }
      });
      uncommittedKinds.set(client, held);
    } else {
      // Not inside withTransaction(): every caller today is, and a statement
      // outside one commits as it runs, so it is counted as it is sent.
      classifyRows(null, rows);
    }
    // ONE STATEMENT PER CHUNK. A directory flush can carry hundreds of moved
    // entries and a round trip each would make the log more expensive than
    // the write it describes.
    //
    // **CHUNKED SINCE 2026-09-12**, because one statement for the whole batch
    // has a ceiling: the wire protocol counts bind parameters in 16 bits, and
    // at four per row a batch past 16,383 rows wrapped the count — `bind
    // message has 63088 parameter formats but 0 parameters`. A minted flush
    // that had failed for a while reached that size, and so can a directory
    // flush after a large bulk load.
    let chain = Promise.resolve();
    for (let start = 0; start < rows.length; start +=
        CHANGE_ROWS_PER_STATEMENT) {
      const chunk = rows.slice(start, start + CHANGE_ROWS_PER_STATEMENT);
      chain = chain.then(function () {
        if (small) {
          // The same rows as one builder INSERT (#677): `key` is a reserved
          // word in MariaDB, and the builder quotes it.
          return small.insertChanges(client, processId, chunk, txn);
        }
        const values = [];
        const params = [];
        chunk.forEach(function (row, i) {
          const base = i * 5;
          values.push('($' + (base + 1) + ', $' + (base + 2) + ', $' +
                      (base + 3) + ', $' + (base + 4) + ', $' +
                      (base + 5) + ')');
          params.push(processId, row.kind, row.realm || '', row.key || '',
                      txn);
        });
        return client.query(
          'INSERT INTO sts_changes (origin, kind, realm, key, txn) VALUES ' +
          values.join(', '), params
        );
      });
    }
    log.debug("Leaving recordChanges().");
    return chain.then(function () {
      // Outside a transaction the rows committed as they were sent, so the
      // nudge may go now; inside one it waits for transactionOnce()'s
      // COMMIT (#630).
      if (!inTransaction) {
        announce(kinds, rows.length);
      }
      return null;
    });
  }


  // ---------------------------------------------------------------------------
  // A CHECKED-OUT CLIENT HAS NO ERROR LISTENER, AND AN UNHANDLED ONE IS A
  // PROCESS EXIT (2026-09-11).
  //
  // `pool.on('error')` above covers a client that dies while IDLE IN THE POOL,
  // and its comment is right about why that matters. **It does not cover a
  // client that is checked out**, and that is not an oversight in this file —
  // it is what `pg-pool` does: `_acquireClient()` calls
  // `client.removeListener('error', idleListener)` as it hands the client
  // over, because from that moment the borrower owns it.
  //
  // So a connection that dies while somebody is holding it emits `'error'` on
  // an EventEmitter with no listener, and node's rule for that is to throw —
  // **taking this service down**. Measured: `docker stop` on the database
  // while a page was reading from it exited the process with
  // `Unhandled 'error' event ... 57P01 terminating connection due to
  // administrator command`. A mock identity service must not exit because a
  // database restarted, which is exactly what the idle handler above says.
  //
  // **IT IS A HAZARD IN THE WRITE PATH TOO AND HAS BEEN SINCE THIS DRIVER WAS
  // WRITTEN.** `withTransaction()` borrows a client for every flush, so a
  // database restarted during one took the service with it; the failure was
  // just far rarer than a page somebody opens. Both call sites are wrapped
  // now, which is why this is a function rather than two lines.
  //
  // The listener is REMOVED before release. Leaving it attached would leak one
  // per checkout onto a client the pool reuses — node warns at eleven — and
  // would sit alongside the idle listener pg puts back, so one dead connection
  // would be reported twice.
  //
  // **SINCE #326 THE POOL IS KNEX'S, AND IT MUST NOT BRING THE EXIT BACK.**
  // It does not: Knex's dialect gives every connection it makes a permanent
  // `'error'` listener (it marks the connection disposed, and Knex destroys
  // it at the next acquire), so an error on a borrowed connection always has
  // a listener. What this guard still does is SAY it, under STS-STORE-0031,
  // naming who held the connection — Knex's own note of it is a debug line
  // (`knex_store.js`). The rule below it stands: whoever checks a connection
  // out reports its errors until it gives it back.
  // ---------------------------------------------------------------------------
  function guardClient(client, what) {
    log.debug("Entering guardClient().");
    const onError = function (err) {
      log.debug("Entering onError().");
      log.error(errorCodes.tag('STS-STORE-0031') +
                'persistence: the postgres connection held by ' + what +
                ' errored: ' + err.message + '. It is being discarded; the ' +
                'pool will make another. This is logged rather than thrown ' +
                'because an unhandled error on a client is a process exit, ' +
                'and this service must not die because its database ' +
                'restarted.');
      log.debug("Leaving onError().");
    };
    client.on('error', onError);
    log.debug("Leaving guardClient().");
    return function () {
      client.removeListener('error', onError);
    };
  }

  // ---------------------------------------------------------------------------
  // A DEADLOCK IS RETRIED HERE, NOT ANSWERED (2026-10-02). PostgreSQL ends one
  // of two transactions that wait on each other with SQLSTATE 40P01, rolls
  // it back WHOLE, and expects the client to run it again; a serialization
  // failure (40001) is the same contract. Until this, the error went to the
  // caller: a flush was retried later while the request whose change was in it
  // was answered 503 (#351) — in CI run 36986913696's cluster job that was the
  // console's back-channel token request, during two nodes' builds of one new
  // realm's certificate authorities, and `sts_node_health` failed on it. The
  // transaction is run again from the start, on a fresh client, up to
  // DEADLOCK_RETRIES times with a short random pause so the two do not meet
  // again in step; every statement in it is built by `fn` from what it was
  // handed, so the repeat writes what the first attempt would have.
  // ---------------------------------------------------------------------------
  const DEADLOCK_RETRIES = 3;

  // MariaDB's deadlock (1213) and lock-wait timeout (1205) are the same
  // contract (#677): InnoDB rolls the transaction back and asks for it again
  // where PostgreSQL would often have waited. `dialect.isRetryable()` knows
  // both engines' codes; on PostgreSQL it is 40P01 and 40001, as before.
  function retryableConflict(err) {
    log.debug("Entering retryableConflict().");
    log.debug("Leaving retryableConflict().");
    return !(err && err.fenced) && dialect.isRetryable(err);
  }

  // ---------------------------------------------------------------------------
  // SCHEMA_UPGRADES, in open()'s transaction (#630): one probe for every
  // step — is it owed, and does this role own the table — and the owed
  // steps run in order. A required step runs whoever we are, and a role
  // that may not take it fails the open (STS-STORE-0029, from open()'s
  // catch); an advisory one is skipped, and said, when the role does not
  // own the table.
  // ---------------------------------------------------------------------------
  function upgradeSchema(client, created) {
    log.debug("Entering upgradeSchema().");
    const columns = SCHEMA_UPGRADES.map(function (step, i) {
      return '(' + step.when + ') AS u' + i + ', pg_has_role(current_user, ' +
        '(SELECT c.relowner FROM pg_class c WHERE c.oid = to_regclass($' +
        (i + 1) + ')), \'USAGE\') AS o' + i;
    }).join(', ');
    log.debug("Leaving upgradeSchema().");
    return client.query('SELECT ' + columns, SCHEMA_UPGRADES.map(function (s) {
      return s.table;
    })).then(function (result) {
      const row = (result && result.rows && result.rows[0]) || {};
      let chain = Promise.resolve();
      SCHEMA_UPGRADES.forEach(function (step, i) {
        if (row['u' + i] !== true) {
          return;
        }
        if (step.advisory && row['o' + i] !== true) {
          log.warn(errorCodes.tag('STS-STORE-0083') + 'persistence: the ' +
                   'store is owed ' + step.name + ' (schema version ' +
                   SCHEMA_VERSION + ', ' + (step.issue || '#630') + '), a ' +
                   'tuning this role does not ' +
                   'own ' + step.table + ' to make. Nothing is wrong ' +
                   'without it, only slower; run postgres/schema.sql as ' +
                   'the owner.');
          return;
        }
        step.statements.forEach(function (statement) {
          chain = chain.then(function () {
            return client.query(statement);
          });
        });
        chain = chain.then(function () {
          created.push(step.name);
        });
      });
      return chain;
    });
  }

  // ---------------------------------------------------------------------------
  // A READ PLANNED WITHOUT JIT (#639, 2026-10-15). A statement whose estimate
  // passes `jit_above_cost` is compiled before it runs, and the resident
  // restore's does (`directory_queries.residentOnly()`, its `jitOff`): about
  // 0.1–0.2 s of every process's start compiling a plan that reads a thousand
  // rows. `SET LOCAL` reaches one transaction and no further, so the read is
  // one: on a client of the read pool, read only, and the client given back
  // whatever happens. The setting is the statement's, not the pool's: what
  // else this service asks is either cheap enough to stay under the
  // threshold or a maintenance read that may want the compiler.
  // ---------------------------------------------------------------------------
  async function queryWithoutJit(statement) {
    log.debug("Entering queryWithoutJit().");
    const client = await readPool.connect();
    const unguard = guardClient(client, 'a read planned without JIT');
    let failed = null;
    try {
      await client.query('BEGIN READ ONLY');
      await client.query('SET LOCAL jit = off');
      const result = await client.query(statement.text, statement.values);
      await client.query('COMMIT');
      log.debug("Leaving queryWithoutJit().");
      return result;
    } catch (e) {
      log.debug("Caught in queryWithoutJit(): " + ((e && e.message) || e));
      failed = e;
      await client.query('ROLLBACK').catch(function (r) {
        log.debug("Caught in queryWithoutJit() rolling back: " +
                  ((r && r.message) || r));
      });
      log.debug("Leaving queryWithoutJit(). Failed.");
      throw e;
    } finally {
      unguard();
      // A client whose statement failed is not handed to the next caller.
      client.release(failed || undefined);
    }
  }

  async function withTransaction(fn) {
    log.debug('Entering withTransaction().');
    log.debug("Leaving withTransaction().");
    return retryingConflicts('a transaction', function () {
      return transactionOnce(fn);
    });
  }

  // A directory batch that is only counters (#878). Same retry as a
  // transaction, on the tally pool: visible at once, durable at the WAL
  // writer's next flush. MariaDB's tally pool has no asynchronous commit;
  // the generation skip is the win there.
  function tallyTransaction(fn) {
    log.debug('Entering tallyTransaction().');
    log.debug("Leaving tallyTransaction().");
    return retryingConflicts('a tally transaction', function () {
      return transactionOn(tallyPool, fn);
    });
  }

  // `once` run again on a deadlock or a serialization failure, as a whole
  // transaction always was (2026-10-02): a transaction that `once` runs,
  // or since 2026-10-22 (#820) ONE statement outside a transaction — the
  // minted flush — which PostgreSQL rolls back whole in the same way.
  // `what` names it in the line that says so.
  async function retryingConflicts(what, once) {
    log.debug('Entering retryingConflicts(). ' + what);
    for (let attempt = 0; ; attempt++) {
      try {
        const out = await once();
        log.debug("Leaving retryingConflicts().");
        return out;
      } catch (err) {
        log.debug("Caught in retryingConflicts(): " +
                  ((err && err.message) || err));
        if (!retryableConflict(err) || attempt >= DEADLOCK_RETRIES) {
          log.debug("Leaving retryingConflicts(). Failed.");
          throw err;
        }
        log.info('persistence: ' + what + ' met ' +
                 (err.code === '40001' ? 'a serialization failure'
                   : err.code === 'ER_LOCK_WAIT_TIMEOUT' ||
                     err.errno === 1205 ? 'a lock wait timeout'
                     : 'a deadlock') + ' and was rolled back by ' +
                 'the database; running it again (attempt ' + (attempt + 2) +
                 ' of ' + (DEADLOCK_RETRIES + 1) + ').');
        storeMetrics.retried();
        await new Promise(function (resolve) {
          // node's generator, as every random value here is (tests/
          // random_values.js); a jitter needs no more, and asks no less.
          const jitter = require('../common/crypto').randomInt(0, 40);
          setTimeout(resolve, 10 + jitter * (attempt + 1));
        });
      }
    }
  }

  // -------------------------------------------------------------------------
  // THE CHANGE ROWS A MINTED FLUSH WROTE, counted as recordChanges() counts
  // what it inserts (2026-10-22, #820): held against a transaction's client
  // until its COMMIT returns, or — for MINTED_FLUSH run as a statement of
  // its own, which committed as it ran — added to the committed counts and
  // announced at once (#630). The INSERT is MINTED_FLUSH's; this is the
  // bookkeeping recordChanges() does beside its own INSERT.
  // -------------------------------------------------------------------------
  function noteChanges(client, rows) {
    log.debug("Entering noteChanges(). " + rows.length + " row(s).");
    if (!rows.length) {
      log.debug("Leaving noteChanges(). Nothing written.");
      return;
    }
    const kinds = [];
    rows.forEach(function (row) {
      if (kinds.indexOf(row.kind) < 0) {
        kinds.push(row.kind);
      }
    });
    if (client && uncommittedRows.has(client)) {
      classifyRows(uncommittedRows.get(client), rows);
      const held = uncommittedKinds.get(client) || [];
      kinds.forEach(function (kind) {
        if (held.indexOf(kind) < 0) {
          held.push(kind);
        }
      });
      uncommittedKinds.set(client, held);
      log.debug("Leaving noteChanges(). Held for the COMMIT.");
      return;
    }
    classifyRows(null, rows);
    announce(kinds, rows.length);
    log.debug("Leaving noteChanges(). Committed.");
  }

  // -------------------------------------------------------------------------
  // THE BODY THIS PROCESS LAST COMMITTED FOR A MERGING ROW (2026-10-22,
  // #820): what MINTED_FLUSH's compare-and-set expects the stored row to be,
  // so that a flush merges with it and is still one round trip. A guess and
  // never a fact — the statement checks it under the row's lock, and a
  // wrong one costs a second round trip, never a wrong write. So a key not
  // held here is guessed to have no row (a session just made), a tombstone
  // is remembered as one, a failed flush forgets what it touched, and the
  // map is bounded: the oldest entry goes first.
  // -------------------------------------------------------------------------
  const MINTED_BODIES_MAX = 2048;
  const mintedBodies = new Map();

  // Hot path (every merging row a flush commits): no Entering/Leaving pair.
  function rememberMintedBody(id, body) {
    mintedBodies.delete(id);
    if (body === undefined) {
      return;
    }
    mintedBodies.set(id, body);
    if (mintedBodies.size > MINTED_BODIES_MAX) {
      mintedBodies.delete(mintedBodies.keys().next().value);
    }
  }

  // After a COMMIT: each merging row's body as written (a tombstone where
  // one refused it); a tombstone written over a key held here; a key a
  // delete removed forgotten (so it is guessed to have no row).
  function rememberFlush(plan, resolved, refused) {
    log.debug("Entering rememberFlush().");
    const refusedRows = new Set(refused);
    resolved.writes.forEach(function (w) {
      rememberMintedBody(mintedIdOf(w.row),
                         refusedRows.has(w.row) ? TOMBSTONE : w.body);
    });
    resolved.refused.forEach(function (row) {
      rememberMintedBody(mintedIdOf(row), TOMBSTONE);
    });
    plan.guarded.forEach(function (row) {
      const id = mintedIdOf(row);
      if (refusedRows.has(row) && mintedBodies.has(id)) {
        rememberMintedBody(id, TOMBSTONE);
      }
    });
    plan.tombs.forEach(function (row) {
      const id = mintedIdOf(row);
      if (mintedBodies.has(id)) {
        rememberMintedBody(id, TOMBSTONE);
      }
    });
    plan.dels.forEach(function (row) {
      mintedBodies.delete(mintedIdOf(row));
    });
    log.debug("Leaving rememberFlush().");
  }

  // The fence's half of MINTED_FLUSH (`checkFence()`'s three questions):
  // this process's origin claim, and the node's membership and leases.
  function flushFence() {
    log.debug("Entering flushFence().");
    const named = {};
    if (originClaim) {
      named.claim_key = originClaim.key;
      named.claim_reservation = originClaim.reservation;
    }
    const wanted = fence ? fence() : null;
    if (wanted && wanted.nodeId) {
      const leases = (wanted.leases || []).filter(function (one) {
        return one && one.name;
      });
      named.node_id = wanted.nodeId;
      named.lease_names = leases.map(function (one) {
        return String(one.name);
      });
      named.lease_tokens = leases.map(function (one) {
        return String(one.token);
      });
    }
    log.debug("Leaving flushFence().");
    return named;
  }

  // What a committed flush decided: the refused rows (a merging row a
  // stored tombstone refused, and a guarded upsert the statement did not
  // write), the merged ones, and the change rows it wrote — counted on
  // `client`, or at once (`noteChanges()`).
  function settleMintedFlush(client, plan, resolved, answer) {
    log.debug("Entering settleMintedFlush().");
    const refused = resolved.refused.slice(0);
    plan.guarded.concat(resolved.writes.map(function (w) {
      return w.row;
    })).forEach(function (row) {
      if (answer.unwritten.has(mintedIdOf(row))) {
        refused.push(row);
      }
    });
    const skip = new Set(refused);
    noteChanges(client, plan.upserts.filter(function (row) {
      return !skip.has(row);
    }).concat(plan.deletes).map(mintedChangeRow));
    log.debug("Leaving settleMintedFlush(). " + refused.length +
              " refused.");
    return { refused: refused, merged: resolved.merged, resolved: resolved };
  }

  // -------------------------------------------------------------------------
  // THE FLUSH AS A TRANSACTION: BEGIN, the fence, the merging rows locked
  // and read, MINTED_FLUSH, COMMIT — the read-then-write the flush was
  // until 2026-10-22, now four or five round trips rather than about
  // eleven. Taken where the one statement cannot finish the flush: a fence
  // that did not hold (`checkFence()` re-asserts a lapsed origin claim, or
  // fails the write as it always did), and a compare-and-set that missed
  // twice (another process writing the same rows as fast as this one).
  // -------------------------------------------------------------------------
  function flushMintedInTransaction(plan) {
    log.debug("Entering flushMintedInTransaction().");
    log.debug("Leaving flushMintedInTransaction().");
    return withTransaction(function (client) {
      return flushMintedLocked(client, plan);
    });
  }

  // The read-then-write half of the transaction above, on a connection
  // that is already inside one: the merging rows locked and read in order,
  // merged with what was read, and MINTED_FLUSH sent with no
  // compare-and-set, since nothing can change a row this transaction holds.
  // `flushMintedOn()` ends here too, on the connection that holds the claim
  // fences (2026-11-12).
  function flushMintedLocked(client, plan) {
    log.debug("Entering flushMintedLocked().");
    // Only a merging row needs its body before the write; every other
    // row is locked by MINTED_FLUSH itself, in the same order.
    const locked = !plan.merging.length ? Promise.resolve(null)
      : client.query(
        'SELECT handle, realm, key, body FROM sts_minted WHERE ' +
        '(handle, realm, key) IN (SELECT h, r, k FROM ' +
        'unnest($1::text[], $2::text[], $3::text[]) AS u(h, r, k)) ' +
        'ORDER BY handle, realm, key FOR UPDATE',
        [plan.touched.map(function (row) { return String(row.handle); }),
         plan.touched.map(function (row) { return String(row.realm); }),
         plan.touched.map(function (row) { return String(row.key); })]);
    log.debug("Leaving flushMintedLocked().");
    return locked.then(function (r) {
      const stored = new Map();
      ((r && r.rows) || []).forEach(function (found) {
        stored.set(mintedIdOf(found), found.body);
      });
      const resolved = resolveMerges(plan, stored);
      return client.query(mintedFlushQuery(
        mintedFlushWrites(plan, resolved, processId)))
        .then(function (answer) {
          return settleMintedFlush(client, plan, resolved,
                                   mintedFlushAnswer(answer));
        });
    });
  }

  // -------------------------------------------------------------------------
  // THE FLUSH WHERE THERE IS NO MINTED_FLUSH (#677, phase 3b): MariaDB has
  // no data-modifying CTE, so the flush is a transaction — the fence first,
  // then `minted_portable.js`'s statements, which lock every existing row
  // in order and read each stored body, so the merges are made under the
  // lock and there is no compare-and-set to miss. What is written is the
  // same `mintedFlushWrites()` decides for the one statement, and the
  // change rows are counted at COMMIT as MINTED_FLUSH's are.
  // -------------------------------------------------------------------------
  function flushMintedPortable(plan) {
    log.debug("Entering flushMintedPortable().");
    log.debug("Leaving flushMintedPortable().");
    return withTransaction(function (client) {
      return mintedStatements.flush(client, plan.touched, function (stored) {
        const resolved = resolveMerges(plan, stored);
        return { resolved: resolved,
                 named: mintedFlushWrites(plan, resolved, processId) };
      }).then(function (out) {
        return settleMintedFlush(client, plan, out.resolved,
                                 { unwritten: out.unwritten });
      });
    });
  }

  // How many times the one statement is sent with a compare-and-set before
  // the flush is made a transaction: the guess, and the bodies the miss
  // answered with.
  const MINTED_CAS_ATTEMPTS = 2;

  // -------------------------------------------------------------------------
  // A MINTED FLUSH (2026-10-22, #820): MINTED_FLUSH, one round trip, sent
  // outside a transaction. A flush with merging rows expects each stored
  // body (`mintedBodies`, or no row); a miss answers the bodies stored, the
  // merges are done again from them and the statement is sent again. A fence
  // that did not hold, or a second miss, is the transaction above.
  // -------------------------------------------------------------------------
  async function flushMinted(plan) {
    log.debug("Entering flushMinted().");
    if (mintedStatements) {
      log.debug("Leaving flushMinted(). Portable.");
      return flushMintedPortable(plan);
    }
    let expected = new Map();
    plan.merging.forEach(function (row) {
      const id = mintedIdOf(row);
      if (mintedBodies.has(id)) {
        expected.set(id, mintedBodies.get(id));
      }
    });
    for (let attempt = 0; attempt < MINTED_CAS_ATTEMPTS; attempt++) {
      const resolved = resolveMerges(plan, expected);
      const named = Object.assign(mintedFlushWrites(plan, resolved,
                                                    processId),
                                  flushFence());
      const wanted = expected;
      named.cas_h = plan.merging.map(function (row) {
        return String(row.handle);
      });
      named.cas_r = plan.merging.map(function (row) {
        return String(row.realm);
      });
      named.cas_k = plan.merging.map(function (row) {
        return String(row.key);
      });
      named.cas_body = plan.merging.map(function (row) {
        const body = wanted.get(mintedIdOf(row));
        return body === undefined ? null : body;
      });
      const query = mintedFlushQuery(named);
      const answer = mintedFlushAnswer(await retryingConflicts(
        'a minted flush', function () {
          return pool.query(query);
        }));
      if (!answer.known || !answer.fenceOk) {
        log.debug("Leaving flushMinted(). The fence did not hold; as a " +
                  "transaction.");
        return flushMintedInTransaction(plan);
      }
      if (answer.go) {
        log.debug("Leaving flushMinted(). One statement, attempt " +
                  (attempt + 1) + ".");
        return settleMintedFlush(null, plan, resolved, answer);
      }
      expected = answer.current || new Map();
    }
    log.debug("Leaving flushMinted(). The stored rows kept moving; as a " +
              "transaction.");
    return flushMintedInTransaction(plan);
  }

  // Share-locks the claim fences a flush still publishes under (#884).
  // The names come back in order, which is the order two flushes lock
  // them in. A name that is already gone is simply absent: that is a
  // lost block, not an origin fence, and it does not stop the process.
  function shareClaimFences(client, names) {
    log.debug("Entering shareClaimFences().");
    const ordered = names.slice().sort();
    log.debug("Leaving shareClaimFences().");
    if (portable) {
      return dialect.run(client, 'claimFence.share',
        kx('sts_cluster_locks').select('name').whereIn('name', ordered)
          .orderBy('name').forShare()
      ).then(function (r) {
        return dialect.rowsOf(r).map(function (row) {
          return String(row.name);
        });
      });
    }
    return client.query(
      'SELECT name FROM sts_cluster_locks WHERE name = ANY($1::text[]) ' +
      'ORDER BY name FOR SHARE', [ordered]
    ).then(function (r) {
      return (r.rows || []).map(function (row) {
        return String(row.name);
      });
    });
  }

  // Rows whose journal key is not one a lost fence dropped. The stored
  // key can differ from the journal key; the fence is registered on the
  // journal key, which is what allocate() undoes.
  // A minted batch on a transaction the caller holds (#1590 P4a part 2
  // (b), `saveTogether()`): what `saveMinted()` does under the claim fence,
  // with `state` recording the plan, the fences lost and the answer for
  // after the COMMIT. Run again from the start by a retry of the
  // transaction.
  function mintedOn(client, state) {
    log.debug("Entering mintedOn().");
    state.plan = null;
    state.answer = null;
    state.lostIds = [];
    const send = function (ups, dels) {
      if (!ups.length && !dels.length) {
        state.answer = { refused: [], merged: [] };
        return null;
      }
      const plan = planMintedFlush(ups, dels);
      state.plan = plan;
      return flushMintedOn(client, plan).then(function (settled) {
        state.answer = { refused: settled.refused, merged: settled.merged,
                         remember: settled };
      });
    };
    const view = claimFences ? claimFences() : null;
    const names = view && view.names && view.names.length
      ? view.names : null;
    if (!names) {
      log.debug("Leaving mintedOn().");
      return send(state.upserts, state.deletes);
    }
    state.view = view;
    log.debug("Leaving mintedOn(). Under the claim fence.");
    return shareClaimFences(client, names).then(function (held) {
      const have = {};
      held.forEach(function (name) {
        have[name] = true;
      });
      state.lostIds = view.lose(names.filter(function (name) {
        return !have[name];
      }));
      const drop = {};
      state.lostIds.forEach(function (id) {
        drop[id] = true;
      });
      return send(withoutLostFences(state.upserts, drop),
                  withoutLostFences(state.deletes, drop));
    });
  }

  function withoutLostFences(rows, drop) {
    log.debug("Entering withoutLostFences().");
    const kept = (rows || []).filter(function (row) {
      const key = row.journalKey !== undefined && row.journalKey !== null
        ? row.journalKey : row.key;
      const id = String(row.handle) + '\n' + String(row.realm) + '\n' +
        String(key);
      return !drop[id];
    });
    log.debug("Leaving withoutLostFences().");
    return kept;
  }

  // MINTED_FLUSH on a connection that already holds the claim-fence share
  // locks. A fence that did not hold throws: the outer transaction rolls
  // back. A compare-and-set that missed is tried again on THIS connection
  // (below); writing the batch again on another connection would publish a
  // status row without those locks.
  async function flushMintedOn(client, plan) {
    log.debug("Entering flushMintedOn().");
    if (mintedStatements) {
      log.debug("Leaving flushMintedOn(). Portable.");
      const out = await mintedStatements.flush(client, plan.touched,
        function (stored) {
          const resolved = resolveMerges(plan, stored);
          return { resolved: resolved,
                   named: mintedFlushWrites(plan, resolved, processId) };
        });
      return settleMintedFlush(client, plan, out.resolved,
                               { unwritten: out.unwritten });
    }
    // A COMPARE-AND-SET THAT MISSES IS NOT A FAILURE HERE EITHER
    // (2026-11-12). Until then a miss threw, the transaction rolled back,
    // and the request whose rows were in the batch was answered 503
    // (STS-STORE-0021, STS-STORE-0066) — on a single node, with nothing
    // wrong: a merging row (`admin_stats.tokenHolders`, written blindly by
    // every process at its first token for a holder) written by a sibling
    // request worker since this process last read it. The fuzz stage hit
    // it on four concurrent client_credentials grants. A miss is answered
    // with the stored bodies, so the statement is sent again with them, as
    // `flushMinted()` does; its first try locked the rows that exist, so
    // the second matches unless a row was inserted meanwhile, and after
    // MINTED_CAS_ATTEMPTS the rows are locked and read on this connection
    // and written with no compare-and-set — still under these fences.
    let expected = new Map();
    plan.merging.forEach(function (row) {
      const id = mintedIdOf(row);
      if (mintedBodies.has(id)) {
        expected.set(id, mintedBodies.get(id));
      }
    });
    for (let attempt = 0; attempt < MINTED_CAS_ATTEMPTS; attempt++) {
      const resolved = resolveMerges(plan, expected);
      const named = Object.assign(mintedFlushWrites(plan, resolved,
                                                    processId),
                                  flushFence());
      const wanted = expected;
      named.cas_h = plan.merging.map(function (row) {
        return String(row.handle);
      });
      named.cas_r = plan.merging.map(function (row) {
        return String(row.realm);
      });
      named.cas_k = plan.merging.map(function (row) {
        return String(row.key);
      });
      named.cas_body = plan.merging.map(function (row) {
        const body = wanted.get(mintedIdOf(row));
        return body === undefined ? null : body;
      });
      const answer = mintedFlushAnswer(await client.query(
        mintedFlushQuery(named)));
      if (!answer.known || !answer.fenceOk) {
        log.debug("Leaving flushMintedOn(). The fence did not hold.");
        throw new Error('a minted flush under a claim fence did not ' +
                        'commit: the fence did not hold');
      }
      if (answer.go) {
        log.debug("Leaving flushMintedOn(). Attempt " + (attempt + 1) +
                  ".");
        return settleMintedFlush(client, plan, resolved, answer);
      }
      expected = answer.current || new Map();
    }
    log.debug("Leaving flushMintedOn(). The stored rows kept moving; " +
              "locked and read.");
    return flushMintedLocked(client, plan);
  }

  // Whether a COMMIT's failure leaves its outcome unknown (#1590 P5): no
  // SQLSTATE from the server (the connection or the socket failed), a lost
  // connection (class 08), a server shutting down (57P01–57P03), a cancel
  // (57014), or MariaDB's `fatal` and its 70100 (the statement or the
  // connection killed, #1590 P4b). Any other SQLSTATE is the server saying
  // it rolled the transaction back: a serialization failure at commit, a
  // deferred constraint.
  function commitOutcomeUnknown(err) {
    log.debug('Entering commitOutcomeUnknown().');
    if (!err || err.fenced) {
      log.debug('Leaving commitOutcomeUnknown(). Known.');
      return false;
    }
    if (err.fatal === true) {
      log.debug('Leaving commitOutcomeUnknown(). The connection is gone.');
      return true;
    }
    // A server's error carries its SQLSTATE: node-pg's beside `severity`,
    // MariaDB's as `sqlState`. A socket's `code` (EPIPE, ECONNRESET) is not
    // one, however it is spelled.
    const state = String(err.sqlState ||
                         (err.severity ? err.code || '' : ''));
    log.debug('Leaving commitOutcomeUnknown().');
    return !/^[0-9A-Z]{5}$/.test(state) || /^08/.test(state) ||
      /^57P0[1-3]$/.test(state) || state === '57014' || state === '70100';
  }

  // The server's own number for the connection a client holds: node-pg's
  // `processID`, the MariaDB connection's `threadId`; null when unknown.
  function backendIdOf(client) {
    log.debug('Entering backendIdOf().');
    const held = (client && client.connection) || client || {};
    const id = held.processID !== undefined && held.processID !== null
      ? held.processID : held.threadId;
    log.debug('Leaving backendIdOf().');
    return id === undefined || id === null ? null : Number(id);
  }

  // Asks the store whether a transaction whose COMMIT's answer was lost
  // committed: see THE COMMIT WHOSE ANSWER WAS LOST, above. On a connection
  // of its own from `pool`; never throws.
  async function commitOutcome(client, open, err) {
    log.debug('Entering commitOutcome().');
    commitOutcomes.asked += 1;
    const backend = backendIdOf(client);
    let problem = 'it recorded no change row to read back';
    const tries = open && open.recorded ? COMMIT_RESOLVE_TRIES : 0;
    // TWO STATEMENTS, THE SERVER PROCESS FIRST (#1590 P5 review). One
    // statement reads the change log in a snapshot taken when it starts and
    // the process list later, so a COMMIT that finished and whose process
    // left in between read "not found, gone": rolled back, for a
    // transaction that committed. Each is its own autocommit statement on
    // the pool, so the change row is read in a snapshot taken AFTER the
    // process was seen: once gone, its COMMIT has finished either way.
    const askAlive = engine === 'mariadb'
      ? 'SELECT EXISTS (SELECT 1 FROM information_schema.PROCESSLIST ' +
        'WHERE ID = ?) AS alive'
      : 'SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1) ' +
        'AS alive';
    const askFound = engine === 'mariadb'
      ? 'SELECT EXISTS (SELECT 1 FROM sts_changes WHERE origin = ? AND ' +
        'txn = ?) AS found'
      : 'SELECT EXISTS (SELECT 1 FROM sts_changes WHERE origin = $1 AND ' +
        'txn = $2) AS found';
    const yes = function (v) {
      return v === true || Number(v) === 1;
    };
    for (let attempt = 0; attempt < tries; attempt++) {
      if (attempt > 0) {
        // A pause inside one operation, not periodic work.
        await new Promise(function (resolve) {
          setTimeout(resolve, COMMIT_RESOLVE_PAUSE_MS);
        });
      }
      let alive = true;
      let found = false;
      try {
        const life = await pool.query(askAlive,
                                      [backend === null ? -1 : backend]);
        alive = yes(((life && life.rows && life.rows[0]) || {}).alive);
        const seen = await pool.query(askFound, [open.origin, open.txn]);
        found = yes(((seen && seen.rows && seen.rows[0]) || {}).found);
      } catch (readErr) {
        log.debug("Caught in commitOutcome(): " +
                  ((readErr && readErr.message) || readErr));
        problem = 'the store could not be read (' +
          ((readErr && readErr.message) || readErr) + ')';
        continue;
      }
      if (found) {
        commitOutcomes.committed += 1;
        log.warn(errorCodes.tag('STS-STORE-0207') +
                 'persistence: a COMMIT\'s answer was lost (' +
                 ((err && err.message) || err) + '), and transaction ' +
                 open.txn + ' of origin ' + open.origin + ' is in the ' +
                 'store: it committed, and is settled as committed.');
        log.debug('Leaving commitOutcome(). Committed.');
        return 'committed';
      }
      if (!alive) {
        commitOutcomes.rolledBack += 1;
        log.debug('Leaving commitOutcome(). Rolled back.');
        return 'rolled-back';
      }
      problem = 'the server process that ran it is still there';
    }
    commitOutcomes.inDoubt += 1;
    if (err && typeof err === 'object') {
      err.inDoubt = true;
    }
    log.warn(errorCodes.tag('STS-STORE-0206') +
             'persistence: a COMMIT\'s answer was lost (' +
             ((err && err.message) || err) + ') and whether transaction ' +
             (open ? open.txn : '?') + ' committed cannot be told: ' +
             problem + '. It is IN DOUBT; its writes stay in memory and ' +
             'are written again, as after any failed flush.');
    log.debug('Leaving commitOutcome(). In doubt.');
    return 'in-doubt';
  }

  // One `sts_changes` row as the applier takes it; `txn` null for a row
  // written outside a transaction or before schema version 35.
  function changeRowOf(row) {
    log.debug('Entering changeRowOf().');
    log.debug('Leaving changeRowOf().');
    return { seq: Number(row.seq), origin: row.origin, kind: row.kind,
             realm: row.realm, key: row.key,
             txn: row.txn === undefined || row.txn === null ? null
               : Number(row.txn) };
  }

  function transactionOnce(fn) {
    log.debug('Entering transactionOnce().');
    log.debug("Leaving transactionOnce().");
    return transactionOn(pool, fn);
  }

  // `which` is `pool` or the tally pool (#878). The body is the one
  // transaction either pool runs: BEGIN, the fence, `fn`, COMMIT.
  function transactionOn(which, fn) {
    log.debug('Entering transactionOn().');
    log.debug("Leaving transactionOn().");
    return which.connect().then(function (client) {
      const unguard = guardClient(client, 'a transaction');
      // THE CHANGE ROWS THIS TRANSACTION RECORDS, held until COMMIT returns —
      // see `written` above. Keyed by the client, which is what
      // recordChanges() is handed, and removed on both endings so that a
      // client the pool hands to the next transaction starts at nothing.
      uncommittedRows.set(client, freshUncommitted());
      uncommittedKinds.set(client, []);
      txnCounter += 1;
      uncommittedTxn.set(client, { txn: txnCounter, origin: processId,
                                   recorded: false });
      return client.query('BEGIN').then(function () {
        // THE FENCE FIRST, before the transaction has written anything. See
        // `fence` above.
        return checkFence(client);
      }).then(function () {
        return fn(client);
      }).then(function (result) {
        // `broken`: the error a COMMIT whose answer was lost failed with,
        // when reading showed it committed; that client is not reused.
        const settle = function (broken) {
          log.debug('Entering settle().');
          const held = uncommittedRows.get(client);
          const rows = held ? held.rows : 0;
          const kinds = uncommittedKinds.get(client) || [];
          commitClassified(held);
          uncommittedRows.delete(client);
          uncommittedKinds.delete(client);
          uncommittedTxn.delete(client);
          // THE NUDGE, NOW THAT THERE IS SOMETHING TO FETCH (#630).
          announce(kinds, rows);
          unguard();
          client.release(broken || undefined);
          log.debug('Leaving settle(). Committed.');
          return result;
        };
        return client.query('COMMIT').then(function () {
          return settle(null);
        }, function (commitErr) {
          // THE COMMIT WHOSE ANSWER WAS LOST (#1590 P5): read back.
          if (!commitOutcomeUnknown(commitErr)) {
            throw commitErr;
          }
          return commitOutcome(client, uncommittedTxn.get(client) || null,
                               commitErr).then(function (outcome) {
            if (outcome === 'committed') {
              return settle(commitErr);
            }
            throw commitErr;
          });
        });
      }).catch(function (err) {
        // NOTHING THIS TRANSACTION RECORDED WAS COMMITTED, so none of it is
        // counted — including a COMMIT that itself failed — and nothing is
        // announced. (A COMMIT whose answer was lost and that reading found
        // committed went through settle() instead; one in doubt is here,
        // marked `inDoubt`, and is counted nowhere until it is written
        // again.)
        uncommittedRows.delete(client);
        uncommittedKinds.delete(client);
        uncommittedTxn.delete(client);
        return client.query('ROLLBACK').catch(function (rollbackErr) {
          // The rollback itself failed, which means the connection is gone.
          // Logged and swallowed: the original error is the one worth
          // reporting, and releasing the client with an error tells the pool
          // to discard rather than reuse it.
          log.warn(errorCodes.tag('STS-STORE-0032') +
                   'persistence: a rollback failed (' + rollbackErr.message +
                   '); the connection is being discarded.');
        }).then(function () {
          unguard();
          client.release(err);
          log.debug('Leaving transactionOn(). Rolled back.');
          if (err && err.fenced && typeof onFenced === 'function') {
            onFenced(err);
          } else if (err && err.fenced && err.reason === 'origin' &&
                     typeof onOriginLost === 'function') {
            // No cluster to decide, and a process that has lost its origin
            // must not go on trying to write under it (`adoptOrigin()`).
            onOriginLost(err);
          }
          throw err;
        });
      });
    });
  }

  // THE REALM ROWS OF A FLUSH, ON A CLIENT ALREADY IN A TRANSACTION: what
  // `saveRealms()` runs in its own, and `saveTogether()` in the flush's
  // one (#1590 P4a).
  // A realm save's upserts: the delta's, or every row whole without one.
  //
  // IN ID ORDER, AND THE SETTINGS IN KEY ORDER (#1590 P4b). Each row is
  // locked as it is written and held to COMMIT, and a process's own order is
  // its registry's, which differs between two nodes. In a transaction of
  // their own two such saves rarely met; held through the directory's writes
  // they do. Four MariaDB writers sending three realms in opposite orders
  // deadlocked 120 times in 320 flushes, and five flushes ran out of
  // retries.
  function realmUpserts(rows, delta) {
    log.debug('Entering realmUpserts().');
    const upserts = delta && Array.isArray(delta.upserts)
      ? delta.upserts.slice()
      : (rows || []).map(function (row) {
        return { row: row, name: true, description: true,
                 set: row.overrides || {}, cleared: [], whole: true };
      });
    // Not sorted here: `realmsOn()`, which every path writes through on
    // both engines, takes them in id order, ONE sort so that removing it is
    // seen (the review of #2912).
    log.debug('Leaving realmUpserts().');
    return upserts;
  }

  function realmsOn(client, upserts, removed) {
    log.debug('Entering realmsOn(). ' + upserts.length + ' upsert(s).');
    if (small) {
      log.debug('Leaving realmsOn(). Portable.');
      return small.realmsOn(client, upserts, removed);
    }
    log.debug('Leaving realmsOn().');
    // IN ID ORDER (#1590 P4a review): these rows stay locked for the whole
    // directory write now, so two nodes taking them in opposite orders
    // could deadlock.
    let chain = Promise.resolve();
    removed.slice().sort().forEach(function (id) {
      chain = chain.then(function () {
        return client.query('DELETE FROM sts_realms WHERE id = $1', [id]);
      });
    });
    upserts.slice().sort(function (a, b) {
      const x = String((a.row && a.row.id) || '');
      const y = String((b.row && b.row.id) || '');
      return x < y ? -1 : (x > y ? 1 : 0);
    }).forEach(function (one) {
      const row = one.row;
      chain = chain.then(function () {
        return client.query(
          'INSERT INTO sts_realms (id, name, description, created_at, ' +
          'overrides, domain, retiring_at) VALUES ($1, $2, $3, $4, ' +
          '$5::jsonb, $11, $12) ' +
          'ON CONFLICT (id) DO UPDATE SET ' +
          // ONE-WAY (#262): a mark once written stays until the row goes.
          '  retiring_at = COALESCE(sts_realms.retiring_at, ' +
          '                         EXCLUDED.retiring_at), ' +
          // FIXED AT CREATION, so the first value written stays.
          '  domain = COALESCE(sts_realms.domain, EXCLUDED.domain), ' +
          '  name = CASE WHEN $6 THEN EXCLUDED.name ' +
          '              ELSE sts_realms.name END, ' +
          '  description = CASE WHEN $7 THEN EXCLUDED.description ' +
          '                     ELSE sts_realms.description END, ' +
          '  created_at = COALESCE(sts_realms.created_at, ' +
          '                        EXCLUDED.created_at), ' +
          '  overrides = CASE WHEN $10 THEN EXCLUDED.overrides ELSE ' +
          '    (COALESCE(sts_realms.overrides, \'{}\'::jsonb) - ' +
          '     $8::text[]) || $9::jsonb END',
          [row.id, row.name, row.description, row.createdAt,
           JSON.stringify(row.overrides || {}), !!one.name,
           !!one.description, (one.cleared || []).map(String),
           JSON.stringify(one.set || {}), !!one.whole,
           row.domain || null,
           Number(row.retiringSince) > 0 ? Number(row.retiringSince)
                                         : null]);
      });
    });
    return chain.then(function () {
      if (!upserts.length && !removed.length) {
        return null;
      }
      // ONE LOG ROW FOR THE REGISTRY, as before: the applier re-reads the
      // whole table (a handful of rows) and merges what it finds.
      return recordChanges(client, [{ kind: 'realms' }]);
    });
  }

  // THE SETTINGS ROWS OF A FLUSH, ON A CLIENT ALREADY IN A TRANSACTION,
  // for `realmsOn()`'s reason.
  function overridesOn(client, set, cleared) {
    log.debug('Entering overridesOn(). ' + cleared.length + ' cleared.');
    if (small) {
      log.debug('Leaving overridesOn(). Portable.');
      return small.overridesOn(client, set, cleared);
    }
    log.debug('Leaving overridesOn().');
    let chain = Promise.resolve();
    if (cleared.length) {
      chain = chain.then(function () {
        return client.query(
          'DELETE FROM sts_appconfig WHERE key = ANY($1::text[])',
          [cleared.map(String).sort()]);
      });
    }
    // In key order, for `realmsOn()`'s reason.
    Object.keys(set).sort().forEach(function (key) {
      chain = chain.then(function () {
        return client.query(
          'INSERT INTO sts_appconfig (key, value) VALUES ($1, ' +
          '$2::jsonb) ON CONFLICT (key) DO UPDATE SET value = ' +
          'EXCLUDED.value',
          [key, JSON.stringify({ raw: set[key] })]);
      });
    });
    return chain.then(function () {
      if (!cleared.length && !Object.keys(set).length) {
        return null;
      }
      return recordChanges(client, [{ kind: 'appconfig' }]);
    });
  }

  const api = {
    // THE COMMITS WHOSE ANSWER WAS LOST (#1590 P5): how many were asked
    // about, and how each was resolved.
    commitOutcomes: function () {
      log.debug('Entering commitOutcomes().');
      log.debug('Leaving commitOutcomes().');
      return Object.assign({}, commitOutcomes);
    },
    name: 'postgres',

    open: function () {
      log.debug('Entering the postgres driver open().');
      // A MARIADB STORE IS OPENED BY ITS OWN STEPS (#677): its catalog is
      // `information_schema`, its DDL commits on its own, and it has nothing
      // older to bring forward. `persistence/open_mariadb.js` argues each.
      if (engine === 'mariadb') {
        log.debug('Leaving the postgres driver open(). MariaDB.');
        const owedOnline = [];
        return require('./open_mariadb').open(pool, log, owedOnline)
          .then(function () {
            // The online index it found missing, built in place in the
            // background and not waited for (#882).
            onlineSettled = OnlineIndexes.settleMariadb(pool, log,
                                                        owedOnline);
            return null;
          });
      }
      const created = [];
      let late = [];
      let onlineMissing = [];
      let onlinePlan = null;
      log.debug("Leaving open().");
      return withTransaction(function (client) {
        // -------------------------------------------------------------
        // WHAT IS ALREADY THERE. One query for the whole list — see the
        // comment on SCHEMA_OBJECTS for why this cannot be left to
        // `IF NOT EXISTS`.
        //
        // `to_regclass` answers NULL rather than raising for a name that
        // does not exist, and it resolves against the search path, which
        // is the same way every other statement in this driver names a
        // table. It needs no privilege of any kind.
        // -------------------------------------------------------------
        const probes = SCHEMA_OBJECTS.map(function (object, index) {
          return 'to_regclass($' + (index + 1) + ') AS o' + index;
        }).join(', ');
        const names = SCHEMA_OBJECTS.map(function (object) {
          return object.name;
        });
        return client.query('SELECT ' + probes, names).then(function (result) {
          const row = result.rows[0] || {};
          // AN INDEX THE MODEL MARKS `online` (#876, #882) is never built
          // here: a plain CREATE INDEX in this transaction held every write
          // to its table for the build and refused a role that does not own
          // it. It is settled after the commit (`online_indexes.js`).
          // AN OBJECT THE MODEL MARKS `ownerOnly` (#2585) is never built
          // here either: made by this role it would be this role's to
          // write, and what it records is meant to be beyond that role.
          // Missing, it is the drift check's and `auditPrivileges()`'s to
          // report.
          const absent = SCHEMA_OBJECTS.filter(function (object, index) {
            return !row['o' + index] && object.ownerOnly !== true;
          });
          onlineMissing = absent.filter(function (object) {
            return object.online === true;
          }).map(function (object) {
            return object.name;
          });
          const missing = absent.filter(function (object) {
            return object.online !== true;
          });
          // AN OBJECT BUILT ON A COLUMN THAT SCHEMA_COLUMNS MAY STILL HAVE TO
          // ADD (#333, #349) waits for the column step below.
          late = missing.filter(function (object) {
            return object.afterColumns === true;
          });
          if (!missing.length) {
            log.debug('open(): every object in the schema is present; no ' +
                      'CREATE is issued.');
            return null;
          }
          log.info('persistence: the postgres store is missing ' +
                   missing.length + ' object(s) (' +
                   missing.map(function (o) { return o.name; }).join(', ') +
                   ') and this process is creating them. A store built by ' +
                   'postgres/schema.sql needs none of this.');
          let chain = Promise.resolve();
          missing.filter(function (object) {
            return object.afterColumns !== true;
          }).forEach(function (object) {
            chain = chain.then(function () {
              return client.query(object.statement).then(function () {
                created.push(object.name);
              });
            });
          });
          return chain;
        }).then(function () {
          // The columns, after the tables they belong to exist.
          return client.query(
            'SELECT table_name, column_name, is_generated FROM ' +
            'information_schema.columns ' +
            'WHERE table_schema = current_schema() AND ' +
            '(table_name, column_name) IN (' +
            SCHEMA_COLUMNS.map(function (one, index) {
              return '($' + (2 * index + 1) + ', $' + (2 * index + 2) + ')';
            }).join(', ') + ')',
            [].concat.apply([], SCHEMA_COLUMNS.map(function (one) {
              return [one.table, one.column];
            }))).then(function (result) {
            // A DIRECTORY TABLE FROM BEFORE #391 PHASE 6 (schema version 14)
            // has its value lookups GENERATED from plaintext attributes, and
            // the service writes them now — beside a sealed blob the
            // database cannot read. Such a table is refused rather than
            // altered: this role may not change the schema, and #391's rule
            // is that a store is recreated, not migrated.
            const generated = (result.rows || []).some(function (r) {
              return r.table_name === 'sts_ldap_entries' &&
                r.column_name === 'name_keys' &&
                String(r.is_generated || '').toUpperCase() === 'ALWAYS';
            });
            if (generated) {
              throw errorCodes.mark(new Error(errorCodes.tag(
                'STS-STORE-0074') + 'the store\'s sts_ldap_entries was ' +
                'built before schema version 14: its lookup columns are ' +
                'generated from plaintext attributes, and this build seals ' +
                'every entry (#391). Recreate the database (and run ' +
                'postgres/schema.sql as its owner); it is not migrated.'),
                'STS-STORE-0074');
            }
            const present = new Set(result.rows.map(function (row) {
              return row.table_name + '.' + row.column_name;
            }));
            let chain = Promise.resolve();
            SCHEMA_COLUMNS.forEach(function (one) {
              const name = one.table + '.' + one.column;
              if (present.has(name)) {
                return;
              }
              chain = chain.then(function () {
                return client.query(one.statement).then(function () {
                  created.push(name);
                });
              });
            });
            return chain;
          });
        }).then(function () {
          let chain = Promise.resolve();
          late.forEach(function (object) {
            // AN INDEX WHOSE OPERATOR CLASS AN EXTENSION SUPPLIES (the
            // trigram index, schema version 23) has the extension created
            // first, and only then: a store built by postgres/schema.sql
            // has both, and this role is never asked for either.
            if (object.extension) {
              chain = chain.then(function () {
                return client.query('CREATE EXTENSION IF NOT EXISTS ' +
                                    object.extension);
              });
            }
            chain = chain.then(function () {
              return client.query(object.statement).then(function () {
                created.push(object.name);
              });
            });
          });
          return chain;
        }).then(function () {
          // THE STORAGE PARAMETERS (SCHEMA_RELOPTIONS), set where an index
          // lacks one, and its pending list flushed once.
          return client.query(
            'SELECT c.relname AS name, c.reloptions AS options FROM ' +
            'pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace ' +
            'WHERE n.nspname = current_schema() AND c.relname = ' +
            'ANY($1::text[])',
            [SCHEMA_RELOPTIONS.map(function (one) { return one.name; })])
            .then(function (result) {
              const lacking = ((result && result.rows) || [])
                .filter(function (row) {
                  const options = Array.isArray(row.options) ? row.options
                    : [];
                  const wanted = SCHEMA_RELOPTIONS.filter(function (one) {
                    return one.name === row.name;
                  })[0];
                  return wanted && options.indexOf(wanted.option) < 0;
                }).map(function (row) { return row.name; });
              let chain = Promise.resolve();
              SCHEMA_RELOPTIONS.forEach(function (one) {
                if (lacking.indexOf(one.name) < 0) {
                  return;
                }
                chain = chain.then(function () {
                  return client.query(one.statement);
                }).then(function () {
                  return client.query(one.flush);
                }).then(function () {
                  log.info('persistence: ' + one.name + ' now takes every ' +
                           'insert directly (fastupdate off) and its ' +
                           'pending list was flushed (#618).');
                });
              });
              return chain;
            });
        }).then(function () {
          // WHAT A LATER VERSION REPLACED (SCHEMA_RETIRED), dropped where it
          // is still there — after its replacement exists, so no question
          // is ever without an index — and probed first, in the catalogue
          // by name as the routines are, so a store the script has brought
          // level issues no DROP.
          return client.query(
            'SELECT c.relname AS name FROM pg_class c JOIN pg_namespace n ' +
            'ON n.oid = c.relnamespace WHERE n.nspname = current_schema() ' +
            'AND c.relname = ANY($1::text[])',
            [SCHEMA_RETIRED.map(function (object) {
              return object.name;
            })]).then(function (result) {
            const present = new Set(((result && result.rows) || [])
              .map(function (row) { return row.name; }));
            let chain = Promise.resolve();
            SCHEMA_RETIRED.forEach(function (object) {
              if (!present.has(object.name)) {
                return;
              }
              chain = chain.then(function () {
                return client.query(object.statement).then(function () {
                  log.info('persistence: dropped ' + object.name + ', which ' +
                           'schema version ' + SCHEMA_VERSION + ' replaced ' +
                           '(#618).');
                });
              });
            });
            return chain;
          });
        }).then(function () {
          // WHAT AN OLDER STORE IS OWED BEYOND THE ABOVE (#630): the
          // counters' keys, the old folds, the minted btree, the tables'
          // storage parameters — before the routines below.
          return upgradeSchema(client, created);
        }).then(function () {
          // WHAT THE ONLINE INDEXES ARE OWED: missing, or left invalid by a
          // dead concurrent build, and whether this role owns the table.
          return OnlineIndexes.probePostgres(client,
            OnlineIndexes.onlineObjects(SCHEMA_OBJECTS), onlineMissing)
            .then(function (plan) {
              onlinePlan = plan;
            });
        }).then(function () {
          return checkChangeLogDense(client, log);
        }).then(function () {
          // THE COUNTS' FUNCTIONS AND TRIGGERS (#618), probed by name — a
          // function or a trigger is not a relation `to_regclass()` knows —
          // and created where missing, functions first. When this process
          // created a counting trigger, the counters start here: under the
          // lock, the one count of the directory (COUNTS_BACKFILL).
          const functions = SCHEMA_ROUTINES.filter(function (one) {
            return one.kind === 'function';
          }).map(function (one) { return one.name; });
          const triggers = SCHEMA_ROUTINES.filter(function (one) {
            return one.kind === 'trigger';
          }).map(function (one) { return one.name; });
          return client.query(
            'SELECT p.proname AS name FROM pg_proc p JOIN pg_namespace n ON ' +
            'n.oid = p.pronamespace WHERE n.nspname = current_schema() AND ' +
            'p.proname = ANY($1::text[]) UNION SELECT t.tgname FROM ' +
            'pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN ' +
            'pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ' +
            'current_schema() AND t.tgname = ANY($2::text[])',
            [functions, triggers]).then(function (result) {
            const present = new Set(((result && result.rows) || [])
              .map(function (row) { return row.name; }));
            const missing = SCHEMA_ROUTINES.filter(function (one) {
              return !present.has(one.name);
            });
            if (!missing.length) {
              return null;
            }
            let chain = Promise.resolve();
            missing.forEach(function (one) {
              chain = chain.then(function () {
                return client.query(one.statement).then(function () {
                  created.push(one.name);
                });
              });
            });
            // Which counters a created trigger starts: #618's, or the
            // per-data-key ones (#623) — each backfilled only when one of
            // its own triggers was created here.
            const starts = function (counts) {
              return missing.some(function (one) {
                return one.kind === 'trigger' &&
                  (one.counts || 'entries') === counts;
              });
            };
            const startsCounting = starts('entries');
            const startsDekCounting = starts('deks');
            if (!startsCounting && !startsDekCounting) {
              return chain;
            }
            return chain.then(function () {
              return client.query(LOCK_FOR_BACKFILL);
            }).then(function () {
              return startsCounting ? client.query(COUNTS_BACKFILL) : null;
            }).then(function (r) {
              if (startsCounting) {
                log.info('persistence: the directory\'s counts start here ' +
                         '(#618): ' + ((r && r.rowCount) || 0) + ' counter ' +
                         'row(s) written from one count of ' +
                         'sts_ldap_entries, under a lock; the triggers keep ' +
                         'them from now on.');
              }
              return startsDekCounting
                ? client.query(DEK_COUNTS_BACKFILL) : null;
            }).then(function (r) {
              if (startsDekCounting) {
                log.info('persistence: the per-data-key counts start here ' +
                         '(#623): ' + ((r && r.rowCount) || 0) + ' counter ' +
                         'row(s) from the entries whose data keys are ' +
                         'known; the rest join as they are indexed.');
              }
            });
          });
        }).then(function () {
          // DML, and the one statement here that runs on every open. The
          // script writes this row too; `ON CONFLICT DO NOTHING` is what
          // makes running both harmless.
          return client.query(
            'INSERT INTO sts_schema (version) VALUES ($1) ' +
            'ON CONFLICT (version) DO NOTHING', [SCHEMA_VERSION]);
        });
      }).catch(function (err) {
        // -------------------------------------------------------------
        // 42501 IS insufficient_privilege, AND IT IS THE ONE FAILURE HERE
        // THAT HAS AN ANSWER WORTH PRINTING.
        //
        // It means the schema is not built and the role dialling cannot
        // build it — which is the correct arrangement the wrong way round:
        // somebody pointed the service at an empty database with the
        // least-privileged role. The message names the script rather than
        // the statement, because "permission denied for schema sts"
        // arriving out of a mock identity service names nothing an
        // operator can act on.
        //
        // Rethrown either way: persistence.js treats a failed open as
        // FATAL, deliberately (see its CLAUDE.md), and this changes what
        // is SAID and not what happens.
        // -------------------------------------------------------------
        if (err && (err.code === '42501' || err.code === '42P01')) {
          throw new Error(errorCodes.tag('STS-STORE-0029') +
                          'persistence: the postgres store could not be ' +
                          'opened — ' + err.message + '. This role may not ' +
                          'create what is missing, which is how it is meant ' +
                          'to be: build the schema once with ' +
                          'postgres/schema.sql, run by a superuser or by the ' +
                          'owner of the database (the compose stack does it ' +
                          'through postgres/apply-schema.sh, on the start ' +
                          'that creates the cluster — an OLD VOLUME has ' +
                          'neither the schema nor the role, and `docker ' +
                          'compose down -v` is the answer). If the objects ' +
                          'ARE there, check the search path: this driver ' +
                          'names them unqualified, and the script sets it on ' +
                          'the database.');
        }
        throw err;
      }).then(function () {
        log.info('persistence: the postgres store is open; schema version ' +
                 SCHEMA_VERSION + ' is present' +
                 (created.length
                   ? ' (this process created ' + created.join(', ') + ')'
                   : ' and this process created none of it') +
                 '. NOTE that this is ' +
                 'PERSISTENCE and not COORDINATION — a second process ' +
                 'pointed at this database will not see this one\'s writes ' +
                 'until it restarts.');
        // AFTER THE COMMIT, AND NOT WAITED FOR: an owed online index is
        // told (STS-STORE-0172) or built concurrently in the background.
        onlineSettled = OnlineIndexes.settlePostgres(pool, log, onlinePlan,
                                                     onlineBuild);
        log.debug('Leaving the postgres driver open().');
      });
    },

    // The online indexes' settlement (#876, #882), for a caller that wants
    // to know it is over: `{ built, told }` (MariaDB's adds `failed`).
    // Never rejects.
    // THE STATEMENT BOUND (#2220), set by `persistence.start()` once the
    // store is open and restored: every pool of this driver (the writer,
    // the tally pool, the read replica's) lends its connections under it.
    // `knex_store.js`, `boundStatements()`, argues what is outside it.
    boundStatements: function (ms) {
      log.debug('Entering the postgres driver boundStatements(). ' + ms);
      [pool, tallyPool, readPool].forEach(function (one) {
        if (one && typeof one.boundStatements === 'function') {
          one.boundStatements(ms);
        }
      });
      log.debug('Leaving the postgres driver boundStatements().');
    },

    onlineIndexes: function () {
      log.debug('Entering the postgres driver onlineIndexes().');
      log.debug('Leaving the postgres driver onlineIndexes().');
      return onlineSettled;
    },

    // =====================================================================
    // THE METRICS, FOR `/admin/database` (2026-09-11).
    //
    // **IT IS HERE AND NOT IN THE CONSOLE BECAUSE THIS MODULE OWNS THE
    // POOL.** `admin-ui/` must never hold a connection string — it is a
    // credential — and must never require `pg`, which is a dependency only
    // this mode needs and which `persistence.js` takes care to require
    // lazily. So the console asks `persistence.databaseMetrics()`, that
    // function asks the active driver, and only a driver that HAS a database
    // answers.
    //
    // ---------------------------------------------------------------------
    // ONE CLIENT, A STATEMENT TIMEOUT, AND EVERY PROBE CAUGHT SEPARATELY.
    //
    // Three decisions, and each is about what must not happen to a service
    // because somebody opened a page:
    //
    //   * **ONE CLIENT FOR THE WHOLE RENDER**, checked out once and released
    //     once. The pool's `max` is 4 and this service answers protocol
    //     traffic out of the same pool, so nineteen separate `pool.query()`
    //     calls would be nineteen checkouts racing every other caller.
    //   * **`statement_timeout` IS SET ON THAT CLIENT**, from
    //     `persistence.metricsTimeoutMs`. These are catalog reads and they
    //     are fast, but `pg_stat_activity` on a busy server and
    //     `pg_total_relation_size` over a large schema are not free, and a
    //     console page must not be able to pin a connection. It is `SET`
    //     rather than `SET LOCAL` because there is no transaction — and the
    //     client is RESET on the way out so the setting cannot escape into
    //     the next caller that borrows it.
    //   * **EACH PROBE IS RUN, TIMED AND CAUGHT ON ITS OWN.** The role this
    //     service dials with is not `pg_monitor`, and which views that
    //     narrows depends on the server's version and the operator's grants.
    //     One rejection must cost one row on the page rather than the page.
    //
    // **NOTHING HERE IS COMPOSED FROM A REQUEST.** Every statement is a
    // literal in `METRIC_PROBES`; the only thing that varies is which probes
    // ran. There is no query box on that page and there must never be one —
    // this role can write.
    // =====================================================================
    metrics: function (options) {
      log.debug('Entering the postgres driver metrics().');
      const opts = options || {};
      const timeoutMs = Math.max(250, Number(opts.timeoutMs) || 5000);
      const began = Date.now();
      const out = { ok: true, probes: {}, pool: null, tookMs: 0 };

      // THE POOL'S OWN NUMBERS, which are this PROCESS's and are not in any
      // catalog view: postgres can say how many backends exist and only the
      // pool (Knex's since #326, `stats()`) can say how many of them this
      // process is holding, how many are idle
      // in its pool, and how many callers are queued for one. A page drawing
      // only the server's side would answer "how contended is this service's
      // database handle" with a number about somebody else.
      //
      // **SAMPLED BEFORE THIS FUNCTION CHECKS A CLIENT OUT**, so the figures
      // are what the pool was doing when somebody asked rather than what it
      // is doing because they asked. A sample taken afterwards would include
      // this page's own connection and report a pool one busier than it is —
      // which on a `max` of 4 is a quarter of it, invented by the act of
      // looking.
      out.pool = pool.stats();

      log.debug("Leaving metrics().");
      // MariaDB's probes and its statement bound (#677): `max_statement_time`
      // is in seconds, and setting it back to 0 is its RESET.
      const mariadb = engine === 'mariadb';
      const probes = mariadb ? require('./metrics_mariadb').METRIC_PROBES
        : METRIC_PROBES;
      return pool.connect().then(function (client) {
        const unguard = guardClient(client, 'the metrics page');
        return client.query(mariadb
          ? 'SET SESSION max_statement_time = ' + (timeoutMs / 1000)
          : 'SET statement_timeout = ' + timeoutMs)
          .catch(function (err) {
            // Swallowed with a reason: a server that refuses to set a
            // statement timeout is a server this page can still report on,
            // and the probes below are bounded by the pool's own
            // connectionTimeout in any case. It is recorded so the page can
            // say the bound is not in force.
            out.timeoutSet = false;
            out.timeoutError = err.message;
          })
          .then(function () {
            if (out.timeoutSet !== false) {
              out.timeoutSet = true;
            }
            let chain = Promise.resolve();
            probes.forEach(function (probe) {
              chain = chain.then(function () {
                const started = Date.now();
                return client.query(probe.sql).then(function (result) {
                  out.probes[probe.id] = {
                    ok: true,
                    group: probe.group,
                    what: probe.what,
                    shape: probe.shape,
                    // A `row` probe that matched nothing answers null rather
                    // than an empty object, so "no such row" and "a row of
                    // zeroes" stay different facts.
                    row: probe.shape === 'row' ? (result.rows[0] || null) :
                         null,
                    rows: probe.shape === 'rows' ? result.rows : null,
                    count: result.rows.length,
                    tookMs: Date.now() - started
                  };
                }).catch(function (err) {
                  out.probes[probe.id] = {
                    ok: false,
                    group: probe.group,
                    what: probe.what,
                    shape: probe.shape,
                    // `code` is postgres's SQLSTATE and is worth more than
                    // the message to anybody diagnosing this: 42P01 is "no
                    // such relation" (a view this server version does not
                    // have) and 42501 is "insufficient privilege" (a grant
                    // this role does not hold), and those are completely
                    // different things to do something about.
                    error: err.message,
                    code: err.code || '',
                    expected: probe.expected || null,
                    tookMs: Date.now() - started
                  };
                  log.debug('metrics(): the "' + probe.id + '" probe failed: ' +
                            err.message);
                });
              });
            });
            return chain;
          })
          .then(function () {
            // RESET rather than setting the timeout back to a value this
            // function guessed: `RESET ALL` puts the session back to what the
            // server and the connection string say, which is the only
            // definition of "as we found it" that stays right when somebody
            // changes either.
            return client.query(mariadb
              ? 'SET SESSION max_statement_time = 0' : 'RESET ALL'
            ).then(function () {
              // The pool's statement bound (#2220) went with the reset:
              // set again before this connection is next lent.
              client.sessionReset();
            }).catch(function (err) {
              log.warn(errorCodes.tag('STS-STORE-0033') +
                       'persistence: a metrics connection could not be reset ' +
                       '(' + err.message + '); it is being discarded rather ' +
                       'than returned to the pool with a statement timeout ' +
                       'on it.');
              out.resetFailed = true;
            });
          })
          .then(function () {
            unguard();
            client.release(out.resetFailed ? new Error('not reset') :
                           undefined);
            out.tookMs = Date.now() - began;
            log.debug('Leaving the postgres driver metrics(). ' +
                      Object.keys(out.probes).length + ' probe(s), ' +
                      out.tookMs + 'ms.');
            return out;
          });
      }).catch(function (err) {
        // THE WHOLE THING FAILED, which means no connection — the database is
        // down, or unreachable, or refusing this role. That is one fact and
        // it is reported as one rather than as nineteen identical probe
        // failures.
        out.ok = false;
        out.error = err.message;
        out.tookMs = Date.now() - began;
        log.warn(errorCodes.tag('STS-STORE-0034') +
                 'persistence: the database metrics could not be collected: ' +
                 err.message);
        return out;
      });
    },

    close: function () {
      log.debug('Entering the postgres driver close().');
      log.debug("Leaving close().");
      liveClosed = true;
      // A CONCURRENT INDEX BUILD STILL RUNNING is cancelled with its
      // connection (#876, #882); the next start finds the index invalid
      // and builds it again.
      if (onlineBuild.client) {
        const building = onlineBuild.client;
        onlineBuild.client = null;
        Promise.resolve(building.end()).catch(function (e) {
          log.debug("Caught in close(): " + ((e && e.message) || e));
        });
      }
      const live = liveClient;
      liveClient = null;
      // A NUDGE STILL DUE goes before the pool closes (#630): its commits
      // are in, and another process need not wait for its poll to see them.
      if (notifyTimer) {
        clearTimeout(notifyTimer);
        notifyTimer = null;
      }
      const lastNudge = sendNotify();
      notifyClosed = true;
      return lastNudge.then(function () {
        return pool.end();
      }).then(function () {
        // The read replica's pool, when it is a pool of its own (#98).
        return readPool !== pool ? readPool.end() : null;
      }).then(function () {
        // The tally pool (#820).
        return tallyPool.end();
      }).then(function () {
        // The liveness connection, last: leaving the cluster and giving the
        // origin back were its final statements.
        return live ? Promise.resolve(live.end()).catch(function (e) {
          log.debug("Caught in close(): " + ((e && e.message) || e));
        }) : null;
      }).then(function () {
        log.debug('Leaving the postgres driver close().');
      });
    },

    loadDirectory: function () {
      log.debug('Entering the postgres driver loadDirectory().');
      log.debug("Leaving loadDirectory().");
      // On MariaDB a primary-key page at a time (`directory_portable.js`).
      return (directoryStore ? directoryStore.loadRows() : readPool.query(
        'SELECT realm, dn_key, dn, attrs, origin, created_at, modified_at ' +
        'FROM sts_ldap_entries ORDER BY realm, dn_key'
      )).then(function (result) {
        if (!result.rows.length) {
          log.debug('Leaving loadDirectory(). The table is empty.');
          return null;
        }
        const out = {};
        let unreadable = 0;
        result.rows.forEach(function (row) {
          let entry = null;
          try {
            entry = entryFromRow(row);
          } catch (e) {
            log.debug("Caught in loadDirectory(): " + ((e && e.message) || e));
            unreadable += 1;
            return;
          }
          if (!out[row.realm]) {
            out[row.realm] = [];
          }
          out[row.realm].push(entry);
        });
        if (unreadable) {
          log.error(errorCodes.tag('STS-STORE-0072') + 'persistence: ' +
                    unreadable + ' directory entry/entries are sealed and ' +
                    'did not open in this process, and were not restored.');
        }
        Object.keys(out).forEach(function (realmId) {
          log.info('persistence: read ' + out[realmId].length + ' entry/ies ' +
                   'for the realm "' + realmId + '" from postgres.');
        });
        log.debug('Leaving loadDirectory(). ' + result.rows.length +
                  ' row(s).');
        return out;
      });
    },

    loadRealms: function () {
      log.debug('Entering the postgres driver loadRealms().');
      if (small) {
        log.debug("Leaving loadRealms(). Portable.");
        return small.loadRealms();
      }
      log.debug("Leaving loadRealms().");
      return readPool.query(
        'SELECT id, name, description, created_at, overrides, domain, ' +
        'retiring_at FROM sts_realms ' +
        'ORDER BY created_at NULLS FIRST, id'
      ).then(function (result) {
        if (!result.rows.length) {
          log.debug('Leaving loadRealms(). The table is empty.');
          return null;
        }
        log.debug('Leaving loadRealms(). ' + result.rows.length + ' realm(s).');
        return result.rows.map(function (row) {
          return {
            id: row.id,
            name: row.name,
            description: row.description,
            domain: row.domain || '',
            // bigint comes back as a STRING from node-postgres, because a
            // 64-bit integer does not fit a JS number. It is an epoch
            // millisecond count, which does, so it is converted here rather
            // than left as a string for realms.js to be surprised by.
            createdAt: row.created_at === null ? null : Number(row.created_at),
            overrides: row.overrides || {},
            // bigint, a string, for created_at's reason (#262).
            retiringSince: row.retiring_at === null ||
              row.retiring_at === undefined ? null : Number(row.retiring_at)
          };
        });
      });
    },

    loadOverrides: function () {
      log.debug('Entering the postgres driver loadOverrides().');
      if (small) {
        log.debug("Leaving loadOverrides(). Portable.");
        return small.loadOverrides();
      }
      log.debug("Leaving loadOverrides().");
      return readPool.query('SELECT key, value FROM sts_appconfig')
        .then(function (result) {
          if (!result.rows.length) {
            log.debug('Leaving loadOverrides(). The table is empty.');
            return null;
          }
          const out = {};
          result.rows.forEach(function (row) {
            // The value is stored WRAPPED — `{"raw": …}` — rather than as a
            // bare JSONB scalar, and the reason is that config.js keeps an
            // override RAW: a boolean set from a form is the string "true" and
            // the same setting from a file is `true`, and both must come back
            // as what they were. A bare jsonb column would round-trip that
            // correctly too; the wrapper is what makes it possible to add a
            // second field later (who set it, when) without a migration.
            out[row.key] = row.value && typeof row.value === 'object' &&
                           'raw' in row.value ? row.value.raw : row.value;
          });
          log.debug('Leaving loadOverrides(). ' + result.rows.length +
                    ' override(s).');
          return out;
        });
    },

    // ONE TRANSACTION for the whole diff, and a NOTIFY at the end of it. See
    // the header for both.
    //
    // -----------------------------------------------------------------------
    // **AND A MERGE, NOT AN OVERWRITE, SINCE 2026-09-14 (#46 section 3).**
    //
    // The upsert was `ON CONFLICT DO UPDATE SET attrs = EXCLUDED.attrs`, which
    // is right for one process — the shadow it diffed against IS the row — and
    // wrong for two: of two nodes that each added a member to one group, the
    // one that committed second wrote its whole copy over the other's, and one
    // member left the group on every node with nothing failing. Two adds of one
    // DN replaced each other the same way, password hash included.
    //
    // So an upsert that carries `base` (what the diff compared against: the
    // shadow's JSON, or null when this process believed the DN empty) is
    // three-way merged with the row as it is NOW, read under `FOR UPDATE` in
    // this transaction — `persistence/directory_merge.js` argues the rules.
    // What the merge decided that this process does not already hold comes back
    // as `outcomes`, which `persistence.js` applies to the live directory and
    // the shadow. An upsert without `base` (a caller from before this, and
    // every test double) is written the old way.
    //
    // **ONE LOCK ORDER FOR EVERY FLUSH, OR TWO NODES DEADLOCK.** Every existing
    // row this flush touches is locked by ONE statement, ordered by the primary
    // key, before anything is written; a new row is then inserted in the same
    // order. A flush therefore holds no lock when it starts taking them and
    // takes them in the order every other flush does, which is
    // `saveMinted()`'s argument one table over.
    //
    // **A MERGED INSERT THAT LOSES IS NOT LOCKED HERE (#447).** The row was
    // committed between the ordered lock and the insert, so the lock step
    // did not take it. A single-row `FOR UPDATE` in this transaction is a
    // new lock taken while the flush already holds its other rows — the
    // opposite order from a flush that locked that row in its own ordered
    // step. The 2026-10-05 single-node run deadlocked on that pair and
    // retried. The flush commits without the lost row. Each lost row is
    // then merged by `mergeLostRow()`, one transaction per row, in
    // primary-key order. That transaction locks only the row it merges.
    // -----------------------------------------------------------------------
    saveDirectory: function (change, how) {
      log.debug('Entering the postgres driver saveDirectory().');
      // Counters only (#878). The body and the lost-row merges are one
      // choice: a tally batch stays off the durable pool for both.
      const transact = (how && how.tally) ? tallyTransaction :
                       withTransaction;
      const outcomes = [];
      const pendingLost = [];
      const idOf = function (realm, key) {
        return String(realm) + '\n' + String(key);
      };
      const byKey = function (a, b) {
        const left = idOf(a.realm, a.key);
        const right = idOf(b.realm, b.key);
        if (left === right) {
          return 0;
        }
        return left < right ? -1 : 1;
      };
      const merging = change.upserts.filter(function (row) {
        return row.base !== undefined;
      }).sort(byKey);
      const blind = change.upserts.filter(function (row) {
        return row.base === undefined;
      });
      const mergingIds = new Set(merging.map(function (row) {
        return idOf(row.realm, row.key);
      }));
      // A delete of one entry and no other is decided by the row (#1590).
      change.deletes.forEach(function (row) {
        if (row.onlyUuid) {
          mergingIds.add(idOf(row.realm, row.key));
        }
      });
      log.debug("Leaving saveDirectory().");
      // Lost merged inserts, merged after this flush's transaction commits
      // (#447). Cleared at the start of the body as well as here: a deadlock
      // retry runs the body again without coming back through `attempt()`.
      const mergeLostRows = function (rows) {
        log.debug("Entering mergeLostRows().");
        const seen = new Set();
        const ordered = [];
        rows.forEach(function (row) {
          const id = idOf(row.realm, row.key);
          if (!seen.has(id)) {
            seen.add(id);
            ordered.push(row);
          }
        });
        ordered.sort(byKey);
        if (!ordered.length) {
          log.debug("Leaving mergeLostRows(). None.");
          return null;
        }
        let chain = Promise.resolve();
        ordered.forEach(function (row) {
          chain = chain.then(function () {
            return transact(function (client) {
              return directoryStore
                ? directoryStore.mergeLostRow(client, row, outcomes)
                : mergeLostRow(client, row, outcomes);
            });
          });
        });
        log.debug("Leaving mergeLostRows().");
        return chain;
      };
      // **A MERGE THAT MEETS AN ENTRY UNDER A DATA KEY THIS PROCESS DOES NOT
      // HOLD YET IS TRIED ONCE MORE, AFTER THE DATA-KEY ROWS ARE READ AGAIN
      // (2026-10-02)** — the ordinary cause is a realm another worker thread
      // created a moment ago, whose `directory` key this thread has not read.
      // `keystore.writeAfterDeks()` does the same for its own rows.
      // A ROW SEALED UNDER A DATA KEY THIS PROCESS DOES NOT HOLD YET is read
      // again after the key rows are re-read — up to SEALED_FLUSH_RETRIES
      // times, a pause between (2026-10-27; it was once): two processes
      // seeding one new realm each make a key for it, and the other's key
      // row may be a transaction still committing when the first re-read
      // runs. A flush that gave up answered the request that caused it 503
      // (STS-STORE-0066, sts_kerberos_rc4's realm create in the single-node
      // mode). A loop, not a chain (tests/no_periodic_timers.js).
      const attempt = async function () {
        log.debug("Entering attempt().");
        let last = null;
        for (let i = 0; i <= SEALED_FLUSH_RETRIES; i++) {
          outcomes.length = 0;
          pendingLost.length = 0;
          try {
            await transact(function (client) {
              // AND WHAT IT WRITES AFTER THE DIRECTORY (#1590 P4a part 2
              // (b)): `saveTogether()`'s minted rows, last, on the same
              // transaction. A retry of the body runs them again with it.
              return Promise.resolve(transactionBody(client))
                .then(function (value) {
                  return how && typeof how.after === 'function'
                    ? Promise.resolve(how.after(client)).then(function () {
                      return value;
                    }) : value;
                });
            });
            const merged = await mergeLostRows(pendingLost);
            log.debug("Leaving attempt().");
            return merged;
          } catch (e) {
            if (i === SEALED_FLUSH_RETRIES ||
                errorCodes.codeOf(e) !== 'STS-STORE-0072') {
              log.debug("Leaving attempt(). Failed.");
              throw e;
            }
            log.debug("Caught in saveDirectory(): " +
                      ((e && e.message) || e));
            last = e;
            await require('../common/keystore').refreshDekRows();
            if (i > 0) {
              await new Promise(function (resolve) {
                setTimeout(resolve, SEALED_FLUSH_RETRY_PAUSE_MS);
              });
            }
          }
        }
        log.debug("Leaving attempt(). Exhausted.");
        throw last;
      };
      const transactionBody = function (client) {
        // A DEADLOCK RETRY RUNS THIS BODY AGAIN (`retryingConflicts()`)
        // without coming back through `attempt()`, so what a rolled-back
        // attempt decided is forgotten here, on both engines (2026-11-14).
        // `pendingLost` always was; `outcomes` was not, and an outcome the
        // rolled-back attempt read from an older row was applied to the live
        // directory and the shadow after the attempt that committed.
        outcomes.length = 0;
        pendingLost.length = 0;
        // WHAT THE FLUSH WRITES BESIDE THE DIRECTORY, IN THIS TRANSACTION
        // (#1590 P4a): `saveTogether()`'s realm and settings rows, first, in
        // the order the step-by-step flush commits them. A retry of the body
        // runs them again with it.
        let chain = Promise.resolve(how && typeof how.before === 'function'
          ? how.before(client) : null);
        if (directoryStore) {
          // MARIADB'S FLUSH (#677): the same locks, merge, writes, claims and
          // change rows, and the key rows and counts this engine keeps in
          // the driver (`directory_portable.js`).
          return chain.then(function () {
            return directoryStore.flushBody(client, {
              merging: merging, blind: blind, deletes: change.deletes,
              removedRealms: change.removedRealms,
              releasing: change.releaseClaims || [], outcomes: outcomes,
              pendingLost: pendingLost
            });
          });
        }
        const moved = [];
        const stored = new Map();
        // Merged rows of a removed realm, written by nobody (#2597).
        const superseded = new Set();
        pendingLost.length = 0;

        const entryOf = function (row) {
          return entryFromRow(row);
        };
        // The store asked about a realm at most once per attempt (#2621).
        const askStore = removedRealmRows.storeAsker(function (realmId) {
          return realmGoneInStore(client, realmId);
        });

        // THE LOCKS, in one statement per chunk and in primary-key order —
        // EVERY row this flush touches, blind ones included (2026-10-21):
        // the writes below are one statement per kind rather than one per
        // row, so the only locks taken after this point are on rows that
        // did not exist yet, and those are taken by ONE ordered INSERT.
        const locking = merging.concat(blind, change.deletes).sort(byKey);
        for (let at = 0; at < locking.length;
             at += CHANGE_ROWS_PER_STATEMENT) {
          const chunk = locking.slice(at, at + CHANGE_ROWS_PER_STATEMENT);
          chain = chain.then(function () {
            return client.query(
              'SELECT realm, dn_key, dn, attrs, origin, created_at, ' +
              'modified_at FROM sts_ldap_entries ' +
              'WHERE (realm, dn_key) IN ' +
              '(SELECT r, k FROM unnest($1::text[], $2::text[]) AS u(r, k)) ' +
              'ORDER BY realm, dn_key FOR UPDATE',
              [chunk.map(function (row) { return String(row.realm); }),
               chunk.map(function (row) { return String(row.key); })]
            ).then(function (r) {
              let opening = Promise.resolve();
              (r.rows || []).forEach(function (found) {
                const id = idOf(found.realm, found.dn_key);
                // **ONLY A ROW BEING MERGED IS OPENED (2026-10-02).** A
                // delete is locked for the order and never read, and the
                // rows a removed realm leaves are deleted after its data
                // keys went with it — so opening them threw STS-STORE-0072,
                // rolled back the whole flush, and answered the removal 503
                // (sts_scheduler and sts_xml_schema_validation, single-node).
                //
                // **AND A MERGED ROW OF A REMOVED REALM IS SUPERSEDED
                // (#2597)**: it does not open for the same reason, and one
                // such row failed every realm's writes in the flush. Only a
                // realm this process saw removed; a live realm's row that
                // does not open still throws (`removed_realm_rows.js`).
                //
                // **OR ONE THE STORE ALREADY LISTS AS REMOVED (#2621)**,
                // asked on this transaction, at most once per realm, only
                // for a row that does not open (`realmGoneInStore()`).
                if (mergingIds.has(id)) {
                  opening = opening.then(function () {
                    return removedRealmRows.openOrSuperseded(entryOf, found,
                                                             askStore);
                  }).then(function (theirs) {
                    if (theirs === removedRealmRows.SUPERSEDED) {
                      superseded.add(id);
                    } else {
                      stored.set(id, theirs);
                    }
                  });
                }
              });
              return opening;
            });
          });
        }

        // **ONE STATEMENT PER KIND OF WRITE, NOT ONE PER ROW (2026-10-21).**
        // A flush sent an UPDATE or an INSERT for every entry and a DELETE
        // for every removal, each a round trip inside the transaction the
        // request's answer waits for (#351) — the cost #789 measured for
        // `saveMinted()` at 36 ms for seventeen rows, and a password write
        // touches several entries. Now: the merged rows another node holds
        // in one UPDATE, every row that is new or blind in one INSERT, the
        // removals in one DELETE.
        //
        // **THE ORDER IS STILL ONE PRIMARY-KEY ORDER (2026-09-30).** An
        // INSERT of a row that does not exist yet locks nothing until it
        // runs, so two nodes writing the same new entries in two orders
        // deadlocked (STS-STORE-0002; CI run 36762417779's cluster job).
        // Every EXISTING row is locked above, in key order, before anything
        // is written; the new ones are inserted by one statement ordered by
        // key. A merged insert and a blind upsert are therefore the SAME
        // statement — two would take the new rows' locks in two runs — and
        // the conflict clause updates only the blind ones.
        //
        // A key that appears more than once is written once, as its last
        // blind row or else its last merged row: what the per-row writes
        // left behind, one statement after another.
        const chosen = new Map();
        merging.forEach(function (row) {
          chosen.set(idOf(row.realm, row.key), { row: row, merge: true });
        });
        blind.forEach(function (row) {
          chosen.set(idOf(row.realm, row.key), { row: row, merge: false });
        });
        const writes = Array.from(chosen.values()).sort(function (a, b) {
          return byKey(a.row, b.row);
        });

        chain = chain.then(function () {
          const updates = [];
          const inserts = [];
          writes.forEach(function (one) {
            const row = one.row;
            if (!one.merge) {
              inserts.push({ row: row, entry: row.entry, blind: true });
              return;
            }
            if (superseded.has(idOf(row.realm, row.key))) {
              return;
            }
            const theirs = stored.get(idOf(row.realm, row.key)) || null;
            const base = row.base ? JSON.parse(row.base) : null;
            const verdict = directoryMerge.mergeEntry(base, row.entry, theirs,
                                                      row.guard);
            if (verdict.outcome === 'theirs' ||
                verdict.outcome === 'deleted') {
              outcomes.push({ realm: row.realm, key: row.key,
                              outcome: verdict.outcome,
                              entry: verdict.entry,
                              conflicts: verdict.conflicts });
              return;
            }
            if (verdict.outcome === 'merged') {
              outcomes.push({ realm: row.realm, key: row.key,
                              outcome: 'merged', entry: verdict.entry,
                              conflicts: verdict.conflicts });
            }
            if (theirs) {
              updates.push({ row: row, entry: verdict.entry });
            } else {
              inserts.push({ row: row, entry: verdict.entry, blind: false });
            }
          });
          return updateEntries(client, updates, moved).then(function () {
            return insertEntries(client, inserts, moved);
          }).then(function (lost) {
            // A MERGED INSERT THAT MET A ROW another node committed between
            // the lock and the insert. Not locked in this transaction
            // (#447): the flush already holds its other rows. Merged after
            // COMMIT, one row to a transaction.
            lost.forEach(function (row) {
              pendingLost.push(row);
            });
          });
        });

        for (let at = 0; at < change.deletes.length;
             at += CHANGE_ROWS_PER_STATEMENT) {
          const chunk = change.deletes.slice(at,
                                             at + CHANGE_ROWS_PER_STATEMENT);
          chain = chain.then(function () {
            const going = chunk.filter(function (row) {
              const theirs = row.onlyUuid
                ? stored.get(idOf(row.realm, row.key)) : null;
              if (!directoryMerge.deleteMisses(row, theirs)) {
                return true;
              }
              outcomes.push({ realm: row.realm, key: row.key,
                              outcome: 'theirs', entry: theirs });
              return false;
            });
            going.forEach(function (row) {
              moved.push({ realm: row.realm, dn: row.key, op: 'delete' });
            });
            if (!going.length) {
              return null;
            }
            return client.query(
              'DELETE FROM sts_ldap_entries WHERE (realm, dn_key) IN ' +
              '(SELECT r, k FROM unnest($1::text[], $2::text[]) AS u(r, k))',
              [going.map(function (row) { return String(row.realm); }),
               going.map(function (row) { return String(row.key); })]);
          });
        }

        // A REALM THAT WENT AWAY takes its rows with it. The per-row deletes
        // above already cover every row this process knew about; this catches
        // rows written by an earlier run of this process that the current
        // shadow never saw, which is the difference between "the realm is
        // gone" and "the realm is gone as far as I remember".
        //
        // **ONLY A REALM THIS PROCESS REMOVED (2026-09-14, #46).** This list
        // was every realm in the shadow that the live registry no longer held
        // — and a realm another node created, whose entries had replicated
        // here before its registry row did, is exactly that. So a realm
        // created on B and a flush on A in the window deleted B's realm, its
        // directory and everything it had minted, on every node.
        // `persistence.js` now names only the realms `realms.remove()` was
        // called for in this process.
        change.removedRealms.forEach(function (realmId) {
          chain = chain.then(function () {
            return client.query('DELETE FROM sts_ldap_entries WHERE realm = $1',
                                [realmId]);
          });
          chain = chain.then(function () {
            return client.query('DELETE FROM sts_realms WHERE id = $1',
                                [realmId]);
          });
          // ---------------------------------------------------------------
          // AND EVERYTHING THAT REALM MINTED (2026-09-07). Until this, a
          // removed realm's sessions, tokens, authorization codes, artifacts,
          // Kerberos principals and audit rows STAYED in `sts_minted` — the
          // two lines above took its directory and its registry row and left
          // the rest — and the only thing that ever collected them was the
          // `persistence.mintedRetention` sweep, seven days later, by age.
          //
          // **THE LEAK WAS NOT THE POINT; THE RESTORE WAS.** Every one of
          // those rows is read back at the next start, so a realm that had
          // been deleted came back holding live sessions and redeemable
          // authorization codes belonging to a realm that no longer exists.
          //
          // `realm` IS THE SECOND COLUMN OF THE PRIMARY KEY (handle, realm,
          // key), so this is the one query in this driver a primary key
          // cannot serve and it scans. That is deliberate rather than an
          // oversight: an index on `realm` would be paid for by every INSERT
          // into the busiest table here — measured at about a third of the
          // insert cost for an index of this shape — to speed up an operator
          // action that happens by hand. A scan is the right side of that
          // trade, and this comment is here so the next person weighing it
          // has the measurement rather than the intuition.
          // ---------------------------------------------------------------
          chain = chain.then(function () {
            return client.query('DELETE FROM sts_minted WHERE realm = $1',
                                [realmId]);
          });
        });

        // THE CREATES' CLAIMS, GIVEN BACK IN THIS TRANSACTION (#628): the
        // claims `persistence.js` was handed for writes this flush (or an
        // earlier one) carries, so a create waiting on the name finds the
        // entry committed in the same instant the claim goes. A transaction
        // that rolls back keeps them: they stay until they expire.
        const releasing = change.releaseClaims || [];
        if (releasing.length) {
          chain = chain.then(function () {
            return portable ? portable.releaseClaims(client, releasing)
              : client.query(RELEASE_CLAIMS_SQL,
                             releaseClaimsParams(releasing));
          });
        }

        return chain.then(function () {
          // ONE LOG ROW PER MOVED ENTRY, and the old 50-entry `capped` flag is
          // gone with the payload it protected. It existed because Postgres
          // refuses a notification over 8000 bytes, so a bulk import had to
          // send "something moved, reload everything" instead of a list —
          // which was the weakest part of the old seam. Now the rows are in
          // `sts_changes` and the notification carries nothing but a nudge,
          // so a batch of five thousand is an ordinary batch of five thousand.
          return recordChanges(client, moved.map(function (row) {
            return { kind: 'directory', realm: row.realm, key: row.dn };
          }));
        });
      };
      return attempt().then(function () {
        log.debug('Leaving the postgres driver saveDirectory(). ' +
                  change.upserts.length + ' upsert(s), ' +
                  change.deletes.length + ' delete(s), ' + outcomes.length +
                  ' decided by another node\'s row.');
        return { outcomes: outcomes };
      });
    },

    // -----------------------------------------------------------------------
    // THE REALM REGISTRY, ONE ROW PER REALM THAT MOVED (2026-09-14, #46).
    //
    // It was replaced WHOLESALE: `DELETE … WHERE NOT (id = ANY(<every realm
    // this process holds>))` and an upsert of each. For one process that is
    // exactly the registry, and "a diff would be more code than the thing it
    // optimises" was true. For two it is data loss: a realm created on B, then
    // ANY realm change saved on A before B's row had replicated, deleted B's
    // realm — and a setting changed on one realm in B was put back by A's
    // upsert of the copy A held.
    //
    // So `persistence.js` hands a DELTA beside the rows: `upserts` names only
    // the realms that changed and, for each, whether its name and description
    // moved and which overrides were set and which cleared; `removed` names
    // the realms `realms.remove()` was called for here. The overrides are
    // merged IN SQL — `(stored - cleared) || set` — so a setting another node
    // wrote to the same realm survives. **A ROW IS NEVER DELETED BECAUSE IT IS
    // ABSENT FROM THIS PROCESS'S COPY.**
    //
    // Called without a delta (a test double, or a driver's caller from before
    // this), every row given is upserted whole and nothing is deleted.
    // -----------------------------------------------------------------------
    saveRealms: function (rows, delta) {
      log.debug('Entering the postgres driver saveRealms().');
      const upserts = realmUpserts(rows, delta);
      const removed = delta && Array.isArray(delta.removed) ? delta.removed
        : [];
      if (small) {
        log.debug("Leaving saveRealms(). Portable.");
        return small.saveRealms(upserts, removed);
      }
      log.debug("Leaving saveRealms().");
      return withTransaction(function (client) {
        return realmsOn(client, upserts, removed);
      }).then(function () {
        log.debug('Leaving the postgres driver saveRealms(). ' +
                  upserts.length + ' realm(s) written, ' + removed.length +
                  ' removed.');
      });
    },

    // -----------------------------------------------------------------------
    // THE PROCESS-WIDE OVERRIDES, KEY BY KEY (2026-09-14, #46), for
    // saveRealms()'s reason: `DELETE … WHERE NOT (key = ANY(<this process's
    // keys>))` removed a setting another node had just written. `delta.set` is
    // what this process set or changed and `delta.cleared` what it cleared —
    // a reset-all clears every key this process knew was stored — and nothing
    // else is touched. Without a delta, the map is upserted and nothing is
    // deleted.
    // -----------------------------------------------------------------------
    saveOverrides: function (map, delta) {
      log.debug('Entering the postgres driver saveOverrides().');
      const set = delta && delta.set ? delta.set : (map || {});
      const cleared = delta && Array.isArray(delta.cleared) ? delta.cleared
        : [];
      if (small) {
        log.debug("Leaving saveOverrides(). Portable.");
        return small.saveOverrides(set, cleared);
      }
      log.debug("Leaving saveOverrides().");
      return withTransaction(function (client) {
        return overridesOn(client, set, cleared);
      }).then(function () {
        log.debug('Leaving the postgres driver saveOverrides(). ' +
                  Object.keys(set).length + ' set, ' + cleared.length +
                  ' cleared.');
      });
    },

    // -----------------------------------------------------------------------
    // ONE TRANSACTION FOR WHAT A FLUSH WRITES (ASVS 5.0.0 2.3.3, #1590 P4a,
    // rcbj's choice (a) of 2026-12-14). The realm rows, the settings rows
    // and the directory rows of one flush commit together, so a unit whose
    // writes span them is never in the store half-written, and a failure
    // between them leaves nothing for the retry to finish. They are written
    // in the order the step-by-step flush commits them: realms before the
    // directory (persistence.js argues why). The minted rows and the key
    // rows are still transactions of their own; that is choice (b).
    //
    // `plan` is `{ realms: { rows, delta }, overrides: { map, delta },
    // directory: change }`, any of them null. Answers what `saveDirectory()`
    // answers, or `{ outcomes: [] }` with no directory rows. On both engines
    // since #1590 P4b: `realmsOn()` and `overridesOn()` are the portable
    // statements' where those are in use, and `saveDirectory()`'s body is
    // `directory_portable.js`'s on MariaDB, in this one transaction.
    // -----------------------------------------------------------------------
    saveTogether: function (plan) {
      log.debug('Entering the postgres driver saveTogether().');
      const p = plan || {};
      const realmsPart = p.realms
        ? { upserts: realmUpserts(p.realms.rows, p.realms.delta),
            removed: p.realms.delta && Array.isArray(p.realms.delta.removed)
              ? p.realms.delta.removed : [] } : null;
      const overridesPart = p.overrides
        ? { set: p.overrides.delta && p.overrides.delta.set
              ? p.overrides.delta.set : (p.overrides.map || {}),
            cleared: p.overrides.delta &&
              Array.isArray(p.overrides.delta.cleared)
              ? p.overrides.delta.cleared : [] } : null;
      // THE KEY ROWS WAITING IN THIS PROCESS AND THE MINTED BATCH JOIN IT
      // (#1590 P4a part 2 (b)): the key rows after the realms and the
      // settings, in realm order (`takeKeyRows()`), and the minted rows after
      // the directory, so every transaction that holds more than one of
      // these takes them in one order: realms, settings, keys, directory,
      // minted. `plan.keys === false` leaves the key rows to the queue.
      const keyRows = p.keys === false ? [] : takeKeyRows();
      if (keyRows.length) {
        keyGroupStats.groups += 1;
        keyGroupStats.rows += keyRows.length;
        keyGroupStats.inFlush += keyRows.length;
      }
      const minted = p.minted && ((p.minted.upserts || []).length ||
                                  (p.minted.deletes || []).length)
        ? { upserts: p.minted.upserts || [], deletes: p.minted.deletes || [],
            plan: null, view: null, lostIds: [], answer: null } : null;
      const before = function (client) {
        log.debug('Entering before().');
        log.debug('Leaving before().');
        return Promise.resolve(realmsPart
          ? realmsOn(client, realmsPart.upserts, realmsPart.removed) : null)
          .then(function () {
            return overridesPart
              ? overridesOn(client, overridesPart.set, overridesPart.cleared)
              : null;
          }).then(function () {
            return keyRows.length ? keyRowsOn(client, keyRows) : null;
          });
      };
      const after = function (client) {
        log.debug('Entering after().');
        log.debug('Leaving after().');
        return minted ? mintedOn(client, minted) : null;
      };
      // After the one COMMIT: the key rows' callers are answered, and the
      // minted rows' bodies remembered as `saveMinted()` remembers them.
      const committed = function (result) {
        log.debug('Entering committed().');
        settleKeyRows(keyRows);
        const out = result || { outcomes: [] };
        if (minted) {
          const answer = minted.answer || { refused: [], merged: [] };
          if (minted.plan && answer.remember) {
            rememberFlush(minted.plan, answer.remember.resolved,
                          answer.refused);
          }
          if (minted.view) {
            minted.view.commitLost(minted.lostIds);
          }
          out.minted = { refused: answer.refused, merged: answer.merged };
        }
        log.debug('Leaving committed().');
        return out;
      };
      // Nothing committed. The key rows go back to the queue, whose own
      // transaction writes them (a group that fails there is sent row by
      // row), so a flush that failed for any reason keeps no key row
      // waiting for its retry; the minted rows are the caller's to send
      // again, and what the store holds for them is asked again then.
      //
      // A FAILURE AFTER THE COMMIT RE-SENDS WHAT COMMITTED (the #2928
      // review): `saveDirectory()` rejects when what it does after its
      // COMMIT fails (`mergeLostRows()`, the lost inserts' own
      // transactions), and the key rows it carried are queued again here.
      // A key row's merge is a merge, so writing it twice leaves the row as
      // once; but a data-key row's merge reserves another block of its
      // bounded encryption count, which is spent unused. Rare, and it errs
      // the safe way: a budget used early, never a count reused.
      const failed = function (err) {
        log.debug('Entering failed().');
        if (keyRows.length) {
          for (const one of keyRows) {
            keyQueue.push(one);
          }
          askKeyDrain();
        }
        if (minted && minted.plan) {
          minted.plan.touched.forEach(function (row) {
            mintedBodies.delete(mintedIdOf(row));
          });
        }
        log.debug('Leaving failed().');
        throw err;
      };
      if (p.directory) {
        log.debug('Leaving the postgres driver saveTogether(). With the ' +
                  'directory.');
        // A synchronous throw is a rejection, so `failed()` gives the key
        // rows taken above back to the queue (the #2928 review).
        return Promise.resolve().then(function () {
          return api.saveDirectory(p.directory, { before: before,
                                                  after: after });
        }).then(committed, failed);
      }
      log.debug('Leaving the postgres driver saveTogether().');
      return Promise.resolve().then(function () {
        return withTransaction(function (client) {
          return before(client).then(function () {
            return after(client);
          });
        });
      }).then(function () {
        return committed({ outcomes: [] });
      }, failed);
    },

    // -----------------------------------------------------------------------
    // THE DATA-KEY ROWS ALONE (2026-11-11), for `keystore.refreshDekRows()`,
    // which runs before every key-row write and used to read the whole table
    // for them — every realm's key set and hierarchy, tens of megabytes on a
    // store with a few hundred realms — to keep a few kilobytes. The filter
    // is on `realm`, so no other row's material leaves the server; the same
    // `LIKE` the encryption counts below already use.
    // -----------------------------------------------------------------------
    loadDekRows: function () {
      log.debug('Entering the postgres driver loadDekRows().');
      if (small) {
        log.debug("Leaving loadDekRows(). Portable.");
        return small.loadDekRows();
      }
      log.debug("Leaving loadDekRows().");
      return readPool.query('SELECT realm, material FROM sts_keys WHERE ' +
                            'realm LIKE \'dek:%\'').then(function (r) {
        return (r.rows || []).map(function (row) {
          return { realm: row.realm, material: row.material };
        });
      });
    },

    // -----------------------------------------------------------------------
    // THE KEY MATERIAL. See the CREATE TABLE above for why a column of text is
    // the right shape and why this driver never holds a private key.
    // -----------------------------------------------------------------------
    loadKeys: function () {
      log.debug('Entering the postgres driver loadKeys().');
      if (small) {
        log.debug("Leaving loadKeys(). Portable.");
        return small.loadKeys();
      }
      log.debug("Leaving loadKeys().");
      return readPool.query('SELECT realm, material FROM sts_keys')
                 .then(function (r) {
        const rows = (r.rows || []).map(function (row) {
          return { realm: row.realm, material: row.material };
        });
        log.debug('Leaving the postgres driver loadKeys(). ' + rows.length +
                  ' realm(s).');
        return rows;
      });
    },

    // A TRANSACTION SINCE 2026-09-06, WHERE IT USED TO BE ONE POOL QUERY, and
    // the only reason is the change log: the log row has to commit with the
    // key or another process can be told about a key that is not there yet.
    // The write itself is unchanged.
    saveKeys: function (realmId, ciphertext) {
      log.debug('Entering the postgres driver saveKeys(). realm=' + realmId);
      if (small) {
        log.debug("Leaving saveKeys(). Portable.");
        return small.saveKeys(realmId, ciphertext);
      }
      log.debug("Leaving saveKeys().");
      return withTransaction(function (client) {
        return client.query(
          'INSERT INTO sts_keys (realm, material, written_at) ' +
          'VALUES ($1, $2, now()) ' +
          'ON CONFLICT (realm) DO UPDATE SET material = EXCLUDED.material, ' +
          'written_at = now()',
          [realmId, ciphertext]
        ).then(function () {
          return recordChanges(client, [{ kind: 'keys', realm: realmId }]);
        });
      }).then(function () {
        log.debug('Leaving the postgres driver saveKeys().');
      });
    },

    // **A TRANSACTION WITH A CHANGE ROW SINCE 2026-09-14 (#46)**, where it was
    // one pool statement that told nobody. A rotation and a removed hierarchy
    // are DELETEs, and a node that never heard of one went on signing with the
    // key the operator threw away — so the delete is logged like every other
    // write to this table, and `keystore.applyStoredChange()` on every other
    // node reads the row gone.
    deleteKeys: function (realmId) {
      log.debug('Entering the postgres driver deleteKeys(). realm=' + realmId);
      if (small) {
        log.debug("Leaving deleteKeys(). Portable.");
        return small.deleteKeys(realmId);
      }
      log.debug("Leaving deleteKeys().");
      return withTransaction(function (client) {
        return client.query('DELETE FROM sts_keys WHERE realm = $1',
                            [realmId])
          .then(function (r) {
            if (!r.rowCount) {
              return null;
            }
            return recordChanges(client, [{ kind: 'keys', realm: realmId }]);
          });
      }).then(function () {
        log.debug('Leaving the postgres driver deleteKeys().');
      });
    },

    // -----------------------------------------------------------------------
    // WHAT THIS PROCESS MINTED. Three functions, and the middle one is the
    // only place in this driver that writes rows it did not compute a diff
    // for — `persistence_minted.js` hands it exactly the rows that moved, so
    // there is nothing here to work out.
    // -----------------------------------------------------------------------
    // -----------------------------------------------------------------------
    // ONLY WHAT IS STILL WORTH HAVING (2026-09-28, #333). `filter` is
    // `persistence_minted.js`'s restoreFilter(): the realm partitions that
    // exist, the instant a row's own expiry is compared with, and the
    // write-age rule for a short-lived store's row that carries no expiry.
    // It is REQUIRED: this read had no WHERE, and every process on testidp
    // fetched, decrypted and parsed 127,131 rows — most of them dead or of
    // realms long gone — in 31 s before it could serve. A caller that does
    // not say what it wants is refused rather than handed the table.
    //
    // `expires_at` is compared with a NUMBER from the caller rather than the
    // database clock, because the stores computed it on their own clocks —
    // `sts_used_assertions`' arrangement. The scan is sequential either way:
    // what is read is most of the live table, and an index would only have
    // to be walked back to the heap for every row.
    // -----------------------------------------------------------------------
    loadMinted: function (filter) {
      log.debug('Entering the postgres driver loadMinted().');
      if (!filter || !Array.isArray(filter.realms)) {
        log.debug("Leaving loadMinted(). No filter.");
        return Promise.reject(new Error('loadMinted() needs the realms to ' +
                                        'read and the instant to read at'));
      }
      const staleBefore = Number(filter.staleBefore) || 0;
      const shortLived = Array.isArray(filter.ageHandles)
        ? filter.ageHandles.map(String) : [];
      const aged = staleBefore > 0 && shortLived.length > 0;
      // The stores a request worker does not read back (#617; see
      // `persistence_minted.js`, notInWorkers()).
      const skipped = Array.isArray(filter.skipHandles)
        ? filter.skipHandles.map(String) : [];
      // Stores whose expiring rows a start does not read (#883). A NULL
      // expires_at — the operational row — is still read.
      const nullExpiry = Array.isArray(filter.nullExpiryHandles)
        ? filter.nullExpiryHandles.map(String) : [];
      const binds = [TOMBSTONE, filter.realms.map(String),
                     Number(filter.nowMs) || Date.now()];
      let where = 'WHERE body <> $1 AND realm = ANY($2::text[]) AND ' +
        '(expires_at IS NULL OR expires_at > $3)';
      if (aged) {
        binds.push(shortLived, staleBefore);
        where += ' AND NOT (expires_at IS NULL AND handle = ANY($4::text[]) ' +
                 'AND written_at < to_timestamp($5 / 1000.0))';
      }
      if (skipped.length) {
        binds.push(skipped);
        where += ' AND NOT (handle = ANY($' + binds.length + '::text[]))';
      }
      if (nullExpiry.length) {
        binds.push(nullExpiry);
        where += ' AND NOT (handle = ANY($' + binds.length +
          '::text[]) AND expires_at IS NOT NULL)';
      }
      log.debug("Leaving loadMinted().");
      return (mintedStatements ? mintedStatements.loadMinted(filter)
        : readPool.query(
        'SELECT handle, realm, key, body, (extract(epoch from written_at) ' +
        '* 1000)::bigint AS written_ms, expires_at, key_sealed ' +
        'FROM sts_minted ' + where, binds
      )).then(function (r) {
        const rows = (r.rows || []).map(function (row) {
          return {
            handle: row.handle,
            realm: row.realm,
            key: row.key,
            // The name, sealed (#222); '' for a row whose key is its name.
            keySealed: row.key_sealed || '',
            body: row.body,
            // A NUMBER of milliseconds rather than a Date, because the one
            // reader compares it against `Date.now()` and a driver that
            // answered a Date would make the ldif driver — which has no
            // timestamptz — answer something different for the same field.
            writtenAt: Number(row.written_ms || 0),
            expiresAt: row.expires_at === null || row.expires_at === undefined
              ? null : Number(row.expires_at)
          };
        });
        log.debug('Leaving the postgres driver loadMinted(). ' + rows.length +
                  ' row(s).');
        return rows;
      });
    },

    // THE KEYS OF A KEY-RESIDENT ON-DEMAND STORE (#820 part 2): the key
    // column of every live row, and nothing else — no body is read, so none
    // is opened. A process holds these to answer "is it there?" without the
    // store; see `realms.map()`'s `keysResident`.
    loadMintedKeys: function (handles, realmIds, nowMs) {
      log.debug("Entering loadMintedKeys().");
      log.debug("Leaving loadMintedKeys().");
      if (!handles || !handles.length) {
        return Promise.resolve([]);
      }
      return (mintedStatements
        ? mintedStatements.loadMintedKeys(handles, realmIds, nowMs)
        : readPool.query(
        'SELECT handle, realm, key FROM sts_minted WHERE handle = ANY($1::' +
        'text[]) AND realm = ANY($2::text[]) AND body <> $3 AND ' +
        '(expires_at IS NULL OR expires_at > $4)',
        [handles.map(String), (realmIds || []).map(String), TOMBSTONE,
         Number(nowMs) || Date.now()]
      )).then(function (r) {
        return (r.rows || []).map(function (row) {
          return { handle: String(row.handle), realm: String(row.realm),
                   key: String(row.key) };
        });
      });
    },

    // ONE COMMIT FOR THE WHOLE BATCH, for `saveDirectory()`'s reason: a
    // request that ended a session and started another must not be able to
    // land half-written. It is a SEPARATE commit from the directory's, which
    // `persistence.js` argues where it calls this. Since 2026-10-22 (#820)
    // that commit is one statement, MINTED_FLUSH, and not a transaction of
    // about eleven — see MINTED_FLUSH for the order inside it and why two
    // flushes still take their locks in one order, and `flushMinted()` for
    // when it is a transaction after all.
    //
    // **IN ONE ORDER, BY PRIMARY KEY, UPSERTS AND DELETES INTERLEAVED
    // (2026-09-12).** Each statement takes a row lock that is held to COMMIT,
    // and every request worker flushes into this table at once. The
    // statements went in journal order — upserts, then deletes — so two
    // workers touching the same two rows could each lock one and wait on the
    // other: `deadlock detected`, about a hundred and twelve times in one
    // dispatched run. Every one of those failed the whole flush, put its keys
    // back, and made the next flush bigger. Every row's lock is taken first,
    // in (handle, realm, key) order, which is what makes a cycle impossible
    // rather than rare.
    // ---------------------------------------------------------------------
    // TWO KINDS OF ROW DECLARED BY THEIR STORE (2026-09-14, #46 section 3),
    // and a row of either is written in the same lock order as the rest:
    //
    //   * `tombstone` — a delete leaves TOMBSTONE behind and an upsert of a
    //     key holding one does nothing and is reported in `refused`, so a
    //     node holding an old copy cannot put back a session, a code or a
    //     token another node ended. See TOMBSTONE above.
    //   * `merge(storedBody)` — an in-place edit two nodes can make to one
    //     row (a session's relying-party lists, its upgrade from an arrival
    //     to a sign-in). The row is merged with the body stored under the
    //     row's lock (`resolveMerges()`, compared and set by MINTED_FLUSH),
    //     handed to the store's merge (which opens, merges and seals — this
    //     driver never holds a key), and what comes back is written and
    //     reported in `merged` for the caller to apply to its own copy.
    // ---------------------------------------------------------------------
    saveMinted: function (upserts, deletes) {
      log.debug('Entering the postgres driver saveMinted(). ' +
                upserts.length + ' upsert(s), ' + deletes.length +
                ' delete(s).');
      const view = claimFences ? claimFences() : null;
      const names = view && view.names && view.names.length
        ? view.names : null;
      if (!names) {
        const plan = planMintedFlush(upserts, deletes);
        log.debug("Leaving saveMinted().");
        return flushMinted(plan).then(function (settled) {
          rememberFlush(plan, settled.resolved, settled.refused);
          log.debug('Leaving the postgres driver saveMinted(). ' +
                    settled.refused.length + ' refused by a tombstone, ' +
                    settled.merged.length + ' merged.');
          return { refused: settled.refused, merged: settled.merged };
        }, function (err) {
          // Nothing of it was committed, and what the rows hold now is not
          // known here: the next flush of them asks the store again.
          log.debug("Caught in saveMinted(): " +
                    ((err && err.message) || err));
          plan.touched.forEach(function (row) {
            mintedBodies.delete(mintedIdOf(row));
          });
          throw err;
        });
      }
      // The status row's block-claim lock is share-locked in THIS
      // transaction, and the one-statement flush runs on the same
      // connection. A lock that is already gone drops that index; the rest
      // of the batch still commits. A fence that does not hold throws, and
      // the transaction rolls back, rather than writing the batch on a
      // second connection that does not hold these locks.
      log.debug("Leaving saveMinted(). Under the claim fence.");
      let lostIds = [];
      let lastPlan = null;
      return withTransaction(function (client) {
        lastPlan = null;
        return shareClaimFences(client, names).then(function (held) {
          const have = {};
          held.forEach(function (name) {
            have[name] = true;
          });
          const missing = names.filter(function (name) {
            return !have[name];
          });
          lostIds = view.lose(missing);
          const drop = {};
          lostIds.forEach(function (id) {
            drop[id] = true;
          });
          const keptUp = withoutLostFences(upserts, drop);
          const keptDown = withoutLostFences(deletes, drop);
          if (!keptUp.length && !keptDown.length) {
            return { refused: [], merged: [] };
          }
          const plan = planMintedFlush(keptUp, keptDown);
          lastPlan = plan;
          return flushMintedOn(client, plan).then(function (settled) {
            return { refused: settled.refused, merged: settled.merged,
                     remember: settled };
          });
        });
      }).then(function (answer) {
        if (lastPlan && answer.remember) {
          rememberFlush(lastPlan, answer.remember.resolved, answer.refused);
        }
        view.commitLost(lostIds);
        log.debug('Leaving the postgres driver saveMinted(). ' +
                  answer.refused.length + ' refused by a tombstone, ' +
                  answer.merged.length + ' merged.');
        return { refused: answer.refused, merged: answer.merged };
      }, function (err) {
        log.debug("Caught in saveMinted(): " +
                  ((err && err.message) || err));
        if (lastPlan) {
          lastPlan.touched.forEach(function (row) {
            mintedBodies.delete(mintedIdOf(row));
          });
        }
        throw err;
      });
    },

    // -----------------------------------------------------------------------
    // WHAT A READER ACTUALLY HAS TO WAIT FOR (2026-09-07).
    //
    // `latestChangeSeq()` is every row, and the read barrier used it — so a
    // reader waited for the whole change log including the STATISTICS. One
    // dispatch run wrote 115,945 minted change rows, and the three busiest
    // stores in it (`admin_stats.users`, `admin_stats.calls`,
    // `admin_stats.artifacts`) are all `merge: 'own'`: per-process tallies that
    // every process keeps its own of and the console sums when somebody asks.
    // Nobody's correctness waits on them, and waiting on them cost 224 barrier
    // timeouts in one run — every one of which serves a stale answer.
    //
    // So the barrier targets everything EXCEPT `minted-own`. Those rows are
    // still replicated, still applied by the ordinary pull, and still summed on
    // read; they simply do not hold a reader up.
    // -----------------------------------------------------------------------
    // See `written` above.
    changeRowsWritten: function () {
      log.debug("Entering changeRowsWritten().");
      log.debug("Leaving changeRowsWritten().");
      return written;
    },

    // How many coalesced nudges this process has sent (#630): fewer than
    // its committed transactions under load, by design.
    notifiesSent: function () {
      log.debug("Entering notifiesSent().");
      log.debug("Leaving notifiesSent().");
      return notifiesSent;
    },

    // WHERE THIS PROCESS'S COMMITTED ROWS STAND, BY KIND (#626): a mark to
    // hand back to committedSince(). See `otherWritten` above.
    committedMark: function () {
      log.debug("Entering committedMark().");
      log.debug("Leaving committedMark().");
      return { other: otherWritten, directory: directoryWritten };
    },

    // What was committed since `mark`: whether any row of another kind was
    // (`other`), and the directory rows' realm and key — null when some of
    // them are no longer kept, which a caller must read as "unknown".
    committedSince: function (mark) {
      log.debug("Entering committedSince().");
      const now = { other: otherWritten, directory: directoryWritten };
      const from = mark || now;
      const kept = directoryWritten - committedDirectory.length;
      const directory = Number(from.directory) < kept ? null
        : committedDirectory.slice(Number(from.directory) - kept)
          .map(function (one) {
            return { realm: one.realm, key: one.key };
          });
      log.debug("Leaving committedSince().");
      return { mark: now, other: otherWritten > Number(from.other),
               directory: directory };
    },

    latestBlockingChangeSeq: function () {
      log.debug("Entering latestBlockingChangeSeq().");
      if (small) {
        log.debug("Leaving latestBlockingChangeSeq(). Portable.");
        return small.latestBlockingChangeSeq();
      }
      log.debug("Leaving latestBlockingChangeSeq().");
      // ---------------------------------------------------------------------
      // AND NOT THIS PROCESS'S OWN ROWS (2026-09-08). `changesSince()` above
      // filters `origin <> processId` — a process never re-applies what it
      // wrote — so counting its own rows here sets a target the pull can never
      // reach: `changesSince()` answers nothing, `applied` stays put, and
      // `syncNow()`'s loop burns its whole bound before giving up.
      //
      // The log said so precisely and it took five give-ups to read it: "gave
      // up at 10303 of 10304", "30414 of 30415", "60280 of 60281" — every one
      // exactly ONE change short, which is the shape of a target that includes
      // a row the reader is defined never to fetch. It happens whenever the
      // newest change in the log is this worker's own, which after any write
      // it just served is most of the time.
      //
      // The cost was not incorrectness — a process that wrote the newest change
      // HAS it — but a full barrier bound added to reads on the worker that had
      // just written, which under a loaded suite is exactly the latency that
      // pushes something else past its own deadline.
      // ---------------------------------------------------------------------
      return pool.query(
        "SELECT COALESCE(MAX(seq), 0) AS seq FROM sts_changes " +
        "WHERE kind <> 'minted-own' AND origin <> $1",
        [processId]
      ).then(function (r) { return Number((r.rows[0] || {}).seq) || 0; });
    },

    // -----------------------------------------------------------------------
    // MANY MINTED ROWS IN ONE ROUND TRIP (2026-09-07).
    //
    // `readMinted()` above answers ONE row, and the applier called it once per
    // change — which was affordable only while minted rows never reached the
    // change log at all. They do now, and they are the overwhelming majority of
    // it: one measured dispatch run held 5,452 minted changes against 460
    // directory ones, because a session, a token and an authorization code are
    // each a row and a browser flow mints several.
    //
    // Catching up was therefore up to 500 SEQUENTIAL queries per page, which is
    // seconds — and `workers.readYourWrite` gives a worker 5000ms to catch up
    // before it gives up and serves what it has. So the barrier timed out, the
    // worker answered from a directory it had not caught up on, and a test that
    // had just created an application through /admin-api was told there was no
    // such application. **The volume was not the defect; the round trips
    // were.**
    //
    // A VALUES join rather than `IN (...)`: the key is a triple, and this keeps
    // one bind per column per row instead of building a composite string that
    // both ends would have to agree how to escape.
    // -----------------------------------------------------------------------
    // `opts.primary` (#820): from the primary even where reads go to a
    // replica — an on-demand store's warm-up must not hold a row older than
    // the one its synchronous read would have answered.
    readMintedMany: function (refs, opts) {
      log.debug('Entering the postgres driver readMintedMany(). ' +
                (refs || []).length + ' ref(s).');
      const asking = opts && opts.primary ? pool : readPool;
      const list = (refs || []);
      if (!list.length) {
        log.debug("Leaving readMintedMany().");
        return Promise.resolve([]);
      }
      const values = [];
      const binds = [];
      list.forEach(function (ref, i) {
        values.push('($' + (i * 3 + 1) + '::text, $' + (i * 3 + 2) +
                    '::text, $' + (i * 3 + 3) + '::text)');
        binds.push(String(ref.handle), String(ref.realm), String(ref.key));
      });
      log.debug("Leaving readMintedMany().");
      return (mintedStatements
        ? mintedStatements.readMintedMany(asking, list)
        : asking.query(
        'SELECT m.handle, m.realm, m.key, m.body, ' +
        '(extract(epoch from m.written_at) * 1000)::bigint AS written_ms ' +
        'FROM sts_minted m JOIN (VALUES ' + values.join(', ') +
        ') AS w(handle, realm, key) ' +
        'ON m.handle = w.handle AND m.realm = w.realm AND m.key = w.key',
        binds
      )).then(function (res) {
        const rows = (res.rows || []).filter(function (row) {
          return row.body !== TOMBSTONE;
        }).map(function (row) {
          return { handle: row.handle, realm: row.realm, key: row.key,
                   body: row.body, writtenAt: Number(row.written_ms) || 0 };
        });
        log.debug('Leaving the postgres driver readMintedMany(). ' +
                  rows.length + ' row(s) of ' + list.length + ' asked for.');
        return rows;
      });
    },

    // -----------------------------------------------------------------------
    // THE COORDINATION HALF: READING THE CHANGE LOG, AND BEING WOKEN.
    // -----------------------------------------------------------------------

    // WHO THIS PROCESS IS. Every row this driver writes carries it, and the
    // replication layer skips its own — so this has to be readable from
    // outside the driver rather than only stamped inside it.
    origin: function () {
      log.debug("Entering origin().");
      log.debug("Leaving origin().");
      return processId;
    },

    // -----------------------------------------------------------------
    // A STABLE ORIGIN FOR A PROCESS THAT RESTARTS UNDER THE SAME NAME
    // (2026-09-18).
    //
    // A process's origin was random per start, so a container restarted
    // under the same node name was a NEW origin: everything its previous
    // life wrote to a `merge: 'own'` store (its audit ring, its counters,
    // its share of the users register) became another process's
    // contribution, visible only to readers that fan in and left behind for
    // good. Now a process with a stable `name` (node name and slot) takes
    // the origin `n:<name>` — the one its previous life wrote under — and
    // restores those rows as its own.
    //
    // **ONLY WHILE NOBODY ELSE HOLDS IT.** Two live processes sharing an
    // origin would each skip the other's writes for ever (the paragraph
    // above `processId`), so the origin is taken through a claim in
    // `sts_cluster_claims` that lives `ttlMs` and is renewed. A claim still
    // live is waited out for up to `waitMs` — a crashed predecessor's lapses
    // in that time — and if it is still held after that, this process
    // keeps its random origin and says so. Every transaction then checks the
    // claim (`checkOriginFence()`).
    //
    // Must be called after `open()` and before anything reads `origin()`.
    //
    // **A HOLDER WHOSE NODE HAS GONE IS NOT WAITED OUT (#617, 2026-10-14).**
    // A request worker is a thread of its front process, and on 8081 a
    // restarted container's first worker waited 2 s — and could have waited
    // the claim's whole 30 s — for the claim its own predecessor took, from
    // a process that had already left the cluster. So a claim records WHICH
    // NODE MEMBERSHIP took it: `o.nodeId` (the front's own membership id, or
    // for a worker the front's it inherited), written after an `@` in the
    // row's informational `origin` column, so the table and its schema
    // version are unchanged. A claim that is refused is then TAKEN OVER,
    // in one statement, when the membership that took it is GONE: its row in
    // `sts_cluster_nodes` has left (a clean stop) or expired (a node whose
    // row expired is dead for good — its heartbeat cannot renew it, and it
    // must exit). Only that. A claim taken by a LIVE membership — another
    // container running under this node name, or a sibling worker of this
    // very front still draining in the same slot — names a live row and is
    // waited for as before; one that names no membership (cluster off, or a
    // front that has adopted and not yet joined) has no row and is waited for
    // too, because absence proves nothing. Fencing is unchanged: the
    // takeover replaces the reservation under the row lock, so a holder that
    // was in fact still writing finds its next transaction fenced
    // (`checkOriginFence()`), exactly as after a lapse.
    // -----------------------------------------------------------------
    adoptOrigin: function (opts) {
      log.debug("Entering the postgres driver adoptOrigin().");
      const o = opts || {};
      const name = String(o.name || '').trim();
      if (!name) {
        log.debug("Leaving adoptOrigin(). No stable name.");
        return Promise.resolve({ adopted: false, origin: processId,
                                 why: 'no stable name' });
      }
      const key = 'n:' + name;
      const ttlMs = Math.max(1000, Number(o.ttlMs) || 30000);
      const waitMs = Math.max(0, Number(o.waitMs) || 0);
      const pollMs = Math.max(100, Number(o.pollMs) || 2000);
      const reservation = require('../common/crypto').randomUuid();
      const nodeId = String(o.nodeId || '').trim();
      // `<process>@<membership>` — what `origin` holds for a claim taken by a
      // process that knows its node's membership; the process alone else.
      const holder = nodeId ? processId + '@' + nodeId : processId;
      const started = Date.now();
      const self = this;
      function adopted(tookOverFrom) {
        log.debug("Entering adopted().");
        processId = key;
        originClaim = { key: key, reservation: reservation, ttlMs: ttlMs };
        log.debug("Leaving adopted().");
        return { adopted: true, origin: key, waitedMs: Date.now() - started,
                 tookOverFrom: tookOverFrom || '' };
      }
      function attempt() {
        return self.claimOnce(ORIGIN_SCOPE, '', key, {
          ttlMs: ttlMs, reservation: reservation, origin: holder
        }).then(function (answer) {
          if (answer.claimed) {
            return adopted('');
          }
          if (!nodeId) {
            return answer;
          }
          return takeOverFromGone(key, reservation, holder, nodeId, ttlMs)
            .then(function (taken) {
              if (taken) {
                return adopted((answer.existing && answer.existing.origin) ||
                               '?');
              }
              return answer;
            });
        }).then(function (answer) {
          if (answer.adopted) {
            return answer;
          }
          if (Date.now() - started + pollMs > waitMs) {
            return { adopted: false, origin: processId,
                     why: 'held by a live process (' +
                       ((answer.existing && answer.existing.origin) || '?') +
                       ')' };
          }
          return new Promise(function (resolve) {
            setTimeout(resolve, pollMs);
          }).then(attempt);
        });
      }
      log.debug("Leaving the postgres driver adoptOrigin().");
      return attempt();
    },

    // The claim renewed; false when it is no longer this process's.
    renewOrigin: function (ttlMs) {
      log.debug("Entering the postgres driver renewOrigin().");
      if (!originClaim) {
        log.debug("Leaving renewOrigin(). No claim.");
        return Promise.resolve(true);
      }
      log.debug("Leaving the postgres driver renewOrigin().");
      // By the RESERVATION, not by the claim still being live (2026-09-21): a
      // renewal that could not reach the store in time finds the claim
      // lapsed, and a lapse nobody took is still this process's — see
      // checkOriginFence(). It asked `AND expires_at > now()` until then, so
      // one late renewal read as "another process holds it" and the process
      // exited in a single-process stack.
      //
      // **THE LIVE CLAIM FIRST, AND QUIETLY (the same day).** A renewal went
      // straight to `reassertOrigin()`, whose "had lapsed with nobody else
      // taking it" line is only true when the claim HAD lapsed — so every
      // routine renewal logged it: every request worker, every ten seconds,
      // about a lapse that never happened. The ordinary renewal is the update
      // that needs the claim still live; only when that matches nothing is
      // the claim extended by its reservation, and said so.
      const held = { key: originClaim.key,
                     reservation: originClaim.reservation, ttlMs: ttlMs };
      // On the LIVENESS connection (#351), both statements, each bounded
      // (#770): a renewal that waits out a lock is a failed beat, not a
      // connection pinned until the write in front of it commits. Neither
      // statement touches the fence's lock row.
      const runner = boundedRunner(ttlMs);
      return dialect.run(runner, 'renewOrigin',
        kx('sts_cluster_claims')
          .update({ expires_at:
            dialect.now(Math.max(1000, Number(ttlMs) || 30000)) })
          .where({ scope: ORIGIN_SCOPE, realm: '', key: held.key,
                   reservation: held.reservation })
          .where('expires_at', '>', dialect.now())
      ).then(function (r) {
        return r.rowCount > 0 ? true : reassertOrigin(runner, held);
      });
    },

    // The liveness connection's counters (#351), for `persistence.status()`.
    livenessStatus: function () {
      log.debug("Entering livenessStatus().");
      log.debug("Leaving livenessStatus().");
      return Object.assign({ open: !!liveClient }, liveStats);
    },

    setOriginLost: function (fn) {
      log.debug("Entering setOriginLost().");
      onOriginLost = typeof fn === 'function' ? fn : null;
      log.debug("Leaving setOriginLost().");
    },

    // Given back at a clean stop, so a restart takes it at once.
    releaseOrigin: function () {
      log.debug("Entering the postgres driver releaseOrigin().");
      if (!originClaim) {
        log.debug("Leaving releaseOrigin(). No claim.");
        return Promise.resolve(false);
      }
      const held = originClaim;
      originClaim = null;
      log.debug("Leaving the postgres driver releaseOrigin().");
      return this.releaseClaim(ORIGIN_SCOPE, '', held.key, held.reservation);
    },

    // The log's head. persistence.js samples it when the store opens, before
    // any row is read back (#619), and passes that seq to the follower.
    // Sampling it again when coordination begins is the gap: a commit after
    // a table was read and before that call is then below the mark.
    latestChangeSeq: function () {
      log.debug('Entering the postgres driver latestChangeSeq().');
      log.debug("Leaving latestChangeSeq().");
      return dialect.run(readPool, 'latestChangeSeq',
        kx('sts_changes').max({ seq: 'seq' }))
        .then(function (r) {
          const seq = Number((r.rows[0] || {}).seq || 0);
          log.debug('Leaving the postgres driver latestChangeSeq(). ' + seq);
          return seq;
        });
    },

    // Everything another process committed after `afterSeq`, oldest first.
    // ORDER MATTERS AND IS THE POINT: two writes to one key have to be applied
    // in the order they were committed, or the loser of a race wins on the
    // reader. `seq` is the commit order, which is why it is a bigserial
    // assigned inside the transaction rather than a timestamp taken by
    // whichever process happened to be writing.
    //
    // **`limit` IS A REAL CEILING AND THE CALLER HAS TO HANDLE IT.** A process
    // that was down for an hour has an hour of log to catch up on, and reading
    // it in one query would be a multi-second stall on the event loop that
    // owns every socket in this service. The caller takes a page, applies it,
    // and comes straight back for the next.
    changesSince: function (afterSeq, limit) {
      log.debug('Entering the postgres driver changesSince(). after=' +
                afterSeq);
      log.debug("Leaving changesSince().");
      // ---------------------------------------------------------------------
      // EVERY ROW, INCLUDING THIS PROCESS'S OWN (2026-09-08).
      //
      // It used to filter `origin <> $2`, and that filter was hiding the one
      // thing the caller has to be able to see: a HOLE in the sequence.
      //
      // `seq` is allocated when a row is INSERTED and the row becomes visible
      // when its transaction COMMITS, and those two orders are not the same.
      // A poller that reads at the moment seq 105 is visible and seq 103 is
      // still in flight takes 105, advances its watermark to it, and never
      // asks for 103 again — because it only ever asks for `seq > watermark`.
      // The row is committed a moment later and is skipped FOREVER, silently,
      // with no failure to count and a watermark that looks healthy.
      //
      // That is what left one worker of three permanently missing a directory
      // entry that was committed in the store: asked nine times, the same
      // group answered "100 of 100" twice and "99 of 100" seven times.
      //
      // With the filter gone the sequence is contiguous, so `pull()` can tell
      // "this seq was mine" from "this seq has not committed yet" and wait for
      // the second. `applyRows()` skips this process's own rows itself — it
      // always did — so nothing is applied twice.
      // ---------------------------------------------------------------------
      return dialect.run(readPool, 'changesSince',
        kx('sts_changes').select('seq', 'origin', 'kind', 'realm', 'key',
                                 'txn')
          .where('seq', '>', Number(afterSeq) || 0)
          .orderBy('seq', 'asc').limit(Number(limit) || 500)
      ).then(function (r) {
        const rows = (r.rows || []).map(changeRowOf);
        log.debug('Leaving the postgres driver changesSince(). ' + rows.length +
                  ' row(s).');
        return rows;
      });
    },

    // THE REST OF SOME TRANSACTIONS' ROWS (#1590 P6): every row after
    // `afterSeq` up to the last one any of `groups` (`{ origin, txn }`)
    // wrote, so an applier's page that stopped inside them ends where they
    // do (`persistence_replication.js`, extendToGroupEnd()). The rows between
    // are read as a page would read them. The search looks no further than
    // `limit` sequence numbers past `afterSeq`, and answers at most `limit`
    // rows.
    changesThroughGroups: function (afterSeq, groups, limit) {
      log.debug('Entering the postgres driver changesThroughGroups(). ' +
                'after=' + afterSeq + ' groups=' + (groups || []).length);
      const after = Number(afterSeq) || 0;
      const most = Number(limit) || 500;
      const pairs = (groups || []).map(function (one) {
        return [String(one.origin), Number(one.txn)];
      });
      if (!pairs.length) {
        log.debug("Leaving changesThroughGroups(). No groups.");
        return Promise.resolve([]);
      }
      log.debug("Leaving changesThroughGroups().");
      return dialect.run(readPool, 'changesThroughGroups',
        kx('sts_changes').select('seq', 'origin', 'kind', 'realm', 'key',
                                 'txn')
          .where('seq', '>', after)
          .where('seq', '<=', kx('sts_changes').max('seq')
            .where('seq', '>', after).where('seq', '<=', after + most)
            .whereIn(['origin', 'txn'], pairs))
          .orderBy('seq', 'asc').limit(most)
      ).then(function (r) {
        return (r.rows || []).map(changeRowOf);
      });
    },

    // The HIGHEST seq in the log regardless of origin, so a catch-up loop can
    // tell "I read a full page and there is more" from "I am up to date"
    // without a second query per page.
    changeCeiling: function () {
      log.debug("Entering changeCeiling().");
      log.debug("Leaving changeCeiling().");
      return dialect.run(readPool, 'changeCeiling',
        kx('sts_changes').max({ seq: 'seq' }))
        .then(function (r) { return Number((r.rows[0] || {}).seq || 0); });
    },

    // One directory entry, for the applier. It re-reads rather than being sent
    // the row, which is what lets the notification carry nothing.
    readEntry: function (realmId, dnKey) {
      log.debug("Entering readEntry().");
      log.debug("Leaving readEntry().");
      return (directoryStore ? directoryStore.readRow(realmId, dnKey)
        : readPool.query(
          'SELECT realm, dn_key, dn, attrs, origin, created_at, modified_at ' +
          'FROM sts_ldap_entries WHERE realm = $1 AND dn_key = $2',
          [realmId, dnKey])
      ).then(function (r) {
        const row = (r.rows || [])[0];
        if (!row) {
          return null;
        }
        // Opened; a blob that does not open THROWS, so the applier does not
        // take an unreadable entry for a deleted one (see entryFromRow()).
        return { realm: row.realm, key: row.dn_key,
                 entry: entryFromRow(row) };
      });
    },

    // -----------------------------------------------------------------------
    // THE DIRECTORY'S LOOKUPS (#349 phase 2). `name` is one of
    // `persistence/directory_queries.js`'s queries and `args` its arguments;
    // the answer is its rows in the directory's own shape, `{ realm, key,
    // entry }`, or for `count` the number and for `hasChild` a boolean. On
    // the read pool, like `readEntry()`: every one only reads. A request
    // worker's synchronous path runs the same statements through the bridge
    // (`common/sync_query.ts`) on a connection of its own; this is the async
    // door, and what the in-process tests drive.
    // -----------------------------------------------------------------------
    directoryQuery: function (name, args) {
      log.debug("Entering directoryQuery(). " + name);
      let statement;
      const codecModule = require('./directory_codec');
      if (directoryStore) {
        // MariaDB's spelling of the same question (#677): keyed the same
        // way, answered in the same shape, opened the same way.
        log.debug("Leaving directoryQuery(). MariaDB.");
        return Promise.resolve().then(function () {
          return directoryStore.query(name, codecModule.keyArgs(name, args));
        }).then(function (rows) {
          return codecModule.openAnswer(entryCodec, name,
            directoryQueries.answerOf(name, rows));
        });
      }
      try {
        // The values looked up, keyed; the answer, opened (#391 phase 6).
        statement = directoryQueries.build(name,
                                           codecModule.keyArgs(name, args));
      } catch (e) {
        log.debug("Caught in directoryQuery(): " + ((e && e.message) || e));
        log.debug("Leaving directoryQuery(). Unknown query.");
        return Promise.reject(e);
      }
      log.debug("Leaving directoryQuery().");
      return (statement.jitOff
        ? queryWithoutJit(statement)
        : readPool.query(statement.text, statement.values))
        .then(function (r) {
          return codecModule.openAnswer(entryCodec, name,
            directoryQueries.answerOf(name, r.rows || []));
        });
    },

    // THE SESSION INDEX'S QUESTIONS ON THE READ POOL (2026-10-21):
    // `directoryQuery()`'s arrangement for `session_queries.js`, so a caller
    // that can wait asks without standing its event loop still. The
    // index's columns are digests and numbers, so nothing is opened.
    sessionIndexQuery: function (name, args) {
      log.debug("Entering sessionIndexQuery(). " + name);
      const sessionQueries = require('./session_queries');
      let statement;
      try {
        statement = sessionQueries.build(name, args, engine);
      } catch (e) {
        log.debug("Caught in sessionIndexQuery(): " + ((e && e.message) || e));
        log.debug("Leaving sessionIndexQuery(). Unknown query.");
        return Promise.reject(e);
      }
      log.debug("Leaving sessionIndexQuery().");
      return readPool.query(statement.text, statement.values)
        .then(function (r) {
          return sessionQueries.answerOf(name, r.rows || []);
        });
    },

    // AN ON-DEMAND STORE'S QUESTIONS ON THE READ POOL (2026-10-22, #820):
    // `sessionIndexQuery()`'s arrangement for `minted_queries.js`, so a
    // console page that lists the newest rows of a store, counts it or
    // finds one index key's rows waits on the store without standing its
    // event loop still in the bridge. The rows come back sealed, and the
    // caller opens them.
    mintedQuery: function (name, args) {
      log.debug("Entering mintedQuery(). " + name);
      const mintedQueries = require('./minted_queries');
      let statement;
      try {
        statement = mintedQueries.build(name, args, engine);
      } catch (e) {
        log.debug("Caught in mintedQuery(): " + ((e && e.message) || e));
        log.debug("Leaving mintedQuery(). Unknown query.");
        return Promise.reject(e);
      }
      log.debug("Leaving mintedQuery().");
      return readPool.query(statement.text, statement.values)
        .then(function (r) {
          return mintedQueries.answerOf(name, r.rows || []);
        });
    },

    // WHAT THE BRIDGE'S THREAD DIALS (#349 phase 3): the read pool's own
    // connection options — the same database, the same TLS decision — so
    // the thread is one more client of this store and never a second,
    // differently configured way into it. It holds the password when the
    // URL does; it is handed to a thread of this process and nowhere else.
    // The codec this driver seals its entries with, for the bridge's
    // answers, which arrive on this thread still sealed (#391 phase 6).
    entryCodec: function () {
      log.debug("Entering entryCodec().");
      log.debug("Leaving entryCodec().");
      return entryCodec;
    },

    bridgeConnection: function () {
      log.debug("Entering bridgeConnection().");
      const options = readClientOptions();
      // A function cannot be posted to a thread. verify-ca's hook checks
      // nothing, said as `hostnameUnchecked`. A hook that checks the
      // configured host (#951) is said as `checkHost`. The thread puts
      // the same hook back: dropping verify-ca's would check a name the
      // pools do not, and dropping `checkHost` would check `localhost`
      // for an address. `ca` and `stsOutboundVariant` cross as data; the
      // variant is what the outbound gate reads.
      // `knex_store.postableSsl()` says it, and the thread's
      // `restoredSsl()` is its inverse in the same file (#951's review).
      options.ssl = require('./knex_store').postableSsl(options.ssl);
      log.debug("Leaving bridgeConnection().");
      return options;
    },

    // One minted row, same reason.
    readMinted: function (handle, realmId, key) {
      log.debug("Entering readMinted().");
      log.debug("Leaving readMinted().");
      return (mintedStatements
        ? mintedStatements.readMinted(handle, realmId, key)
        : readPool.query(
        'SELECT handle, realm, key, body,        (extract(epoch from ' +
        'written_at) * 1000)::bigint AS written_ms FROM sts_minted WHERE ' +
        'handle = $1 AND realm = $2 AND key = $3',
        [handle, realmId, key]
      )).then(function (r) {
        const row = (r.rows || [])[0];
        // A TOMBSTONE IS AN ABSENCE to every reader: the key was ended.
        if (!row || row.body === TOMBSTONE) {
          return null;
        }
        return { handle: row.handle, realm: row.realm, key: row.key,
                 body: row.body, writtenAt: Number(row.written_ms || 0) };
      });
    },

    // -----------------------------------------------------------------------
    // AN ON-DEMAND STORE'S INDEX, BACKFILLED (#820). Index rows are written
    // beside a body write, so rows stored before schema version 24 have none,
    // and a lookup by index would miss them — a revoked family's access
    // tokens among them. An indexed store therefore stays read back whole
    // until its index is COMPLETE: the front process files every row it
    // restored (`writeMintedIndex()`), then commits the mark
    // (`markMintedIndexed()`), and the next start reads it on demand.
    // -----------------------------------------------------------------------
    mintedIndexComplete: function (handles) {
      log.debug("Entering mintedIndexComplete().");
      log.debug("Leaving mintedIndexComplete().");
      return (mintedStatements
        ? mintedStatements.mintedIndexComplete(handles)
        : pool.query(
        'SELECT handle FROM sts_minted_index WHERE handle = ANY($1::text[]) ' +
        'AND realm = $2 AND index_key = $3 AND key = $3',
        [(handles || []).map(String), '', MINTED_INDEX_MARK]
      )).then(function (r) {
        return (r.rows || []).map(function (row) {
          return String(row.handle);
        });
      });
    },

    writeMintedIndex: function (rows) {
      log.debug("Entering writeMintedIndex(). " + (rows || []).length);
      log.debug("Leaving writeMintedIndex().");
      if (!rows || !rows.length) {
        return Promise.resolve(0);
      }
      if (mintedStatements) {
        return mintedStatements.insertIndex(rows.map(function (one) {
          return { handle: String(one.handle), realm: String(one.realm),
                   index_key: String(one.indexKey), key: String(one.key),
                   sort_at: sortAtParam(one) };
        })).then(function (r) {
          return dialect.affected(r);
        });
      }
      return pool.query(MINTED_INDEX_INSERT,
        [rows.map(function (one) { return String(one.handle); }),
         rows.map(function (one) { return String(one.realm); }),
         rows.map(function (one) { return String(one.indexKey); }),
         rows.map(function (one) { return String(one.key); }),
         rows.map(sortAtParam)]
      ).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // A LEGACY ROW'S EXPIRY, FROM WHEN IT WAS WRITTEN (#820 part 2): every
    // live row of one store with no `expires_at` is given `written_at` plus
    // `addMs`, in batches, so the expiry purge can delete it once nothing
    // restores the store whole. No body is read and no change is written:
    // the column is the store's bookkeeping, not a row's content.
    backfillMintedExpiry: async function (handle, addMs) {
      log.debug("Entering backfillMintedExpiry(). " + handle);
      let total = 0;
      for (;;) {
        const r = mintedStatements
          ? await mintedStatements.backfillExpiryBatch(handle, addMs, 5000)
          : await pool.query(
          'UPDATE sts_minted SET expires_at = (extract(epoch FROM ' +
          'written_at) * 1000)::bigint + $2 WHERE ctid IN (SELECT ctid FROM ' +
          'sts_minted WHERE handle = $1 AND expires_at IS NULL AND body <> ' +
          '$3 LIMIT 5000)', [String(handle), Math.max(0, Number(addMs) || 0),
                             TOMBSTONE]);
        total += dialect.affected(r);
        if (!dialect.affected(r)) {
          break;
        }
      }
      log.debug("Leaving backfillMintedExpiry(). " + total);
      return total;
    },

    markMintedIndexed: function (handle) {
      log.debug("Entering markMintedIndexed(). " + handle);
      log.debug("Leaving markMintedIndexed().");
      if (mintedStatements) {
        return mintedStatements.markMintedIndexed(handle);
      }
      return pool.query(MINTED_INDEX_INSERT,
        [[String(handle)], [''], [MINTED_INDEX_MARK], [MINTED_INDEX_MARK],
         [null]]);
    },

    // One `sts_sessions` row, in its own transaction. Apply repairs through
    // this; the flush writes the index inside `saveMinted` instead.
    //
    // **WRITTEN ONLY WHERE IT DIFFERS (2026-10-21).** Every process that
    // applies another's session change repairs its index row — and the
    // writer already wrote that row in the same transaction as the body, so
    // with a front process and four request workers each session change
    // became one write and four repairs, every repair a transaction of its
    // own: on 8081, 250 single-row upserts a second, the busiest statement
    // in the database. The row is read first, on the read pool, and written
    // only when a column the body implies is not what it holds — so a row
    // an older writer left behind is still repaired.
    writeSessionIndex: function (realmId, key, index) {
      log.debug("Entering writeSessionIndex().");
      const wanted = sessionIndexParams(realmId, key, index);
      log.debug("Leaving writeSessionIndex().");
      return (mintedStatements
        ? mintedStatements.readSessionIndex(realmId, key)
        : readPool.query(SESSION_INDEX_READ, [String(realmId), String(key)]))
        .then(function (r) {
          const held = (r.rows || [])[0];
          if (held && sessionIndexRowMatches(held, wanted)) {
            return null;
          }
          return withTransaction(function (client) {
            return mintedStatements
              ? mintedStatements.upsertSession(client, wanted)
              : upsertSessionIndex(client, realmId, key, index);
          });
        });
    },

    // The index row for a session that is gone. Same key as `sts_minted`.
    // Deleted only where there is one (2026-10-21), for the reason above.
    deleteSessionIndex: function (realmId, key) {
      log.debug("Entering deleteSessionIndex().");
      log.debug("Leaving deleteSessionIndex().");
      return (mintedStatements
        ? mintedStatements.readSessionIndex(realmId, key)
        : readPool.query(SESSION_INDEX_READ, [String(realmId), String(key)]))
        .then(function (r) {
          if (!(r.rows || []).length) {
            return null;
          }
          return withTransaction(function (client) {
            return mintedStatements
              ? mintedStatements.deleteSession(client, realmId, key)
              : deleteSessionIndexRow(client, realmId, key);
          });
        });
    },

    // True when the completion row has committed. A live index row is not
    // that: another node may have written one before this walk finished.
    sessionIndexDone: function () {
      log.debug("Entering sessionIndexDone().");
      log.debug("Leaving sessionIndexDone().");
      return (mintedStatements ? mintedStatements.sessionIndexDone()
        : readPool.query(
        'SELECT EXISTS (SELECT 1 FROM sts_sessions WHERE realm = $1 AND ' +
        'key = $2) AS done',
        [SESSION_INDEX_MARK_REALM, SESSION_INDEX_MARK_KEY]
      )).then(function (r) {
        const row = (r.rows || [])[0];
        // node-pg answers a boolean; a text 't' is the same fact. 'f' is
        // truthy as a string, so it is not a truthiness check.
        return !!(row && (row.done === true || row.done === 't'));
      });
    },

    // One page of sealed session bodies, keyset on (realm, key). Tombstones
    // are absent. Expired rows are included: the index still names them.
    loadSessionBodies: function (afterRealm, afterKey, limit) {
      log.debug("Entering loadSessionBodies().");
      log.debug("Leaving loadSessionBodies().");
      return (mintedStatements
        ? mintedStatements.loadSessionBodies(afterRealm, afterKey, limit)
        : readPool.query(
        'SELECT realm, key, body FROM sts_minted WHERE handle = $1 AND ' +
        'body <> $2 AND (realm, key) > ($3, $4) ORDER BY realm, key ' +
        'LIMIT $5',
        ['authn.sessions', TOMBSTONE, afterRealm, afterKey, limit]
      )).then(function (r) {
        return (r.rows || []).map(function (row) {
          return { realm: row.realm, key: row.key, body: row.body };
        });
      });
    },

    // One backfill page, one transaction. The body is read again under the
    // lock: a commit since the page was opened is not indexed from the
    // ciphertext that was opened. `complete` writes the mark in this same
    // transaction, and only the last page passes it. Before the mark, index
    // rows whose session body is missing or a tombstone are deleted. The
    // mark has no body, so it is excluded. A resumed walk's new head would
    // otherwise hide an older build's delete, and a purged tombstone is
    // not in the change log to replay (#350).
    writeSessionIndexes: function (rows, complete) {
      log.debug("Entering writeSessionIndexes().");
      log.debug("Leaving writeSessionIndexes().");
      const list = Array.isArray(rows) ? rows : [];
      return withTransaction(function (client) {
        let chain = Promise.resolve();
        list.forEach(function (row) {
          chain = chain.then(function () {
            return (mintedStatements
              ? mintedStatements.lockSessionBody(client, row.realm, row.key)
              : client.query(
              'SELECT body FROM sts_minted WHERE handle = $1 AND ' +
              'realm = $2 AND key = $3 FOR UPDATE',
              ['authn.sessions', row.realm, row.key]
            )).then(function (r) {
              const found = (r.rows || [])[0];
              if (!found || found.body === TOMBSTONE ||
                  found.body !== row.body) {
                return null;
              }
              return mintedStatements
                ? mintedStatements.upsertSession(client,
                    sessionIndexParams(row.realm, row.key, row.index))
                : upsertSessionIndex(client, row.realm, row.key, row.index);
            });
          });
        });
        if (complete) {
          chain = chain.then(function () {
            if (mintedStatements) {
              return mintedStatements.sweepSessionIndex(client);
            }
            return client.query(
              'DELETE FROM sts_sessions AS s WHERE NOT ' +
              '(s.realm = $1 AND s.key = $2) AND NOT EXISTS ' +
              '(SELECT 1 FROM sts_minted AS m WHERE m.handle = $3 AND ' +
              'm.realm = s.realm AND m.key = s.key AND m.body <> $4)',
              [SESSION_INDEX_MARK_REALM, SESSION_INDEX_MARK_KEY,
               'authn.sessions', TOMBSTONE]
            );
          });
          chain = chain.then(function () {
            return mintedStatements
              ? mintedStatements.upsertSession(client, sessionIndexParams(
                  SESSION_INDEX_MARK_REALM, SESSION_INDEX_MARK_KEY,
                  SESSION_INDEX_MARK))
              : upsertSessionIndex(client, SESSION_INDEX_MARK_REALM,
                                   SESSION_INDEX_MARK_KEY,
                                   SESSION_INDEX_MARK);
          });
        }
        return chain;
      });
    },

    // -----------------------------------------------------------------------
    // THE NUDGE, ON A CONNECTION OF ITS OWN.
    //
    // **A POOLED CLIENT CANNOT HOLD A `LISTEN`** — the pool hands it to the
    // next caller, who may release it, and the subscription goes with it. So
    // this is a `Client` outside the pool, and it is the only long-lived
    // connection this driver holds.
    //
    // **EVERY FAILURE HERE IS A LATENCY FAILURE AND NEVER A CORRECTNESS ONE**,
    // which is what lets this whole function be best-effort: if the connection
    // never opens, or drops and never comes back, the poll in
    // `persistence_replication.js` still converges. That is the property the
    // change log was chosen for, and this is where it is spent.
    // -----------------------------------------------------------------------
    watchChanges: function (onNudge) {
      log.debug('Entering the postgres driver watchChanges().');
      let client = null;
      let closed = false;
      let backoff = 1000;

      function connect() {
        log.debug("Entering connect().");
        if (closed) {
          log.debug("Leaving connect().");
          return;
        }
        // Outside the pool, dialled by the pool's Knex instance (#326).
        client = pool.dedicated();
        client.on('notification', function (msg) {
          let payload = null;
          try {
            payload = JSON.parse(msg.payload || '{}');
          } catch (e) {
            log.debug("Caught in a callback in connect(): " +
                      ((e && e.message) || e));
            // Not JSON. Treated as a bare nudge rather than dropped: the
            // payload is advisory and the poll it triggers is what is
            // actually correct.
            payload = {};
          }
          if (payload.from === processId) {
            return;
          }
          onNudge(payload);
        });
        client.on('error', function (err) {
          // A dropped listener is EXPECTED — a database restart, a failover, a
          // network blip — so this is a warn and a reconnect rather than an
          // error. The poll covers the gap.
          log.warn(errorCodes.tag('STS-STORE-0035') +
                   'persistence: the change listener dropped (' + err.message +
                   '). Reconnecting; the poll covers the gap in the ' +
                   'meantime, which is why losing this connection costs ' +
                   'latency and not correctness.');
          try {
            client.end();
          } catch (e) {
            // Ending a connection that is already gone. Nothing to do and
            // nothing to say: the reconnect below is the whole response.
            log.debug("Caught in a callback in connect(): " +
                      ((e && e.message) || e));
          }
          client = null;
          if (!closed) {
            const wait = backoff;
            backoff = Math.min(backoff * 2, 30000);
            const timer = setTimeout(connect, wait);
            if (timer.unref) timer.unref();
          }
        });
        client.connect().then(function () {
          return client.query('LISTEN ' + CHANNEL);
        }).then(function () {
          backoff = 1000;
          log.info('persistence: listening on "' + CHANNEL + '" for other ' +
                   'processes\' writes. This is the NUDGE; the change log is ' +
                   'the contract, so a missed notification costs latency and ' +
                   'never a lost change.');
          // AND A PULL IMMEDIATELY. Between the last poll and this connection
          // being ready there is a window in which notifications were missed,
          // and the whole reason the log exists is that the window can be
          // closed by asking rather than by hoping.
          onNudge({ reconnected: true });
        }).catch(function (err) {
          log.warn(errorCodes.tag('STS-STORE-0036') +
                   'persistence: the change listener could not connect (' +
                   err.message + '). The poll still converges.');
          client = null;
          if (!closed) {
            const wait = backoff;
            backoff = Math.min(backoff * 2, 30000);
            const timer = setTimeout(connect, wait);
            if (timer.unref) timer.unref();
          }
        });
        log.debug("Leaving connect().");
      }

      connect();
      log.debug('Leaving the postgres driver watchChanges().');
      return function () {
        closed = true;
        if (client) {
          try {
            client.end();
          } catch (e) {
            // Shutting down a connection that has already gone. See above.
            log.debug("Caught in a callback in watchChanges(): " +
                      ((e && e.message) || e));
          }
          client = null;
        }
      };
    },

    // Log rows nothing will ever ask for again. Every live process has applied
    // past `beforeSeq` — the caller works that out — so what is below it is
    // history nobody reads. Without this the log is the one table here that
    // grows for ever.
    purgeChanges: function (beforeSeq) {
      log.debug("Entering purgeChanges().");
      if (small) {
        log.debug("Leaving purgeChanges(). Portable.");
        return small.purgeChanges(beforeSeq);
      }
      log.debug("Leaving purgeChanges().");
      return pool.query('DELETE FROM sts_changes WHERE seq < $1',
                        [Number(beforeSeq) || 0])
        .then(function (r) { return r.rowCount || 0; });
    },

    // WHETHER THE NUMBERS OF A RUN WILL NEVER APPEAR (#3459), for each of
    // `gaps` (`{ lo, hi, mark, present }`): `{ mark, gone }`, the mark given
    // back with the next question. Asked of the WRITER: a replica is behind
    // it.
    //
    // Two things have to hold, in this order: NOBODY WHO COULD WRITE A ROW OF
    // IT IS LEFT, and the log holds exactly the `present` rows of it the
    // caller has read and applied (0 for a run; a span holds rows too), with
    // the same sum of their numbers (`presentSum`). The
    // first cannot be left out, because a number is drawn before its row
    // exists (`change_gap_writers.js`, which says who that is on each engine).
    // The mark is who could write it when the question was first asked, which
    // is after the numbers were drawn; whoever comes later draws later
    // numbers. Once nobody is left no row of it can appear any more, and a
    // committed row stays, so the same count means the same rows. Where the
    // server cannot say who is left, the numbers are kept.
    changeGapsGone: async function (gaps) {
      log.debug("Entering changeGapsGone(). " + (gaps || []).length);
      const out = (gaps || []).map(function (gap) {
        return { mark: Array.isArray(gap.mark) ? gap.mark : null,
                 gone: false };
      });
      const postgres = dialect.engine === 'postgres';
      const client = await pool.connect();
      let failed = null;
      try {
        const writers = await gapWriters.writersNow(client, postgres);
        const running = new Set(writers.ids);
        const asked = [];
        out.forEach(function (one, i) {
          one.mark = one.mark === null ? writers.ids
            : one.mark.filter(function (id) {
              return running.has(id);
            }).concat(writers.always.filter(function (id) {
              return one.mark.indexOf(id) < 0;
            }));
          if (!one.mark.length && !writers.unseen) {
            asked.push(i);
          }
        });
        if (!postgres) {
          await client.query('SET SESSION TRANSACTION ISOLATION LEVEL ' +
                             'READ UNCOMMITTED');
        }
        for (let at = 0; at < asked.length; at += GAPS_PER_STATEMENT) {
          const some = asked.slice(at, at + GAPS_PER_STATEMENT);
          const values = [];
          const text = some.map(function (i) {
            // Whole numbers of this service's own, bound all the same. A run
            // that holds a row, or a span that holds another number of them
            // than it was read with, answers its index: it is not gone.
            const n = values.push(i, Number(gaps[i].lo), Number(gaps[i].hi),
                                  Number(gaps[i].present) || 0,
                                  sumOf(gaps[i]));
            return rowsOf(postgres, n, false);
          }).join(' UNION ALL ');
          const there = new Set((await client.query(text, values)).rows
            .map(function (row) {
              return Number(row.run);
            }));
          some.forEach(function (i) {
            out[i].gone = !there.has(i);
          });
        }
        if (!postgres) {
          await client.query('SET SESSION TRANSACTION ISOLATION LEVEL ' +
                             'READ COMMITTED');
        }
      } catch (e) {
        log.debug("Caught in changeGapsGone(): " + ((e && e.message) || e));
        failed = e;
        throw e;
      } finally {
        // A connection that failed part-way may still read uncommitted rows:
        // it is thrown away, not given back.
        client.release(failed || undefined);
      }
      log.debug("Leaving changeGapsGone().");
      return out;
    },

    // WHICH OF THESE ENTRIES HOLD OTHER ROWS THAN THEY WERE READ WITH
    // (#3459): for each of `gaps` (`{ lo, hi, present, presentSum }`), true
    // when the log now holds another count of rows from `lo` to `hi` than
    // `present`, or rows whose numbers add up to another sum.
    // One index count an entry, asked where the log is read from, so that an
    // entry nothing has appeared in is not read again whole at every pull.
    // Rows of the log are only inserted, and none inside an entry is trimmed
    // while this process reports (the trim stays below every reader's
    // position, and an entry is above this process's), so the same count is
    // the same rows; the sum is for a process declared gone meanwhile, whose
    // entries the trim may have reached, and which reads them again anyway.
    changeGapsMoved: async function (gaps) {
      log.debug("Entering changeGapsMoved(). " + (gaps || []).length);
      const list = gaps || [];
      const postgres = dialect.engine === 'postgres';
      const out = list.map(function () {
        return true;
      });
      for (let at = 0; at < list.length; at += GAPS_PER_STATEMENT) {
        const values = [];
        const text = list.slice(at, at + GAPS_PER_STATEMENT)
          .map(function (gap, k) {
            const n = values.push(at + k, Number(gap.lo), Number(gap.hi),
                                  Number(gap.present) || 0, sumOf(gap));
            return rowsOf(postgres, n, true);
          }).join(' UNION ALL ');
        const r = await readPool.query(text, values);
        ((r && r.rows) || []).forEach(function (row) {
          out[Number(row.run)] = false;
        });
      }
      log.debug("Leaving changeGapsMoved().");
      return out;
    },

    // What may hold back the numbers of a run, named for an operator (#3459).
    changeGapHolders: async function (gap) {
      log.debug("Entering changeGapHolders().");
      const client = await pool.connect();
      try {
        log.debug("Leaving changeGapHolders().");
        return await gapWriters.holdersOf(client,
                                          dialect.engine === 'postgres', gap);
      } finally {
        client.release();
      }
    },

    // THE NUMBERS MISSING BELOW A HEAD THIS PROCESS IS ABOUT TO START FROM
    // (#3459): `{ lo, hi }`, lowest first, of the last GAP_START_SPAN numbers.
    // Asked before anything is restored: what is not visible now is what the
    // restore may not see.
    //
    // FROM THE TRIM'S FLOOR, NOT FROM THE WINDOW'S EDGE. Every number at or
    // below a reader's reported position was applied or given up by that
    // reader, which gives one up only once nothing can still write it, so
    // nothing below the lowest position is missing: what the trim removed
    // there is not a run. Only a position its reader VOUCHED for counts
    // (VOUCHED, at reportChangeReader()); a row written by an earlier release
    // does not, and with none vouched for the floor is the window's edge.
    // Above it the numbers before the first row are a run like any other,
    // and the lowest of them, when it starts at the floor, is put to
    // changeGapsGone() once: with no readers left (every process stopped) the
    // floor is the window's edge, and a trimmed prefix nobody can write any
    // more is not reported at every start.
    changeGapsBelow: async function (head) {
      log.debug("Entering changeGapsBelow(). " + head);
      const top = Number(head) || 0;
      if (top < 1) {
        log.debug("Leaving changeGapsBelow(). An empty log.");
        return [];
      }
      const postgres = dialect.engine === 'postgres';
      const reported = (await readPool.query('SELECT MIN(applied) AS low ' +
        'FROM sts_change_readers WHERE ' + VOUCHED)).rows;
      const low = reported && reported[0] && reported[0].low !== null &&
        reported[0].low !== undefined ? Number(reported[0].low) : 0;
      const from = Math.max(0, top - GAP_START_SPAN,
                            Number.isFinite(low) ? low : 0);
      if (from >= top) {
        log.debug("Leaving changeGapsBelow(). Every reader is past it.");
        return [];
      }
      const text = 'SELECT lo, hi FROM (SELECT COALESCE(LAG(seq) OVER ' +
        '(ORDER BY seq), ' + (postgres ? '$1::bigint' : '?') + ') + 1 AS lo, ' +
        'seq - 1 AS hi FROM sts_changes WHERE seq > ' +
        (postgres ? '$2::bigint' : '?') + ' AND seq <= ' +
        (postgres ? '$3::bigint' : '?') + ') runs WHERE hi >= lo ORDER BY lo';
      const r = await readPool.query(text, [from, from, top]);
      const runs = ((r && r.rows) || []).map(function (row) {
        return { lo: Number(row.lo), hi: Number(row.hi) };
      });
      if (runs.length && runs[0].lo === from + 1) {
        try {
          const first = (await api.changeGapsGone([{ lo: runs[0].lo,
                                                     hi: runs[0].hi,
                                                     mark: null,
                                                     present: 0 }]))[0];
          if (first && first.gone === true) {
            runs.shift();
          }
        } catch (e) {
          // KEPT: a run nobody could vouch for is asked for like any other.
          log.debug("Caught in changeGapsBelow(): " + ((e && e.message) || e));
        }
      }
      log.debug("Leaving changeGapsBelow(). " + runs.length);
      return runs;
    },

    // THE ROWS AT THESE SEQUENCE NUMBERS, for `persistence_replication.js`'s
    // re-check of the holes it stepped past (2026-09-14, #46). A hole is a seq
    // that was allocated and not yet visible — a transaction still committing
    // — and with several nodes writing at once there is nearly always one, so
    // the reader applies what it can see and asks for the holes again rather
    // than stopping at the first.
    changesAt: function (seqs) {
      log.debug("Entering changesAt().");
      const list = (seqs || []).map(Number).filter(function (n) {
        return n > 0;
      });
      if (!list.length) {
        log.debug("Leaving changesAt(). Nothing asked.");
        return Promise.resolve([]);
      }
      log.debug("Leaving changesAt().");
      return dialect.run(readPool, 'changesAt',
        kx('sts_changes').select('seq', 'origin', 'kind', 'realm', 'key')
          .whereIn('seq', list).orderBy('seq', 'asc')
      ).then(function (r) {
        return (r.rows || []).map(function (row) {
          return { seq: Number(row.seq), origin: row.origin, kind: row.kind,
                   realm: row.realm, key: row.key };
        });
      });
    },

    // =====================================================================
    // THE CLUSTER (2026-09-14, #46). `cluster/cluster.js` owns the decisions;
    // these are the statements, and every time in them is `DB_NOW`.
    // =====================================================================

    // The fence every transaction checks, and what to do when it fails. See
    // `fence` near the top of create().
    // THE REGISTRY PROBE (#2621), `realmGoneInStore()`'s. The tiered
    // driver sets it on its CELL driver, whose own `sts_realms` is not the
    // registry, to ask the global driver's `realmGoneInRegistry()` instead.
    // null puts the in-transaction question back.
    setRegistryProbe: function (probe) {
      log.debug("Entering setRegistryProbe().");
      registryProbe = typeof probe === 'function' ? probe : null;
      log.debug("Leaving setRegistryProbe().");
    },

    // Whether this database's registry lists a realm as removed (#2621):
    // `removed_realm_rows.js`'s question, on the WRITER pool (a replica may
    // not have the re-creation yet), outside any transaction. For the
    // tiered driver's cell probe. Never rejects: a failure answers false.
    realmGoneInRegistry: function (realmId) {
      log.debug("Entering realmGoneInRegistry(). " + realmId);
      const id = String(realmId);
      const mariadb = dialect.engine !== 'postgres';
      log.debug("Leaving realmGoneInRegistry().");
      return Promise.resolve().then(function () {
        return pool.query(mariadb ? removedRealmRows.REGISTRY_GONE_SQL.mariadb
                                  : removedRealmRows.REGISTRY_GONE_SQL.postgres,
                          mariadb ? [id, id] : [id]);
      }).then(function (r) {
        return removedRealmRows.goneOfRow(dialect.rowsOf(r)[0]);
      }, function (e) {
        log.debug("Caught in realmGoneInRegistry(): " +
                  ((e && e.message) || e));
        return false;
      });
    },

    setFence: function (provider, whenFenced) {
      log.debug("Entering setFence().");
      fence = typeof provider === 'function' ? provider : null;
      onFenced = typeof whenFenced === 'function' ? whenFenced : null;
      log.debug("Leaving setFence().");
    },

    // The database's clock, for a status page that has to say how far away a
    // node's expiry is without trusting this process's own.
    clusterClock: function () {
      log.debug("Entering clusterClock().");
      log.debug("Leaving clusterClock().");
      return dialect.run(pool, 'clusterClock',
        kx.select(kx.raw(dialect.nowText + ' AS now'))
      ).then(function (r) {
        return Number((r.rows[0] || {}).now) || 0;
      });
    },

    // JOINING. One transaction under an advisory lock, so that two nodes
    // starting together cannot both see "nobody else is configured
    // differently" and both write a row. `node.fingerprint` is compared with
    // every LIVE node's; a mismatch writes nothing and answers who differs —
    // the caller turns that into a refusal to start. Rows dead for longer than
    // DEAD_NODE_RETENTION_MS are swept on the way.
    joinCluster: function (node) {
      log.debug("Entering joinCluster(). node=" + node.nodeId);
      log.debug("Leaving joinCluster().");
      return withTransaction(function (client) {
        return (portable ? portable.serialize(client, 'cluster.join')
          : client.query('SELECT pg_advisory_xact_lock($1)', [JOIN_LOCK]))
          .then(function () {
            return dialect.run(client, 'joinCluster.sweep',
              kx('sts_cluster_nodes')
                .where('expires_at', '<',
                       dialect.now(DEAD_NODE_RETENTION_MS, '-'))
                .del());
          }).then(function () {
            return dialect.run(client, 'joinCluster.live',
              kx('sts_cluster_nodes')
                .select('node_id', 'name', 'mode', 'version', 'fingerprint')
                .where({ left_at: 0 })
                .where('expires_at', '>', dialect.now())
                .whereNot({ node_id: node.nodeId }));
          }).then(function (r) {
            const live = r.rows || [];
            // THE MODE ONLY. A joining node has no fingerprint yet — it is
            // keyed by the key-encryption key, which is opened after the join —
            // so the settings are compared by agreeFingerprint() below.
            const differing = live.filter(function (row) {
              return row.mode !== node.mode;
            }).map(function (row) {
              return { nodeId: row.node_id, name: row.name, mode: row.mode,
                       version: row.version, fingerprint: row.fingerprint };
            });
            if (differing.length) {
              return { joined: false, differing: differing,
                       live: live.length };
            }
            return dialect.run(client, 'joinCluster.insert',
              kx('sts_cluster_nodes').insert({
                node_id: node.nodeId, name: node.name || '',
                mode: node.mode, version: node.version || '',
                fingerprint: node.fingerprint || '',
                started_at: dialect.now(), heartbeat_at: dialect.now(),
                expires_at: dialect.now(Number(node.ttlMs)),
                info: dialect.json(node.info || {})
              })
            ).then(function () {
              return { joined: true, differing: [], live: live.length };
            });
          });
      });
    },

    // AGREEMENT, once the key-encryption key is open: this node's fingerprint
    // of the settings every node must share is written on its row and compared
    // with every live node that has written one — under the join lock, so two
    // nodes agreeing at once see each other. A difference writes nothing.
    agreeFingerprint: function (nodeId, fingerprint) {
      log.debug("Entering agreeFingerprint(). node=" + nodeId);
      log.debug("Leaving agreeFingerprint().");
      return withTransaction(function (client) {
        return (portable ? portable.serialize(client, 'cluster.join')
          : client.query('SELECT pg_advisory_xact_lock($1)', [JOIN_LOCK]))
          .then(function () {
            return dialect.run(client, 'agreeFingerprint.differing',
              kx('sts_cluster_nodes')
                .select('node_id', 'name', 'mode', 'version', 'fingerprint')
                .where({ left_at: 0 })
                .where('expires_at', '>', dialect.now())
                .whereNot({ node_id: nodeId })
                .whereNot({ fingerprint: '' })
                .whereNot({ fingerprint: String(fingerprint) }));
          }).then(function (r) {
            const differing = (r.rows || []).map(function (row) {
              return { nodeId: row.node_id, name: row.name, mode: row.mode,
                       version: row.version };
            });
            if (differing.length) {
              return { differing: differing };
            }
            return dialect.run(client, 'agreeFingerprint.set',
              kx('sts_cluster_nodes')
                .update({ fingerprint: String(fingerprint) })
                .where({ node_id: nodeId })
            ).then(function () {
              return { differing: [] };
            });
          });
      });
    },

    // THE HEARTBEAT, and every lease this node holds renewed with it — one
    // round trip. **AN EXPIRED ROW IS NOT RENEWED**: `alive` comes back false
    // and the caller exits, because a node that was declared dead may already
    // have had its leases taken over. A lease already expired is not renewed
    // either and simply is not in `leases`, which is how the caller learns it
    // lost one.
    heartbeat: function (nodeId, ttlMs, info) {
      log.debug("Entering heartbeat(). node=" + nodeId);
      if (portable) {
        log.debug("Leaving heartbeat(). Portable.");
        return portable.heartbeat(nodeId, ttlMs, info);
      }
      log.debug("Leaving heartbeat().");
      // On the LIVENESS connection (#351), bounded (#770). The statement
      // updates the node and the leases and does not touch sts_cluster_locks,
      // so a fence's share lock does not queue it. A lock wait that does
      // happen (a takeover's UPDATE of the lease row) rejects inside the
      // bound instead of holding the connection for the lifetime.
      return liveQuery(
        'WITH n AS (UPDATE sts_cluster_nodes SET heartbeat_at = ' + DB_NOW +
        ', expires_at = ' + DB_NOW + ' + $2, info = COALESCE($3::jsonb, ' +
        'info) WHERE node_id = $1 AND left_at = 0 AND expires_at > ' + DB_NOW +
        ' RETURNING node_id), ' +
        'l AS (UPDATE sts_cluster_leases SET expires_at = ' + DB_NOW +
        ' + $2 WHERE holder = $1 AND expires_at > ' + DB_NOW +
        ' AND EXISTS (SELECT 1 FROM n) RETURNING name, token) ' +
        'SELECT (SELECT count(*) FROM n) AS alive, ' +
        'COALESCE((SELECT json_agg(json_build_object(\'name\', name, ' +
        '\'token\', token)) FROM l), \'[]\'::json) AS leases',
        [nodeId, Number(ttlMs), info ? JSON.stringify(info) : null],
        renewalBoundMs(ttlMs)
      ).then(function (r) {
        const row = r.rows[0] || {};
        return {
          alive: Number(row.alive) > 0,
          leases: (row.leases || []).map(function (one) {
            return { name: one.name, token: Number(one.token) };
          })
        };
      });
    },

    // LEAVING, on a clean shutdown: the row is marked left and every lease it
    // held expires NOW rather than at the end of its lifetime, so a standby
    // takes over in one heartbeat instead of `cluster.nodeTtlMs`. Expired and
    // not deleted, so a lease's token keeps counting up.
    leaveCluster: function (nodeId) {
      log.debug("Entering leaveCluster(). node=" + nodeId);
      if (portable) {
        log.debug("Leaving leaveCluster(). Portable.");
        return portable.leaveCluster(nodeId);
      }
      log.debug("Leaving leaveCluster().");
      // The fence locks of the leases this holder has go in the same
      // statement as the leases. `held` reads them before `l` expires them;
      // a data-modifying CTE does not see a sibling's write.
      return liveQuery(
        'WITH n AS (UPDATE sts_cluster_nodes SET left_at = ' + DB_NOW +
        ', expires_at = LEAST(expires_at, ' + DB_NOW + ') WHERE node_id = ' +
        '$1 RETURNING node_id), held AS (SELECT name, token FROM ' +
        'sts_cluster_leases WHERE holder = $1), gone AS (DELETE FROM ' +
        'sts_cluster_locks WHERE name IN (SELECT \'fence:lease:\' || ' +
        'held.name || \':\' || held.token::text FROM held) RETURNING ' +
        'name), l AS (UPDATE sts_cluster_leases SET expires_at = 0 WHERE ' +
        'holder = $1 RETURNING name) SELECT (SELECT count(*) FROM n) + ' +
        '(SELECT count(*) FROM gone) + (SELECT count(*) FROM l)',
        [nodeId]).then(function () {
        return true;
      });
    },

    // ACQUIRING A LEASE. Taken when nobody holds it (no row, or an expired
    // one), and only by a node whose own row is live. The token is one more
    // than the last holder's. A node that already holds it gets its current
    // token back, unchanged: re-asking is not a new tenure.
    acquireLease: function (name, nodeId, ttlMs) {
      log.debug("Entering acquireLease(). name=" + name);
      if (portable) {
        log.debug("Leaving acquireLease(). Portable.");
        return portable.acquireLease(name, nodeId, ttlMs);
      }
      log.debug("Leaving acquireLease().");
      // The fence lock is written in the same statement, and only when this
      // node holds the lease afterwards. Other tokens' rows of this lease
      // are deleted with it, so an in-flight fence of the old token waits
      // and then finds its name gone. A takeover still waits for those
      // fences: it cannot commit until they have. But it waits in bounded
      // ATTEMPTS (#770's review, 2026-11-13), the heartbeat's bound, not in
      // one statement that holds the liveness connection for as long as the
      // old holder's slowest write. That statement queued this node's own
      // heartbeat behind it in `liveExclusive()`, where the heartbeat's
      // bound had not started, and a standby fenced itself
      // (STS-CLUSTER-0004) in the middle of taking over. A timeout rolls
      // the whole statement back (the token and the lock rows with it) and
      // answers `{ held: false, pending: true }`; the caller asks again on
      // its next beat, and the old holder's fences, which find their lease
      // expired, cannot start new writes meanwhile.
      const holderOf = function (pending) {
        return dialect.run(liveRunner, 'acquireLease.holder',
          kx('sts_cluster_leases').select('holder', 'token', 'expires_at')
            .where({ name: name })
        ).then(function (found) {
          const other = (found.rows || [])[0] || null;
          const answer = { held: false, holder: other ? other.holder : '',
                           token: other ? Number(other.token) : 0,
                           expiresAt: other ? Number(other.expires_at) : 0 };
          if (pending) {
            answer.pending = true;
          }
          return answer;
        });
      };
      return liveQuery(
        'WITH up AS (INSERT INTO sts_cluster_leases (name, holder, token, ' +
        'acquired_at, expires_at) SELECT $1, $2, 1, ' + DB_NOW + ', ' +
        DB_NOW + ' + $3 WHERE EXISTS (SELECT 1 FROM sts_cluster_nodes ' +
        'WHERE node_id = $2 AND left_at = 0 AND expires_at > ' + DB_NOW +
        ') ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, ' +
        'token = CASE WHEN sts_cluster_leases.holder = EXCLUDED.holder AND ' +
        'sts_cluster_leases.expires_at > ' + DB_NOW + ' THEN ' +
        'sts_cluster_leases.token ELSE sts_cluster_leases.token + 1 END, ' +
        'acquired_at = CASE WHEN sts_cluster_leases.holder = ' +
        'EXCLUDED.holder AND sts_cluster_leases.expires_at > ' + DB_NOW +
        ' THEN sts_cluster_leases.acquired_at ELSE EXCLUDED.acquired_at ' +
        'END, expires_at = EXCLUDED.expires_at WHERE ' +
        'sts_cluster_leases.expires_at <= ' + DB_NOW + ' OR ' +
        'sts_cluster_leases.holder = EXCLUDED.holder RETURNING holder, ' +
        'token, expires_at), lk AS (INSERT INTO sts_cluster_locks (name) ' +
        'SELECT \'fence:lease:\' || $1 || \':\' || up.token::text FROM up ' +
        'WHERE up.holder = $2 ON CONFLICT (name) DO NOTHING RETURNING ' +
        'name), gone AS (DELETE FROM sts_cluster_locks WHERE EXISTS ' +
        '(SELECT 1 FROM up WHERE up.holder = $2) AND left(name, ' +
        'char_length(\'fence:lease:\' || $1 || \':\')) = \'fence:lease:\' ' +
        '|| $1 || \':\' AND name <> (SELECT \'fence:lease:\' || $1 || ' +
        '\':\' || up.token::text FROM up WHERE up.holder = $2) RETURNING ' +
        'name) SELECT up.holder, up.token, up.expires_at, (SELECT ' +
        'count(*) FROM lk) AS locked, (SELECT count(*) FROM gone) AS ' +
        'cleared FROM up',
        [name, nodeId, Number(ttlMs)],
        renewalBoundMs(ttlMs)
      ).then(function (r) {
        const row = (r.rows || [])[0];
        if (row && row.holder === nodeId) {
          return { held: true, token: Number(row.token),
                   expiresAt: Number(row.expires_at) };
        }
        return holderOf(false);
      }, function (err) {
        if (!isBoundTimeout(err)) {
          throw err;
        }
        log.debug("Caught in acquireLease(): " + err.message);
        return holderOf(true);
      });
    },

    // Giving one lease up early — a node standing down from a role.
    releaseLease: function (name, nodeId, token) {
      log.debug("Entering releaseLease(). name=" + name);
      log.debug("Leaving releaseLease().");
      // The lock goes only when the lease did. One transaction, so a
      // rollback puts both back; deleting the lock of a lease we did not
      // release would drop a fence another holder still needs. Bounded as
      // a takeover is (#770's review): deleting the lock waits for this
      // node's own writes still fenced by it, and the heartbeat queues
      // behind that wait. A timeout rejects, and `stepDown()` reports it
      // (STS-CLUSTER-0041).
      return liveTransact(function (runner) {
        return dialect.run(runner, 'releaseLease',
          kx('sts_cluster_leases').update({ expires_at: 0 })
            .where({ name: name, holder: nodeId, token: Number(token) })
        ).then(function (r) {
          if (!((r.rowCount || 0) > 0)) {
            return false;
          }
          return dialect.run(runner, 'releaseLease.lock',
            kx('sts_cluster_locks').where({
              name: fenceLockName('lease', name, token)
            }).del()
          ).then(function () {
            return true;
          });
        });
      }, renewalBoundMs());
    },

    // Every node row still retained and every lease, with the database clock
    // they are to be read against. `/admin/cluster` and the API draw this.
    clusterState: function () {
      log.debug("Entering clusterState().");
      log.debug("Leaving clusterState().");
      return Promise.all([
        dialect.run(pool, 'clusterState.nodes',
          kx('sts_cluster_nodes')
            .select('node_id', 'name', 'mode', 'version', 'fingerprint',
                    'started_at', 'heartbeat_at', 'expires_at', 'left_at',
                    'info')
            .orderBy('started_at', 'desc').limit(200)),
        dialect.run(pool, 'clusterState.leases',
          kx('sts_cluster_leases')
            .select('name', 'holder', 'token', 'acquired_at', 'expires_at')
            .orderBy('name')),
        dialect.run(pool, 'clusterState.clock',
          kx.select(kx.raw(dialect.nowText + ' AS now')))
      ]).then(function (answers) {
        return {
          now: Number((answers[2].rows[0] || {}).now) || 0,
          nodes: answers[0].rows.map(function (row) {
            return { nodeId: row.node_id, name: row.name, mode: row.mode,
                     version: row.version, fingerprint: row.fingerprint,
                     startedAt: Number(row.started_at),
                     heartbeatAt: Number(row.heartbeat_at),
                     expiresAt: Number(row.expires_at),
                     leftAt: Number(row.left_at), info: row.info || {} };
          }),
          leases: answers[1].rows.map(function (row) {
            return { name: row.name, holder: row.holder,
                     token: Number(row.token),
                     acquiredAt: Number(row.acquired_at),
                     expiresAt: Number(row.expires_at) };
          })
        };
      });
    },

    // THIS NODE'S SNAPSHOT (#332): one upsert of the row for its name, at
    // the database's clock. Not fenced: it is a report about the node, not
    // state the service acts on, and a node that lost its membership exits
    // on its next heartbeat anyway; a stale write is shown with its age.
    putNodeSnapshot: function (name, nodeId, body) {
      log.debug("Entering putNodeSnapshot(). name=" + name);
      if (small) {
        log.debug("Leaving putNodeSnapshot(). Portable.");
        return small.putNodeSnapshot(name, nodeId, body);
      }
      log.debug("Leaving putNodeSnapshot().");
      return pool.query(
        'INSERT INTO sts_node_snapshots (name, node_id, taken_at, body) ' +
        'VALUES ($1, $2, ' + DB_NOW + ', $3::jsonb) ON CONFLICT (name) DO ' +
        'UPDATE SET node_id = EXCLUDED.node_id, taken_at = ' +
        'EXCLUDED.taken_at, body = EXCLUDED.body',
        [String(name), String(nodeId || ''), JSON.stringify(body || {})]
      ).then(function () {
        return { written: true };
      });
    },

    // A GONE NODE'S SNAPSHOT, EXPIRED (#332): every row older than
    // `olderThanMs` by the database's clock whose name is not in
    // `keepNames` — the live members, which the caller read — deleted, and
    // the names answered for the log. An empty `keepNames` is refused: the
    // caller keeps at least its own name, and a list that came back empty
    // is a membership read that failed, not a cluster with no members.
    purgeNodeSnapshots: function (olderThanMs, keepNames) {
      log.debug("Entering purgeNodeSnapshots().");
      const keep = (keepNames || []).map(String);
      if (!keep.length || !(Number(olderThanMs) > 0)) {
        log.debug("Leaving purgeNodeSnapshots(). Refused.");
        return Promise.reject(new Error('purgeNodeSnapshots needs the live ' +
          'names and an age'));
      }
      if (small) {
        log.debug("Leaving purgeNodeSnapshots(). Portable.");
        return small.purgeNodeSnapshots(olderThanMs, keep);
      }
      log.debug("Leaving purgeNodeSnapshots().");
      return pool.query(
        'DELETE FROM sts_node_snapshots WHERE taken_at < ' + DB_NOW +
        ' - $1 AND NOT (name = ANY($2::text[])) RETURNING name, taken_at',
        [Number(olderThanMs), keep]
      ).then(function (r) {
        return r.rows.map(function (row) {
          return { name: row.name, takenAt: Number(row.taken_at) };
        });
      });
    },

    // EVERY NODE'S LATEST SNAPSHOT (#332), with the database clock to read
    // their ages against. Bounded twice: a row per name, and at most 64.
    nodeSnapshots: function () {
      log.debug("Entering nodeSnapshots().");
      if (small) {
        log.debug("Leaving nodeSnapshots(). Portable.");
        return small.nodeSnapshots();
      }
      log.debug("Leaving nodeSnapshots().");
      return Promise.all([
        pool.query('SELECT name, node_id, taken_at, body FROM ' +
                   'sts_node_snapshots ORDER BY name LIMIT 64'),
        pool.query('SELECT ' + DB_NOW + ' AS now')
      ]).then(function (answers) {
        return {
          now: Number((answers[1].rows[0] || {}).now) || 0,
          rows: answers[0].rows.map(function (row) {
            return { name: row.name, nodeId: row.node_id,
                     takenAt: Number(row.taken_at), body: row.body || {} };
          })
        };
      });
    },

    // A CLAIM: exactly one concurrent caller for `(scope, realm, key)` gets
    // `claimed: true`. An EXPIRED row is replaced, which is what a claim's
    // lifetime means; a live one refuses. Both times are the database's.
    // `reservation` is the capability to release the claim later and is
    // returned only to the caller that made it.
    claimOnce: function (scope, realmId, key, opts) {
      log.debug('Entering claimOnce(). scope=' + scope);
      if (portable) {
        log.debug("Leaving claimOnce(). Portable.");
        return portable.claimOnce(scope, realmId, key, opts);
      }
      const o = opts || {};
      const ttlMs = Math.max(1, Math.floor(Number(o.ttlMs) || 0));
      const reservation = String(o.reservation || '');
      // What the row's informational `origin` says took it: this process,
      // or (an origin claim, #617) this process and its node's membership.
      const claimant = o.origin ? String(o.origin) : processId;
      const realm = String(realmId || '');
      const claimKey = String(key);
      const claimColumns = 'scope, realm, key, reservation, origin, ' +
        'claimed_at, expires_at';
      const claimConflict =
        'ON CONFLICT (scope, realm, key) DO UPDATE SET reservation = ' +
        'EXCLUDED.reservation, origin = EXCLUDED.origin, claimed_at = ' +
        'EXCLUDED.claimed_at, expires_at = EXCLUDED.expires_at WHERE ' +
        'sts_cluster_claims.expires_at <= EXCLUDED.claimed_at RETURNING ' +
        'claimed_at, expires_at';
      const claimSql = 'INSERT INTO sts_cluster_claims (' + claimColumns +
        ') VALUES ($1, $2, $3, $4, $5, ' + DB_NOW + ', ' + DB_NOW +
        ' + $6) ' + claimConflict;
      // THE REFRESH SPEND (#886). `quiet` is read, so the CTE runs. The
      // commit is visible at once and does not wait for the log flush. The
      // caller owes a later synchronous commit that flushes this record
      // before anything is issued. The origin claim never takes this form:
      // its lock commits with it, and that commit stays synchronous.
      const claimSqlNoFlush = 'WITH ' + NO_FLUSH_WAIT +
        ' INSERT INTO sts_cluster_claims (' + claimColumns +
        ') SELECT $1, $2, $3, $4, $5, ' + DB_NOW + ', ' + DB_NOW +
        ' + $6 FROM quiet ' + claimConflict;
      const claimParams = [String(scope), realm, claimKey, reservation,
                           claimant, ttlMs];
      const refused = function (runner) {
        return dialect.run(runner, 'claimOnce.holder',
          kx('sts_cluster_claims')
            .select('origin', 'claimed_at', 'expires_at')
            .where({ scope: String(scope), realm: realm, key: claimKey })
        ).then(function (found) {
          const row = (found.rows || [])[0] || null;
          return { claimed: false, existing: row ? {
            origin: row.origin,
            claimedAt: Number(row.claimed_at),
            expiresAt: Number(row.expires_at)
          } : null };
        });
      };
      log.debug("Leaving claimOnce().");
      const answerOf = function (r, runner) {
        log.debug("Entering answerOf().");
        if (r.rowCount) {
          const row = r.rows[0];
          log.debug("Leaving answerOf(). Claimed.");
          return { claimed: true, claimedAt: Number(row.claimed_at),
                   expiresAt: Number(row.expires_at) };
        }
        log.debug("Leaving answerOf(). Refused.");
        return refused(runner);
      };
      // An origin claim's fence lock commits with the claim. Any other
      // scope stays one statement: directory claims are not fenced this way.
      // `noFlushWait` is ignored here. The lock and the claim are one
      // synchronous commit.
      if (String(scope) === ORIGIN_SCOPE) {
        return poolTransact(function (client) {
          return client.query(claimSql, claimParams).then(function (r) {
            if (r.rowCount) {
              const row = r.rows[0];
              return swapOriginLock(client, claimKey, reservation)
                .then(function () {
                  return { claimed: true,
                           claimedAt: Number(row.claimed_at),
                           expiresAt: Number(row.expires_at) };
                });
            }
            return refused(client);
          });
        });
      }
      const sql = o.noFlushWait ? claimSqlNoFlush : claimSql;
      return pool.query(sql, claimParams).then(function (r) {
        return answerOf(r, pool);
      });
    },

    // Giving a claim back — the work it guarded did not happen. Pinned to the
    // reservation, so a claim that outlived its row cannot release a later
    // claimant's.
    releaseClaim: function (scope, realmId, key, reservation) {
      log.debug("Entering releaseClaim(). scope=" + scope);
      const where = { scope: String(scope), realm: String(realmId || ''),
                      key: String(key), reservation: String(reservation) };
      log.debug("Leaving releaseClaim().");
      const drop = function (runner) {
        return dialect.run(runner, 'releaseClaim',
          kx('sts_cluster_claims').where(where).del());
      };
      // The origin's lock is deleted only when the claim was. Same
      // transaction: a commit cannot drop the lock and leave the claim.
      if (String(scope) === ORIGIN_SCOPE) {
        return poolTransact(function (client) {
          return drop(client).then(function (r) {
            if (!((r.rowCount || 0) > 0)) {
              return false;
            }
            return dialect.run(client, 'releaseClaim.lock',
              kx('sts_cluster_locks').where({
                name: fenceLockName('origin', key, reservation)
              }).del()
            ).then(function () {
              return true;
            });
          });
        });
      }
      return drop(pool).then(function (r) {
        return (r.rowCount || 0) > 0;
      });
    },

    // Whether a claim is live, without making one — for a reader that must
    // refuse what another process has already spent.
    claimHeld: function (scope, realmId, key) {
      log.debug("Entering claimHeld(). scope=" + scope);
      log.debug("Leaving claimHeld().");
      return dialect.run(pool, 'claimHeld',
        kx('sts_cluster_claims').select(kx.raw('1 AS held'))
          .where({ scope: String(scope), realm: String(realmId || ''),
                   key: String(key) })
          .where('expires_at', '>', dialect.now())
      ).then(function (r) {
        return dialect.rowsOf(r).length > 0;
      });
    },

    // THE LIVE CLAIMS OF ONE SCOPE (#884). The block number is not in the
    // row — the key is a digest — so a restart releases by the row, not by
    // guessing blocks. Every realm: one origin serves all of them. Expired
    // rows are already free. The same knex `claimHeld()` uses, so both
    // engines. No reservation is logged by the caller.
    claimsOfScope: function (scope) {
      log.debug("Entering claimsOfScope(). scope=" + scope);
      log.debug("Leaving claimsOfScope().");
      return dialect.run(pool, 'claimsOfScope',
        kx('sts_cluster_claims')
          .select('scope', 'realm', 'key', 'reservation', 'origin')
          .where({ scope: String(scope || '') })
          .where('expires_at', '>', dialect.now())
      ).then(function (r) {
        return dialect.rowsOf(r).map(function (row) {
          return { scope: String(row.scope), realm: String(row.realm),
                   key: String(row.key),
                   reservation: String(row.reservation),
                   origin: String(row.origin || '') };
        });
      });
    },

    // MEMBERSHIPS THAT HAVE LEFT OR EXPIRED (#884). Not `clusterState()`:
    // that list is the newest 200 rows, and a soak keeps more dead nodes
    // than that. Dead rows are bounded by the node's retention. A node id
    // that has no row at all is not here — absence proves nothing.
    goneNodeIds: function () {
      log.debug("Entering goneNodeIds().");
      log.debug("Leaving goneNodeIds().");
      return dialect.run(pool, 'goneNodeIds',
        kx('sts_cluster_nodes').select('node_id').where(function () {
          this.where('left_at', '>', 0)
            .orWhere('expires_at', '<=', dialect.now());
        })
      ).then(function (r) {
        return dialect.rowsOf(r).map(function (row) {
          return String(row.node_id || '');
        }).filter(function (id) {
          return !!id;
        });
      });
    },

    // STABLE ORIGINS THAT STILL HOLD THEIR CLAIM (#884). The key is the
    // origin (`n:…`); the row's origin column is the membership text and
    // is not what a block claim is matched on.
    //
    // `graceMs` COUNTS A CLAIM THAT LAPSED LESS THAN THAT LONG AGO AS LIVE
    // (#884's review, 2026-11-13). A live process whose renewal was late
    // (#770's bounded renewals time out rather than wait) has a lapsed
    // claim for a few seconds and re-asserts it on its next write; the
    // reap job must not take its blocks for that. A lapsed origin row is
    // kept for ORIGIN_RETAIN_MS, so how long ago it lapsed is read off the
    // row. A row that is gone (a clean stop releases it) is not live.
    // Omitted, nothing lapsed counts, which is what the job asked before.
    liveOriginKeys: function (graceMs) {
      log.debug("Entering liveOriginKeys().");
      const grace = Number(graceMs) > 0 ? Number(graceMs) : 0;
      log.debug("Leaving liveOriginKeys().");
      return dialect.run(pool, 'liveOriginKeys',
        kx('sts_cluster_claims').select('key')
          .where({ scope: ORIGIN_SCOPE })
          .where('expires_at', '>',
                 grace ? dialect.now(grace, '-') : dialect.now())
      ).then(function (r) {
        return dialect.rowsOf(r).map(function (row) {
          return String(row.key || '');
        }).filter(function (key) {
          return !!key;
        });
      });
    },

    // THE BLOCK CLAIM'S FENCE LOCK (#884), on THIS database, which is the
    // one that writes the status row. Inserted after the claim, and every
    // other reservation of the same claim is deleted in the same
    // transaction, so a new lessee waits for a flush that still holds the
    // previous lock. The name is not logged: it carries the reservation.
    installClaimFence: function (scope, realm, key, reservation) {
      log.debug("Entering installClaimFence().");
      const claims = require('../cluster/cluster_claims');
      const name = claims.claimFenceLockName(scope, realm, key, reservation);
      const prefix = name.slice(0, name.length -
        String(reservation || '').length);
      log.debug("Leaving installClaimFence().");
      if (portable) {
        return portable.installClaimLock(name, prefix);
      }
      return poolTransact(function (client) {
        return client.query(
          'INSERT INTO sts_cluster_locks (name) VALUES ($1) ' +
          'ON CONFLICT (name) DO NOTHING', [name]
        ).then(function () {
          return client.query(
            'DELETE FROM sts_cluster_locks WHERE left(name, ' +
            'char_length($1)) = $1 AND name <> $2', [prefix, name]);
        });
      });
    },

    // Deletes the fence locks of the claims about to be released, in one
    // transaction so the delete waits for an in-flight share lock. The
    // claim rows are a different statement, on purpose: this database may
    // not be the one that holds them.
    releaseClaimFences: function (rows) {
      log.debug("Entering releaseClaimFences().");
      const claims = require('../cluster/cluster_claims');
      const names = (rows || []).filter(function (row) {
        return row && row.key && row.reservation;
      }).map(function (row) {
        return claims.claimFenceLockName(row.scope, row.realm, row.key,
                                         row.reservation);
      });
      if (!names.length) {
        log.debug("Leaving releaseClaimFences(). None.");
        return Promise.resolve(0);
      }
      log.debug("Leaving releaseClaimFences().");
      if (portable) {
        return portable.releaseClaimLocks(names);
      }
      return poolTransact(function (client) {
        return client.query(
          'DELETE FROM sts_cluster_locks WHERE name = ANY($1::text[])',
          [names.slice().sort()]);
      }).then(function () {
        return names.length;
      });
    },

    // Which of `keys` are live minted rows: not a tombstone, and not past
    // their expiry. The writer, not the replica, so a row that just
    // committed is visible. A text range would order '1000' before '999'.
    mintedLiveKeys: function (handle, realmId, keys) {
      log.debug("Entering mintedLiveKeys().");
      const list = (keys || []).map(String).filter(function (key) {
        return key !== '';
      });
      if (!list.length) {
        log.debug("Leaving mintedLiveKeys(). None.");
        return Promise.resolve([]);
      }
      log.debug("Leaving mintedLiveKeys().");
      return dialect.run(pool, 'mintedLiveKeys',
        kx('sts_minted').select('key')
          .where({ handle: String(handle), realm: String(realmId || '') })
          .whereIn('key', list)
          .whereNot({ body: TOMBSTONE })
          .where(function () {
            this.whereNull('expires_at')
              .orWhere('expires_at', '>', dialect.now());
          })
      ).then(function (r) {
        return dialect.rowsOf(r).map(function (row) {
          return String(row.key);
        });
      });
    },

    // -----------------------------------------------------------------------
    // SEVERAL CLAIMS IN ONE STATEMENT, ALL OR NONE (#628, 2026-10-14).
    //
    // A directory create claims its DN and its username together
    // (`ldap/directory_create_claims.ts`), and it was two `claimOnce()`s —
    // two statements, and two DELETEs to give a partial set back. This is one
    // INSERT of every row under one reservation, with `claimOnce()`'s
    // conflict rule per row: an expired row is taken over, a live one is not.
    //
    // **ALL OR NONE, INSIDE THE STATEMENT.** A statement takes every row, or
    // none — a live row on every key, the ordinary refusal, and nothing was
    // written — or SOME, which happens only when two creates want
    // overlapping but different sets (one DN, two usernames). A partial take
    // must never be seen to hold anything, so the final SELECT turns it into
    // an ERROR, which aborts the statement and every row it inserted: a
    // sentence cast to an integer, built from the count the CTE returned so
    // that the planner cannot fold it at plan time. PostgreSQL logs that
    // ERROR with the sentence; it is only ever a collision. The rows go in in
    // (scope, key) order, which every claimant uses, so two claimants of one
    // set queue on its first row rather than deadlocking.
    //
    // `rows` is `[{ scope, key }]`, all in `realmId`. Resolves
    // `{ claimed: true, claimedAt }` or `{ claimed: false, refused }`, where
    // `refused` is the index in `rows` of a row somebody else holds.
    // -----------------------------------------------------------------------
    claimMany: function (rows, realmId, opts) {
      log.debug('Entering claimMany(). rows=' + (rows || []).length);
      if (portable) {
        log.debug("Leaving claimMany(). Portable.");
        return portable.claimMany(rows, realmId, opts);
      }
      const o = opts || {};
      const ttlMs = Math.max(1, Math.floor(Number(o.ttlMs) || 0));
      const reservation = String(o.reservation || '');
      const claimant = o.origin ? String(o.origin) : processId;
      const list = (rows || []).map(function (row) {
        return { scope: String(row.scope), key: String(row.key) };
      });
      log.debug("Leaving claimMany().");
      return pool.query(
        'WITH wanted AS (SELECT w.scope, w.key, w.ord FROM ' +
        'unnest($1::text[], $2::text[]) WITH ORDINALITY AS w(scope, key, ' +
        'ord)), ' + NO_FLUSH_WAIT + ', taken AS (INSERT INTO ' +
        'sts_cluster_claims (scope, realm, ' +
        'key, reservation, origin, claimed_at, expires_at) SELECT ' +
        'w.scope, $3, w.key, $4, $5, ' + DB_NOW + ', ' + DB_NOW + ' + $6 ' +
        'FROM wanted w ORDER BY w.scope, w.key ON CONFLICT (scope, realm, ' +
        'key) DO UPDATE SET reservation = EXCLUDED.reservation, origin = ' +
        'EXCLUDED.origin, claimed_at = EXCLUDED.claimed_at, expires_at = ' +
        'EXCLUDED.expires_at WHERE sts_cluster_claims.expires_at <= ' +
        'EXCLUDED.claimed_at RETURNING scope, key, claimed_at), counted AS ' +
        '(SELECT count(*)::int AS n, max(claimed_at) AS claimed_at, ' +
        '(SELECT min(w.ord) FROM wanted w WHERE NOT EXISTS (SELECT 1 FROM ' +
        'taken t WHERE t.scope = w.scope AND t.key = w.key))::int AS ' +
        'refused FROM taken) SELECT n, claimed_at, refused, CASE WHEN n > 0 ' +
        'AND n < $7::int THEN (\'' + PARTIAL_CLAIM + ' of \' || n || ' +
        '\' of \' || $7::int || \' rows is rolled back; first refused ' +
        'row \' || refused)::int ELSE 0 END AS partial FROM counted, quiet',
        [list.map(function (row) { return row.scope; }),
         list.map(function (row) { return row.key; }),
         String(realmId || ''), reservation, claimant, ttlMs, list.length]
      ).then(function (r) {
        const row = (r.rows || [])[0] || {};
        if (Number(row.n) === list.length) {
          return { claimed: true, claimedAt: Number(row.claimed_at) };
        }
        return { claimed: false,
                 refused: Math.max(0, (Number(row.refused) || 1) - 1) };
      }, function (e) {
        const message = String((e && e.message) || e);
        if (message.indexOf(PARTIAL_CLAIM) < 0) {
          throw e;
        }
        log.debug("Caught in claimMany(): " + message);
        const first = /first refused row (\d+)/.exec(message);
        return { claimed: false, partial: true,
                 refused: Math.max(0, (first ? Number(first[1]) : 1) - 1) };
      });
    },

    // Several claims given back in ONE statement (#628), each pinned to its
    // reservation as `releaseClaim()` pins one. `rows` is
    // `[{ scope, realm, key, reservation }]`; resolves the count released.
    releaseClaims: function (rows) {
      log.debug("Entering releaseClaims(). rows=" + (rows || []).length);
      const list = rows || [];
      if (!list.length) {
        log.debug("Leaving releaseClaims(). None.");
        return Promise.resolve(0);
      }
      log.debug("Leaving releaseClaims().");
      // Committed without waiting for the WAL flush: see NO_FLUSH_WAIT.
      return (portable ? portable.releaseClaims(pool, list)
        : pool.query(RELEASE_CLAIMS_ALONE_SQL, releaseClaimsParams(list)))
        .then(function (r) {
          return dialect.affected(r);
        });
    },

    purgeClaims: function () {
      log.debug("Entering purgeClaims().");
      log.debug("Leaving purgeClaims().");
      // A lapsed ORIGIN claim is kept for ORIGIN_RETAIN_MS: see the note
      // above ORIGIN_RETAIN_MS.
      return dialect.run(pool, 'purgeClaims',
        kx('sts_cluster_claims')
          .where('expires_at', '<=', dialect.now())
          .where(function () {
            this.whereNot({ scope: ORIGIN_SCOPE })
              .orWhere('expires_at', '<=',
                       dialect.now(ORIGIN_RETAIN_MS, '-'));
          })
          .del()
      ).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // A COUNTER THAT ONLY GOES UP (2026-09-14, #46). One statement: a row that
    // is absent is inserted at `value`; a row below `value` is raised to it;
    // a row at or above `value` is left alone and nothing is returned, under
    // the primary key's row lock, so of two nodes advancing one counter to
    // the same value exactly one gets a row back. The second statement runs
    // only on that refusal, to say what the counter is — a report, never a
    // decision. `cluster/cluster_counters.js` reads the two answers.
    advanceCounter: function (scope, realmId, key, value) {
      log.debug("Entering advanceCounter(). scope=" + scope);
      if (portable) {
        log.debug("Leaving advanceCounter(). Portable.");
        return portable.advanceCounter(scope, realmId, key, value);
      }
      const wanted = Math.max(0, Math.floor(Number(value) || 0));
      log.debug("Leaving advanceCounter().");
      return pool.query(
        'INSERT INTO sts_cluster_counters (scope, realm, key, value, origin, ' +
        'updated_at) VALUES ($1, $2, $3, $4, $5, ' + DB_NOW + ') ON CONFLICT ' +
        '(scope, realm, key) DO UPDATE SET value = EXCLUDED.value, origin = ' +
        'EXCLUDED.origin, updated_at = EXCLUDED.updated_at WHERE ' +
        'sts_cluster_counters.value < EXCLUDED.value RETURNING value',
        [String(scope), String(realmId || ''), String(key), wanted, processId]
      ).then(function (r) {
        if (r.rowCount) {
          return { advanced: true, highest: Number(r.rows[0].value) };
        }
        return dialect.run(pool, 'advanceCounter.highest',
          kx('sts_cluster_counters').select('value')
            .where({ scope: String(scope), realm: String(realmId || ''),
                     key: String(key) })
        ).then(function (found) {
          const row = (found.rows || [])[0] || null;
          return { advanced: false, highest: row ? Number(row.value) : 0 };
        });
      });
    },

    // A COUNT INSIDE A FIXED WINDOW (2026-09-14, #46 section 2). One
    // statement: an absent row is inserted at 1 with a window ending
    // `windowMs` from now; a row whose window has passed is RESET to 1 with a
    // fresh window; a live one is incremented. Under the primary key's row
    // lock, so of two nodes counting one bucket at the same moment both
    // increments land. "Now" is taken ONCE, from the inserted row's own
    // window end less the span — `DB_NOW` is `clock_timestamp()` and two
    // readings of it in one statement are two different instants, which at
    // the boundary would reset the count and keep the old window.
    // `cluster/cluster_counters.js` reads the answer.
    countWindow: function (scope, realmId, key, windowMs) {
      log.debug("Entering countWindow(). scope=" + scope);
      if (portable) {
        log.debug("Leaving countWindow(). Portable.");
        return portable.countWindow(scope, realmId, key, windowMs);
      }
      const span = Math.max(1, Math.floor(Number(windowMs) || 0));
      log.debug("Leaving countWindow().");
      return tallyPool.query(
        'INSERT INTO sts_cluster_windows (scope, realm, key, count, ' +
        'window_ends_at, origin) VALUES ($1, $2, $3, 1, ' + DB_NOW +
        ' + $4::bigint, $5) ON CONFLICT (scope, realm, key) DO UPDATE SET ' +
        'count = CASE WHEN sts_cluster_windows.window_ends_at <= ' +
        'EXCLUDED.window_ends_at - $4::bigint THEN 1 ELSE ' +
        'sts_cluster_windows.count + 1 END, window_ends_at = CASE WHEN ' +
        'sts_cluster_windows.window_ends_at <= EXCLUDED.window_ends_at - ' +
        '$4::bigint THEN EXCLUDED.window_ends_at ELSE ' +
        'sts_cluster_windows.window_ends_at END, origin = EXCLUDED.origin ' +
        'RETURNING count, window_ends_at - ' + DB_NOW + ' AS remaining',
        [String(scope), String(realmId || ''), String(key), span, processId]
      ).then(function (r) {
        const row = (r.rows || [])[0] || {};
        return { count: Number(row.count) || 0,
                 remainingMs: Math.max(0, Number(row.remaining) || 0) };
      });
    },

    // The count of a window still running, without counting. A row whose
    // window has passed is a count of zero, which is what it means.
    peekWindow: function (scope, realmId, key) {
      log.debug("Entering peekWindow(). scope=" + scope);
      log.debug("Leaving peekWindow().");
      return dialect.run(pool, 'peekWindow',
        kx('sts_cluster_windows')
          .select('count',
                  kx.raw('window_ends_at - ' + dialect.nowText +
                         ' AS remaining'))
          .where({ scope: String(scope), realm: String(realmId || ''),
                   key: String(key) })
          .where('window_ends_at', '>', dialect.now())
      ).then(function (r) {
        const row = (r.rows || [])[0] || null;
        return row ? { count: Number(row.count) || 0,
                       remainingMs: Math.max(0, Number(row.remaining) || 0) }
          : { count: 0, remainingMs: 0 };
      });
    },

    // Forgetting a window — what a success does to its bucket.
    clearWindow: function (scope, realmId, key) {
      log.debug("Entering clearWindow(). scope=" + scope);
      log.debug("Leaving clearWindow().");
      return dialect.run(tallyPool, 'clearWindow',
        kx('sts_cluster_windows')
          .where({ scope: String(scope), realm: String(realmId || ''),
                   key: String(key) })
          .del()
      ).then(function (r) {
        return (r.rowCount || 0) > 0;
      });
    },

    // A BUDGET SPENT AGAINST A LIMIT (#432 phase 5). One statement: the
    // SELECT proposes a row only when this spend alone is within the limits
    // (so an absent row is never inserted over them); a row in the same
    // period has the spend added, one in an older period is RESET to it,
    // and either is written only when the totals it would hold are within
    // the limits and the period is not older than the row's. Nothing
    // returned is a refusal. `cluster/cluster_counters.js` reads it.
    spendBudget: function (scope, realmId, key, period, amount, count,
                           limitAmount, limitCount, expiresAtMs) {
      log.debug("Entering spendBudget(). scope=" + scope);
      if (portable) {
        log.debug("Leaving spendBudget(). Portable.");
        return portable.spendBudget(scope, realmId, key, period, amount,
                                    count, limitAmount, limitCount,
                                    expiresAtMs);
      }
      const same = 'sts_cluster_budgets.period = EXCLUDED.period';
      const newAmount = '(CASE WHEN ' + same + ' THEN ' +
        'sts_cluster_budgets.amount + EXCLUDED.amount ELSE EXCLUDED.amount ' +
        'END)';
      const newCount = '(CASE WHEN ' + same + ' THEN ' +
        'sts_cluster_budgets.count + EXCLUDED.count ELSE EXCLUDED.count END)';
      log.debug("Leaving spendBudget().");
      return pool.query(
        'INSERT INTO sts_cluster_budgets (scope, realm, key, period, amount, ' +
        'count, origin, expires_at, updated_at) SELECT $1, $2, $3, ' +
        '$4::bigint, $5::bigint, $6::bigint, $9, $10::bigint, ' + DB_NOW +
        ' WHERE ($7::bigint IS NULL OR $5::bigint <= $7::bigint) AND ' +
        '($8::bigint IS NULL OR $6::bigint <= $8::bigint) ON CONFLICT ' +
        '(scope, realm, key) DO UPDATE SET amount = ' + newAmount + ', ' +
        'count = ' + newCount + ', period = EXCLUDED.period, origin = ' +
        'EXCLUDED.origin, expires_at = GREATEST(sts_cluster_budgets.' +
        'expires_at, EXCLUDED.expires_at), updated_at = EXCLUDED.updated_at ' +
        'WHERE EXCLUDED.period >= sts_cluster_budgets.period AND ' +
        '($7::bigint IS NULL OR ' + newAmount + ' <= $7::bigint) AND ' +
        '($8::bigint IS NULL OR ' + newCount + ' <= $8::bigint) ' +
        'RETURNING amount::text AS amount, count',
        [String(scope), String(realmId || ''), String(key),
         Math.floor(Number(period) || 0), String(amount),
         Math.floor(Number(count) || 0),
         limitAmount === null ? null : String(limitAmount),
         limitCount === null ? null : Math.floor(Number(limitCount)),
         processId, Math.floor(Number(expiresAtMs) || 0)]
      ).then(function (r) {
        const row = (r.rows || [])[0] || null;
        return row ? { amount: String(row.amount), count: Number(row.count) }
                   : null;
      });
    },

    // A spend taken back, from the period it was made in, never below zero.
    refundBudget: function (scope, realmId, key, period, amount, count) {
      log.debug("Entering refundBudget(). scope=" + scope);
      log.debug("Leaving refundBudget().");
      const spent = String(amount);
      const times = Math.floor(Number(count) || 0);
      return dialect.run(pool, 'refundBudget',
        kx('sts_cluster_budgets')
          .update({ amount: kx.raw('?? - ?', ['amount', spent]),
                    count: kx.raw('?? - ?', ['count', times]),
                    updated_at: dialect.now() })
          .where({ scope: String(scope), realm: String(realmId || ''),
                   key: String(key),
                   period: Math.floor(Number(period) || 0) })
          .where('amount', '>=', spent)
          .where('count', '>=', times)
      ).then(function (r) {
        return (r.rowCount || 0) > 0;
      });
    },

    // The rows of one scope and realm whose grant has ended.
    purgeBudgets: function (scope, realmId) {
      log.debug("Entering purgeBudgets(). scope=" + scope);
      log.debug("Leaving purgeBudgets().");
      return dialect.run(pool, 'purgeBudgets',
        kx('sts_cluster_budgets')
          .where({ scope: String(scope), realm: String(realmId || '') })
          .where('expires_at', '<=', dialect.now())
          .del()
      ).then(function (r) {
        return r.rowCount || 0;
      });
    },

    purgeWindows: function () {
      log.debug("Entering purgeWindows().");
      log.debug("Leaving purgeWindows().");
      return dialect.run(pool, 'purgeWindows',
        kx('sts_cluster_windows')
          .where('window_ends_at', '<=', dialect.now())
          .del()
      ).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // =====================================================================
    // CHANGE-LOG RETENTION (2026-09-14, #46 section 8). Three statements;
    // `persistence/persistence_replication.js` owns the decisions and argues
    // the bound.
    // =====================================================================

    // THIS PROCESS'S LOW-WATER MARK. `applied` never goes backwards in the
    // row (GREATEST), and `inserted` tells a process that has reported before
    // that its row was REMOVED in between — declared gone by a purge, which
    // may already have trimmed changes it had not applied.
    //
    // AND WHETHER THIS PROCESS VOUCHES FOR IT (#3459): `started_at`, which
    // nothing reads, holds `-applied - 1` of the position reported, the
    // position below which this process gave a number up only once the
    // database said nothing could write it. An earlier release writes the
    // time there and leaves the column alone when it moves `applied`, so a
    // row it wrote or moved does not match (VOUCHED). Each release keeps
    // working with the other's rows, and the schema is unchanged.
    reportChangeReader: function (applied, nodeId) {
      log.debug("Entering reportChangeReader().");
      if (portable) {
        log.debug("Leaving reportChangeReader(). Portable.");
        return portable.reportChangeReader(applied, nodeId);
      }
      log.debug("Leaving reportChangeReader().");
      return pool.query(
        'INSERT INTO sts_change_readers (origin, node_id, applied, ' +
        'started_at, reported_at) VALUES ($1, $2, $3, -$3::bigint - 1, ' +
        DB_NOW + ') ON CONFLICT (origin) DO UPDATE SET node_id = ' +
        'EXCLUDED.node_id, applied = GREATEST(sts_change_readers.applied, ' +
        'EXCLUDED.applied), started_at = EXCLUDED.started_at, ' +
        'reported_at = EXCLUDED.reported_at ' +
        'RETURNING (xmax = 0) AS inserted',
        [processId, String(nodeId || ''), Math.max(0, Number(applied) || 0)]
      ).then(function (r) {
        const row = (r.rows || [])[0] || {};
        return { inserted: row.inserted === true };
      });
    },

    // A clean stop: this process reads the log no longer.
    leaveChangeReader: function () {
      log.debug("Entering leaveChangeReader().");
      log.debug("Leaving leaveChangeReader().");
      return dialect.run(pool, 'leaveChangeReader',
        kx('sts_change_readers').where({ origin: processId }).del()
      ).then(function (r) {
        return (r.rowCount || 0) > 0;
      });
    },

    // THE READERS STILL LIVE (#618 phase 2): every origin that has reported
    // within `readerTtlMs` and, by membership, names no node that left —
    // the trim's own test of "not gone", asked without deleting anything.
    // What the fan-in of `merge: 'own'` stores keeps (`persistence_replication
    // .js`, `pruneFanIn()`): a contribution from an origin not in this list
    // is a dead process's. One row per process that coordinates, so the
    // answer is as small as the cluster.
    liveChangeReaders: function (opts) {
      log.debug("Entering liveChangeReaders().");
      const o = opts || {};
      const readerTtlMs = Math.max(1, Math.floor(Number(o.readerTtlMs) || 0));
      const byMembership = o.nodeLiveness !== false;
      log.debug("Leaving liveChangeReaders().");
      const readers = kx({ r: 'sts_change_readers' }).select('r.origin')
        .where('r.reported_at', '>=', dialect.now(readerTtlMs, '-'));
      if (byMembership) {
        readers.where(function () {
          this.where('r.node_id', '').orWhereExists(function () {
            this.select(kx.raw('1')).from({ n: 'sts_cluster_nodes' })
              .whereRaw('?? = ??', ['n.node_id', 'r.node_id'])
              .where('n.left_at', 0)
              .where('n.expires_at', '>', dialect.now());
          });
        });
      }
      return dialect.run(pool, 'liveChangeReaders', readers
      ).then(function (r) {
        return ((r && r.rows) || []).map(function (row) {
          return String(row.origin);
        });
      });
    },

    // THE TRIM, in one statement so that the readers it declares gone and the
    // bound it computes are one snapshot. A reader is GONE when it has not
    // reported for `readerTtlMs`, or when it names a cluster node whose
    // membership is no longer live — a node that left or expired is dead for
    // good (`cluster/cluster.js`), and so are the workers it forked. The bound
    // is the lowest mark of every reader that is not gone; with no reader at
    // all nothing is trimmed, because a store nobody is reading is a store
    // whose next reader has not said where it is yet. A change is removed
    // only below the bound AND older than `retentionMs` by the database's
    // clock. Every sub-statement sees the snapshot before the deletes, which
    // is why `live` filters out `gone` by hand.
    purgeChangeLog: function (opts) {
      log.debug("Entering purgeChangeLog().");
      if (portable) {
        log.debug("Leaving purgeChangeLog(). Portable.");
        return portable.purgeChangeLog(opts);
      }
      const o = opts || {};
      const readerTtlMs = Math.max(1, Math.floor(Number(o.readerTtlMs) || 0));
      const retentionMs = Math.max(0, Math.floor(Number(o.retentionMs) || 0));
      // `nodeLiveness: false` judges a reader by its report's age alone: the
      // GLOBAL change log's readers are nodes of other databases' clusters,
      // whose membership rows this database does not hold.
      const byMembership = o.nodeLiveness !== false;
      log.debug("Leaving purgeChangeLog().");
      return pool.query(
        'WITH gone AS (DELETE FROM sts_change_readers r WHERE ' +
        'r.reported_at < ' + DB_NOW + ' - $1::bigint' +
        (byMembership
          ? ' OR (r.node_id <> \'\' AND NOT EXISTS (SELECT 1 FROM ' +
            'sts_cluster_nodes n WHERE n.node_id = r.node_id AND ' +
            'n.left_at = 0 AND n.expires_at > ' + DB_NOW + '))'
          : '') + ' ' +
        'RETURNING r.origin), ' +
        'live AS (SELECT min(r.applied) AS low, count(*) AS readers FROM ' +
        'sts_change_readers r WHERE NOT EXISTS (SELECT 1 FROM gone g WHERE ' +
        'g.origin = r.origin)), ' +
        'trimmed AS (DELETE FROM sts_changes c WHERE (SELECT readers FROM ' +
        'live) > 0 AND c.seq < (SELECT low FROM live) AND c.at < now() - ' +
        '($2::bigint * interval \'1 millisecond\') RETURNING 1) ' +
        'SELECT (SELECT count(*) FROM gone) AS gone, (SELECT low FROM live) ' +
        'AS low, (SELECT readers FROM live) AS readers, (SELECT count(*) ' +
        'FROM trimmed) AS trimmed',
        [readerTtlMs, retentionMs]
      ).then(function (r) {
        const row = (r.rows || [])[0] || {};
        return { readersGone: Number(row.gone) || 0,
                 readers: Number(row.readers) || 0,
                 bound: row.low === null || row.low === undefined ? null
                   : Number(row.low),
                 trimmed: Number(row.trimmed) || 0 };
      });
    },

    // =====================================================================
    // ONE ROW OF `sts_keys`, AND THE WRITE THAT MAKES THE STORE THE ARBITER
    // (2026-09-14, #46 section 1).
    //
    // `saveKeys()` above is an unconditional upsert, which is right for one
    // process and is the whole of issue #46's worst section across several:
    // two nodes cold-starting against an empty store each generated a realm's
    // signing keys and the later upsert replaced the earlier, while the
    // earlier node went on signing with what it had written; and the whole
    // certificate authority of a scope — revocations included — was one row
    // any node's next save threw another node's changes out of.
    //
    // `mergeKeys(realm, ciphertext, merge)` hands the decision to the caller
    // UNDER THE ROW'S LOCK. `merge(currentCiphertext | null)` answers the
    // ciphertext the row should hold, or null to leave it as it is; it is
    // `keystore.js`'s, because only that module holds the key-encryption key
    // the row is sealed under, and the driver never sees a key. It is called
    // with null when there is no row, and may be called a second time when a
    // concurrent INSERT lands between the lock and ours — so it must be pure.
    //
    // Fenced like every write (`withTransaction()`), and logged in
    // `sts_changes` only when the row actually moved, so a merge that decided
    // "keep what is there" wakes no other process.
    // =====================================================================
    // -----------------------------------------------------------------------
    // THE ROUTING INDEX (#98): where each person is homed, in the global
    // tier. See `sts_cell_routing` in SCHEMA_OBJECTS. `kind` is 'name' or
    // 'uuid' and `digest` is a keyed digest the caller made; this driver
    // never sees a name.
    //
    // A CLAIM IS THE UNIQUENESS: the insert does nothing when the row is
    // there, and the answer is whichever cell holds it — this one when the
    // claim took, another when a person of that name is already homed
    // elsewhere. A single statement on the pool, unfenced, like every other
    // claim (`cluster/CLAUDE.md`, *What is NOT fenced*).
    // -----------------------------------------------------------------------
    routeClaim: function (realmId, kind, digest, cell) {
      log.debug("Entering routeClaim().");
      log.debug("Leaving routeClaim().");
      return pool.query(
        'WITH put AS (INSERT INTO sts_cell_routing ' +
        '  (realm, kind, digest, cell, written_at) ' +
        '  VALUES ($1, $2, $3, $4, ' + DB_NOW + ') ' +
        '  ON CONFLICT (realm, kind, digest) DO NOTHING RETURNING cell) ' +
        'SELECT cell, true AS claimed FROM put UNION ALL ' +
        'SELECT cell, false AS claimed FROM sts_cell_routing ' +
        'WHERE realm = $1 AND kind = $2 AND digest = $3 ' +
        '  AND NOT EXISTS (SELECT 1 FROM put)',
        [String(realmId || ''), String(kind), String(digest), String(cell)]
      ).then(function (r) {
        const row = (r.rows || [])[0] || null;
        return row ? { cell: String(row.cell), claimed: !!row.claimed }
                   : { cell: '', claimed: false };
      });
    },

    // Where a digest is homed, or '' — read from the REPLICA like every other
    // read of this tier: an index row written in another cell is visible here
    // after the replica's lag, and a caller that must not miss one it just
    // wrote is the cell that wrote it, which already knows.
    routeLookup: function (realmId, kind, digest) {
      log.debug("Entering routeLookup().");
      log.debug("Leaving routeLookup().");
      return readPool.query(
        'SELECT cell FROM sts_cell_routing WHERE realm = $1 AND kind = $2 ' +
        'AND digest = $3', [String(realmId || ''), String(kind),
                            String(digest)]
      ).then(function (r) {
        const row = (r.rows || [])[0];
        return row ? String(row.cell) : '';
      });
    },

    // The same for several digests in one statement (#3259). A digest is of
    // its kind and its value, so it names one row.
    routeLookupMany: function (realmId, digests) {
      log.debug("Entering routeLookupMany(). " + digests.length);
      log.debug("Leaving routeLookupMany().");
      return readPool.query(
        'SELECT digest, cell FROM sts_cell_routing WHERE realm = $1 AND ' +
        'digest = ANY($2)', [String(realmId || ''), digests.map(String)]
      ).then(function (r) {
        const out = {};
        (r.rows || []).forEach(function (row) {
          out[String(row.digest)] = String(row.cell);
        });
        return out;
      });
    },

    // Ends a row, only while it still names `cell` — a cell cannot release a
    // name another cell holds.
    routeRelease: function (realmId, kind, digest, cell) {
      log.debug("Entering routeRelease().");
      log.debug("Leaving routeRelease().");
      return pool.query(
        'DELETE FROM sts_cell_routing WHERE realm = $1 AND kind = $2 AND ' +
        'digest = $3 AND cell = $4',
        [String(realmId || ''), String(kind), String(digest), String(cell)]
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // Re-homing (#98 §8.8): moves a row from one cell to another, only while
    // it still names the one it is moving from.
    routeMove: function (realmId, kind, digest, fromCell, toCell) {
      log.debug("Entering routeMove().");
      log.debug("Leaving routeMove().");
      return pool.query(
        'UPDATE sts_cell_routing SET cell = $5, written_at = ' + DB_NOW +
        ' WHERE realm = $1 AND kind = $2 AND digest = $3 AND cell = $4',
        [String(realmId || ''), String(kind), String(digest),
         String(fromCell), String(toCell)]
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // How many people each cell holds, per realm — `/admin/cells`' count.
    routeCounts: function () {
      log.debug("Entering routeCounts().");
      log.debug("Leaving routeCounts().");
      return readPool.query(
        'SELECT realm, cell, count(*)::int AS people FROM sts_cell_routing ' +
        'WHERE kind = \'uuid\' GROUP BY realm, cell ORDER BY realm, cell'
      ).then(function (r) {
        return (r.rows || []).map(function (row) {
          return { realm: String(row.realm), cell: String(row.cell),
                   people: Number(row.people) || 0 };
        });
      });
    },

    // Every row of a realm's index held by one cell — the reconciliation of a
    // cell's residents against the index at start (`cell_routing.ts`).
    routeRowsOf: function (realmId, cell) {
      log.debug("Entering routeRowsOf().");
      log.debug("Leaving routeRowsOf().");
      return pool.query(
        'SELECT kind, digest FROM sts_cell_routing WHERE realm = $1 AND ' +
        'cell = $2', [String(realmId || ''), String(cell)]
      ).then(function (r) {
        return (r.rows || []).map(function (row) {
          return { kind: String(row.kind), digest: String(row.digest) };
        });
      });
    },

    // Drops a whole realm's index — the realm was removed.
    routeRemoveRealm: function (realmId) {
      log.debug("Entering routeRemoveRealm().");
      log.debug("Leaving routeRemoveRealm().");
      return pool.query('DELETE FROM sts_cell_routing WHERE realm = $1',
                        [String(realmId || '')]).then(function (r) {
        return r.rowCount;
      });
    },

    // The replica's lag behind its writer, in milliseconds, or null where
    // this is not a replica or the question cannot be asked — `/admin/cells`.
    //
    // TWO KINDS OF REPLICA (#97). An RDS read replica is PHYSICAL and is in
    // recovery, so its last replayed transaction's age is the lag. A GCP
    // cell's copy of the global tier is a LOGICAL subscriber of the RDS
    // writer (deploy/multicloud/CLAUDE.md) and is NOT in recovery — the one
    // question alone answered 0 there, whatever the subscription's state. Its
    // lag is the age of the last position the subscription reported, which
    // `pg_stat_subscription` shows the application role. Both read the time
    // of the last thing received, so an idle writer reads as a lag of up to
    // its keepalive interval.
    replicaLagMs: function () {
      log.debug("Entering replicaLagMs().");
      if (small && dialect.engine !== 'postgres') {
        // PostgreSQL's replication probe is the answer on PostgreSQL in
        // either dialect; MariaDB's is null (`store_portable.js`).
        log.debug("Leaving replicaLagMs(). Portable.");
        return small.replicaLagMs();
      }
      if (readPool === pool) {
        log.debug("Leaving replicaLagMs(). No replica.");
        return Promise.resolve(null);
      }
      log.debug("Leaving replicaLagMs().");
      return readPool.query(
        'SELECT CASE WHEN pg_is_in_recovery() THEN ' +
        '(extract(epoch from (now() - pg_last_xact_replay_timestamp())) ' +
        '* 1000)::bigint ' +
        'WHEN EXISTS (SELECT 1 FROM pg_stat_subscription ' +
        'WHERE relid IS NULL) THEN ' +
        '(SELECT (extract(epoch from (now() - max(latest_end_time))) ' +
        '* 1000)::bigint FROM pg_stat_subscription WHERE relid IS NULL) ' +
        'ELSE 0 END AS lag'
      ).then(function (r) {
        const row = (r.rows || [])[0];
        return row && row.lag !== null ? Number(row.lag) : null;
      });
    },

    loadKey: function (realmId) {
      log.debug("Entering loadKey(). realm=" + realmId);
      if (small) {
        log.debug("Leaving loadKey(). Portable.");
        return small.loadKey(realmId);
      }
      log.debug("Leaving loadKey().");
      return readPool.query('SELECT material FROM sts_keys WHERE realm = $1',
                        [String(realmId)]).then(function (r) {
        const row = (r.rows || [])[0];
        return row ? row.material : null;
      });
    },

    // =========================================================================
    // RISK SCORING (#62): the external datasets by version, and the
    // attributable failure history. `risk/risk_store.ts` picks this group by
    // its names (RISK_GROUP there) and holds the same shapes in memory when
    // the driver has none of them. `risk/CLAUDE.md` argues both.
    // =========================================================================

    // Every dataset's live version and state, for every realm.
    riskListDatasets: function () {
      log.debug("Entering riskListDatasets().");
      if (riskLib) {
        log.debug("Leaving riskListDatasets(). Portable.");
        return riskLib.riskListDatasets();
      }
      log.debug("Leaving riskListDatasets().");
      return pool.query(
        'SELECT realm, dataset, kind, active_version, previous_version, ' +
        'state, updated_at FROM sts_risk_datasets ORDER BY realm, dataset'
      ).then(function (r) {
        return r.rows.map(riskDatasetFrom);
      });
    },

    // Every version of one dataset (or of every dataset, for ''), newest
    // first — refused and deleted ones included, because this table is the
    // record of what was loaded.
    riskListVersions: function (realm, dataset) {
      log.debug("Entering riskListVersions(). dataset=" + dataset);
      if (riskLib) {
        log.debug("Leaving riskListVersions(). Portable.");
        return riskLib.riskListVersions(realm, dataset);
      }
      log.debug("Leaving riskListVersions().");
      return pool.query(
        'SELECT * FROM sts_risk_dataset_versions ' +
        'WHERE realm = $1 AND ($2 = \'\' OR dataset = $2) ' +
        'ORDER BY fetched_at DESC, version DESC',
        [String(realm || ''), String(dataset || '')]
      ).then(function (r) {
        return r.rows.map(riskVersionFrom);
      });
    },

    // A version begun: its row in `loading`, or false when that version of
    // that dataset is already recorded — a second node importing the same
    // file, or the same file seen again, loads nothing twice.
    // With `reloadDeleted` (#1155, an administrator's door) a version whose
    // record is `deleted` is begun again in the same statement: the conflict
    // updates that row — new provenance, `loading`, every later stamp and
    // count cleared — and only when it is `deleted`, so any other state
    // still returns no row and reads as "already recorded".
    riskBeginVersion: function (v, reloadDeleted) {
      log.debug("Entering riskBeginVersion(). " + v.dataset + " " +
                v.version);
      if (riskLib) {
        log.debug("Leaving riskBeginVersion(). Portable.");
        return riskLib.riskBeginVersion(v, reloadDeleted);
      }
      log.debug("Leaving riskBeginVersion().");
      return pool.query(
        'INSERT INTO sts_risk_dataset_versions (realm, dataset, version, ' +
        'format, provider, licence, attribution, source, source_uri, ' +
        'sha256, byte_count, parameters, verification, published_at, ' +
        'next_update_at, fetched_at, state, origin) VALUES ($1, $2, $3, $4, ' +
        '$5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13, $14, $15, $16, ' +
        '\'loading\', $17) ON CONFLICT (realm, dataset, version) ' +
        (reloadDeleted
          ? 'DO UPDATE SET format = EXCLUDED.format, provider = ' +
            'EXCLUDED.provider, licence = EXCLUDED.licence, attribution = ' +
            'EXCLUDED.attribution, source = EXCLUDED.source, source_uri = ' +
            'EXCLUDED.source_uri, sha256 = EXCLUDED.sha256, byte_count = ' +
            'EXCLUDED.byte_count, parameters = EXCLUDED.parameters, ' +
            'verification = EXCLUDED.verification, published_at = ' +
            'EXCLUDED.published_at, next_update_at = EXCLUDED.next_update_at, ' +
            'fetched_at = EXCLUDED.fetched_at, state = \'loading\', ' +
            'origin = EXCLUDED.origin, row_count = 0, loaded_at = 0, ' +
            'activated_at = 0, superseded_at = 0, rows_deleted_at = 0, ' +
            'refusal = \'\', error_code = \'\' ' +
            'WHERE sts_risk_dataset_versions.state = \'deleted\' '
          : 'DO NOTHING ') +
        'RETURNING version',
        [v.realm || '', v.dataset, v.version, v.format, v.provider,
         v.licence, v.attribution || '', v.source, v.sourceUri || '',
         v.sha256, Number(v.byteCount) || 0,
         JSON.stringify(v.parameters || {}), v.verification,
         Number(v.publishedAt) || 0, Number(v.nextUpdateAt) || 0,
         Number(v.fetchedAt) || 0, processId]
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // -------------------------------------------------------------------------
    // ROWS, IN BATCHES, AS ONE `INSERT … SELECT FROM unnest()` PER BATCH: one
    // array parameter per column rather than one parameter per value, so a
    // batch is not bounded by the protocol's 65,535 bind parameters that
    // `recordChanges()` above had to learn about. `COPY` would be faster and
    // needs a dependency (pg-copy-streams); a city dataset is a few million
    // rows, loaded once a week, off every request's path.
    // -------------------------------------------------------------------------
    riskInsertRows: function (kind, realm, dataset, version, rows) {
      log.debug("Entering riskInsertRows(). kind=" + kind + " rows=" +
                rows.length);
      if (riskLib) {
        log.debug("Leaving riskInsertRows(). Portable.");
        return riskLib.riskInsertRows(kind, realm, dataset, version, rows);
      }
      // A column's values, with its default where a row has none: an
      // explicit null in an unnest() array is a NULL, which a NOT NULL
      // column refuses whatever its DEFAULT says. `null` as the default is
      // for the two nullable columns (latitude, longitude).
      const col = function (name, dflt) {
        return rows.map(function (row) {
          const value = row[name];
          return value === undefined || value === null
            ? (dflt === undefined ? null : dflt) : value;
        });
      };
      let statement;
      let params;
      switch (kind) {
        case 'geo':
          statement =
            'INSERT INTO sts_risk_geo_ranges (dataset, version, range_start, ' +
            'range_end, location_id, continent, country, subdivision, city, ' +
            'registered_country, latitude, longitude, accuracy_km, ' +
            'anonymous_proxy, satellite) SELECT $1, $2, u.* FROM unnest(' +
            '$3::inet[], $4::inet[], $5::bigint[], $6::text[], $7::text[], ' +
            '$8::text[], $9::text[], $10::text[], $11::float8[], ' +
            '$12::float8[], $13::int[], $14::bool[], $15::bool[]) AS u ' +
            'ON CONFLICT DO NOTHING';
          params = [dataset, version, col('start'), col('end'),
                    col('locationId', 0), col('continent', ''),
                    col('country', ''), col('subdivision', ''),
                    col('city', ''), col('registeredCountry', ''),
                    col('latitude'), col('longitude'), col('accuracyKm', 0),
                    col('anonymousProxy', false), col('satellite', false)];
          break;
        case 'asn':
          statement =
            'INSERT INTO sts_risk_asn_ranges (dataset, version, range_start, ' +
            'range_end, asn, as_org, as_domain) SELECT $1, $2, u.* FROM ' +
            'unnest($3::inet[], $4::inet[], $5::bigint[], $6::text[], ' +
            '$7::text[]) AS u ON CONFLICT DO NOTHING';
          params = [dataset, version, col('start'), col('end'),
                    col('asn', 0), col('asOrg', ''), col('asDomain', '')];
          break;
        case 'iplist':
          statement =
            'INSERT INTO sts_risk_ip_lists (realm, dataset, version, ' +
            'range_start, range_end, category, note) SELECT $1, $2, $3, u.* ' +
            'FROM unnest($4::inet[], $5::inet[], $6::text[], $7::text[]) AS u ' +
            'ON CONFLICT DO NOTHING';
          params = [realm || '', dataset, version, col('start'), col('end'),
                    col('category', ''), col('note', '')];
          break;
        case 'fido':
          // One FIDO MDS3 entry per row (#62 P5): an authenticator model by
          // its AAGUID, AAID or attestation key identifier, with its status
          // reports and a copy of its metadata statement for the page.
          statement =
            'INSERT INTO sts_risk_fido_authenticators (dataset, version, ' +
            'key_kind, authenticator_key, description, protocol_family, ' +
            'certification_level, latest_status, latest_status_at, ' +
            'compromised, status_reports, metadata_statement) SELECT $1, $2, ' +
            'u.* FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], ' +
            '$7::text[], $8::text[], $9::bigint[], $10::bool[], ' +
            '$11::jsonb[], $12::jsonb[]) AS u ON CONFLICT DO NOTHING';
          params = [dataset, version, col('keyKind', ''), col('key', ''),
                    col('description', ''), col('protocolFamily', ''),
                    col('certificationLevel', ''), col('latestStatus', ''),
                    col('latestStatusAt', 0), col('compromised', false),
                    rows.map(function (row) {
                      return JSON.stringify(row.statusReports || []);
                    }),
                    rows.map(function (row) {
                      return JSON.stringify(row.metadataStatement || {});
                    })];
          break;
        default:
          log.debug("Leaving riskInsertRows(). Unknown kind.");
          return Promise.reject(new Error(errorCodes.tag('STS-RISK-0006') +
            'no risk dataset table holds rows of kind "' + kind + '".'));
      }
      log.debug("Leaving riskInsertRows().");
      return pool.query(statement, params).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // A version's outcome: `ready` with its row count, or `refused` with the
    // reason and the code.
    riskFinishVersion: function (realm, dataset, version, patch) {
      log.debug("Entering riskFinishVersion(). " + dataset + " " + version +
                " " + patch.state);
      if (riskLib) {
        log.debug("Leaving riskFinishVersion(). Portable.");
        return riskLib.riskFinishVersion(realm, dataset, version, patch);
      }
      log.debug("Leaving riskFinishVersion().");
      return pool.query(
        'UPDATE sts_risk_dataset_versions SET state = $4, row_count = $5, ' +
        'loaded_at = $6, refusal = $7, error_code = $8, ' +
        'parameters = parameters || $9::jsonb ' +
        'WHERE realm = $1 AND dataset = $2 AND version = $3',
        [realm || '', dataset, version, patch.state,
         Number(patch.rowCount) || 0, Number(patch.loadedAt) || 0,
         String(patch.refusal || ''), String(patch.errorCode || ''),
         JSON.stringify(patch.parameters || {})]
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // An import's progress (#215): the version's `progressAt` and rows so
    // far, only while it is still `loading` — false otherwise, which tells
    // the importer the stalled-import job refused it and it must stop.
    riskTouchVersion: function (realm, dataset, version, at, rows) {
      log.debug("Entering riskTouchVersion(). " + dataset + " " + version);
      if (riskLib) {
        log.debug("Leaving riskTouchVersion(). Portable.");
        return riskLib.riskTouchVersion(realm, dataset, version, at, rows);
      }
      log.debug("Leaving riskTouchVersion().");
      return pool.query(
        'UPDATE sts_risk_dataset_versions SET parameters = parameters || ' +
        '$4::jsonb WHERE realm = $1 AND dataset = $2 AND version = $3 ' +
        'AND state = \'loading\'',
        [realm || '', dataset, version,
         JSON.stringify({ progressAt: Number(at) || 0,
                          progressRows: Number(rows) || 0 })]
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // The versions a stopped process left `loading` (#215): neither started
    // nor stamped since `before`. One conditional UPDATE, so two nodes
    // asking at once refuse each version once; answers what it refused.
    riskAbandonStalled: function (before, at, why, code) {
      log.debug("Entering riskAbandonStalled().");
      if (riskLib) {
        log.debug("Leaving riskAbandonStalled(). Portable.");
        return riskLib.riskAbandonStalled(before, at, why, code);
      }
      log.debug("Leaving riskAbandonStalled().");
      return pool.query(
        'UPDATE sts_risk_dataset_versions SET state = \'refused\', ' +
        'loaded_at = $2, refusal = $3, error_code = $4 ' +
        'WHERE state = \'loading\' AND GREATEST(fetched_at, ' +
        'COALESCE((parameters->>\'progressAt\')::bigint, 0)) < $1 ' +
        'RETURNING realm, dataset, version',
        [Number(before) || 0, Number(at) || 0, String(why || ''),
         String(code || '')]
      ).then(function (r) {
        return r.rows.map(function (row) {
          return { realm: row.realm, dataset: row.dataset,
                   version: row.version };
        });
      });
    },

    // -------------------------------------------------------------------------
    // ACTIVATION, IN ONE TRANSACTION WITH ITS CHANGE ROW. The dataset's row
    // names the new version and remembers the one it replaces, the new
    // version becomes `active` and the old one `superseded`, and a
    // `risk-dataset` change row tells every other process to drop what it
    // cached — so no node answers from a version the others have left. The
    // version must be `ready` or `superseded` (a rollback); anything else is
    // refused without writing.
    // -------------------------------------------------------------------------
    riskActivate: function (realm, dataset, kind, version, now) {
      log.debug("Entering riskActivate(). " + dataset + " " + version);
      if (riskLib) {
        log.debug("Leaving riskActivate(). Portable.");
        return riskLib.riskActivate(realm, dataset, kind, version, now);
      }
      const r0 = String(realm || '');
      log.debug("Leaving riskActivate().");
      return withTransaction(function (client) {
        return client.query(
          'SELECT state FROM sts_risk_dataset_versions WHERE realm = $1 ' +
          'AND dataset = $2 AND version = $3 FOR UPDATE',
          [r0, dataset, version]
        ).then(function (r) {
          const state = r.rows[0] ? r.rows[0].state : '';
          if (state !== 'ready' && state !== 'superseded' &&
              state !== 'active') {
            return { activated: false, state: state };
          }
          return client.query(
            'SELECT active_version FROM sts_risk_datasets WHERE realm = $1 ' +
            'AND dataset = $2 FOR UPDATE', [r0, dataset]
          ).then(function (d) {
            const previous = d.rows[0] ? d.rows[0].active_version : '';
            if (previous === version) {
              return { activated: true, previous: previous, unchanged: true };
            }
            return client.query(
              'INSERT INTO sts_risk_datasets (realm, dataset, kind, ' +
              'active_version, previous_version, state, updated_at) VALUES ' +
              '($1, $2, $3, $4, $5, \'active\', $6) ON CONFLICT (realm, ' +
              'dataset) DO UPDATE SET active_version = EXCLUDED.' +
              'active_version, previous_version = EXCLUDED.previous_version, ' +
              'kind = EXCLUDED.kind, state = \'active\', updated_at = ' +
              'EXCLUDED.updated_at',
              [r0, dataset, kind, version, previous, Number(now)]
            ).then(function () {
              return client.query(
                'UPDATE sts_risk_dataset_versions SET state = \'superseded\', ' +
                'superseded_at = $4 WHERE realm = $1 AND dataset = $2 AND ' +
                'state = \'active\' AND version <> $3',
                [r0, dataset, version, Number(now)]);
            }).then(function () {
              return client.query(
                'UPDATE sts_risk_dataset_versions SET state = \'active\', ' +
                'activated_at = $4, superseded_at = 0 WHERE realm = $1 AND ' +
                'dataset = $2 AND version = $3',
                [r0, dataset, version, Number(now)]);
            }).then(function () {
              return recordChanges(client, [{ kind: 'risk-dataset',
                                              realm: r0, key: dataset }]);
            }).then(function () {
              return { activated: true, previous: previous };
            });
          });
        });
      });
    },

    // A version's rows, deleted a batch at a time (the application role has
    // no TRUNCATE and cannot drop a partition). The count deleted, so the
    // caller knows when it is done.
    riskDeleteRows: function (kind, realm, dataset, version, limit) {
      log.debug("Entering riskDeleteRows(). kind=" + kind + " " + dataset +
                " " + version);
      if (riskLib) {
        log.debug("Leaving riskDeleteRows(). Portable.");
        return riskLib.riskDeleteRows(kind, realm, dataset, version, limit);
      }
      const table = { geo: 'sts_risk_geo_ranges',
                      asn: 'sts_risk_asn_ranges',
                      iplist: 'sts_risk_ip_lists',
                      fido: 'sts_risk_fido_authenticators' }[kind];
      if (!table) {
        log.debug("Leaving riskDeleteRows(). Unknown kind.");
        return Promise.resolve(0);
      }
      const realmClause = kind === 'iplist' ? 'realm = $4 AND ' : '';
      const params = [dataset, version, Number(limit) || 10000];
      if (kind === 'iplist') {
        params.push(realm || '');
      }
      log.debug("Leaving riskDeleteRows().");
      return pool.query(
        'DELETE FROM ' + table + ' WHERE ctid IN (SELECT ctid FROM ' + table +
        ' WHERE ' + realmClause + 'dataset = $1 AND version = $2 LIMIT $3)',
        params
      ).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // -------------------------------------------------------------------------
    // THE ACTIVE VERSION REMOVED (#1152). In one transaction, and only while
    // `version` is still the dataset's active one: the dataset is left with
    // no active version and state `empty` (its previous_version kept, which
    // is what Roll back offers), the version becomes `superseded` so its rows
    // may be deleted, and a `risk-dataset` change row tells every other
    // process to drop what it cached, as riskActivate does.
    // -------------------------------------------------------------------------
    riskDeactivate: function (realm, dataset, version, now) {
      log.debug("Entering riskDeactivate(). " + dataset + " " + version);
      if (riskLib) {
        log.debug("Leaving riskDeactivate(). Portable.");
        return riskLib.riskDeactivate(realm, dataset, version, now);
      }
      const r0 = String(realm || '');
      log.debug("Leaving riskDeactivate().");
      return withTransaction(function (client) {
        return client.query(
          'SELECT active_version FROM sts_risk_datasets WHERE realm = $1 ' +
          'AND dataset = $2 FOR UPDATE', [r0, dataset]
        ).then(function (d) {
          const active = d.rows[0] ? d.rows[0].active_version : '';
          if (!active || active !== version) {
            return { deactivated: false };
          }
          return client.query(
            'UPDATE sts_risk_datasets SET active_version = \'\', ' +
            'state = \'empty\', updated_at = $3 WHERE realm = $1 AND ' +
            'dataset = $2', [r0, dataset, Number(now)]
          ).then(function () {
            return client.query(
              'UPDATE sts_risk_dataset_versions SET state = \'superseded\', ' +
              'superseded_at = $4 WHERE realm = $1 AND dataset = $2 AND ' +
              'version = $3 AND state = \'active\'',
              [r0, dataset, version, Number(now)]);
          }).then(function () {
            return recordChanges(client, [{ kind: 'risk-dataset',
                                            realm: r0, key: dataset }]);
          }).then(function () {
            return { deactivated: true };
          });
        });
      });
    },

    // The version's rows are gone; its row stays, as the record.
    riskMarkRowsDeleted: function (realm, dataset, version, now) {
      log.debug("Entering riskMarkRowsDeleted(). " + dataset + " " + version);
      if (riskLib) {
        log.debug("Leaving riskMarkRowsDeleted(). Portable.");
        return riskLib.riskMarkRowsDeleted(realm, dataset, version, now);
      }
      log.debug("Leaving riskMarkRowsDeleted().");
      return pool.query(
        'UPDATE sts_risk_dataset_versions SET state = \'deleted\', ' +
        'rows_deleted_at = $4 WHERE realm = $1 AND dataset = $2 AND ' +
        'version = $3 AND state <> \'active\'',
        [realm || '', dataset, version, Number(now)]
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // -------------------------------------------------------------------------
    // ONE ADDRESS IN ONE VERSION: the range with the greatest start not above
    // it, kept only if its end is not below it. One descending probe of the
    // primary key. IPv4 sorts before IPv6 in `inet`, so an IPv6 address with
    // no IPv6 range beneath it finds an IPv4 range whose end is below it and
    // answers nothing, which is right.
    // -------------------------------------------------------------------------
    // One authenticator model in a version of the FIDO MDS3 dataset (#62
    // P5), by the kind of key it is listed under and the key; or null.
    riskLookupFido: function (dataset, version, keyKind, key) {
      log.debug("Entering riskLookupFido(). " + keyKind);
      if (riskLib) {
        log.debug("Leaving riskLookupFido(). Portable.");
        return riskLib.riskLookupFido(dataset, version, keyKind, key);
      }
      log.debug("Leaving riskLookupFido().");
      return pool.query(
        'SELECT key_kind, authenticator_key, description, protocol_family, ' +
        'certification_level, latest_status, latest_status_at, compromised, ' +
        'status_reports, metadata_statement FROM ' +
        'sts_risk_fido_authenticators WHERE dataset = ' +
        '$1 AND version = $2 AND key_kind = $3 AND authenticator_key = $4',
        [dataset, version, keyKind, String(key || '').toLowerCase()]
      ).then(function (r) {
        const row = r.rows[0];
        return row ? { keyKind: row.key_kind, key: row.authenticator_key,
                       description: row.description,
                       protocolFamily: row.protocol_family,
                       certificationLevel: row.certification_level,
                       latestStatus: row.latest_status,
                       latestStatusAt: Number(row.latest_status_at) || 0,
                       compromised: !!row.compromised,
                       statusReports: row.status_reports || [],
                       // The model's metadata statement (#105): WebAuthn's
                       // attestation verifier reads its
                       // attestationRootCertificates. The memory store
                       // keeps the whole row, so it answered this already.
                       metadataStatement: row.metadata_statement || {} }
                   : null;
      });
    },

    riskLookupRange: function (kind, realm, dataset, version, address) {
      log.debug("Entering riskLookupRange(). kind=" + kind);
      if (riskLib) {
        log.debug("Leaving riskLookupRange(). Portable.");
        return riskLib.riskLookupRange(kind, realm, dataset, version, address);
      }
      const table = { geo: 'sts_risk_geo_ranges',
                      asn: 'sts_risk_asn_ranges',
                      iplist: 'sts_risk_ip_lists' }[kind];
      if (!table) {
        log.debug("Leaving riskLookupRange(). Unknown kind.");
        return Promise.resolve(null);
      }
      const realmClause = kind === 'iplist' ? 'realm = $4 AND ' : '';
      const params = [dataset, version, String(address)];
      if (kind === 'iplist') {
        params.push(realm || '');
      }
      log.debug("Leaving riskLookupRange().");
      return pool.query(
        'SELECT * FROM (SELECT * FROM ' + table + ' WHERE ' + realmClause +
        'dataset = $1 AND version = $2 AND range_start <= $3::inet ' +
        'ORDER BY range_start DESC LIMIT 1) s WHERE s.range_end >= $3::inet',
        params
      ).then(function (r) {
        return r.rows[0] ? riskRangeFrom(kind, r.rows[0]) : null;
      });
    },

    // -------------------------------------------------------------------
    // THE APPEND-ONLY AUDIT LOG (#1616, ASVS 5.0.0 16.4.2). One sealed row
    // per event in `sts_audit`, where this role holds INSERT and SELECT and
    // nothing else: `common/audit_store.ts` seals and opens, and these only
    // write, read and ask. Rows LEAVE through the owner's two SECURITY
    // DEFINER functions, never a DELETE of this role's. An INSERT that meets
    // its own row (a retried flush, the one-time copy of the old ring run
    // again) does nothing, which needs no UPDATE.
    // -------------------------------------------------------------------
    auditInsert: function (rows) {
      log.debug("Entering auditInsert(). " + rows.length);
      if (auditLib) {
        log.debug("Leaving auditInsert(). Portable.");
        return auditLib.auditInsert(rows);
      }
      if (!rows.length) {
        log.debug("Leaving auditInsert(). Nothing.");
        return Promise.resolve(0);
      }
      log.debug("Leaving auditInsert().");
      return pool.query(
        'INSERT INTO sts_audit (realm, origin, seq, at, body) ' +
        'SELECT * FROM unnest($1::text[], $2::text[], $3::bigint[], ' +
        '$4::bigint[], $5::text[]) ' +
        'ON CONFLICT (realm, origin, seq) DO NOTHING',
        [rows.map(function (r) { return String(r.realm); }),
         rows.map(function (r) { return String(r.origin || ''); }),
         rows.map(function (r) { return Number(r.seq); }),
         rows.map(function (r) { return Number(r.at); }),
         rows.map(function (r) { return String(r.body); })]
      ).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // A realm's newest rows, newest first, in the audit page's order.
    // `origin`, when given, narrows to one process's rows: what a process
    // takes back into its own ring at a start.
    auditNewest: function (realm, limit, origin) {
      log.debug("Entering auditNewest(). realm=" + realm);
      if (auditLib) {
        log.debug("Leaving auditNewest(). Portable.");
        return auditLib.auditNewest(realm, limit, origin);
      }
      const one = origin !== undefined && origin !== null;
      log.debug("Leaving auditNewest().");
      return pool.query(
        'SELECT realm, origin, seq, at, body FROM sts_audit WHERE realm = $1 ' +
        (one ? 'AND origin = $3 ' : '') +
        'ORDER BY at DESC, origin DESC, seq DESC LIMIT $2',
        one ? [String(realm), Math.max(1, Number(limit) || 1), String(origin)]
          : [String(realm), Math.max(1, Number(limit) || 1)]
      ).then(function (r) {
        return r.rows.map(function (row) {
          return { realm: row.realm, origin: row.origin,
                   seq: Number(row.seq), at: Number(row.at), body: row.body };
        });
      });
    },

    // When a realm's oldest row was written, or null: one index entry.
    auditOldest: function (realm) {
      log.debug("Entering auditOldest(). realm=" + realm);
      if (auditLib) {
        log.debug("Leaving auditOldest(). Portable.");
        return auditLib.auditOldest(realm);
      }
      log.debug("Leaving auditOldest().");
      return pool.query('SELECT at FROM sts_audit WHERE realm = $1 ' +
                        'ORDER BY at LIMIT 1', [String(realm)])
        .then(function (r) {
          return r.rows.length ? Number(r.rows[0].at) : null;
        });
    },

    // How many of a realm's rows were written at or after `since`.
    auditCountSince: function (realm, since) {
      log.debug("Entering auditCountSince(). realm=" + realm);
      if (auditLib) {
        log.debug("Leaving auditCountSince(). Portable.");
        return auditLib.auditCountSince(realm, since);
      }
      log.debug("Leaving auditCountSince().");
      return pool.query('SELECT count(*) AS held FROM sts_audit WHERE ' +
                        'realm = $1 AND at >= $2',
                        [String(realm), Math.floor(Number(since))])
        .then(function (r) {
          return Number(r.rows[0].held);
        });
    },

    // Retention, through the owner's function, which keeps at least 1000
    // rows whatever `keep` says. Answers how many left, or null.
    auditRetain: function (realm, keep) {
      log.debug("Entering auditRetain(). realm=" + realm);
      if (auditLib) {
        log.debug("Leaving auditRetain(). Portable.");
        return auditLib.auditRetain(realm, keep);
      }
      log.debug("Leaving auditRetain().");
      return pool.query('SELECT sts_audit_retain($1, $2) AS gone',
                        [String(realm), Number(keep) || 0])
        .then(function (r) {
          return Number((r.rows[0] || {}).gone) || 0;
        });
    },

    // A realm's rows, through the owner's function, which deletes nothing
    // of a realm that is live or of the default one.
    auditPurgeRealm: function (realm) {
      log.debug("Entering auditPurgeRealm(). realm=" + realm);
      if (auditLib) {
        log.debug("Leaving auditPurgeRealm(). Portable.");
        return auditLib.auditPurgeRealm(realm);
      }
      log.debug("Leaving auditPurgeRealm().");
      return pool.query('SELECT sts_audit_purge_realm($1) AS gone',
                        [String(realm)])
        .then(function (r) {
          return Number((r.rows[0] || {}).gone) || 0;
        });
    },

    // The realms `sts_audit` holds rows of: what the retention job compares
    // with the live realms, to purge a removed realm's (#1616).
    auditRealms: function () {
      log.debug("Entering auditRealms().");
      if (auditLib) {
        log.debug("Leaving auditRealms(). Portable.");
        return auditLib.auditRealms();
      }
      log.debug("Leaving auditRealms().");
      return pool.query('SELECT DISTINCT realm FROM sts_audit')
        .then(function (r) {
          return r.rows.map(function (row) { return String(row.realm); });
        });
    },

    // THE OLD RING'S SEGMENTS, once copied into `sts_audit` (#1616): every
    // `sts_minted` row of the handle they were written under. This role
    // may delete `sts_minted` rows; only `sts_audit` is append-only.
    auditDropLegacy: function (handle) {
      log.debug("Entering auditDropLegacy(). " + handle);
      if (auditLib) {
        log.debug("Leaving auditDropLegacy(). Portable.");
        return auditLib.auditDropLegacy(handle);
      }
      log.debug("Leaving auditDropLegacy().");
      return pool.query('DELETE FROM sts_minted WHERE handle = $1',
                        [String(handle)])
        .then(function (r) {
          return r.rowCount || 0;
        });
    },

    // Whether the table and its functions are there, and whether THIS role
    // could change a row — which an owner always can, so a table this role
    // made for itself reads as writable too (#1616, decision 7).
    auditPrivileges: function () {
      log.debug("Entering auditPrivileges().");
      if (auditLib) {
        log.debug("Leaving auditPrivileges(). Portable.");
        return auditLib.auditPrivileges();
      }
      log.debug("Leaving auditPrivileges().");
      return pool.query(
        'SELECT to_regclass(\'sts_audit\') IS NOT NULL AS present, ' +
        '(to_regprocedure(\'sts_audit_retain(text,bigint)\') IS NOT NULL ' +
        'AND to_regprocedure(\'sts_audit_purge_realm(text)\') IS NOT NULL) ' +
        'AS functions, CASE WHEN to_regclass(\'sts_audit\') IS NULL THEN ' +
        'false ELSE has_table_privilege(\'sts_audit\', \'UPDATE\') OR ' +
        'has_table_privilege(\'sts_audit\', \'DELETE\') OR ' +
        'has_table_privilege(\'sts_audit\', \'TRUNCATE\') END AS writable, ' +
        // #2403: the thirty-day floor both functions read. A store that ran
        // an earlier copy of upgrade-1.1.0.sql has the functions without it.
        // `prosrc` is readable by any role.
        '(to_regprocedure(\'sts_audit_floor_age_ms()\') IS NOT NULL AND ' +
        '(SELECT count(*) FROM pg_proc WHERE oid IN ' +
        '(to_regprocedure(\'sts_audit_retain(text,bigint)\'), ' +
        'to_regprocedure(\'sts_audit_purge_realm(text)\')) AND prosrc LIKE ' +
        '\'%sts_audit_floor_age_ms%\' AND ' +
        // #2585: `pg_temp` last on each function's fixed path, or this role
        // could shadow `sts_realms` with a temporary table of its own;
        // `proconfig` is readable by any role.
        'array_to_string(proconfig, \',\') LIKE \'%pg_temp%\') = 2 AND ' +
        // #2585: the purge asks when the realm went, from the table only
        // the owner's trigger writes — the table there, the trigger
        // enabled, and this role unable to write a row of it.
        '(SELECT count(*) FROM pg_proc WHERE oid = ' +
        'to_regprocedure(\'sts_audit_purge_realm(text)\') AND prosrc LIKE ' +
        '\'%sts_audit_realm_gone%\') = 1 AND ' +
        'EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = ' +
        'to_regclass(\'sts_realms\') AND tgname = ' +
        '\'sts_realms_audit_gone\' AND tgenabled <> \'D\') AND ' +
        'CASE WHEN to_regclass(\'sts_audit_realm_gone\') IS NULL THEN ' +
        'false ELSE NOT (has_table_privilege(\'sts_audit_realm_gone\', ' +
        '\'INSERT\') OR has_table_privilege(\'sts_audit_realm_gone\', ' +
        '\'UPDATE\') OR has_table_privilege(\'sts_audit_realm_gone\', ' +
        '\'DELETE\') OR has_table_privilege(\'sts_audit_realm_gone\', ' +
        '\'TRUNCATE\')) END) AS floor'
      ).then(function (r) {
        const row = r.rows[0] || {};
        return { present: !!row.present, functions: !!row.functions,
                 writable: !!row.writable, floor: !!row.floor };
      });
    },

    // One attributable failure. The address arrives sealed and as a prefix;
    // the name as a subject or a keyed digest — never as typed.
    riskRecordFailure: function (row) {
      log.debug("Entering riskRecordFailure(). door=" + row.door);
      if (riskLib) {
        log.debug("Leaving riskRecordFailure(). Portable.");
        return riskLib.riskRecordFailure(row);
      }
      log.debug("Leaving riskRecordFailure().");
      return tallyPool.query(
        'INSERT INTO sts_risk_failures (realm, at, door, subject, name_hmac, ' +
        'address_sealed, address_prefix, asn, error_code, origin) VALUES ' +
        '($1, $2, $3, $4, $5, $6, $7::cidr, $8, $9, $10) RETURNING id',
        [row.realm || '', Number(row.at), row.door, row.subject || '',
         row.nameHmac || '', row.addressSealed || '', row.addressPrefix,
         Number(row.asn) || 0, row.errorCode, processId]
      ).then(function (r) {
        return r.rows[0] ? String(r.rows[0].id) : '';
      });
    },

    // A page of one realm's failures, newest first, since `since`, narrowed
    // to one subject, one name digest or one prefix; with the matching count.
    riskListFailures: function (realm, opts) {
      log.debug("Entering riskListFailures(). realm=" + realm);
      if (riskLib) {
        log.debug("Leaving riskListFailures(). Portable.");
        return riskLib.riskListFailures(realm, opts);
      }
      const o = opts || {};
      const where = 'WHERE realm = $1 AND at >= $2 ' +
        'AND ($3 = \'\' OR subject = $3) AND ($4 = \'\' OR name_hmac = $4) ' +
        'AND ($5 = \'\' OR address_prefix = $5::cidr) ' +
        'AND ($6 = \'\' OR door = $6) ' +
        // `excludeDoor` (#231): the password signals leave a replayed
        // one-time code out (`risk/risk_engine.ts`, TOTP_REPLAY_DOOR) — and,
        // since #565, an account a federated sign-in created. One door or a
        // list of them, so it is an array here.
        'AND (cardinality($7::text[]) = 0 OR door <> ALL($7::text[]))';
      const params = [realm || '', Number(o.since) || 0, o.subject || '',
                      o.nameHmac || '', o.prefix || '', o.door || '',
                      [].concat(o.excludeDoor || []).map(String)];
      log.debug("Leaving riskListFailures().");
      return Promise.all([
        pool.query(
          'SELECT id, realm, at, door, subject, name_hmac, address_sealed, ' +
          'host(address_prefix) || \'/\' || masklen(address_prefix) AS ' +
          'address_prefix, asn, error_code, origin FROM sts_risk_failures ' +
          where + ' ORDER BY at DESC, id DESC LIMIT $8 OFFSET $9',
          params.concat([Number(o.limit) || 50, Number(o.offset) || 0])),
        pool.query('SELECT count(*) AS total FROM sts_risk_failures ' + where,
                   params)
      ]).then(function (answers) {
        return { rows: answers[0].rows.map(riskFailureFrom),
                 total: Number((answers[1].rows[0] || {}).total) || 0 };
      });
    },

    // Failures older than `beforeMs`, deleted a batch at a time.
    riskPurgeFailures: function (beforeMs, limit) {
      log.debug("Entering riskPurgeFailures().");
      if (riskLib) {
        log.debug("Leaving riskPurgeFailures(). Portable.");
        return riskLib.riskPurgeFailures(beforeMs, limit);
      }
      log.debug("Leaving riskPurgeFailures().");
      return pool.query(
        'DELETE FROM sts_risk_failures WHERE ctid IN (SELECT ctid FROM ' +
        'sts_risk_failures WHERE at < $1 LIMIT $2)',
        [Number(beforeMs), Number(limit) || 10000]
      ).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // ===== THE MODEL'S HISTORY (#62 P2) =====================================

    // The counts of the given (feature, value) pairs for one subject — a
    // person's sub, or '*' for the realm's population. A pair never seen has
    // no row and is left out; the caller reads it as 0.
    riskFeatureCounts: function (realm, subject, pairs) {
      log.debug("Entering riskFeatureCounts(). pairs=" + pairs.length);
      if (riskLib) {
        log.debug("Leaving riskFeatureCounts(). Portable.");
        return riskLib.riskFeatureCounts(realm, subject, pairs);
      }
      log.debug("Leaving riskFeatureCounts().");
      return pool.query(
        'SELECT c.feature, c.value, c.count FROM sts_risk_feature_counts c ' +
        'JOIN unnest($3::text[], $4::text[]) AS p(feature, value) ' +
        'ON c.feature = p.feature AND c.value = p.value ' +
        'WHERE c.realm = $1 AND c.subject = $2',
        [realm || '', subject, pairs.map(function (p) {
          return p.feature;
        }), pairs.map(function (p) {
          return p.value;
        })]
      ).then(function (r) {
        return r.rows.map(function (row) {
          return { feature: row.feature, value: row.value,
                   count: Number(row.count) || 0 };
        });
      });
    },

    // How many distinct values a feature has for one subject, optionally
    // only those beginning with `prefix` — which is how a combination
    // feature (`ip>asn`, valued `<ip>|<asn>`) answers "how many networks has
    // this address been seen in".
    riskDistinctValues: function (realm, subject, feature, prefix) {
      log.debug("Entering riskDistinctValues(). " + feature);
      if (riskLib) {
        log.debug("Leaving riskDistinctValues(). Portable.");
        return riskLib.riskDistinctValues(realm, subject, feature, prefix);
      }
      log.debug("Leaving riskDistinctValues().");
      return pool.query(
        'SELECT count(*) AS n FROM sts_risk_feature_counts WHERE realm = $1 ' +
        'AND subject = $2 AND feature = $3 AND ($4 = \'\' OR ' +
        'starts_with(value, $4))',
        [realm || '', subject, feature, prefix || '']
      ).then(function (r) {
        return Number((r.rows[0] || {}).n) || 0;
      });
    },

    // EVERY DISTINCT-VALUE COUNT ONE ASSESSMENT ASKS, IN ONE STATEMENT
    // (2026-10-22, #820): `riskDistinctValues()` once per level, awaited one
    // after another, was about seven round trips per sign-in on 8081 and
    // 8,310 statements a minute. Each ask is `{ feature, prefix }`; the
    // answer is the counts in the same order.
    riskDistinctValuesMany: function (realm, subject, asks) {
      log.debug("Entering riskDistinctValuesMany(). asks=" + asks.length);
      if (riskLib) {
        log.debug("Leaving riskDistinctValuesMany(). Portable.");
        return riskLib.riskDistinctValuesMany(realm, subject, asks);
      }
      log.debug("Leaving riskDistinctValuesMany().");
      return pool.query(
        'SELECT a.i, (SELECT count(*) FROM sts_risk_feature_counts c WHERE ' +
        'c.realm = $1 AND c.subject = $2 AND c.feature = a.f AND (a.p = \'\' ' +
        'OR starts_with(c.value, a.p))) AS n FROM unnest($3::text[], ' +
        '$4::text[]) WITH ORDINALITY AS a(f, p, i) ORDER BY a.i',
        [realm || '', subject, asks.map(function (one) {
          return String(one.feature);
        }), asks.map(function (one) {
          return String(one.prefix || '');
        })]
      ).then(function (r) {
        const out = asks.map(function () {
          return 0;
        });
        r.rows.forEach(function (row) {
          out[Number(row.i) - 1] = Number(row.n) || 0;
        });
        return out;
      });
    },

    // One sign-in counted: each (subject, feature, value) goes up by one, in
    // ONE statement, so two nodes counting at once never lose a count. The
    // caller has made the rows distinct (a statement may touch a row once).
    riskIncrementCounts: function (realm, rows, at) {
      log.debug("Entering riskIncrementCounts(). rows=" + rows.length);
      if (riskLib) {
        log.debug("Leaving riskIncrementCounts(). Portable.");
        return riskLib.riskIncrementCounts(realm, rows, at);
      }
      log.debug("Leaving riskIncrementCounts().");
      return tallyPool.query(
        'INSERT INTO sts_risk_feature_counts (realm, subject, feature, value, ' +
        'count, first_at, last_at) SELECT $1, u.subject, u.feature, u.value, ' +
        '1, $5, $5 FROM unnest($2::text[], $3::text[], $4::text[]) AS ' +
        'u(subject, feature, value) ON CONFLICT (realm, subject, feature, ' +
        'value) DO UPDATE SET count = sts_risk_feature_counts.count + 1, ' +
        'last_at = EXCLUDED.last_at',
        [realm || '', rows.map(function (r) {
          return r.subject;
        }), rows.map(function (r) {
          return r.feature;
        }), rows.map(function (r) {
          return r.value;
        }), Number(at)]
      ).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // One assessment, as `risk/risk_engine.ts` builds it. The address comes
    // sealed and as a prefix, as a failure's does.
    riskRecordAssessment: function (a) {
      log.debug("Entering riskRecordAssessment(). " + a.id);
      if (riskLib) {
        log.debug("Leaving riskRecordAssessment(). Portable.");
        return riskLib.riskRecordAssessment(a);
      }
      log.debug("Leaving riskRecordAssessment().");
      return tallyPool.query(
        'INSERT INTO sts_risk_assessments (realm, id, at, phase, door, ' +
        'subject, session_id, client_id, address_sealed, address_prefix, ' +
        'asn, as_org, country, subdivision, city, latitude, longitude, ' +
        'accuracy_km, ip_lists, ua_hash, ua_family, ua_os, ua_platform, bot, ' +
        'ja4, credential_kind, credential_hash, aaguid, authenticator_cert, ' +
        'backup_eligible, backup_state, jkt, cert_fingerprint, datasets, ' +
        'signals, score, level, decision, policy_id, error_code, origin) ' +
        'VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::cidr, $11, $12, ' +
        '$13, $14, $15, $16, $17, $18, $19::text[], $20, $21, $22, $23, $24, ' +
        '$25, $26, $27, $28, $29, $30, $31, $32, $33, $34::jsonb, ' +
        '$35::jsonb, $36, $37, $38, $39, $40, $41) ON CONFLICT DO NOTHING',
        [a.realm || '', a.id, Number(a.at), a.phase, a.door, a.subject || '',
         a.sessionId || '', a.clientId || '', a.addressSealed || '',
         a.addressPrefix, Number(a.asn) || 0, a.asOrg || '', a.country || '',
         a.subdivision || '', a.city || '',
         a.latitude === null || a.latitude === undefined ? null
           : Number(a.latitude),
         a.longitude === null || a.longitude === undefined ? null
           : Number(a.longitude),
         Number(a.accuracyKm) || 0, a.ipLists || [], a.uaHash || '',
         a.uaFamily || '', a.uaOs || '', a.uaPlatform || '', !!a.bot,
         a.ja4 || '', a.credentialKind || '', a.credentialHash || '',
         a.aaguid || '', a.authenticatorCert || '',
         typeof a.backupEligible === 'boolean' ? a.backupEligible : null,
         typeof a.backupState === 'boolean' ? a.backupState : null,
         a.jkt || '', a.certFingerprint || '',
         JSON.stringify(a.datasets || {}), JSON.stringify(a.signals || []),
         Number(a.score), a.level, a.decision, a.policyId || '',
         a.errorCode || '', processId]
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // A page of one realm's assessments, newest first, optionally one
    // subject's or one level's; with the matching count. Never the sealed
    // address.
    riskListAssessments: function (realm, opts) {
      log.debug("Entering riskListAssessments(). realm=" + realm);
      if (riskLib) {
        log.debug("Leaving riskListAssessments(). Portable.");
        return riskLib.riskListAssessments(realm, opts);
      }
      const o = opts || {};
      const where = 'WHERE realm = $1 AND at >= $2 AND ($3 = \'\' OR ' +
        'subject = $3) AND ($4 = \'\' OR level = $4)';
      const params = [realm || '', Number(o.since) || 0, o.subject || '',
                      o.level || ''];
      log.debug("Leaving riskListAssessments().");
      return Promise.all([
        pool.query(
          'SELECT id, at, phase, door, subject, session_id, client_id, ' +
          'host(address_prefix) || \'/\' || masklen(address_prefix) AS ' +
          'address_prefix, asn, as_org, country, subdivision, city, ' +
          'ip_lists, ua_family, ua_os, ua_platform, bot, ja4, ' +
          'credential_kind, aaguid, backup_eligible, backup_state, ' +
          'datasets, signals, score, level, decision, feedback, ' +
          'feedback_at FROM ' +
          'sts_risk_assessments ' + where +
          ' ORDER BY at DESC, id DESC LIMIT $5 OFFSET $6',
          params.concat([Number(o.limit) || 50, Number(o.offset) || 0])),
        pool.query('SELECT count(*) AS total FROM sts_risk_assessments ' +
                   where, params)
      ]).then(function (answers) {
        return {
          total: Number((answers[1].rows[0] || {}).total) || 0,
          rows: answers[0].rows.map(function (r) {
            return { id: r.id, at: Number(r.at), phase: r.phase,
                     door: r.door, subject: r.subject,
                     sessionId: r.session_id, clientId: r.client_id,
                     addressPrefix: String(r.address_prefix),
                     asn: Number(r.asn) || 0, asOrg: r.as_org,
                     country: r.country, subdivision: r.subdivision,
                     city: r.city, ipLists: r.ip_lists || [],
                     uaFamily: r.ua_family, uaOs: r.ua_os,
                     uaPlatform: r.ua_platform, bot: !!r.bot, ja4: r.ja4,
                     credentialKind: r.credential_kind, aaguid: r.aaguid,
                     backupEligible: r.backup_eligible,
                     backupState: r.backup_state,
                     datasets: r.datasets || {}, signals: r.signals || [],
                     score: Number(r.score), level: r.level,
                     decision: r.decision,
                     feedback: r.feedback || '',
                     feedbackAt: Number(r.feedback_at) || 0 };
          })
        };
      });
    },

    // WHAT THE PERSON SAID about one of their own sign-ins (#62 P6): only
    // an assessment of that subject is touched, and only once.
    riskSetFeedback: function (realm, id, subject, feedback, at) {
      log.debug("Entering riskSetFeedback(). " + id);
      if (riskLib) {
        log.debug("Leaving riskSetFeedback(). Portable.");
        return riskLib.riskSetFeedback(realm, id, subject, feedback, at);
      }
      log.debug("Leaving riskSetFeedback().");
      return pool.query(
        'UPDATE sts_risk_assessments SET feedback = $4, feedback_at = $5 ' +
        'WHERE realm = $1 AND id = $2 AND subject = $3 AND feedback = \'\'',
        [realm || '', id, subject, feedback, Number(at)]
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // WHAT WAS DECIDED on an assessment (#62 P3): the issuance policy's
    // answer, the policy that gave it and the code of a refusal, and the
    // session it became — none of which exists when the assessment is
    // written, because it is written BEFORE the session is started. A
    // session id is only ever filled in, never cleared.
    riskSettleAssessment: function (a) {
      log.debug("Entering riskSettleAssessment(). " + a.id);
      if (riskLib) {
        log.debug("Leaving riskSettleAssessment(). Portable.");
        return riskLib.riskSettleAssessment(a);
      }
      log.debug("Leaving riskSettleAssessment().");
      return tallyPool.query(
        'UPDATE sts_risk_assessments SET decision = $3, policy_id = $4, ' +
        'error_code = $5, session_id = CASE WHEN $6 = \'\' THEN session_id ' +
        'ELSE $6 END WHERE realm = $1 AND id = $2',
        [a.realm || '', a.id, a.decision || '', a.policyId || '',
         a.errorCode || '', a.sessionId || '']
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // AN ASSESSMENT AMENDED WITH ITS DEVICE (#259): the sign-in screen
    // assesses before its WebAuthn ceremony, and the session's start
    // rewrites the same row's signals, score and level once the device the
    // ceremony proved is known. The decision stays `riskSettleAssessment()`'s.
    riskAmendAssessment: function (a) {
      log.debug("Entering riskAmendAssessment(). " + a.id);
      if (riskLib) {
        log.debug("Leaving riskAmendAssessment(). Portable.");
        return riskLib.riskAmendAssessment(a);
      }
      log.debug("Leaving riskAmendAssessment().");
      return tallyPool.query(
        'UPDATE sts_risk_assessments SET signals = $3::jsonb, score = $4, ' +
        'level = $5 WHERE realm = $1 AND id = $2',
        [a.realm || '', a.id, JSON.stringify(a.signals || []),
         Number(a.score), a.level || '']
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // A REACTION TO A CHANGE OF RISK, CLAIMED ONCE (#62 P4): `actions` holds
    // one key per reaction naming the assessment it was last taken for, and
    // the claim succeeds only where that is not already this one — so a
    // retry, or a second node reading the same change, does not end
    // somebody's sessions twice. Bounded by the number of reactions.
    riskClaimAction: function (realm, subject, reaction, assessmentId) {
      log.debug("Entering riskClaimAction(). " + reaction);
      if (riskLib) {
        log.debug("Leaving riskClaimAction(). Portable.");
        return riskLib.riskClaimAction(realm, subject, reaction, assessmentId);
      }
      log.debug("Leaving riskClaimAction().");
      return pool.query(
        'UPDATE sts_risk_subjects SET actions = actions || ' +
        'jsonb_build_object($3::text, $4::text) WHERE realm = $1 AND ' +
        'subject = $2 AND (actions->>$3::text) IS DISTINCT FROM $4::text',
        [realm || '', subject || '', reaction, assessmentId || '']
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // One person's standing, or null — what an issuance with no session to
    // read its risk from stands on (#62 P3).
    riskSubjectOf: function (realm, subject) {
      log.debug("Entering riskSubjectOf(). realm=" + realm);
      if (riskLib) {
        log.debug("Leaving riskSubjectOf(). Portable.");
        return riskLib.riskSubjectOf(realm, subject);
      }
      log.debug("Leaving riskSubjectOf().");
      return pool.query(
        'SELECT subject, score, level, previous_level, reason, ' +
        'last_assessment, crossed_at, updated_at FROM sts_risk_subjects ' +
        'WHERE realm = $1 AND subject = $2', [realm || '', subject || '']
      ).then(function (r) {
        const row = r.rows[0];
        return row ? { subject: row.subject, score: Number(row.score),
                       level: row.level, previousLevel: row.previous_level,
                       reason: row.reason,
                       lastAssessment: row.last_assessment,
                       crossedAt: Number(row.crossed_at) || 0,
                       updatedAt: Number(row.updated_at) || 0 } : null;
      });
    },

    // A person's current standing, replaced whole.
    //
    // **A CHANGE OF LEVEL IS A `risk-standing` CHANGE ROW (#666).** Every
    // process holds the standings it last saw (`risk_engine.ts`'s
    // `standings`, for an issuance with no session), so a person made HIGH
    // in one worker and UNSCORED by a later sign-in in another stayed HIGH
    // in the first for `risk.standingValidMinutes` — 720 by default — and
    // refused every sessionless issuance there. The row tells every other
    // process to read the standing again. Only a change of LEVEL is
    // recorded, and not a person's first standing (nobody can hold one yet):
    // a sign-in that leaves the level where it was writes nothing more, so
    // the cost of a sign-in does not grow. `previous_level` is the level the
    // row had before this statement, '' for an insert.
    riskUpsertSubject: function (s) {
      log.debug("Entering riskUpsertSubject().");
      if (riskLib) {
        log.debug("Leaving riskUpsertSubject(). Portable.");
        return riskLib.riskUpsertSubject(s);
      }
      log.debug("Leaving riskUpsertSubject().");
      const realm = String(s.realm || '');
      const first = {};
      const owed = riskOwed.owes('', s);
      if (owed) {
        riskOwed.owe(first, owed);
      }
      const values = [realm, s.subject, Number(s.score), s.level,
                      s.reason || '', s.lastAssessment || '',
                      Number(s.updatedAt)];
      // A LEVEL THAT MOVES is read under the row's lock, because what the
      // change owes is made of what the row already says it owes.
      const moved = function (client) {
        return client.query(
          'SELECT level, actions FROM sts_risk_subjects WHERE realm = $1 ' +
          'AND subject = $2 FOR UPDATE', [realm, s.subject]
        ).then(function (r) {
          const row = r.rows[0];
          if (!row) {
            // Purged between the two statements: the caller's first one
            // inserts it now.
            return null;
          }
          const actions = row.actions || {};
          const before = String(row.level || '');
          const earlier = riskOwed.all(actions);
          const change = riskOwed.owes(before, s);
          if (change) {
            riskOwed.owe(actions, change);
          }
          return client.query(
            'UPDATE sts_risk_subjects SET score = $3, level = $4, ' +
            'previous_level = level, reason = $5, last_assessment = $6, ' +
            'crossed_at = CASE WHEN level <> $4 THEN $7::bigint ELSE ' +
            'crossed_at END, updated_at = $7, actions = $8::jsonb WHERE ' +
            'realm = $1 AND subject = $2',
            values.concat([JSON.stringify(actions)])
          ).then(function () {
            return { before: before, earlier: earlier, owed: change };
          });
        });
      };
      // ONE STATEMENT for a first standing and for one whose level stays,
      // which is nearly every sign-in; it changes no row where the level
      // moves, and answers none.
      const write = function (left) {
        return tallyPool.query(
          'INSERT INTO sts_risk_subjects (realm, subject, score, level, ' +
          'previous_level, reason, last_assessment, crossed_at, actions, ' +
          'feedback, updated_at) VALUES ($1, $2, $3, $4, \'\', $5, $6, $7, ' +
          '$8::jsonb, \'\', $7) ON CONFLICT (realm, subject) DO UPDATE SET ' +
          'score = EXCLUDED.score, previous_level = ' +
          'sts_risk_subjects.level, reason = EXCLUDED.reason, ' +
          'last_assessment = EXCLUDED.last_assessment, updated_at = ' +
          'EXCLUDED.updated_at WHERE sts_risk_subjects.level = ' +
          'EXCLUDED.level RETURNING previous_level, actions',
          values.concat([JSON.stringify(first)])
        ).then(function (r) {
          const row = r.rows && r.rows[0];
          if (row) {
            const before = String(row.previous_level || '');
            return { before: before,
                     earlier: before ? riskOwed.all(row.actions) : [],
                     owed: before ? null : owed };
          }
          return tallyTransaction(moved).then(function (stood) {
            if (!stood && left > 0) {
              return write(left - 1);
            }
            if (!stood) {
              throw new Error('a standing was removed as often as it was ' +
                              'written');
            }
            return stood;
          });
        });
      };
      return write(2).then(function (stood) {
        if (!stood.before || stood.before === String(s.level)) {
          return stood;
        }
        return recordChanges(tallyPool, [{ kind: 'risk-standing',
                                           realm: realm,
                                           key: String(s.subject) }])
          .then(function () {
            return stood;
          }, function (e) {
            log.debug("Caught in riskUpsertSubject(): " +
                      ((e && e.message) || e));
            // The standing is written; only the word to the other processes
            // is lost, and they keep what they hold until it expires — what
            // happened before #666 — so the write is not failed for it.
            log.warn(errorCodes.tag('STS-RISK-0054') + 'risk: a change of ' +
                     'standing could not be announced to the other ' +
                     'processes: ' + ((e && e.message) || e));
            return stood;
          });
      });
    },

    // One step of a change of level that is owed (`risk_owed.js`), on the
    // locked row and durable at commit: true for the one caller of every
    // node that made it.
    riskOwedStep: function (who, step, reaction) {
      log.debug("Entering riskOwedStep(). " + step);
      if (riskLib) {
        log.debug("Leaving riskOwedStep(). Portable.");
        return riskLib.riskOwedStep(who, step, reaction);
      }
      const key = [who.realm || '', who.subject || ''];
      log.debug("Leaving riskOwedStep().");
      return withTransaction(function (client) {
        return client.query(
          'SELECT actions FROM sts_risk_subjects WHERE realm = $1 AND ' +
          'subject = $2 FOR UPDATE', key
        ).then(function (r) {
          const actions = r.rows[0] && r.rows[0].actions;
          if (!actions || !riskOwed.take(actions, who.level, who.claim, step,
                                         reaction)) {
            return false;
          }
          return client.query(
            'UPDATE sts_risk_subjects SET actions = $3::jsonb WHERE realm = ' +
            '$1 AND subject = $2', key.concat([JSON.stringify(actions)])
          ).then(function () {
            return true;
          });
        });
      });
    },

    // The people something is owed to, of every realm, a page at a time in
    // the order of the primary key. A read of the table: the scheduler
    // job's, never a request's.
    riskOwedAfter: function (after, limit) {
      log.debug("Entering riskOwedAfter().");
      if (riskLib) {
        log.debug("Leaving riskOwedAfter(). Portable.");
        return riskLib.riskOwedAfter(after, limit);
      }
      log.debug("Leaving riskOwedAfter().");
      return pool.query(
        'SELECT realm, subject, actions FROM sts_risk_subjects WHERE ' +
        '($1::boolean OR (realm, subject) > ($2, $3)) AND ' +
        'actions->\'owed\' IS NOT NULL ORDER BY realm, subject LIMIT $4',
        [!after, after ? after.realm : '', after ? after.subject : '',
         Number(limit)]
      ).then(function (r) {
        return r.rows.map(function (row) {
          return { realm: row.realm, subject: row.subject,
                   changes: riskOwed.all(row.actions) };
        });
      });
    },

    // A page of the realm's people by current standing, highest score
    // first, with the count of them all — the console pages it (2026-09-26),
    // because the table has a row for every person ever assessed.
    riskListSubjects: function (realm, opts) {
      log.debug("Entering riskListSubjects(). realm=" + realm);
      if (riskLib) {
        log.debug("Leaving riskListSubjects(). Portable.");
        return riskLib.riskListSubjects(realm, opts);
      }
      const o = opts || {};
      log.debug("Leaving riskListSubjects().");
      return Promise.all([
        pool.query(
          'SELECT subject, score, level, previous_level, reason, ' +
          'last_assessment, crossed_at, updated_at FROM sts_risk_subjects ' +
          'WHERE realm = $1 ORDER BY score DESC, updated_at DESC, ' +
          'subject LIMIT $2 OFFSET $3',
          [realm || '', Number(o.limit) || 50, Number(o.offset) || 0]),
        pool.query('SELECT count(*) AS total FROM sts_risk_subjects ' +
                   'WHERE realm = $1', [realm || ''])
      ]).then(function (answers) {
        return {
          total: Number(answers[1].rows[0].total) || 0,
          rows: answers[0].rows.map(function (row) {
            return { subject: row.subject, score: Number(row.score),
                     level: row.level, previousLevel: row.previous_level,
                     reason: row.reason, lastAssessment: row.last_assessment,
                     crossedAt: Number(row.crossed_at) || 0,
                     updatedAt: Number(row.updated_at) || 0 };
          })
        };
      });
    },

    // A window of one realm's assessments COUNTED, for Monitoring → Risk
    // Scoring: the totals, one grouped row per (kind, value) — level, door,
    // decision, phase, country, score band, answer, signal — and the levels
    // per bucket of `bucketMs`. `risk_store.metricsOf()` shapes them, as it
    // does the memory store's. The bands are `RiskStore.bandOf()`'s,
    // spelled again in SQL; `tests/protocol/sts_admin_risk.js` holds the
    // two to the same answer for the same rows.
    riskAssessmentMetrics: function (realm, opts) {
      log.debug("Entering riskAssessmentMetrics(). realm=" + realm);
      if (riskLib) {
        log.debug("Leaving riskAssessmentMetrics(). Portable.");
        return riskLib.riskAssessmentMetrics(realm, opts);
      }
      const o = opts || {};
      const where = 'WHERE realm = $1 AND at >= $2';
      const params = [realm || '', Number(o.since) || 0];
      const band = 'CASE WHEN score < 0.01 THEN \'< 0.01\' ' +
        'WHEN score < 0.1 THEN \'0.01 – 0.1\' ' +
        'WHEN score < 1 THEN \'0.1 – 1\' ' +
        'WHEN score < 10 THEN \'1 – 10\' ' +
        'WHEN score < 100 THEN \'10 – 100\' ELSE \'≥ 100\' END';
      const quantiles = (o.quantiles || []).map(Number);
      log.debug("Leaving riskAssessmentMetrics().");
      return Promise.all([
        pool.query(
          'SELECT count(*) AS total, count(DISTINCT subject) AS subjects, ' +
          'count(*) FILTER (WHERE bot) AS bots, ' +
          'coalesce(avg(score), 0) AS mean_score, ' +
          'coalesce(max(score), 0) AS max_score ' +
          'FROM sts_risk_assessments ' + where, params),
        pool.query(
          'SELECT k, v, count(*) AS n FROM (' +
          'SELECT \'level\' AS k, level AS v FROM sts_risk_assessments ' +
          where + ' UNION ALL ' +
          'SELECT \'door\', door FROM sts_risk_assessments ' + where +
          ' UNION ALL ' +
          'SELECT \'decision\', decision FROM sts_risk_assessments ' +
          where + ' UNION ALL ' +
          'SELECT \'phase\', phase FROM sts_risk_assessments ' + where +
          ' UNION ALL ' +
          'SELECT \'country\', country FROM sts_risk_assessments ' +
          where + ' UNION ALL ' +
          'SELECT \'band\', ' + band + ' FROM sts_risk_assessments ' +
          where + ' UNION ALL ' +
          'SELECT \'feedback\', feedback FROM sts_risk_assessments ' +
          where + ' AND feedback <> \'\' UNION ALL ' +
          'SELECT \'signal\', s->>\'signal\' FROM ' +
          'sts_risk_assessments, jsonb_array_elements(signals) AS s ' +
          where + ' UNION ALL ' +
          // For calibration: a signal's sign-ins by level and by answer,
          // the two halves apart at U+0001 as the memory store keeps them.
          'SELECT \'signal-level\', (s->>\'signal\') || chr(1) || level ' +
          'FROM sts_risk_assessments, jsonb_array_elements(signals) AS s ' +
          where + ' UNION ALL ' +
          'SELECT \'signal-feedback\', (s->>\'signal\') || chr(1) || ' +
          'feedback FROM sts_risk_assessments, ' +
          'jsonb_array_elements(signals) AS s ' + where +
          ' AND feedback <> \'\') AS grouped GROUP BY k, v', params),
        pool.query(
          'SELECT (at / $3) * $3 AS bucket, level, count(*) AS n ' +
          'FROM sts_risk_assessments ' + where + ' GROUP BY 1, 2',
          params.concat([Math.max(60000, Number(o.bucketMs) || 3600000)])),
        quantiles.length
          ? pool.query('SELECT percentile_disc($3::float8[]) WITHIN GROUP ' +
                       '(ORDER BY score) AS q FROM sts_risk_assessments ' +
                       where, params.concat([quantiles]))
          : Promise.resolve({ rows: [] })
      ]).then(function (answers) {
        const t = answers[0].rows[0] || {};
        const got = (answers[3].rows[0] || {}).q || [];
        const byFraction = {};
        quantiles.forEach(function (f, i) {
          if (got[i] !== null && got[i] !== undefined) {
            byFraction[String(f)] = Number(got[i]);
          }
        });
        return {
          quantiles: byFraction,
          totals: { total: Number(t.total) || 0,
                    subjects: Number(t.subjects) || 0,
                    bots: Number(t.bots) || 0,
                    meanScore: Number(t.mean_score) || 0,
                    maxScore: Number(t.max_score) || 0 },
          groups: answers[1].rows.map(function (r) {
            return { k: r.k, v: r.v === null ? '' : String(r.v),
                     n: Number(r.n) };
          }),
          series: answers[2].rows.map(function (r) {
            return { bucket: Number(r.bucket), level: r.level,
                     n: Number(r.n) };
          })
        };
      });
    },

    // How many of one realm's people stand at each level now.
    riskSubjectLevels: function (realm) {
      log.debug("Entering riskSubjectLevels(). realm=" + realm);
      if (riskLib) {
        log.debug("Leaving riskSubjectLevels(). Portable.");
        return riskLib.riskSubjectLevels(realm);
      }
      log.debug("Leaving riskSubjectLevels().");
      return pool.query(
        'SELECT level, count(*) AS n FROM sts_risk_subjects ' +
        'WHERE realm = $1 GROUP BY level', [realm || '']
      ).then(function (r) {
        const out = {};
        r.rows.forEach(function (row) {
          out[row.level || 'UNSCORED'] = Number(row.n);
        });
        return out;
      });
    },

    // WHERE A WINDOW'S PEOPLE WERE (#255), for Monitoring → Geolocation —
    // `risk_store.geography()`'s database half, which argues the counting.
    // One statement: GROUPING SETS counts distinct people at the world, each
    // continent, each country and each city, and GROUPING() says which set a
    // row is (15, 7, 3, 0). The continent is not in the table — the store
    // holds a country — so the page's code-to-continent table arrives as two
    // parallel arrays and is joined in; a code missing from it is ''. With
    // `sessionIds` (live sessions), DISTINCT ON keeps each session's latest
    // assessment only.
    riskGeography: function (realm, opts) {
      log.debug("Entering riskGeography(). realm=" + realm);
      if (riskLib) {
        log.debug("Leaving riskGeography(). Portable.");
        return riskLib.riskGeography(realm, opts);
      }
      const o = opts || {};
      const live = Array.isArray(o.sessionIds);
      const params = [realm || '', Number(o.since) || 0,
                      (o.countries || []).map(String),
                      (o.continents || []).map(String)];
      if (live) {
        params.push(o.sessionIds.map(String));
      }
      const source = live
        ? '(SELECT DISTINCT ON (session_id) * FROM sts_risk_assessments ' +
          'WHERE realm = $1 AND at >= $2 AND subject <> \'\' AND ' +
          'session_id = ANY($5::text[]) ORDER BY session_id, at DESC)'
        : '(SELECT * FROM sts_risk_assessments WHERE realm = $1 AND ' +
          'at >= $2 AND subject <> \'\')';
      log.debug("Leaving riskGeography().");
      return pool.query(
        'WITH m AS (SELECT * FROM unnest($3::text[], $4::text[]) AS ' +
        'm(country, continent)), a AS (SELECT s.subject, s.phase, ' +
        's.country, s.subdivision, s.city, s.latitude, s.longitude, s.at, ' +
        'coalesce(m.continent, \'\') AS continent FROM ' + source + ' AS s ' +
        'LEFT JOIN m ON m.country = s.country) ' +
        'SELECT GROUPING(continent, country, subdivision, city) AS g, ' +
        'continent, country, subdivision, city, ' +
        'count(DISTINCT subject) AS people, ' +
        'count(*) FILTER (WHERE phase = \'user\') AS sign_ins, ' +
        'count(*) AS assessments, avg(latitude) AS latitude, ' +
        'avg(longitude) AS longitude, max(at) AS last_at FROM a ' +
        'GROUP BY GROUPING SETS ((), (continent), (continent, country), ' +
        '(continent, country, subdivision, city))', params
      ).then(function (r) {
        const LEVELS = { 15: 'world', 7: 'continent', 3: 'country',
                         0: 'city' };
        return {
          rows: r.rows.map(function (row) {
            return {
              level: LEVELS[Number(row.g)] || 'city',
              continent: row.continent || '', country: row.country || '',
              subdivision: row.subdivision || '', city: row.city || '',
              people: Number(row.people) || 0,
              signIns: Number(row.sign_ins) || 0,
              assessments: Number(row.assessments) || 0,
              latitude: row.latitude === null ? null : Number(row.latitude),
              longitude: row.longitude === null ? null
                : Number(row.longitude),
              lastAt: Number(row.last_at) || 0
            };
          })
        };
      });
    },

    // The last context a live session was assessed in, replaced whole — what
    // continuous evaluation (P4) compares a later request with.
    riskUpsertSessionContext: function (c) {
      log.debug("Entering riskUpsertSessionContext().");
      if (riskLib) {
        log.debug("Leaving riskUpsertSessionContext(). Portable.");
        return riskLib.riskUpsertSessionContext(c);
      }
      log.debug("Leaving riskUpsertSessionContext().");
      return tallyPool.query(
        'INSERT INTO sts_risk_session_context (realm, session_id, subject, ' +
        'address_prefix, asn, country, ua_hash, ja4, jkt, score, level, ' +
        'updated_at) VALUES ($1, $2, $3, $4::cidr, $5, $6, $7, $8, $9, $10, ' +
        '$11, $12) ON CONFLICT (realm, session_id) DO UPDATE SET subject = ' +
        'EXCLUDED.subject, address_prefix = EXCLUDED.address_prefix, asn = ' +
        'EXCLUDED.asn, country = EXCLUDED.country, ua_hash = ' +
        'EXCLUDED.ua_hash, ja4 = EXCLUDED.ja4, jkt = EXCLUDED.jkt, score = ' +
        'EXCLUDED.score, level = EXCLUDED.level, updated_at = ' +
        'EXCLUDED.updated_at',
        [c.realm || '', c.sessionId, c.subject, c.addressPrefix,
         Number(c.asn) || 0, c.country || '', c.uaHash || '', c.ja4 || '',
         c.jkt || '', Number(c.score), c.level, Number(c.updatedAt)]
      ).then(function (r) {
        return r.rowCount > 0;
      });
    },

    // Assessments, feature counts and session contexts past their
    // retention, a batch at a time.
    riskPurgeHistory: function (table, beforeMs, limit) {
      log.debug("Entering riskPurgeHistory(). " + table);
      if (riskLib) {
        log.debug("Leaving riskPurgeHistory(). Portable.");
        return riskLib.riskPurgeHistory(table, beforeMs, limit);
      }
      const column = { assessments: 'at', counts: 'last_at',
                       sessions: 'updated_at' }[table];
      const name = { assessments: 'sts_risk_assessments',
                     counts: 'sts_risk_feature_counts',
                     sessions: 'sts_risk_session_context' }[table];
      if (!column) {
        log.debug("Leaving riskPurgeHistory(). Unknown table.");
        return Promise.resolve(0);
      }
      log.debug("Leaving riskPurgeHistory().");
      return pool.query(
        'DELETE FROM ' + name + ' WHERE ctid IN (SELECT ctid FROM ' + name +
        ' WHERE ' + column + ' < $1 LIMIT $2)',
        [Number(beforeMs), Number(limit) || 10000]
      ).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // ===== WHO ACCEPTED WHICH PROVIDER'S TERMS (#62, schema 8) ==============

    // One acceptance, appended; never updated or deleted, because it is the
    // record of who agreed to hold a provider's data on what terms.
    riskRecordAcceptance: function (a) {
      log.debug("Entering riskRecordAcceptance(). " + a.provider);
      if (riskLib) {
        log.debug("Leaving riskRecordAcceptance(). Portable.");
        return riskLib.riskRecordAcceptance(a);
      }
      log.debug("Leaving riskRecordAcceptance().");
      return pool.query(
        'INSERT INTO sts_risk_terms_acceptances (provider, terms_digest, ' +
        'terms_text, accepted_by, accepted_via, deployment, page_digest, ' +
        'accepted_at, origin) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ' +
        'RETURNING id',
        [a.provider, a.termsDigest, a.termsText, a.acceptedBy, a.acceptedVia,
         a.deployment || '', a.pageDigest || '', Number(a.acceptedAt),
         processId]
      ).then(function (r) {
        return r.rows[0] ? String(r.rows[0].id) : '';
      });
    },

    // Every acceptance, newest first.
    riskListAcceptances: function () {
      log.debug("Entering riskListAcceptances().");
      if (riskLib) {
        log.debug("Leaving riskListAcceptances(). Portable.");
        return riskLib.riskListAcceptances();
      }
      log.debug("Leaving riskListAcceptances().");
      return pool.query(
        'SELECT id, provider, terms_digest, terms_text, accepted_by, ' +
        'accepted_via, deployment, page_digest, accepted_at FROM ' +
        'sts_risk_terms_acceptances ORDER BY accepted_at DESC, id DESC'
      ).then(function (r) {
        return r.rows.map(function (row) {
          return { id: String(row.id), provider: row.provider,
                   termsDigest: row.terms_digest, termsText: row.terms_text,
                   acceptedBy: row.accepted_by,
                   acceptedVia: row.accepted_via,
                   deployment: row.deployment, pageDigest: row.page_digest,
                   acceptedAt: Number(row.accepted_at) || 0 };
        });
      });
    },

    // How many key rows wait for a transaction, for `persistence.js`'s
    // flush: one that has any sends them in its own (#1590 P4a part 2 (b)).
    pendingKeyRows: function () {
      log.debug("Entering pendingKeyRows().");
      log.debug("Leaving pendingKeyRows().");
      return keyQueue.length;
    },

    // What the key-row queue has done since this process started.
    keyRowGroups: function () {
      log.debug("Entering keyRowGroups().");
      log.debug("Leaving keyRowGroups().");
      return Object.assign({}, keyGroupStats);
    },

    mergeKeys: function (realmId, _ciphertext, merge) {
      log.debug("Entering mergeKeys(). realm=" + realmId);
      log.debug("Leaving mergeKeys().");
      // QUEUED (#1590 P4a part 2 (b)): written in one transaction with every
      // other key row waiting in this process, or in a flush's. See
      // `queueKeyRow()`. Both engines: `mergeKeyRowOn()` uses the portable
      // statements where those are in use.
      return queueKeyRow(String(realmId), merge);
    },

    // =====================================================================
    // WHAT IS SEALED UNDER A DATA ENCRYPTION KEY (#391 P2): counted and
    // re-sealed here, for the re-encryption job.
    //
    // A sealed value names its DEK (`$aesgcm$2$<dek id>$…`), so what is
    // sealed under a superseded DEK is found by its text, in the four tables
    // that hold sealed values: `sts_keys` (key-set and certificate-authority
    // rows — the keystore re-seals those itself, they are only COUNTED here),
    // `sts_minted`, the directory's attributes and `sts_cluster_secrets`.
    //
    // **RE-SEALING IS COMPARE-AND-SWAP, ROW BY ROW**: the new text is written
    // only where the row still holds the text it was made from, so a writer
    // that changed the row in between is never overwritten — the next run
    // finds the row again if it is still stale. A re-sealed minted row and
    // directory entry is logged in `sts_changes` like any write, so every
    // process adopts the re-sealed value; a cluster secret is not (every
    // process holds it opened, and the opened value did not change).
    //
    // The DEK id is base64url plus dots, and `_` is LIKE's wildcard, so the
    // pattern escapes it. `risk.address` values are in the risk tables and
    // are not counted: they are written and never read (see the risk store).
    // =====================================================================
    // TWO AT A TIME, NOT ALL AT ONCE (2026-10-02). This was a Promise.all
    // over every data key — one per realm and class, hundreds on a suite
    // stack — so a count was hundreds of simultaneous full-table scans,
    // which took every connection in the pool by itself: in single-node, CI
    // runs 36986913696 and 36997679067, the re-encryption pass beside it waited
    // out all its retries for a connection and failed (sts_data_keys). Two
    // queries in flight leave the pool to the requests and the other passes.
    countSealed: function (dekIds) {
      log.debug("Entering countSealed().");
      const ids = (dekIds || []).map(String);
      if (directoryStore) {
        log.debug("Leaving countSealed(). MariaDB.");
        return directoryStore.countSealed(ids);
      }
      log.debug("Leaving countSealed().");
      return inTurns(ids, MAINTENANCE_CONCURRENCY, function (id) {
        const like = sealedLike(id);
        return maintenanceQuery('the data-key count',
          'SELECT ' +
          '(SELECT count(*) FROM sts_keys WHERE realm NOT LIKE \'dek:%\' ' +
          '   AND material LIKE $1 ESCAPE \'\\\') + ' +
          '(SELECT count(*) FROM sts_minted WHERE body LIKE $1 ' +
          '   ESCAPE \'\\\') + ' +

          '(SELECT count(*) FROM sts_cluster_secrets WHERE material LIKE $1 ' +
          '   ESCAPE \'\\\')' + EXTRA_SEALED.map(function (one) {
            return ' + (SELECT count(*) FROM ' + one.table + ' WHERE ' +
                   textOf(one) + ' LIKE $1 ESCAPE \'\\\')';
          }).join('') + ' AS n', [like]
        ).then(function (r) {
          return { id: id, count: Number(((r.rows || [])[0] || {}).n) || 0 };
        });
      }).then(function (rows) {
        // AND THE DIRECTORY: its entries are sealed blobs (#391 phase 6),
        // and what is inside one is not visible to LIKE — so it is read
        // from the counters its triggers keep (#623), never walked.
        return directoryDekCounts(new Set(ids)).then(function (inDirectory) {
          const out = {};
          rows.forEach(function (one) {
            out[one.id] = one.count + (Number(inDirectory[one.id]) || 0);
          });
          return out;
        });
      });
    },

    // EVERY DATA KEY'S COUNT AT ONCE (#391 P5), for the console's figure:
    // one pass over each table, the DEK id pulled out of every sealed value by
    // a regular expression and grouped, rather than `countSealed()`'s pass
    // per key. A row holding two values under one key counts two: it is a
    // count of VALUES, which is what re-encryption has to re-seal.
    countAllSealed: function () {
      log.debug("Entering countAllSealed().");
      if (directoryStore) {
        log.debug("Leaving countAllSealed(). MariaDB.");
        return directoryStore.countAllSealed();
      }
      const pattern = '\\$aes(?:gcm|siv)\\$[23]\\$([A-Za-z0-9_.-]+)\\$';
      const one = function (table, column, where) {
        log.debug("Entering countAllSealed.one().");
        log.debug("Leaving countAllSealed.one().");
        return 'SELECT m[1] AS id, count(*) AS n FROM ' + table + ', ' +
               'regexp_matches(' + column + ', $1, \'g\') AS m' +
               (where ? ' WHERE ' + where : '') + ' GROUP BY 1';
      };
      log.debug("Leaving countAllSealed().");
      return pool.query(
        'SELECT id, sum(n)::bigint AS n FROM (' +
        one('sts_keys', 'material', 'realm NOT LIKE \'dek:%\'') +
        ' UNION ALL ' + one('sts_minted', 'body') +

        ' UNION ALL ' + one('sts_cluster_secrets', 'material') +
        EXTRA_SEALED.map(function (extra) {
          return ' UNION ALL ' + one(extra.table, textOf(extra));
        }).join('') +
        ') t GROUP BY id', [pattern]
      ).then(function (r) {
        const out = {};
        (r.rows || []).forEach(function (row) {
          out[String(row.id)] = Number(row.n) || 0;
        });
        // AND THE DIRECTORY, from its kept counters (#623).
        return directoryDekCounts(null).then(function (inDirectory) {
          Object.keys(inDirectory).forEach(function (id) {
            out[id] = (out[id] || 0) + inDirectory[id];
          });
          return out;
        });
      });
    },

    // THE DIRECTORY'S DATA-KEY INDEX CAUGHT UP (#623): `indexSealedEntries()`
    // for at most `options.budgetMs`, answering `{ indexed, remaining }`.
    // The re-encryption job and the count job call it first; while
    // `remaining`, the directory is not counted (`directoryDekCounts()`).
    indexSealed: function (options) {
      log.debug("Entering indexSealed().");
      log.debug("Leaving indexSealed().");
      return indexSealedEntries(options && options.budgetMs);
    },

    // THE `grantinggroup` KEYS OF ENTRIES WRITTEN BEFORE #1306 (#1311): one
    // run of the walk over this database, `{ complete, already, stopped,
    // examined, candidates, written, skipped }`. MariaDB's statements are
    // the directory library's.
    indexGrantingKeys: function (options) {
      log.debug("Entering indexGrantingKeys().");
      log.debug("Leaving indexGrantingKeys().");
      return grantingBackfill.walk(directoryStore
        ? directoryStore.grantingOps : grantingOps,
        Object.assign({ what: 'this database' }, options || {}));
    },

    // Whether that walk's done mark is written in this database (#1316):
    // one indexed read of `sts_minted_index`, which the job's `off()` primes
    // from in every process, so the finished job is off in all of them.
    grantingKeysComplete: function () {
      log.debug("Entering grantingKeysComplete().");
      const ops = directoryStore ? directoryStore.grantingOps : grantingOps;
      log.debug("Leaving grantingKeysComplete().");
      return ops.readState().then(function (state) {
        return !!(state && state.done);
      });
    },

    // THE `usernamefold` AND `registrationpending` KEYS OF ENTRIES WRITTEN
    // BEFORE #1395: the same walk under its own handle, mark and candidates
    // (`fold_index_backfill.js`).
    indexFoldKeys: function (options) {
      log.debug("Entering indexFoldKeys().");
      log.debug("Leaving indexFoldKeys().");
      return grantingBackfill.walk(directoryStore
        ? directoryStore.foldOps : foldOps,
        Object.assign({ what: 'this database' }, options || {}));
    },

    // Whether that walk's done mark is written in this database.
    foldKeysComplete: function () {
      log.debug("Entering foldKeysComplete().");
      const ops = directoryStore ? directoryStore.foldOps : foldOps;
      log.debug("Leaving foldKeysComplete().");
      return ops.readState().then(function (state) {
        return !!(state && state.done);
      });
    },

    resealSealed: function (dekIds, reseal, options) {
      log.debug("Entering resealSealed().");
      const ids = (dekIds || []).map(String);
      if (directoryStore) {
        log.debug("Leaving resealSealed(). MariaDB.");
        return directoryStore.resealSealed(ids, reseal, options);
      }
      const limit = Math.max(1, Number(options && options.limit) || 500);
      const ownHandle = (options && options.ownHandle) || function () {
        return false;
      };
      // `changed` names the directory rows re-sealed, so the process that ran
      // this can apply them to its own copy: the change log's applier skips
      // a process's own rows, and this process holds the entries' sealed
      // attributes as ciphertext — a copy left naming the old DEK would be
      // written back by its next flush of that entry, after the DEK may be
      // gone.
      const tally = { minted: 0, entries: 0, secrets: 0, skipped: 0,
                      changed: [] };
      log.debug("Leaving resealSealed().");
      return ids.reduce(function (chain, id) {
        const like = sealedLike(id);
        return chain.then(function () {
          return maintenanceQuery('the re-encryption pass',
                            'SELECT handle, realm, key, body FROM sts_minted ' +
                            'WHERE body LIKE $1 ESCAPE \'\\\' LIMIT $2',
                            [like, limit]);
        }).then(function (r) {
          return (r.rows || []).reduce(function (c, row) {
            return c.then(function () {
              const next = resealText(row.body, reseal);
              if (!next) {
                tally.skipped += 1;
                return null;
              }
              return maintenanceTransaction('the re-encryption pass',
                                            function (client) {
                return client.query(
                  'UPDATE sts_minted SET body = $4, written_at = now() ' +
                  'WHERE handle = $1 AND realm = $2 AND key = $3 AND ' +
                  'body = $5', [row.handle, row.realm, row.key, next, row.body]
                ).then(function (u) {
                  if (!u.rowCount) {
                    return null;
                  }
                  tally.minted += 1;
                  return recordChanges(client, [{
                    kind: ownHandle(row.handle) ? 'minted-own' : 'minted',
                    realm: row.realm,
                    key: Buffer.from(String(row.handle), 'utf8')
                           .toString('base64url') + '.' +
                         Buffer.from(String(row.key), 'utf8')
                           .toString('base64url') }]);
                });
              });
            });
          }, Promise.resolve());
        }).then(function () {
          return maintenanceQuery('the re-encryption pass',
                            'SELECT name, material FROM sts_cluster_secrets ' +
                            'WHERE material LIKE $1 ESCAPE \'\\\' LIMIT $2',
                            [like, limit]);
        }).then(function (r) {
          return (r.rows || []).reduce(function (c, row) {
            return c.then(function () {
              const next = resealText(row.material, reseal);
              if (!next) {
                tally.skipped += 1;
                return null;
              }
              return maintenanceQuery('the re-encryption pass',
                'UPDATE sts_cluster_secrets SET material = $2 ' +
                'WHERE name = $1 AND material = $3',
                [row.name, next, row.material]
              ).then(function (u) {
                tally.secrets += u.rowCount ? 1 : 0;
              });
            });
          }, Promise.resolve());
        }).then(function () {
          // A count-only column (the audit log, #1616) is left as it is.
          return EXTRA_SEALED.filter(function (one) {
            return !one.countOnly;
          }).reduce(function (c, one) {
            return c.then(function () {
              return resealExtra(one, like, limit, reseal, tally);
            });
          }, Promise.resolve());
        });
      }, Promise.resolve()).then(function () {
        // THE DIRECTORY (#391 phase 6), BY ITS DATA-KEY INDEX (#623): only
        // the entries whose `dek_keys` name one of the keys — its blob, or
        // a value inside it — are read and opened, in key order after a
        // cursor; every inner value is re-sealed, and the blob sealed again
        // under the current `directory` key with its new keys beside it;
        // compare and swap, with a change-log row, as before. Until #623
        // this walked and opened every entry of the store to find them.
        // An entry not yet in the index (written before it existed) is
        // reached once `indexSealed()` has given it its keys.
        const crypto = require('../common/crypto');
        let budget = limit;
        let afterRealm = '';
        let afterKey = '';
        const page = function () {
          return maintenanceQuery('the re-encryption pass',
            'SELECT realm, dn_key, dn, attrs FROM sts_ldap_entries WHERE ' +
            'dek_keys ?| $1::text[] AND (realm, dn_key) > ($2, $3) ' +
            'ORDER BY realm, dn_key LIMIT $4',
            [ids, afterRealm, afterKey, Math.min(budget, SEALED_PAGE)]
          ).then(function (r) {
            const rows = (r && r.rows) || [];
            if (rows.length) {
              afterRealm = rows[rows.length - 1].realm;
              afterKey = rows[rows.length - 1].dn_key;
            }
            return rows.reduce(function (chain, row) {
              return chain.then(function () {
                return resealEntry(row);
              });
            }, Promise.resolve()).then(function () {
              return rows.length && budget > 0 ? page() : null;
            });
          });
        };
        const resealEntry = function (row) {
          const opened = openedOfRow(row);
          if (opened === null) {
            tally.skipped += 1;
            return null;
          }
          const inner = resealText(opened, reseal) || opened;
          let attrs = null;
          try {
            const parsed = JSON.parse(inner);
            attrs = typeof row.attrs === 'string' &&
              crypto.isEncryptedWithKek(row.attrs) ? parsed.a : parsed;
          } catch (e) {
            log.debug("Caught in resealSealed(): " + ((e && e.message) || e));
            tally.skipped += 1;
            return null;
          }
          const sealed = entryCodec.sealAttributes(row.realm, row.dn_key,
                                                   attrs || {});
          const next = JSON.stringify(sealed);
          budget -= 1;
          return maintenanceTransaction('the re-encryption pass',
                                        function (client) {
            return client.query(
              'UPDATE sts_ldap_entries SET attrs = $3::jsonb, ' +
              'dek_keys = $5::jsonb ' +
              'WHERE realm = $1 AND dn_key = $2 AND attrs = $4::jsonb',
              [row.realm, row.dn_key, next, JSON.stringify(row.attrs),
               JSON.stringify(entryCodec.dekKeys(attrs || {}, sealed))]
            ).then(function (u) {
              if (!u.rowCount) {
                return null;
              }
              tally.entries += 1;
              tally.changed.push({ realm: row.realm, key: row.dn });
              return recordChanges(client, [{ kind: 'directory',
                                              realm: row.realm,
                                              key: row.dn }]);
            });
          });
        };
        return page().catch(function (e) {
          log.error(errorCodes.tag('STS-STORE-0073') + 'persistence: the ' +
                    'directory could not be read to re-seal it: ' +
                    ((e && e.message) || e));
          throw e;
        });
      }).then(function () {
        return tally;
      });
    },

    // A SHARED SECRET, first writer wins. `material` is already sealed by the
    // caller. Whatever is in the table afterwards is what every node uses —
    // this caller's offer if it was first, somebody else's if not.
    ensureSharedSecret: function (name, material) {
      log.debug("Entering ensureSharedSecret(). name=" + name);
      log.debug("Leaving ensureSharedSecret().");
      return dialect.run(pool, 'ensureSharedSecret.offer',
        kx('sts_cluster_secrets').insert({
          name: String(name), material: String(material),
          created_by: processId, created_at: dialect.now()
        }).onConflict('name').ignore()
      ).then(function (inserted) {
        return dialect.run(pool, 'ensureSharedSecret.read',
          kx('sts_cluster_secrets')
            .select('material', 'created_by', 'created_at')
            .where({ name: String(name) })
        ).then(function (r) {
          const row = (r.rows || [])[0] || null;
          return row ? { material: row.material, createdBy: row.created_by,
                         createdAt: Number(row.created_at),
                         offered: (inserted.rowCount || 0) > 0 } : null;
        });
      });
    },

    // ---------------------------------------------------------------------
    // A DATABASE PASSWORD READ AGAIN (#2220): the same database dialled with
    // another connection string — `persistence.js` re-reads the password
    // from its secret store and hands the finished string here. It is
    // decided by `dialOptions()` exactly as the first was, and every pool of
    // the WRITER takes it for the connections it makes from now on (the
    // read pool too when it is the writer's). Open connections are left: a
    // session outlives its role's password change. A string `dialOptions()`
    // refuses changes nothing, and the refusal is the answer.
    // ---------------------------------------------------------------------
    useConnectionString: function (nextUrl) {
      log.debug("Entering useConnectionString().");
      const nextDial = dialOptions(nextUrl, verify, tlsCa, engine,
                                   tlsClient);
      if (nextDial.refused) {
        log.debug("Leaving useConnectionString(). Refused.");
        return { ok: false, refused: nextDial.refused };
      }
      dialled = nextDial.connectionString;
      pool.setConnectionString(dialled);
      tallyPool.setConnectionString(dialled);
      log.debug("Leaving useConnectionString().");
      return { ok: true };
    },

    // ---------------------------------------------------------------------
    // THE ROLE CHANGES ITS OWN PASSWORD (#2412, ASVS 5.0.0 13.3.4): the
    // database login's rotation (`common/database_login.ts`) hands the
    // VERIFIER `common/crypto.js` made — SCRAM-SHA-256 for PostgreSQL,
    // `mysql_native_password`'s hash for MariaDB — so the password itself
    // is in no statement. Both engines let a role change its own password
    // with no grant: PostgreSQL's `ALTER ROLE CURRENT_USER PASSWORD` (a
    // verifier in the SCRAM form is stored as given) and MariaDB's `SET
    // PASSWORD` for the current account. A utility statement takes no bind
    // parameter, so the verifier is spliced — and checked against its own
    // alphabet first, so nothing but a verifier can be. Runs on the writer;
    // the open connections keep their sessions.
    // ---------------------------------------------------------------------
    changeOwnPassword: function (verifiers) {
      log.debug("Entering changeOwnPassword(). engine=" + engine);
      const given = verifiers || {};
      const mariadb = engine === 'mariadb';
      const verifier = String((mariadb ? given.mariadb : given.postgres) ||
                              '');
      const shape = mariadb ? /^\*[0-9A-F]{40}$/
        : /^SCRAM-SHA-256\$\d{4,7}:[A-Za-z0-9+/=]{4,64}\$[A-Za-z0-9+/=]{44}:[A-Za-z0-9+/=]{44}$/;
      if (!shape.test(verifier)) {
        log.debug("Leaving changeOwnPassword(). Not a verifier.");
        return Promise.resolve({ ok: false, code: 'STS-STORE-0184',
          error: 'what was given is not a ' + (mariadb ? 'MariaDB password ' +
            'hash' : 'SCRAM-SHA-256 verifier') + ', so nothing was sent' });
      }
      const sql = mariadb ? "SET PASSWORD = '" + verifier + "'"
        : "ALTER ROLE CURRENT_USER PASSWORD '" + verifier + "'";
      log.debug("Leaving changeOwnPassword(). Sent.");
      return pool.query(sql, []).then(function () {
        return { ok: true };
      }, function (err) {
        log.debug("Caught in changeOwnPassword(): " +
                  ((err && err.message) || err));
        return { ok: false, code: 'STS-STORE-0185',
                 error: String((err && err.message) || err),
                 sqlState: String((err && (err.code || err.errno)) || '') };
      });
    },

    // HOW THE ROLE LOGS IN (#2412): the rotation hands MariaDB a
    // `mysql_native_password` hash, so an account on another plugin (ed25519,
    // PARSEC, a chain of several) would be moved to that one by the change
    // (PARSEC itself is #2418).
    // Asked with `SHOW CREATE USER CURRENT_USER`, which an account may ask of
    // itself with no grant. PostgreSQL stores the SCRAM verifier as given,
    // so there is nothing to ask. Never throws.
    ownLoginPlugin: function () {
      log.debug("Entering ownLoginPlugin(). engine=" + engine);
      if (engine !== 'mariadb') {
        log.debug("Leaving ownLoginPlugin(). PostgreSQL.");
        return Promise.resolve({ ok: true, native: true,
                                 plugin: 'scram-sha-256' });
      }
      log.debug("Leaving ownLoginPlugin(). Asking.");
      return pool.query('SHOW CREATE USER CURRENT_USER', [])
        .then(function (res) {
          const row = (res && res.rows && res.rows[0]) || {};
          const text = String(Object.keys(row).map(function (k) {
            return row[k];
          })[0] || '');
          const via = /IDENTIFIED\s+VIA\s+([A-Za-z0-9_]+)/i.exec(text);
          const chained = /\bOR\s+[A-Za-z0-9_]+\s+USING\b/i.test(text);
          const plugin = via ? via[1].toLowerCase()
            : (/IDENTIFIED\s+BY\s+PASSWORD/i.test(text)
              ? 'mysql_native_password' : '');
          return { ok: true, plugin: plugin,
                   native: plugin === 'mysql_native_password' && !chained };
        }, function (err) {
          log.debug("Caught in ownLoginPlugin(): " +
                    ((err && err.message) || err));
          return { ok: false, native: false, plugin: '',
                   error: String((err && err.message) || err) };
        });
    },

    // ONE LOGIN, MADE AND ENDED (#2412): whether the database accepts a
    // connection string — the rotation's check, after a password change
    // that did not answer, of which password the role now has. Dialled as
    // the pool dials (`dialOptions()`), on a connection of its own that is
    // never pooled; never throws.
    tryLogin: function (nextUrl) {
      log.debug("Entering tryLogin().");
      const nextDial = dialOptions(nextUrl, verify, tlsCa, engine,
                                   tlsClient);
      if (nextDial.refused) {
        log.debug("Leaving tryLogin(). Refused.");
        return Promise.resolve({ ok: false, error: nextDial.refused });
      }
      const one = knexStore.openConnection({
        engine: engine, connectionString: nextDial.connectionString,
        ssl: nextDial.ssl, connectionTimeoutMillis: connectMs });
      log.debug("Leaving tryLogin(). Dialling.");
      return one.connect().then(function () {
        return one.query('SELECT 1', []);
      }).then(function () {
        return { ok: true };
      }, function (err) {
        log.debug("Caught in tryLogin(): " + ((err && err.message) || err));
        return { ok: false, error: String((err && err.message) || err),
                 code: String((err && (err.code || err.errno)) || '') };
      }).then(function (out) {
        return Promise.resolve(one.end()).catch(function (e) {
          log.debug("Caught in tryLogin()'s end: " +
                    ((e && e.message) || e));
        }).then(function () {
          return out;
        });
      });
    },

    // Which engine this driver speaks, for the verifier it is handed.
    engineName: function () {
      log.debug("Entering engineName().");
      log.debug("Leaving engineName().");
      return engine;
    },

    // ---------------------------------------------------------------------
    // A CLIENT CERTIFICATE READ AGAIN (#2254): a renewed certificate and
    // key for the connections made from now on, the way a password read
    // again is (#2220, above). The TLS options are decided again by
    // `dialOptions()` with the new pair, and every pool takes them —
    // the writer's two and the read pool, which is the same database's
    // replica and presents the same identity. Knex dials every new
    // connection, pooled or dedicated (LISTEN, liveness, an online index
    // build), from the settings it holds then
    // (`StorePool.setSsl()`), and an open connection keeps the session its
    // handshake made: the database does not end a session when a
    // certificate it accepted is replaced. The directory bridge's thread
    // is handed the options when it starts (`bridgeConnection()`), so it
    // keeps the pair it was given until it is started again.
    // ---------------------------------------------------------------------
    useClientCertificate: function (next) {
      log.debug("Entering useClientCertificate().");
      if (!next || !next.cert || !next.key) {
        log.debug("Leaving useClientCertificate(). No pair.");
        return { ok: false, refused: 'no certificate and key were given' };
      }
      tlsClient = { cert: String(next.cert), key: String(next.key) };
      const nextDial = dialOptions(dialled, verify, tlsCa, engine,
                                   tlsClient);
      if (nextDial.refused) {
        log.debug("Leaving useClientCertificate(). Refused.");
        return { ok: false, refused: nextDial.refused };
      }
      dialSsl = nextDial.ssl;
      pool.setSsl(dialSsl);
      tallyPool.setSsl(dialSsl);
      if (readOptions && readPool !== pool) {
        const readDial = dialOptions(readUrl, verify, tlsCa, engine,
                                     tlsClient);
        if (!readDial.refused) {
          readOptions.ssl = readDial.ssl;
          readPool.setSsl(readDial.ssl);
        }
      }
      log.debug("Leaving useClientCertificate().");
      return { ok: true };
    },

    // Whether this driver's connections present a client certificate
    // (#2254), for the status report.
    presentsClientCertificate: function () {
      log.debug("Entering presentsClientCertificate().");
      log.debug("Leaving presentsClientCertificate().");
      return !!tlsClient;
    },

    // A pooled connection to the writer that could not be made (#2220):
    // `persistence.js` reads the password again when the database refused
    // it.
    onConnectFailure: function (fn) {
      log.debug("Entering onConnectFailure().");
      pool.onCreateFailure(fn);
      tallyPool.onCreateFailure(fn);
      log.debug("Leaving onConnectFailure().");
    },

    // A refused login read again and tried once more (#2412): `fn(err)`
    // reads the password again and hands a changed one to
    // `useConnectionString()`, and each pool of the writer — its dedicated
    // connections included — dials once more when its string moved
    // (`knex_store.js`, `withLoginRetry()`).
    onLoginRefused: function (fn) {
      log.debug("Entering onLoginRefused().");
      // A test's pool double may not offer it; nothing to install there.
      [pool, tallyPool].forEach(function (one) {
        if (one && typeof one.setLoginRecovery === 'function') {
          one.setLoginRecovery(fn);
        }
      });
      log.debug("Leaving onLoginRefused().");
    },

    // THE ROW AS IT IS, for the shared secrets' refresh (#2220): null where
    // nothing is stored under the name.
    readSharedSecret: function (name) {
      log.debug("Entering readSharedSecret(). name=" + name);
      log.debug("Leaving readSharedSecret().");
      return dialect.run(pool, 'readSharedSecret',
        kx('sts_cluster_secrets').select('material')
          .where({ name: String(name) })
      ).then(function (r) {
        const row = (r.rows || [])[0] || null;
        return row ? { material: row.material } : null;
      });
    },

    // A ROTATION'S WRITE (#2220): the row is replaced only while it still
    // holds what the rotation read, so two runs that raced cannot both
    // rotate one secret — the second changes nothing and says so.
    replaceSharedSecret: function (name, expected, material) {
      log.debug("Entering replaceSharedSecret(). name=" + name);
      log.debug("Leaving replaceSharedSecret().");
      return dialect.run(pool, 'replaceSharedSecret',
        kx('sts_cluster_secrets')
          .update({ material: String(material) })
          .where({ name: String(name), material: String(expected) })
      ).then(function (r) {
        return { replaced: (Number(r.rowCount) ||
                            Number(r.affectedRows) || 0) > 0 };
      });
    },

    // =====================================================================
    // THE USED-ASSERTION HISTORY. Six statements, and the first is the one
    // the table exists for.
    // =====================================================================

    // THE CLAIM. One statement decides all three outcomes a caller cares
    // about, under the primary key's own lock:
    //
    //   * no live row with this key, and room → INSERTED, `claimed: true`;
    //   * a live row with this key → the conflict's UPDATE is guarded by
    //     `expires_at < now`, so it updates nothing and nothing is returned;
    //   * no room → the SELECT feeding the INSERT yields no row.
    //
    // An EXPIRED row with the key — a client reusing a jti after its first
    // document expired, before the sweep — is REPLACED, which is what "until it
    // would have expired" means. Two concurrent claims for one key: the second
    // waits on the first's uncommitted row, then sees a live conflict and
    // updates nothing. The cap's count is not under a lock, so two claims at
    // the edge can put the realm one or two over; the cap bounds a table, and a
    // replay is what the key bounds.
    //
    // Only on the no-row answer is the store asked again, to say WHICH of the
    // two refusals it was and whose row it is — a refusal is the uncommon case
    // and an accepted assertion costs one round trip.
    claimUsedAssertion: function (row, opts) {
      log.debug("Entering claimUsedAssertion().");
      if (small) {
        log.debug("Leaving claimUsedAssertion(). Portable.");
        return small.claimUsedAssertion(row, opts);
      }
      const now = Number(opts.now);
      const cap = Number(opts.cap);
      log.debug("Leaving claimUsedAssertion().");
      return pool.query(
        'INSERT INTO sts_used_assertions (realm, key, format, used_as, ' +
        'issuer, identifier, client_id, subject, state, reservation, origin, ' +
        'used_at, spent_at, expires_at) ' +
        'SELECT $1::text, $2::text, $3::text, $4::text, $5::text, $6::text, ' +
        '$7::text, $8::text, $9::text, $10::text, $11::text, $12::bigint, ' +
        '$13::bigint, $14::bigint ' +
        'WHERE (SELECT count(*) FROM sts_used_assertions ' +
        '       WHERE realm = $1::text AND expires_at >= $15::bigint) ' +
        '      < $16::bigint ' +
        'ON CONFLICT (realm, key) DO UPDATE SET ' +
        'format = EXCLUDED.format, used_as = EXCLUDED.used_as, ' +
        'issuer = EXCLUDED.issuer, identifier = EXCLUDED.identifier, ' +
        'client_id = EXCLUDED.client_id, subject = EXCLUDED.subject, ' +
        'state = EXCLUDED.state, reservation = EXCLUDED.reservation, ' +
        'origin = EXCLUDED.origin, used_at = EXCLUDED.used_at, ' +
        'spent_at = EXCLUDED.spent_at, expires_at = EXCLUDED.expires_at ' +
        'WHERE sts_used_assertions.expires_at < $15::bigint ' +
        'RETURNING key',
        [row.realm, row.key, row.format, row.use, row.issuer, row.identifier,
         row.clientId, row.subject, row.state, row.reservation, row.origin,
         row.usedAt, row.spentAt, row.expiresAt, now, cap]
      ).then(function (r) {
        if (r.rowCount) {
          return { claimed: true };
        }
        return Promise.all([
          pool.query(
            'SELECT format, used_as, issuer, identifier, client_id, subject, ' +
            'state, origin, used_at, spent_at, expires_at ' +
            'FROM sts_used_assertions ' +
            'WHERE realm = $1 AND key = $2 AND expires_at >= $3',
            [row.realm, row.key, now]),
          pool.query(
            'SELECT count(*) AS live FROM sts_used_assertions ' +
            'WHERE realm = $1 AND expires_at >= $2', [row.realm, now])
        ]).then(function (answers) {
          const found = answers[0].rows[0];
          const live = Number((answers[1].rows[0] || {}).live) || 0;
          return { claimed: false, live: live,
                   existing: found ? usedRowFrom(found) : null };
        });
      });
    },

    // A reservation becomes `spent` when its response finished with a 2xx, and
    // is DELETED otherwise. Both are pinned to the reservation, so a claim that
    // outlived its row (it expired and somebody else's replaced it) cannot
    // settle a row that is not its own.
    settleUsedAssertion: function (realm, key, reservation, spent, at) {
      log.debug("Entering settleUsedAssertion(). spent=" + spent);
      if (small) {
        log.debug("Leaving settleUsedAssertion(). Portable.");
        return small.settleUsedAssertion(realm, key, reservation, spent, at);
      }
      log.debug("Leaving settleUsedAssertion().");
      return (spent
        ? pool.query(
            'UPDATE sts_used_assertions SET state = \'spent\', ' +
            'spent_at = $4 WHERE realm = $1 AND key = $2 AND reservation = $3',
            [realm, key, reservation, Number(at)])
        : pool.query(
            'DELETE FROM sts_used_assertions WHERE realm = $1 AND key = $2 ' +
            'AND reservation = $3 AND state = \'reserved\'',
            [realm, key, reservation])
      ).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // The transaction registry (#2447). Both engines; the portable module
    // holds the statements. These names are what `clusterStore()` publishes
    // and what `GLOBAL_METHODS` sends to the writer.
    insertTransaction: function (row) {
      log.debug("Entering insertTransaction().");
      log.debug("Leaving insertTransaction().");
      return transactions.insertTransaction(row);
    },
    redeemTransaction: function (bind) {
      log.debug("Entering redeemTransaction().");
      log.debug("Leaving redeemTransaction().");
      return transactions.redeemTransaction(bind);
    },
    settleTransaction: function (idHash, redemptionId, outcome) {
      log.debug("Entering settleTransaction().");
      log.debug("Leaving settleTransaction().");
      return transactions.settleTransaction(idHash, redemptionId, outcome);
    },
    revokeTransaction: function (statusHash, realm, clientId, subject) {
      log.debug("Entering revokeTransaction().");
      log.debug("Leaving revokeTransaction().");
      return transactions.revokeTransaction(statusHash, realm, clientId,
                                            subject);
    },
    readByIdHash: function (idHash) {
      log.debug("Entering readByIdHash().");
      log.debug("Leaving readByIdHash().");
      return transactions.readByIdHash(idHash);
    },
    readByStatusHash: function (statusHash) {
      log.debug("Entering readByStatusHash().");
      log.debug("Leaving readByStatusHash().");
      return transactions.readByStatusHash(statusHash);
    },
    expireTransactions: function () {
      log.debug("Entering expireTransactions().");
      log.debug("Leaving expireTransactions().");
      return transactions.expireTransactions();
    },
    purgeTransactionBodies: function (retentionMs) {
      log.debug("Entering purgeTransactionBodies().");
      log.debug("Leaving purgeTransactionBodies().");
      return transactions.purgeTransactionBodies(retentionMs);
    },
    purgeTransactionTombstones: function (retentionMs) {
      log.debug("Entering purgeTransactionTombstones().");
      log.debug("Leaving purgeTransactionTombstones().");
      return transactions.purgeTransactionTombstones(retentionMs);
    },
    countLiveTransactions: function (realm, limit) {
      log.debug("Entering countLiveTransactions().");
      log.debug("Leaving countLiveTransactions().");
      return transactions.countLiveTransactions(realm, limit);
    },
    trimTransactionTombstones: function (keep) {
      log.debug("Entering trimTransactionTombstones().");
      log.debug("Leaving trimTransactionTombstones().");
      return transactions.trimTransactionTombstones(keep);
    },
    retirePendingTransactions: function (olderThanMs) {
      log.debug("Entering retirePendingTransactions().");
      log.debug("Leaving retirePendingTransactions().");
      return transactions.retirePendingTransactions(olderThanMs);
    },

    // ONE LIVE ROW BY ITS KEY, or null — `used_assertions.peek()`, the look an
    // RFC 9101 request object gets on each pass through the authorization
    // endpoint before it is claimed (#35). A read and nothing else: the claim
    // above is what decides.
    findUsedAssertion: function (realm, key, nowMs) {
      log.debug("Entering findUsedAssertion(). realm=" + realm);
      if (small) {
        log.debug("Leaving findUsedAssertion(). Portable.");
        return small.findUsedAssertion(realm, key, nowMs);
      }
      log.debug("Leaving findUsedAssertion().");
      return pool.query(
        'SELECT format, used_as, issuer, identifier, client_id, subject, ' +
        'state, origin, used_at, spent_at, expires_at ' +
        'FROM sts_used_assertions ' +
        'WHERE realm = $1 AND key = $2 AND expires_at >= $3',
        [realm, key, Number(nowMs)]
      ).then(function (r) {
        return r.rows[0] ? usedRowFrom(r.rows[0]) : null;
      });
    },

    // One page of one realm's unexpired rows, newest first, with the count that
    // matched and the realm's live total. The search is a substring over the
    // four text columns a reader would paste into it, with `strpos` rather
    // than `LIKE` so that a `%` or `_` in somebody's jti is a character and not
    // a pattern.
    listUsedAssertions: function (realm, opts) {
      log.debug("Entering listUsedAssertions(). realm=" + realm);
      if (small) {
        log.debug("Leaving listUsedAssertions(). Portable.");
        return small.listUsedAssertions(realm, opts);
      }
      const o = opts || {};
      const now = Number(o.now);
      const where = 'WHERE realm = $1 AND expires_at >= $2 ' +
        'AND ($3 = \'\' OR format = $3) AND ($4 = \'\' OR used_as = $4) ' +
        'AND ($5 = \'\' OR state = $5) ' +
        'AND ($6 = \'\' OR strpos(lower(issuer || \' \' || identifier || ' +
        '\' \' || client_id || \' \' || subject), lower($6)) > 0)';
      const params = [realm, now, o.format || '', o.use || '', o.state || '',
                      o.q || ''];
      log.debug("Leaving listUsedAssertions().");
      return Promise.all([
        pool.query(
          'SELECT format, used_as, issuer, identifier, client_id, subject, ' +
          'state, origin, used_at, spent_at, expires_at ' +
          'FROM sts_used_assertions ' + where +
          ' ORDER BY used_at DESC LIMIT $7 OFFSET $8',
          params.concat([Number(o.limit) || 50, Number(o.offset) || 0])),
        pool.query('SELECT count(*) AS total FROM sts_used_assertions ' + where,
                   params),
        pool.query(
          'SELECT count(*) AS live FROM sts_used_assertions ' +
          'WHERE realm = $1 AND expires_at >= $2', [realm, now])
      ]).then(function (answers) {
        return {
          rows: answers[0].rows.map(usedRowFrom),
          total: Number((answers[1].rows[0] || {}).total) || 0,
          live: Number((answers[2].rows[0] || {}).live) || 0
        };
      });
    },

    // A finished report's bytes (#956). Upserted: a retry of the same job
    // replaces the artifact rather than leaving the first one.
    putReportArtifact: function (row) {
      log.debug("Entering putReportArtifact().");
      if (small) {
        log.debug("Leaving putReportArtifact(). Portable.");
        return small.putReportArtifact(row);
      }
      log.debug("Leaving putReportArtifact().");
      return pool.query(
        'INSERT INTO sts_report_artifacts (realm, job_id, bytes, sha256, ' +
        'media_type, created_at) VALUES ($1, $2, $3, $4, $5, $6) ' +
        'ON CONFLICT (realm, job_id) DO UPDATE SET ' +
        'bytes = EXCLUDED.bytes, sha256 = EXCLUDED.sha256, ' +
        'media_type = EXCLUDED.media_type, ' +
        'created_at = EXCLUDED.created_at',
        [row.realm, row.jobId, row.bytes, row.sha256, row.mediaType,
         Number(row.createdAt)]
      );
    },

    // A finished report's pieces (#1045), with the row that says how many
    // there are, in ONE transaction: a reader sees the old artifact or the
    // whole new one. The pieces arrive as an async iterable — read from the
    // build file and sealed one at a time — so the transaction is run once
    // and never retried: the iterable cannot be read twice. A failure is
    // the job's, which says so.
    putReportArtifactPieces: function (row, pieces) {
      log.debug("Entering putReportArtifactPieces().");
      if (small) {
        log.debug("Leaving putReportArtifactPieces(). Portable.");
        return small.putReportArtifactPieces(row, pieces);
      }
      log.debug("Leaving putReportArtifactPieces().");
      return transactionOnce(async function (client) {
        await client.query(
          'DELETE FROM sts_report_artifact_pieces WHERE realm = $1 AND ' +
          'job_id = $2', [row.realm, row.jobId]);
        let seq = 0;
        for await (const piece of pieces) {
          await client.query(
            'INSERT INTO sts_report_artifact_pieces (realm, job_id, seq, ' +
            'bytes) VALUES ($1, $2, $3, $4)',
            [row.realm, row.jobId, seq, piece]);
          seq += 1;
        }
        const marker = Buffer.from(String(row.prefix) + seq + ':' +
          Number(row.size), 'utf8');
        await client.query(
          'INSERT INTO sts_report_artifacts (realm, job_id, bytes, sha256, ' +
          'media_type, created_at) VALUES ($1, $2, $3, $4, $5, $6) ' +
          'ON CONFLICT (realm, job_id) DO UPDATE SET ' +
          'bytes = EXCLUDED.bytes, sha256 = EXCLUDED.sha256, ' +
          'media_type = EXCLUDED.media_type, ' +
          'created_at = EXCLUDED.created_at',
          [row.realm, row.jobId, marker, row.sha256, row.mediaType,
           Number(row.createdAt)]);
        return seq;
      });
    },

    getReportArtifactPiece: function (key) {
      log.debug("Entering getReportArtifactPiece().");
      if (small) {
        log.debug("Leaving getReportArtifactPiece(). Portable.");
        return small.getReportArtifactPiece(key);
      }
      log.debug("Leaving getReportArtifactPiece().");
      return pool.query(
        'SELECT bytes FROM sts_report_artifact_pieces WHERE realm = $1 ' +
        'AND job_id = $2 AND seq = $3',
        [key.realm, key.jobId, Number(key.seq)]
      ).then(function (r) {
        const found = r.rows[0];
        return found ? found.bytes : null;
      });
    },

    getReportArtifact: function (key) {
      log.debug("Entering getReportArtifact().");
      if (small) {
        log.debug("Leaving getReportArtifact(). Portable.");
        return small.getReportArtifact(key);
      }
      log.debug("Leaving getReportArtifact().");
      return pool.query(
        'SELECT bytes, sha256, media_type, created_at FROM ' +
        'sts_report_artifacts WHERE realm = $1 AND job_id = $2',
        [key.realm, key.jobId]
      ).then(function (r) {
        const found = r.rows[0];
        if (!found) {
          return null;
        }
        return {
          bytes: found.bytes,
          sha256: found.sha256,
          mediaType: found.media_type,
          createdAt: Number(found.created_at)
        };
      });
    },

    deleteReportArtifact: function (key) {
      log.debug("Entering deleteReportArtifact().");
      if (small) {
        log.debug("Leaving deleteReportArtifact(). Portable.");
        return small.deleteReportArtifact(key);
      }
      log.debug("Leaving deleteReportArtifact().");
      // The pieces and the row in one statement (#1045), so neither is
      // left without the other.
      return pool.query(
        'WITH pieces AS (DELETE FROM sts_report_artifact_pieces ' +
        'WHERE realm = $1 AND job_id = $2) ' +
        'DELETE FROM sts_report_artifacts WHERE realm = $1 AND job_id = $2',
        [key.realm, key.jobId]
      );
    },

    purgeUsedAssertions: function (nowMs) {
      log.debug("Entering purgeUsedAssertions().");
      if (small) {
        log.debug("Leaving purgeUsedAssertions(). Portable.");
        return small.purgeUsedAssertions(nowMs);
      }
      log.debug("Leaving purgeUsedAssertions().");
      return pool.query('DELETE FROM sts_used_assertions WHERE expires_at < $1',
                        [Number(nowMs)])
        .then(function (r) {
          return r.rowCount || 0;
        });
    },

    removeUsedAssertions: function (realm) {
      log.debug("Entering removeUsedAssertions(). realm=" + realm);
      if (small) {
        log.debug("Leaving removeUsedAssertions(). Portable.");
        return small.removeUsedAssertions(realm);
      }
      log.debug("Leaving removeUsedAssertions().");
      return pool.query('DELETE FROM sts_used_assertions WHERE realm = $1',
                        [realm])
        .then(function (r) {
          return r.rowCount || 0;
        });
    },

    // Rows older than the retention window. Returns HOW MANY, because the one
    // caller logs it and a purge that reported nothing would leave an operator
    // unable to tell "it worked" from "there was nothing to do".
    // THE TOMBSTONES OF ENDED ROWS, older than `beforeMs` (2026-09-14, #46).
    // A tombstone must outlive every copy of its row a node could still write
    // back; `persistence_minted.js` asks with `persistence.mintedRetention`,
    // which is also the most a restored row can be. One statement on the pool
    // and idempotent, so any node may run it.
    //
    // `options.limit` BOUNDS THE ONE STATEMENT (#1313), chosen and deleted
    // by ctid as purgeExpiredMinted() does; the tombstone jobs of a store
    // deployed as cells batch with it, one tier at a time. Without it the
    // statement is the one it always was, which is what a single-database
    // store still runs.
    purgeTombstones: function (beforeMs, options) {
      log.debug('Entering the postgres driver purgeTombstones().');
      const limit = Math.floor(Number(options && options.limit) || 0);
      log.debug("Leaving purgeTombstones().");
      return (mintedStatements
        ? mintedStatements.purgeTombstones(beforeMs, limit > 0 ? limit : 0)
        : limit > 0 ? pool.query(
        'DELETE FROM sts_minted WHERE ctid = ANY(ARRAY(SELECT ctid FROM ' +
        'sts_minted WHERE body = $1 AND written_at < ' +
        'to_timestamp($2 / 1000.0) LIMIT ' + limit + '))',
        [TOMBSTONE, Number(beforeMs)]
      ) : pool.query(
        'DELETE FROM sts_minted WHERE body = $1 AND ' +
        'written_at < to_timestamp($2 / 1000.0)',
        [TOMBSTONE, Number(beforeMs)]
      )).then(function (r) {
        return r.rowCount || 0;
      });
    },

    // EVERY ROW OLDER THAN `beforeMs`, of every store. Right only for the
    // ephemeral-key clear, where nothing in the table can be opened anyway;
    // the ordinary deleting is purgeExpiredMinted()'s (#333).
    purgeMinted: function (beforeMs) {
      log.debug('Entering the postgres driver purgeMinted(). before=' +
                beforeMs);
      log.debug("Leaving purgeMinted().");
      return (mintedStatements ? mintedStatements.purgeMinted(beforeMs)
        : pool.query(
        'DELETE FROM sts_minted WHERE written_at < to_timestamp($1 / 1000.0)',
        [Number(beforeMs)]
      )).then(function (r) {
        log.debug('Leaving the postgres driver purgeMinted(). ' +
                  (r.rowCount || 0) + ' row(s).');
        return r.rowCount || 0;
      });
    },

    // -----------------------------------------------------------------------
    // ONE BATCH OF THE MINTED ROWS NOTHING WILL READ AGAIN (2026-09-28, #333),
    // for the `persistence.minted-expiry-purge` job. `kind` is one of:
    //
    //   'expired'  `expires_at` has passed `nowMs`. A tombstone is never one
    //              (its expiry is NULL; `purgeTombstones()` has it).
    //   'orphan'   the row's realm is neither the shared '' nor the default
    //              realm nor a row of `sts_realms`, and it was written before
    //              `orphanBeforeMs`. A realm removal already deletes its rows
    //              in the same transaction (saveDirectory()); what reaches
    //              here is a flush another process had in flight for it.
    //              THE GRACE IS FOR THE OTHER ORDER: a realm created on
    //              another node writes its minted rows and its registry row in
    //              two transactions, and a row whose registry row has not
    //              committed yet is not an orphan.
    //   'stale'    a `retain: 'age'` store's row with NO expiry, written
    //              before `staleBeforeMs` — the retention rule the restore
    //              used to apply by deleting at every start.
    //
    // At most `limit` rows, chosen by ctid and deleted by ctid, so each batch
    // is one short statement and a row rewritten between the two (a renewal)
    // has a new ctid and is left alone. Returns how many went.
    // -----------------------------------------------------------------------
    purgeExpiredMinted: function (kind, options) {
      log.debug('Entering the postgres driver purgeExpiredMinted(). ' + kind);
      const o = options || {};
      const limit = Math.max(1, Math.floor(Number(o.limit) || 1000));
      let where = '';
      let binds = [];
      if (kind === 'expired') {
        where = 'expires_at IS NOT NULL AND expires_at <= $1';
        binds = [Number(o.nowMs)];
      } else if (kind === 'orphan' && Array.isArray(o.realms)) {
        // The realms named by the caller: the tiered driver's, read from
        // the GLOBAL registry, because this database's own `sts_realms` is
        // not the registry when it is a cell's (#360).
        where = 'realm <> \'\' AND realm <> $1 AND written_at < ' +
                'to_timestamp($2 / 1000.0) AND NOT (realm = ANY($3::text[]))';
        binds = [String(o.defaultRealm || 'default'),
                 Number(o.orphanBeforeMs), o.realms.map(String)];
      } else if (kind === 'orphan') {
        where = 'realm <> \'\' AND realm <> $1 AND written_at < ' +
                'to_timestamp($2 / 1000.0) AND NOT EXISTS (SELECT 1 FROM ' +
                'sts_realms r WHERE r.id = sts_minted.realm)';
        binds = [String(o.defaultRealm || 'default'),
                 Number(o.orphanBeforeMs)];
      } else if (kind === 'stale') {
        const handles = Array.isArray(o.handles) ? o.handles.map(String) : [];
        if (!handles.length || !(Number(o.staleBeforeMs) > 0)) {
          log.debug("Leaving purgeExpiredMinted(). No stale rule.");
          return Promise.resolve(0);
        }
        where = 'expires_at IS NULL AND body <> $1 AND handle = ' +
                'ANY($2::text[]) AND written_at < to_timestamp($3 / 1000.0)';
        binds = [TOMBSTONE, handles, Number(o.staleBeforeMs)];
      } else {
        log.debug("Leaving purgeExpiredMinted(). Unknown kind.");
        return Promise.reject(new Error('purgeExpiredMinted(): unknown kind ' +
                                        String(kind)));
      }
      log.debug("Leaving purgeExpiredMinted().");
      return (mintedStatements
        ? mintedStatements.purgeExpiredMinted(kind, o, limit)
        : pool.query(
        'DELETE FROM sts_minted WHERE ctid = ANY(ARRAY(SELECT ctid FROM ' +
        'sts_minted WHERE ' + where + ' LIMIT ' + limit + '))',
        binds
      )).then(function (r) {
        return r.rowCount || 0;
      });
    }
  };
  // NO NUDGE WHERE THE PORTABLE STATEMENTS RUN (#677): MariaDB has no
  // LISTEN/NOTIFY, and the portable mode proves its code on PostgreSQL, so
  // the driver offers no `watchChanges()` there and the replication module
  // polls (`intervalMs()`). `announce()` sends nothing either.
  if (portable) {
    delete api.watchChanges;
  }
  // NO BRIDGE THREAD ON MARIADB (#677): `common/sync_query_thread.ts` builds
  // a `pg` connection inside its worker, so the windowed directory and the
  // on-demand minted reader are PostgreSQL's, and without `bridgeConnection()`
  // persistence.js holds those stores whole instead.
  if (engine !== 'postgres') {
    delete api.bridgeConnection;
    // SAID, not only absent (#677): a driver without the method may be a
    // test's stub, and the session window must tell "no bridge here" from
    // that (`persistence_minted.lendsNoBridge()`, `authn/session_window.ts`).
    // @ts-ignore a property added to this engine's driver only
    api.lendsNoBridge = true;
  }

  /**
   * Replaces each named method of a driver with one that runs it as an
   * operation of `store_metrics.js`, answering what it answered.
   *
   * @param target - the driver
   * @param kinds - method name to the kind it is measured as
   */
  function measureOperations(target, kinds) {
    log.debug("Entering measureOperations().");
    Object.keys(kinds).forEach(function (name) {
      const inner = target[name];
      if (typeof inner !== 'function') {
        return;
      }
      target[name] = function () {
        const self = this;
        const args = arguments;
        return storeMetrics.measure(kinds[name], function () {
          return inner.apply(self, args);
        });
      };
    });
    log.debug("Leaving measureOperations().");
  }

  // WHAT A KEY ROW AND A MINTED WRITE COST THE STORE (#1590 P0): each call
  // is one operation of `store_metrics.js`, counted with every connection,
  // statement and retry it asked for — on either engine, because the
  // portable statements run inside the same call. Wrapped here, once, rather
  // than in each body, so no exit of a body can leave its measure open.
  measureOperations(api, { saveKeys: 'keyRow', mergeKeys: 'keyRow',
                           deleteKeys: 'keyRow',
                           saveMinted: 'mintedFlush' });
  return api;
}

// ---------------------------------------------------------------------------
// WHAT THIS DRIVER MAKES TRUE FOR SEVERAL NODES (#46 section 3), at require
// time — which is before `cluster.gate()` reads the table, because
// `persistence.openStore()` requires this module to create the driver it then
// hands the gate.
//
//   * `store.no-foreign-deletes` — `saveRealms()` and `saveOverrides()` write
//     a delta and delete only what the writer removed; `saveDirectory()`
//     deletes a realm's rows only for a realm `persistence.js` removed here.
//   * `directory.concurrent-writes` — `saveDirectory()` merges each entry with
//     the row as it is now (`directory_merge.js`) and keeps the first of two
//     adds; `persistence.js` applies what the store decided; the create doors
//     claim their names across nodes (`ldap/directory_create_claims.ts`).
// ---------------------------------------------------------------------------
capabilities.provide('store.no-foreign-deletes');
capabilities.provide('directory.concurrent-writes');

// The routes whose answers carry the database namespace's prose (#543): the
// probes' sentences, which `GET /admin-api/database` carries as each
// probe's `what`.
const PROSE_ROUTES = ['/admin-api/database'];

// No log line, for `poolMax()`'s reason: this module's logger arrives with
// create(), and the namespace is extracted without one.
/**
 * Extracts this module's part of the database namespace (#543 phase 2b):
 * what each catalog probe asks. A probe's `group` is not harvested: it is
 * the heading `admin-ui/web_database.ts` files it under, and that table is
 * the renderer's.
 *
 * @returns key → English
 */
function prose() {
  // LAZILY, for `persistence.js`'s reason: this driver is loaded by it.
  return require('../common/server_prose').harvest('postgres.probes',
    METRIC_PROBES, ['what']);
}

/**
 * The postgres persistence driver: the shared store, and the change log that
 * several processes coordinate through.
 *
 * Selected by `persistence.mode=postgres`. The schema tables and the metric
 * probes are exported for the tests.
 * @namespace
 */
module.exports = {
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose,
  create: create,
  // For `tests/database_metrics.js`, which checks that every probe is
  // GROUPED into a section the page actually draws — a probe in a group the
  // renderer has no heading for is collected on every render and shown to
  // nobody, and that is an error nowhere.
  METRIC_PROBES: METRIC_PROBES,
  CHANNEL: CHANNEL,
  SCHEMA: SCHEMA,
  SCHEMA_ROUTINES: SCHEMA_ROUTINES,
  LOCK_FOR_BACKFILL: LOCK_FOR_BACKFILL,
  COUNTS_BACKFILL: COUNTS_BACKFILL,
  DEK_COUNTS_BACKFILL: DEK_COUNTS_BACKFILL,
  SCHEMA_OBJECTS: SCHEMA_OBJECTS,
  SCHEMA_COLUMNS: SCHEMA_COLUMNS,
  SCHEMA_UPGRADES: SCHEMA_UPGRADES,
  COUNT_SHARDS: COUNT_SHARDS,
  SCHEMA_RETIRED: SCHEMA_RETIRED,
  SCHEMA_RELOPTIONS: SCHEMA_RELOPTIONS,
  GIN_DIRECT: GIN_DIRECT,
  SCHEMA_VERSION: SCHEMA_VERSION,
  // The minted flush as one statement (#820), for the tests' `pg` doubles
  // (`tests/tools/minted_flush_double.js`), which play it by its layout.
  MINTED_FLUSH: MINTED_FLUSH,
  MINTED_FLUSH_LAYOUT: MINTED_FLUSH_LAYOUT,
  // The change log's density check at open (#677), for
  // `tests/change_log_jump.js`.
  checkChangeLogDense: checkChangeLogDense,
  poolMax: poolMax,
  // What `pg` is given for a connection string (#98): for
  // `persistence/cell_convert.js`, which dials the service's databases
  // without being the service.
  dialOptions: dialOptions
};
