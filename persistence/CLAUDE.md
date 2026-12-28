# CLAUDE.md — `persistence/`

**The tables and indexes are written in `models/persistence/*.tsp` since #1390**, and
`SCHEMA_OBJECTS` in each driver is what the build generates from them. So is
`SCHEMA_COLUMNS`, the columns added after a table first shipped (`@column(#{added:
true})`); the other upgrades (`SCHEMA_UPGRADES`, the routines) are still written in
the driver, because a change of key is a step between two versions.

## What is in here

| File | What it is |
|---|---|
| `persistence.js` | The driver interface, the mode selection, the diff, the flush scheduler, the restore, the appliers, and the status object three surfaces render. A LIBRARY — it registers no route. |
| **`write_scope.js`** | **Which request wrote which key, and the previous value a refused request is put back to** (#1590, #2454): the per-request record the barrier runs work inside, the image taken before a write, and the drops it is asked about; since #1590 P1 a UNIT OF WORK with savepoints, dependencies and an after-commit queue. A LEAF. See *A DROPPED VALUE FAILS THE REQUEST THAT WROTE IT* and *ONE BUSINESS OPERATION IS ONE UNIT OF WORK*. |
| `persistence_ldif.js` | The `ldif` driver, and the RFC 2849 codec under it. `tests/ldif_codec.js` guards the codec. It deliberately has NO `loadMinted`/`saveMinted`/`purgeMinted`, and the absence is the answer — see below. |
| **`store_metrics.js`** | **What a write costs the store, counted** (#1590 P0): transactions, round trips, retries, connections, and connection-hold and pool-wait time, counted at `knex_store.js`'s pool against the operation that asked for the connection (`flush`, `mintedFlush`, `keyRow`, else `other`), and reported as `status().flush`. A LEAF. See *WHAT A WRITE COSTS THE STORE* below. |
| **`knex_store.js`** | **The one door to PostgreSQL** (#326, 2026-10-19): every connection this service makes to its store — the driver's pools, its liveness and LISTEN connections, the directory bridge's thread, `bulk_import.js`, `cell_convert.js`, the tests that dial a database — is made by a Knex instance here, and nothing else requires `pg`. See *Knex is the one door* below. |
| `persistence_postgres.js` | The `postgres` driver: seven tables, one transaction per flush, and a `pg_notify` that something listens to now. The seventh, `sts_used_assertions` (2026-09-13), is written by ATOMIC CLAIM rather than by the flush — see below. **`sts_keys` is written by `mergeKeys()` since 2026-09-14 (#46)** — the row locked, the caller's merge decides, a change row only when it moved — and `loadKey()` reads one row; `common/CLAUDE.md` argues it. |
| **`persistence_minted.js`** | **What this process MINTS, written down — in product mode, and nowhere else** (2026-09-06). The registry of declared stores, the journal, the seal, the restore. A LIBRARY that is HANDED its driver, which is what lets `tests/minted_persistence.js` drive the whole of it against a stub. |
| **`directory_merge.js`** | **One directory entry written by two nodes** (2026-09-14, #46 section 3): the three-way merge (base = the shadow, mine = live, theirs = the row under `FOR UPDATE`) the postgres driver writes a directory upsert through, and `persistence.js` applies again to a write that raced the flush or a replicated row. A LEAF with no requires. See *Several nodes writing one row* below. |
| **`persistence_replication.js`** | **Several processes against one store** (2026-09-06). The change-log poller, the `LISTEN` client, and the fan-in for the counters. A LIBRARY, handed its driver and its appliers; `tests/replication.js` drives it against a stub. |
| **`bulk_import.js`**, **`ldif_stream.js`** | **The bulk directory import** (#629, 2026-10-14): people from an LDIF file straight into `sts_ldap_entries`, offline, thousands a second. A TOOL — no route, nothing requires it. See *THE BULK IMPORT* below; `docs/v1.3.x/bulk-import.md` is the operator's page. |

## THE METRICS SURFACE, AND THE PROCESS EXIT IT EXPOSED (2026-09-11)

`/admin/database` reports everything PostgreSQL will say about itself, and the
state of the schema this service owns in it. **`persistence_postgres.js` owns
the statements and the console owns none of them**, which is the whole
layering: `admin-ui/` must never hold a connection string — it is a credential
— and must never require `pg` or `knex`, dependencies only this mode needs and
which this directory takes care to require lazily. The console asks
`persistence.databaseMetrics()`, that routes to the active driver, and only a
driver that HAS a database answers.

**`METRIC_PROBES` IS A TABLE AND EVERY ENTRY IS A `SELECT`.** There is no query
box on that page and there must never be one: the role this service dials with
holds INSERT, UPDATE and DELETE on seven tables, so a console that could hand it
a statement would be a console that could empty the directory. Nothing in any
probe is composed from anything a request carries, and
`tests/database_metrics.js` asserts that against the SQL rather than trusting
it — no write verb, no statement separator, no parameter.

**THE STATISTICS VIEWS ARE ASKED FOR ALL THEIR COLUMNS**, which is
`crypto_metadata.js`'s rule one layer out: the shape is the SERVER's and it
moves between major versions. Measured on the two this repository has met —
`pg_stat_bgwriter` has ELEVEN columns on PostgreSQL 16 and FOUR on 18, when the
checkpoint counters moved to `pg_stat_checkpointer`, a view that does not exist
before 17; `pg_stat_wal` nine and five; `pg_stat_database` twenty-eight and
thirty. A probe naming its columns would be wrong on every server but the one
somebody tested, and wrong in the way that reads as a blank cell.

**EVERY PROBE IS RUN, TIMED AND CAUGHT SEPARATELY.** The role is `sts_app` and
not `pg_monitor`; which views that narrows depends on the server version and on
the operator's grants, so one rejection must cost one row on the page rather
than the page. The SQLSTATE is reported beside the message because `42P01` (no
such relation — an older server) and `42501` (insufficient privilege) are
completely different things to do about. **One answer is narrowed WITHOUT
failing**, which is worse and is called out on the page: `pg_stat_activity`
shows another role's backend as a ROW with `state` null and `query` set to the
literal string `<insufficient privilege>` — a value, not an error, which
anything that did not know would draw as somebody's SQL.

### A CHECKED-OUT CLIENT HAD NO ERROR LISTENER, AND THAT WAS A PROCESS EXIT

**This is the defect the metrics work found and it was in the WRITE PATH, not
in the new code.** `pool.on('error')` in this driver covers a client that dies
while IDLE IN THE POOL and its comment is right about why that matters — a mock
identity service must not exit because a database restarted. It does not cover
a client that is CHECKED OUT, and that is not an oversight in this file: it is
what `pg-pool` does. `_acquireClient()` calls
`client.removeListener('error', idleListener)` as it hands the client over,
because from that moment the borrower owns it.

So a connection that died while somebody held it emitted `'error'` on an
EventEmitter with no listener, and node's rule for that is to throw. Measured:
`docker stop` on the database while a page was reading from it exited the
process with `Unhandled 'error' event ... 57P01 terminating connection due to
administrator command`.

**`withTransaction()` has borrowed a client for every flush since this driver
was written**, so a database restarted during one took the service with it —
the failure was simply far rarer than a page somebody opens. `guardClient()`
wraps both call sites and removes its listener before release; leaving it
attached would leak one per checkout onto a client the pool reuses (node warns
at eleven) and would sit beside the idle listener pg puts back, reporting one
dead connection twice.

**The rule it leaves**: in this driver, anything that calls `pool.connect()`
owns that client's errors until it releases it. There are two such call sites
and a third would need this guard too.

**Since #326 the pool is Knex's, and it cannot bring the exit back**: Knex's
dialect gives every connection it makes a permanent `'error'` listener, so a
borrowed connection that dies always has one. `guardClient()` stays for the
REPORT (STS-STORE-0031, naming who held it), and the rule above stands for
the same reason. See *Knex is the one door*.


## WHAT A WRITE COSTS THE STORE, COUNTED (#1590 P0, 2026-12-11)

**#1590 moves a flush's writes into one transaction, and phase 4 is held to
numbers taken before it.** `store_metrics.js` takes them, and its header says
what is counted. Three rules here are easy to break by accident:

* **THE COUNT IS TAKEN AT THE POOL, NOT AT THE STATEMENT SITES.** Every
  statement either engine sends goes through `knex_store.js`'s `StorePool` and
  `StoreClient`. So a new statement is counted without anyone remembering to,
  and PostgreSQL and MariaDB are counted by the same lines. A test that
  replaces the layer with `tests/tools/store_double.js` replaces the counting
  too. `tests/persistence_status_shape.js` therefore counts through a Knex
  double under the real layer.
* **A CONNECTION IS COUNTED AGAINST THE OPERATION THAT ASKED FOR IT.** The
  scope is read from AsyncLocalStorage once, at `connect()`, and kept on the
  client, because another operation can run between a transaction's awaits. The
  measures are `persistence.flush()`, whose steps each run in
  `flushWork.within()`, and the driver's `saveKeys`, `mergeKeys`,
  `deleteKeys` (`keyRow`) and `saveMinted` (`mintedFlush`), wrapped once by
  `measureOperations()` at the end of `create()`. A step added to the flush
  chain that sends a statement goes inside `within()`. Otherwise its work
  counts as `other`.
* **THE NUMBERS ARE THE ANSWERING PROCESS'S.** Every request worker has its
  own pools. A baseline taken through `/admin-api/persistence` with request
  workers running sees one process's share. The baseline on #1590
  (2026-12-11) was taken with the work in one process: a product-mode
  service started with `STS_WORKERS_REQUEST_COUNT=0` against a database of
  its own, once on PostgreSQL and once on MariaDB, reading the counters
  before and after each operation.

## KNEX IS THE ONE DOOR TO POSTGRESQL (#326, 2026-10-19)

Phase 2 of rcbj's decision on #94 (2026-09-28): Knex is this service's one
database access layer. **`knex_store.js` is the only module that requires
`knex` for the store, and nothing in this repository requires `pg`** — Knex's
PostgreSQL dialect loads it as its driver. `tests/knex_store.js` holds both
by reading the tree (a test may still read a URL back through
`pg/lib/connection-parameters`, which dials nothing; phase 1's
`attribute-sources/attribute_source_drivers.ts` keeps Knex instances of its
own, over operators' databases, never folded into this one). **Still
PostgreSQL-only, and no behaviour changed.**

**What Knex owns**: the driver, the POOL (tarn, through
`client.acquireConnection()` / `releaseConnection()`), making, validating and
destroying a connection (the dialect's `acquireRawConnection()` /
`destroyRawConnection()`), and the `'error'` listener every connection it
makes carries.

**WHAT IT DOES NOT OWN IS THE SQL, AND THAT IS THE DECISION.** Every
statement here is node-postgres `$1`…`$n` text (`$n::type`,
`ANY($n::text[])`, `unnest($n::jsonb[])`), and several carry a `?` that is
PostgreSQL's — jsonb `?` and `?|` and a jsonpath filter's `?`
(`directory_queries.js`'s asked names, holders and `classesUnder()`, the
count trigger and backfill, `resealSealed()`). `knex.raw(sql, bindings)`
counts `?` as ITS placeholders: given `$n` text and an array it refuses
("Expected N bindings, saw 0"), and a literal `?` is read as a binding (`??`
as an identifier) unless escaped `\?`. Converting 186 statements to `?` and
escaping every operator would be a rewrite of the SQL, and four tests pin
that SQL (`EXPLAIN` of the builders' text in
`directory_parent_statistics.js` and `directory_resident_walk.js`, the DDL
against `postgres/schema.sql` in `postgres_schema.js`, one generated DELETE in
`cell_convert.js`). **So a statement goes to the connection Knex holds, as
text and values, exactly as it went to the connection `pg-pool` held**:
`StorePool.query()` and a checked-out `StoreClient.query()` are the dialect
connection's own `query(text, values)`. Every statement — LISTEN/NOTIFY,
`pg_advisory_xact_lock`, `ON CONFLICT`/`RETURNING`/`FOR UPDATE`, jsonb, the
`pg_stat` probes, the `SCHEMA_*` DDL `open()` runs for a missing object — is
raw SQL through Knex in that sense, and **no query builder is used**: one
that emits different SQL is a behaviour change, and `DB_NOW`'s
`clock_timestamp()` is not something a builder would keep. A builder call
added later is a new decision, not this one extended.

**THAT DECISION WAS TAKEN, FOR ORDINARY STATEMENTS ONLY (#677, rcbj
2026-11-03).** The store's SQL is now three tiers:

* **A, the builder.** An ordinary statement (equality and `IN`, order,
  limit, a plain insert, update, delete or first-writer-wins insert) is
  written ONCE with the Knex builder and compiled per engine by
  `sql_dialect.js`. Its compiler is a Knex with no connection, so a compiled
  statement is text and values that go to the held connection as above. A
  statement's engine pieces (the statement clock, a JSON cast) are the
  dialect's fragments, and `clock_timestamp()` is kept because the fragment
  IS `DB_NOW` (one copy, `sqlDialect.NOW.postgres`).
* **B, dialect text.** A statement that needs one engine's feature keeps
  hand-written text per engine; PostgreSQL's is the text it always was.
* **C, dialect code.** Where the design differs (triggers, GIN, LISTEN),
  `capabilities` says which, and the driver takes its fallback.

**A compiled statement carries its name**, `/* sts:<name> */` at the end. A
test's double answers it BY NAME, with the builder's parameter order (SET
values first, then the WHERE's, in the order written), never by its text,
whose quoting the compiler owns. A double matching a hand-written statement
by text is fine until that statement moves. The cluster family's ordinary
statements moved first (28 of them); the classification of all 293 is on
#677. Still no ORM and no ORM-level cache.

**THE PORTABLE COORDINATION STATEMENTS (#677, phase 2).** Every tier-B
statement of the cluster family — the claims, `claimMany()`, the leases, the
heartbeat, the counters, the rate windows, the budgets, the fences, the
origin takeover, the change readers, the trim and the join lock — has its
contract written a second time in `cluster_portable.js`, in builder
statements both engines run. The driver uses them when the engine is not
PostgreSQL, or when `persistence.sqlDialect` is `portable`; then it also
offers no `watchChanges()` and sends no `NOTIFY`, and the replication module
polls every second unless `persistence.pollInterval` is set. The join lock
is a row of `sts_cluster_locks` (schema version 30) locked FOR UPDATE.
**What portable mode covers on PostgreSQL**: the cluster family, the small
tables (`store_portable.js`) and minted state with the session index
(`minted_portable.js`). The directory and its counts, and risk, have MariaDB
forms that need MariaDB's schema (the key table, INET6), so on PostgreSQL
they always send PostgreSQL's text. `tests/cluster_portable.js` holds the
contracts, statically for MariaDB and against a real PostgreSQL when
`STS_TEST_POSTGRES_URL` is set; `./run-tests.sh --modes=cluster-portable`
runs the two-node mode on them (`tests/CLAUDE.md`).

**`persistence.mode=mariadb` (#677, phase 3).** The same driver with
`engine: 'mariadb'`: `knex_store.js` dials MariaDB through Knex's `mysql2`
client (an optional package, `STS_CLOUD_SDKS`) and answers in `pg`'s shape
(`runOn()`), with a session set up to read like PostgreSQL's
(`MARIADB_SESSION`: NO PAD binary collation, UTC, READ COMMITTED, strict mode
with `PIPES_AS_CONCAT`, `FOUND_ROWS`; NOT `NO_BACKSLASH_ESCAPES`, which
corrupted every bound string holding a quote because `mysql2` escapes on
the client). The schema is `mariadb/schema.sql` and its copy
`schema_mariadb.js` (`mariadb/CLAUDE.md`, `tests/mariadb_schema.js`).
`store_modes.js` is the one "is this a database" question. The engine has
no LISTEN/NOTIFY and no bridge thread: the change log is polled, and the
windowed directory and on-demand minted stores are held whole. **What runs
on MariaDB today**: the connection layer, the schema, and the coordination
statements (`cluster_portable.js`, proved against MariaDB 11.8 by
`tests/cluster_portable.js` section C), the embedded directory, minted state,
the small tables and risk (below). **Every family of the store now has its
MariaDB form.** Refused on MariaDB, each
for its own reason: cells, the bulk import, cell conversion, the directory
window, the risk installer.

**The smaller tables run on MariaDB (#677, phase 3b): `store_portable.js`**,
built where `cluster_portable.js` is and on the same rule — the realm
registry and settings, the keys (`mergeKeys()` included), the change rows
(`recordChanges()` keeps its counting and nudge and sends each chunk through
`insertChanges()`, on the caller's connection, so the directory and minted
flushes' transactions write them too), `latestBlockingChangeSeq()`,
`purgeChanges()`, the node snapshots, the used assertions and the report
artifacts. Every statement also runs on PostgreSQL's schema, so
`sqlDialect=portable` uses them there; PostgreSQL's native text is
unchanged. How each keeps its contract is in the file's header: a jsonb
merge is the row locked FOR UPDATE and merged in JavaScript; `RETURNING` and
a data-modifying CTE are statements in one transaction; an assertion is
still accepted once because the primary key decides (`INSERT IGNORE`), and a
keyed value too long for its column is refused (STS-STORE-0100) because
`INSERT IGNORE` would truncate it; MariaDB deadlocks are run again.
`replicaLagMs()` answers null on MariaDB (the account may not read replica
status). `seq` is dense on MariaDB as on PostgreSQL only while
`innodb_autoinc_lock_mode` is 1 and the increment 1 — the open-time check of
that is `checkChangeLogDense()`'s, still PostgreSQL's. `committedMark()` and
`committedSince()` send nothing and needed nothing. `tests/store_portable.js`:
A static, B the library on PostgreSQL, C on MariaDB 11.8 with the races
(twenty-five claims of one assertion, ten merges into one key row, ten
override deltas on one realm, ten change-row transactions), D through the
driver with `engine: 'mariadb'`.

**The risk engine's store runs on MariaDB (#677, phase 3b):
`risk_portable.js`**, every `risk*` method of the driver, built only when the
engine is not PostgreSQL — its statements are written for INET6, prefix text
and JSON lists, so `sqlDialect=portable` on PostgreSQL keeps this family's
native text, which is unchanged. A range lookup is still one descending seek
of the primary key, bounded to the address's family because INET6 sorts IPv4
(`::ffff:a.b.c.d`) inside IPv6: an IPv4 address finds only IPv4 ranges and an
IPv6 one only IPv6 ones (an IPv6 range inside `::ffff:0:0/96` cannot be told
from IPv4 here). A batch of dataset rows is `INSERT IGNORE`, every value
checked first and the batch refused whole (STS-STORE-0100, STS-STORE-0160)
because IGNORE would store a substitute; an action is claimed once by one
conditional `JSON_SET()` UPDATE; a standing's replaced level is read under its
row lock in a transaction; the ctid deletes are `DELETE … LIMIT n`; the
analytics are `SUM(CASE…)`, `JSON_TABLE()`, window `PERCENTILE_DISC()`, `DIV`
and `WITH ROLLUP`; a `real` is read through DOUBLE at its shortest float
spelling. The tally pool has no asynchronous commit on MariaDB. The header
argues each. `tests/risk_portable.js`: A static, C on MariaDB 11.8 with the
races (eight beginnings of one version, twenty sign-ins counted, ten claims of
one action, five first standings, two stalled-import sweeps) and the seek's
EXPLAIN, D `risk/risk_store`'s RiskStore over the driver with `engine:
'mariadb'`.

**Opening a MariaDB store and `/admin/database` on it (#677, phase 3b).**
`open()` hands a MariaDB store to `open_mariadb.js`: what exists is asked of
`information_schema` for the current database, a missing object is created
from `schema_mariadb.js` (the application role may not, and is refused
STS-STORE-0029 naming `mariadb/schema.sql`; MariaDB 11.8 refuses such a role
even `CREATE … IF NOT EXISTS` on an object that exists, so existence is
asked first), there is no transaction (MariaDB commits DDL on its own), the
one older shape brought forward is a column the model marks `added` (the
first, #1590 P5's `sts_changes.txn`, refused to that role in the same way),
the change log's density is
`auto_increment_increment = 1` with `innodb_autoinc_lock_mode` 0 or 1
(STS-STORE-0091), and the version row is recorded. `metrics()` sends
`metrics_mariadb.js`'s probes under `max_statement_time`, the same groups
and, where MariaDB keeps the same quantity, PostgreSQL's column names, so the
page derives the same numbers; an index with no scan count is not called
unused. `tests/open_mariadb.js` and `tests/database_metrics.js` hold both,
every probe run as the least-privilege role against MariaDB 11.8.

**What this service mints, on MariaDB (#677, phase 3b).** Every statement of
the minted family — `loadMinted` (its filter still required),
`loadMintedKeys`, the reads by key, the minted index and its completion mark,
`backfillMintedExpiry`, the session index's repairs and backfill pages, the
purges, and the async questions of `minted_queries.js` and
`session_queries.js` (a MariaDB twin per statement; PostgreSQL's text is
unchanged) — is `minted_portable.js` there, and under `sqlDialect=portable`
on PostgreSQL. **The minted flush is a transaction there, not
`MINTED_FLUSH`**: `withTransaction()` (the fence first, the change rows
counted at COMMIT), then every existing row locked FOR UPDATE in (handle,
realm, key) order and its body read, the merges made under that lock (so no
compare-and-set), the tombstone rule judged on the locked row, the writes in
key order, the side tables and change rows only for bodies written. **Every
list in it is cut to `KEYS_PER_STATEMENT` rows a statement, inside that one
transaction**: a journal has no size, and a key list of 8894 rows was refused
("stack depth limit exceeded") on every retry, a wedge `MINTED_FLUSH`'s arrays
cannot have. A key new
at the lock is "insert or nothing", and one another flush took meanwhile is
locked and judged. `retryableConflict()` reads `dialect.isRetryable()`, so an
InnoDB deadlock is run again. A value longer than its MariaDB column is
refused (STS-STORE-0120), since INSERT IGNORE would truncate it.
**A WRITE NAMES ITS KEYS BY COLUMN EQUALITIES ON MARIADB, NEVER BY A ROW
CONSTRUCTOR (2026-11-14).** Knex spells `whereIn(['a', 'b'], tuples)` as
`(a, b) IN ((?, ?), …)`, and MariaDB 11.8 plans a single-table DELETE or
UPDATE whose WHERE is that with ONE tuple as a FULL TABLE SCAN (EXPLAIN
`type ALL`, `possible_keys NULL`) though the tuple is the whole primary key;
the SELECT of the same predicate is `const`. A scanning write at READ
COMMITTED waits on every row another transaction holds, so every flush that
removed one session, one key's index rows or one claim queued behind, and
deadlocked with, every other flush in flight: GitHub Actions run 43642810770's
mariadb mode retried 3719 transactions and 104 minted flushes ran out of
retries (STS-STORE-0021, their requests 503 under STS-STORE-0066). Eight
connections each running 150 flush-shaped transactions on MariaDB 11.8
deadlocked 796 times with the row constructor and none with equalities.
`dialect.whereKeys()` (`sql_dialect.js`) writes `(a = ? AND b = ?) OR …` on
MariaDB and keeps the row constructor on PostgreSQL, whose text is unchanged;
an empty list stays Knex's `1 = 0`. The flush's three DELETEs,
`releaseClaims()` and the risk engine's stalled-import UPDATE use it; a new
key-named write on MariaDB owes it. `tests/mariadb_deadlock_retry.js`.
**`directory_portable.js` writes text, not Knex**, and its three key-named
writes — the key rows' DELETE, the entries' DELETE and the counts' fold —
kept the row constructor until 2026-11-14: EXPLAIN on 11.8 planned the two
DELETEs `type ALL` and the fold `type index` for one row. `keysMatch()`
there is `whereKeys()`'s predicate as text; they plan `range` now.
`tests/directory_portable.js` A12/A13 (the statements and the source) and
C31 (EXPLAIN of every write the flush sends) hold it. The expiry
purge's batch is `DELETE … LIMIT n`. **Held whole on MariaDB**: every
on-demand store, and every session — the driver says `lendsNoBridge`, and
`authn/session_window.ts` turns the window off for it (`on` is refused),
because its synchronous reads need the `pg` bridge thread. `tests/minted_portable.js` proves it against both
engines through the whole driver and the real minted module.

**The embedded directory on MariaDB (#677, phase 3b).** `directory_portable.js`
(built only when the engine is not PostgreSQL — it writes
`sts_ldap_entry_keys`, which PostgreSQL's schema has not got, so
`sqlDialect=portable` does not build it) is the restore (a primary-key page
at a time), `readEntry()`, the flush and the lost-row merge, a removed
realm, the counts, `directoryDekCounts()`, `countSealed()`,
`countAllSealed()` and `resealSealed()`; `directory_queries_mariadb.js` asks
every `directory_queries.js` question by the same name and arguments, a
value through the key table (kinds `name` `mail` `uuid` `class` `value`,
`attr` for the asked names, `dek`), the parents by a recursive `MIN()` loose
scan and each parent's page as one `UNION ALL` branch where PostgreSQL has
LATERAL. **The driver keeps what PostgreSQL's triggers keep**: each flush's
deltas are computed from the row its lock read and the row it wrote, and
folded last, in key order, into one random shard of `sts_ldap_counts` /
`sts_ldap_dek_counts` — a missing row made first by an autocommit `INSERT
IGNORE` on the TALLY pool (the flush's own pool would starve under
concurrent flushes), then `n = n + CASE …` under the transaction. A row
another node commits between the lock and the insert (READ COMMITTED takes
no gap lock) fails a plain INSERT, which is retried a row at a time: blind
replaces, merged goes to the lost rows. Never `INSERT IGNORE` for an entry:
it turns a strict-mode refusal into a truncated row. A DN key over 352 or a
realm over 64 refuses the flush, STS-STORE-0140; a lookup form over 344 is
stored and asked as `#` + SHA-256. `dek_keys` is never NULL here, so
`indexSealed()` has nothing to do. An empty store starts at zero counts and
every MariaDB writer of the table is this library; a table loaded any other
way is not supported (no backfill). InnoDB's deadlock and lock-wait timeout
are retried like PostgreSQL's (`retryableConflict()`). **A retry runs `saveDirectory()`'s
body again without coming back through `attempt()`, so the body forgets what
the rolled-back attempt decided** — `pendingLost` always, and since 2026-11-14
`outcomes` too, on both engines: an outcome read from the older row the failed
attempt locked was otherwise applied to the live directory and the shadow
after the attempt that committed. The driver's flush
also needs `recordChanges()` in MariaDB's text, which is the small-tables
family's. `tests/directory_portable.js` (A static, C against MariaDB 11.8, D
the driver's doors) holds it.

**A TRANSACTION IS STILL `BEGIN`/`COMMIT` ON ONE HELD CONNECTION**
(`transactionOnce()`, `queryWithoutJit()`, the metrics client,
`bulk_import.js`, `cell_convert.js`), not `knex.transaction()`: that runs its
statements through the same `?` binder, and the flush is one transaction
that records its change rows inside it and NOTIFYs only after its COMMIT,
which a held connection says outright.

**The shape is `pg-pool`'s, on purpose**: `openPool(settings, options)`
answers a `StorePool` with `query()`, `connect()` (a `StoreClient` with
`query()`, `release(err)`, `on()`, `removeListener()`), `on('error')`, `end()`,
plus `stats()` (the numbers `/admin/database` draws, which `pg-pool` kept as
`totalCount` / `idleCount` / `waitingCount`) and `dedicated()`. So the
driver's statements, transactions and fences did not change, only where a
connection comes from. What carried over, rule by rule:

* **The lazy require.** `persistence_postgres.js` requires `knex_store.js`
  inside `create()`; the layer loads `knex` in `loadKnex()` at the first
  `openPool()`; a missing `knex` or `pg` is STS-STORE-0028, from `create()`,
  where it always was.
* **The checked-out connection.** Knex's own listener means a borrowed
  connection's death is never an unhandled `'error'`; `guardClient()` still
  reports it. An IDLE connection's error goes to the pool's `'error'`
  listeners (STS-STORE-0030), and Knex discards the connection at the next
  acquire.
* **Given back broken.** `release(err)`, and a pooled `query()` that fails,
  mark the connection the way Knex's own listener marks a dead one
  (`__knex__disposed`), so Knex's validation refuses and destroys it at the
  next acquire: a connection whose statement failed, or whose
  `statement_timeout` could not be reset, is never handed to the next caller.
* **The bounds.** `connectionTimeoutMillis` (5 s here, 10 s for the two
  tools) is the dial's and the wait for a slot's (`acquireTimeoutMillis`);
  tarn's create timeout is set a second past it so `pg`'s own connect timeout
  is what a dead database reports. A wait that ran out is
  `KnexTimeoutError` ("Timeout acquiring a connection"), which
  `timedOutWaiting()` recognises for the maintenance retry — `pg-pool`'s was
  "timeout exceeded when trying to connect". `min` is 0: nothing is dialled
  until something asks. **Since #2220 the three are settings**
  (`persistence.connectTimeoutMs`, `persistence.poolWaitMs` — the wait for a
  slot, passed as `acquireTimeoutMillis` — and `persistence.idleTimeoutMs`),
  read by `persistence.js` when the store is opened and passed in, so the
  driver still reads no setting; 5 s, 5 s and 30 s are their defaults.
  `persistence.poolSize` replaces `poolMax()`'s automatic size when it is
  not 0 (never below two), and the scheduler's cap reads the same.
* **The statement bound (#2220).** `StorePool.boundStatements(ms)` sets
  `statement_timeout` (MariaDB `max_statement_time`) as a pooled
  connection's SESSION default, once, the first time it is lent after the
  bound is set or changed (`__stsStatementMs` on the connection; one
  statement per connection, not per query). `persistence.js` sets it from
  `persistence.statementTimeoutMs` (5 minutes) in `coordinate()`, the last
  step of the start, so the schema, its migrations and every restore read
  run unbounded; `dedicated()` connections (online index builds, LISTEN,
  liveness, the bridge) are never under it, and `bulk_import.js` never binds
  its pools. A borrower that resets its session (the metrics page's `RESET
  ALL`) calls `sessionReset()` so the bound is set again before the next
  lend. A cancelled statement is logged STS-STORE-0178 and passed on to the
  caller's own failure path.
* **TLS decided in one place.** `dialOptions()` still decides it, and its
  `{ connectionString, ssl }` is what the pool's Knex instance is built from.
  **The hooks it installs are `knex_store.js`'s** (`hostCheck()`,
  `chainOnlyCheck()`, #951's review, 2026-11-13), and so is the data the
  directory bridge's thread is posted (`postableSsl()`, from
  `bridgeConnection()`) and the inverse the thread dials with
  (`restoredSsl()`): until then the thread built its own copy of both
  hooks, a second place a change to how the database's name is checked
  could miss. Each hook calls `tls.checkServerIdentity` at the handshake,
  which is `common/outbound_tls.ts`'s RFC 9525 and path-rules check in the
  front process and in the thread alike (the thread installs it before it
  dials); `tests/database_tls_ca.js` section F dials a stand-in by address
  from the real thread;
  the password is still injected into the URL by `persistence.js` from
  `secrets.js` before the driver sees it.
* **The dedicated connections.** LISTEN (a pooled connection cannot hold a
  subscription) and the liveness connection are `pool.dedicated()`: the
  POOL'S Knex instance's raw connection, outside the pool, so they cannot be
  dialled any other way. Listeners given before `connect()` attach as it
  connects. `end()` never rejects.
* **No timer.** The layer arms none; a dropped dedicated connection is dialled
  again by the next statement or by `watchChanges()`'s `connect` back-off,
  as before (`tests/no_periodic_timers.js`'s entry). tarn's reaper is a
  library `setInterval` that runs while the pool holds a connection and stops
  when it is empty — what `pg-pool`'s idle timers were.
* **No ORM-level cache (rcbj on #326).** The layer holds connections and
  nothing they returned; every cache stays in `common/cache_registry.js`,
  where the change log invalidates it across nodes.
* **The directory bridge's thread** builds a Knex instance of its own from
  the posted options (`openConnection()`): neither an instance nor a
  connection crosses a thread boundary. It runs `directory_queries.build()`'s
  text, as the driver's `directoryQuery()` does — one builder, two runners.

**A test's double goes where the layer is**, not where `pg` was:
`tests/tools/store_double.js` puts a layer over the `pg`-shaped `Pool` and
`Client` doubles the tests already wrote. A test that dials a real database
does it with `openConnection()`.

**What a second database (phase 3, a later ticket if wanted) would cost**: the
SQL, not the layer. Every statement above is PostgreSQL's.

**COUNTERS COMMIT WITHOUT WAITING FOR THE LOG FLUSH (2026-10-22, #820, rcbj's
decision).** Postgres flushes its WAL one fsync at a time. On 8081 a sign-in
made about eleven committing transactions, which came to 187 fsyncs a second
at 3.5 ms each. That held the log flush two-thirds of the time, and it was the
sign-in rate's ceiling.

About half of those commits were counters, and they now go through the
driver's tally pool. Its connections are opened with
`-c synchronous_commit=off`:
- the shared rate-limit windows: `countWindow`, `clearWindow`;
- the risk engine's counts, assessments (recorded, settled, amended),
  subjects, session context and failures.

Such a write is visible at once and durable at the WAL writer's next flush.
A crash of postgres itself can lose the last fraction of a second of them:
an attempt uncounted, or a statistic one sign-in short.

**An application's authentication counts are the same kind of write**
(#878), when the sighting changed nothing else. `applications.seen()` on an
authorization response increments `appAuthentications` and, for a new
session or user, the session and user counts. The token endpoint does not
read them. The directory generation does not move, so the response is not
held, and when that batch is the whole directory flush it is written on
this pool. A batch that also has a durable directory, realm or settings
change carries the counts in that one transaction. A new application, or a
new kind, protocol, name, note, scope, redirect, authorization server,
grant type or observed return address, stays durable, and so does the
password rehash. Another node still sees the counts: the change log is
written in the tally transaction. On MariaDB the tally pool has no
asynchronous commit, so skipping the generation is the whole win there.
`tests/application_counter_commit.js` and `tests/postgres_tally_commit.js`
(T4) cover it.

Everything else stays on `pool`, durable at commit: sessions, codes, tokens,
every minted row, a directory batch that changed anything but those counts,
and the risk engine's action claim (which stops an action being taken
twice), except the refresh spend below.

**A REFRESH'S SPEND CLAIM WAITS FOR THE TOKEN'S COMMIT (#886).** A
successful rotating refresh spent the presented token with `claimOnce()`
and then committed the new refresh token in the minted flush. Those were
two synchronous commits. Postgres flushes its WAL one fsync at a time, so
the refresh rate ran into the disk the same way the sign-in counters did.
`spendRefreshToken()` now passes `noFlushWait`. That one statement commits
with `synchronous_commit` off: `set_config` in a CTE the INSERT reads, so
PostgreSQL runs it. The claim is visible at once, and a replay still
loses. The minted flush stays synchronous — a crash must not lose a
refresh token that was already issued — and that commit flushes the log
through its own position, the spend included. The response is not sent
until the flush returns, so a crash before it loses a token that was not
issued. A claim that is the only write of its request must not pass the
flag: nothing later would flush it. Every other `claimOnce()`, and
`releaseClaim()`, stay synchronous. An origin claim ignores the flag,
because its lock commits with it. MariaDB has no asynchronous commit on
this statement, so a refresh there is still two synchronous commits.
`commit_delay` at 500 µs was slower on the soak machine, and the service
does not set it. What remains is one fsync per successful rotating
refresh, the disk's fdatasync rate. 8081 was not re-measured after the
spend stopped waiting. `tests/postgres_tally_commit.js` (T5).

## THE SERVICE'S OWN DATABASE LOGIN, ROTATED (#2412, ASVS 5.0.0 13.3.4)

`common/database_login.ts` rotates it as a service account (`common/CLAUDE.md`
3cd); what it needs from here is the database, because only `persistence.js`
holds the connection string and the driver:

* **`changeDatabasePassword(password)`** hands the driver's
  `changeOwnPassword()` the VERIFIER `common/crypto.js` makes for the engine —
  `ALTER ROLE CURRENT_USER PASSWORD 'SCRAM-SHA-256$…'` on PostgreSQL (stored
  as given), `SET PASSWORD = '*<hex>'` on MariaDB (`mysql_native_password`) —
  so the password is in no statement or statement log. A utility statement
  takes no bind parameter, so the verifier is spliced after a check of its
  alphabet. Neither engine needs a grant for a role's own password; measured
  on postgres:18.7 and mariadb:11.8.10 with a least-privilege role.
* **`tryDatabasePassword()`** (one login, own connection, ended),
  **`heldDatabasePassword()`** (the one the database accepted last, pushed back
  when a change does not happen) and **`readDatabasePasswordAgain()`**.
* **A REFUSED LOGIN IS READ AGAIN AND TRIED ONCE MORE**, in every process:
  `recoverRefusedLogin()`, installed by `onLoginRefused()` on the writer's
  pools, and `knex_store.js`'s `withLoginRetry()` around every acquire and
  dedicated connect. The retry runs only when the connection string MOVED
  during the read, never for another error, never twice; the read is bounded
  by `PASSWORD_RECOVERY_MIN_MS` (5 s) and joins one in flight. Because the
  password is pushed BEFORE the role changes, a node that has not read it
  yet finds it on its first refusal: no window a caller sees, and no A/B pair
  of roles. The #2220 read on a refusal (`onDatabaseConnectFailure()`, 30 s)
  stays for the client certificate.
* **THE BRIDGES' THREADS FOLLOW IT** (`common/sync_query.ts`): the directory,
  minted and session bridges pass `connectionOf`, and a changed password
  (`refreshDatabasePassword()`) calls `SyncQuery.connectionsChanged()`, so
  each starts a new thread with the new password at its next question. The
  thread's open connection would have kept working; the one it dials after a
  drop would have been refused until a restart.
* **THE CRASH WINDOW (the review of #2412).** The push carries the password
  it replaces (`<field>Previous`). `chooseDatabaseUrl()` adopts a CHANGED
  password only once `driver.tryLogin()` takes it; when it does not, or when
  a login with the held one is refused (`recoverRefusedLogin()` passes
  `refused`), it tries the previous value and adopts that if the database
  takes it (STS-STORE-0186, said once per value). So a node that died
  between the push and the change, or a failed push back, leaves every
  process on the previous password, a restart included (the recovery is
  installed before `driver.open()`), and the next rotation repairs the
  store. A driver with no `tryLogin()` adopts unchecked, as before.
* **A BRIDGE'S REFUSAL READS IT TOO**: `SyncQuery.onLoginRefused()` is set to
  the same recovery in `openStore()`, so a process that never rotates and
  holds only a bridge thread's connection learns the password from that
  thread's refusal.
* **`ownLoginPlugin()`** answers how MariaDB's account logs in (`SHOW CREATE
  USER CURRENT_USER`); the rotation refuses anything but
  `mysql_native_password`, which the hash it sets would otherwise switch to
  (PARSEC is #2418).
* **The schema scripts set the role's password only when one is given**
  (`-v sts_app_password=`, `@sts_app_password`), so a re-run does not undo a
  rotation.
* Not with cells: one secret, several databases; refused in
  `database_login.ts`.

## The sentence this directory reverses

Every document in this repository said, in one wording or another, that this
service **persists nothing at all** and that everything is gone on restart. That
was true until 2026-08-27. It is not true now, and the replacement sentence has
to be said exactly, because a half-remembered version of it is worse than either
version:

**Three things persist when a store is configured — and since 2026-09-06 a
FOURTH in product mode on a postgres store, which is everything this process
mints. The two halves have to be said together or the sentence is worse than
either half.**

* **The embedded LDAP directory** — every entry under every realm's base. In
  this service that is also the applications registry, the federation register,
  the SPIFFE registry and the group roster, because those *are* directory
  entries and are not copies of anything kept elsewhere.
* **The trust realm registry** — the rows, their names, descriptions and
  per-realm overrides.
* **The runtime appconfig overrides** — the top of `config.js`'s five layers,
  the one a console Save or `POST /admin-api/config/set` writes.

**In DEVELOPMENT MODE nothing this service MINTS persists, in any store.**
Sessions, access tokens, ID Tokens, refresh tokens, authorization codes,
pre-authorized codes, SAML artifacts, Kerberos tickets, the replay caches, the
statistics and the audit log are all in memory and gone on restart.

**ONE THING A REQUEST WRITES PERSISTS IN BOTH MODES, AND THE ARGUMENT BELOW IS
WHY IT MAY (2026-09-13): THE RFC 7523 / RFC 7522 USED-ASSERTION HISTORY.** The
rule rests on the signing key being regenerated, so that a restored token
verifies against nothing. An assertion is not signed by this service: it is
signed by the CLIENT's key, which is on the application's directory entry, which
persists in every store — so after a restart the assertion still verifies, and
forgetting it was spent is a replay. `common/used_assertions.js` holds it and
this module installs its store in `openStore()`, beside the keystore and the
minted journal and NOT through either: on `postgres` it is its own table
(`sts_used_assertions`) written by one `INSERT … ON CONFLICT` per assertion so
that every process agrees at once, and on `ldif` a file per realm
(`used-assertions-<id>.json`) written before the response leaves. The `ldif`
driver's refusal of minted state is about size and rate, and this file is
bounded by `oauth2.assertionReplayCacheSize` and changes only when an assertion
is presented — its header says so where the refusal is. `memory` keeps it in the
process, and loses nothing a restart would not also lose: every key that could
verify one of those assertions goes with it.

That was deliberate rather than unfinished, and there was one fact behind it:
**the signing key is regenerated on every start.** A token restored from a disk
would verify against nothing, an assertion would be a document nobody can check,
and a statistics file that outlived the key that signed the tokens it described
would be worse than none. The rule was: **what persists is what somebody TYPED,
and what resets is what this process MINTED or COUNTED.**

**IN PRODUCT MODE ON A POSTGRES STORE, ALL OF IT PERSISTS — because the premise
is gone.** `common/keystore.js` generates a realm's signing keys ONCE and reads
them back, encrypted under a key-encryption key from outside the database, which
is why product mode REQUIRES a store. A token restored beside the key that
signed it verifies. So the old rule survives exactly where its reason does:

* **development mode persists nothing it minted**, because the key is
  regenerated there. Unchanged, and the default.
* **product mode on postgres persists all of it**, because the key is not.
* **the `ldif` store persists none of it in either mode**, and says so once at
  startup. It writes WHOLE FILES per flush — right for a directory somebody
  types into, wrong for a session table and an audit ring that change on every
  request. That was refused rather than deferred: the deployment that wants
  durable sessions wants a database.

**EVERY MINTED ROW IS SEALED**, with `keystore.seal()` — the same AES-256-GCM
under the same key-encryption key as `sts_keys`. A session id is a cookie value,
an authorization code is redeemable, a SAML artifact handle is dereferenceable
and a Kerberos long-term key IS the password, so a dump of `sts_minted` must not
be a set of usable credentials. What it costs is that nothing in that table is
queryable by SQL; what wants querying is the directory, which is JSONB and is
not sealed.

**A STORE BECOMES PERSISTENT AT ITS DECLARATION AND NOWHERE ELSE**, which is
`common/CLAUDE.md`'s per-realm rule read a second time and is why this was ~40
one-line edits rather than ~200 call-site edits:

```js
const sessions = realms.map({ persist: 'authn.sessions' });
```

Every mutation of the three shapes already funnels through `set`, `delete`,
`clear` or an array mutator, so naming the store names every write to it.
**What that does NOT name is an edit to an OBJECT the store holds**, and two
stores declared on 2026-09-12 are made of them: `ssf/caep.ts`'s and
`ssf/risc.ts`'s registers, whose state machines do `row.counts[uri] += 1` on a
row already in the map. Each has a `touch()` that re-sets the key after an edit;
without it the flush would write every row as it was CREATED, and a restart
would put back a session that was never revoked. A new store holding mutable
rows owes the same, and `tests/realm_isolation.js` asserts the two that have it
against a real observer. **`admin_stats.users` was a third such store and
had no touch until #999 (2026-10-27)**: every sign-in incremented the
record in place after the one `set()` at creation, so the stored row was the
record at its first flush — one authentication — for the life of the row.
On 8081 an account with sixty-two accepted credentials read 1, every
restart restored the frozen row, and the other worker read the same row
through the fan-in; the portal's "Times you have signed in" and the
console's user page both draw it. `touchUserRecord()` in `admin_stats.js`
re-sets the key after the edits, at one `minted-own` change row per
sign-in; `tests/user_register_journal.js` holds it against the journal.
#1001 then put the store on demand, so the rewritten row is what a reader
gets back (below, *A PER-ORIGIN STORE ON DEMAND*). The same day added
`vc_offers.deferredAccessTokens` (keyed by a digest of the token, never the
token) and moved
`spiffe.recordedConnections` from `scope: 'shared'` to a realm's partition — see
`common/CLAUDE.md`'s table of the seven stores that sweep converted.
**A JOURNAL AND NOT THE DIFF NEXT DOOR**, and the two arguments are opposite and
both right: the directory is diffed because `touchDirectory()` is one choke
point that does not say which entry moved and the directory is COLD; these
stores have two to four mutation points each and are HOT, so in postgres mode —
where the flush delay is 0 — a full sweep would stringify the audit ring on
every request that touched it.

`persistence_minted.js` carries all of it at length, including the two
carve-outs: `oauth2.signedMetadataCache` and `xacml_store.parsed` are CACHES,
and a cache is not minted state.

**THE SWEEP OF 2026-09-14 (#46): EVERY UNDECLARED STORE, AND WHY.** The
suite's `cluster` mode found flow state that had never been declared — a store
read back by a LATER request of the same browser or client, which behind a
balancer is another node. Every `realms.map()` / `arr()` / `obj()` /
`sharedMap()` / `keyed()` without `persist` was then read, and this is the
verdict for each; a new undeclared store owes a row here.

| Store | Verdict |
|---|---|
| `credentials.js` `pendingTotp`, `pendingBackupCodes`, `pendingKeys` | **Persisted** — flow state (`common/CLAUDE.md`, *Enrolment is two steps*). |
| `vc_issuer.js` `lastCredentialRequests` | **Persisted** as `vc_issuer.lastCredentialRequest` — a wallet's read-back (`oid4vc/CLAUDE.md`). |
| a session's `saml2ServiceProviders`, `saml11RelyingParties`, `wsfedRealms`, `oidcClients` | Not a store: in-place edits of a persisted row, now told to it (`authn/CLAUDE.md`, `noteSessionChanged()`). |
| `scim_auth.js` `digestCounts`, `hobaSeen` | **Persisted since 2026-09-18** (`scim.digestCounts`, `scim.hobaSeen`, `retain: 'age'`) so the fast refusal survives a restart; the claim still decides between live processes. A count row is an array, not a Set. |
| `request_object.js` `requestUriCache`, `oauth2.js` `signedMetadataCache`, `applications.js` `ssfAllowedCache` | Fine — caches of something re-derivable. |
| `ldap_server.js` `entries` | Persisted another way — the directory's diff, above. |
| `ldap_server.js` `usernameIndexes`, `subtreeClocks`, `groupIndexes`, `uuidIndexes`; `federation.js` `releaseIndexes` | Fine — derived from the directory and rebuilt from it. |
| `helpers.js` `stsKeysFor` | Persisted another way — `keystore.js`. |
| `ssf_streams.ts` `deadCounts`, `tally` | Fine — an estimate rebuilt at every sweep, and the count behind the sweep's one warning (`STS-SSF-0094`); the letters themselves are persisted. |
| `ssf_dead_letter_report.ts` `sweepNotes` | **Persisted since 2026-09-18** as `ssf_dead_letter_report.sweeps`, `merge: 'own'`, and the page fans every process's in — it was the dead-letter page's sweep history, emptied by every restart. |

`memory` is still the default. A run that says nothing about persistence behaves
exactly as every run before this existed — which is the whole compatibility
story, and is why not one job in the parent project's suite had to be told about
any of this.

## Why this is not a node-ldapjs feature

It is the first question anybody asks and the answer is that it cannot be.
`ldapjs` is a **protocol** library: a BER codec, a client, and a `Server` that
parses an operation and routes it to a handler you wrote. It ships no storage of
any kind and never has.

`node-ldapjs/lib/persistent_search.js` is a trap on the name — it implements the
LDAP *persistent search* change-notification control, which is about telling a
connected client that something changed, and has nothing to do with a disk.

The store in this service is ours and always was: `ldap/ldap_server.js`'s
`const entries = realms.map()`, a Map of normalised DN to
`{dn, attributes, createdAt, modifiedAt, origin}`.

## Why not a real directory instead

Standing up OpenLDAP beside this service and proxying to it would give
persistence for free, and it would **end the service**. This directory is
schemaless on purpose, accepts any bind, creates a person on first sight of any
name in any protocol, and is written into DIRECTLY by six other modules
(`admin_stats.js`, `applications.js`, `federation.js`, `spiffe_registry.js`,
`scim.js`, `group_claims.js`) as ordinary function calls. Against slapd every
one of those becomes a network round trip against a schema that would refuse
half of what they write.

So the store stays ours, and it learns to write itself down.

## Three modes, and the middle one is the one most people will use

| Mode | What it is |
|---|---|
| `memory` | Nothing is written, nothing is read, this whole directory is inert. **The default.** |
| `ldif` | Local development, where there is no database and nobody wants one. An RFC 2849 LDIF file per realm, plus `realms.json` and `appconfig.json`. |
| `postgres` | The shared store. Three tables, one transaction per flush. |

**LDIF for the directory and JSON for the other two** is a split by kind rather
than a compromise. A directory has an interchange format that predates this
service by thirty years and that every other tool speaks, so the file is
something `ldapadd -f`, `slapadd`, `ldifde` and a reviewer can all read — and
the answer to "how do I get this into a real directory" is "you already have
it". A realm registry and a map of overrides have no such format, and inventing
an LDIF spelling for them would be a private format wearing a public one's
syntax.

**What LDIF costs is `origin`**, this service's marker for how an entry came to
exist. It has no home in the format and rides as an RFC 2849 COMMENT —
`# sts-origin: seed` — immediately above the record. Every other reader ignores
it. The alternative was an invented attribute, which is worse in a way that is
easy to miss: an attribute would be REAL on reload, would appear in search
results, would match filters, and would turn a private marker into directory
content. `tests/ldif_codec.js` asserts both halves.

## The write path goes through one function

`ldap/ldap_server.js` already required every writer to call `touchDirectory()` —
the rule is stated at length above that function and exists because a reverse
index of group membership goes stale otherwise. So there was already ONE choke
point that every add, modify, delete, modifyDN, attribute append and typed
delete passes through, already documented, already enforced by prose, and
already the thing a new writer is told to call. This hangs off it.

The alternative was to instrument the fifteen-odd writers individually with a
"this DN changed" call. It would be more precise and **it would be forgotten**:
a new writer that forgets `touchDirectory()` produces a stale groups claim,
which is bad; a new writer that forgets `persist(dn)` produces an entry that is
in the directory until the process restarts and then is not, which is worse and
takes a day to find.

**What the choke point costs is that it does not say which entry changed**, and
the answer is a DIFF. This module keeps a shadow of what it last wrote — one
`JSON.stringify` per entry — and compares the live stores against it on each
flush. That produces exactly the upserts and deletes a database wants, catches
an entry a writer changed in place, and catches a realm going away: the realm's
whole store is dropped by `realms.map()`'s purge, so there is nothing left to
walk and the shadow is the only remaining record that its rows were written.

### The one bug this has had, and it lived in the shadow

`primeShadow()` is "what the store already holds", and the first flush writes
the difference between it and the live directory. The obvious way to prime it is
from the live directory — and that is exactly wrong, because it declares that
the store already holds everything. **On a first run, where the store is empty
and the live directory is the seeded tree, the first diff came out empty and the
seed was never written down.** The service reported a healthy store, `lastError`
was null, and the tables had nothing in them.

It hid because the two drivers make it look different. The ldif driver rewrites
a whole FILE for any realm the diff touched at all, so the handful of entries
that change just after startup dragged all nineteen into the file and the result
looked correct. Postgres writes exactly the rows in the diff, so the same run
put three rows in the table and it was obvious.

The shadow is now primed only for realms whose contents actually came OUT of the
store. A realm that was seeded rather than loaded gets an empty shadow, so every
one of its entries is new and is written.

### And the second, which was the same loss through the JOURNAL (#631, 2026-10-14)

An empty shadow is only half of it: the first flush must also LOOK at every
entry, and it was left to infer that from an empty journal (the seed runs
before the store is enabled, so `directoryChanged()` journals none of it). In
a windowed process — every postgres process since #320 — the window's pinned
seed (the people) made the flush read "empty journal beside window writes" as
"nothing resident to walk": the people reached the table and the base DN, the
containers, the groups and the applications did not (24 rows of 59 on the
whole stack; the bulk import's own test seeded with
`LDAP_WORKER_DIRECTORY=memory` to dodge it). `openStore()` now sets
`dirtyEverything` beside `directoryDirty`, so the first flush is a whole diff
and the window's `collect(null)` in every process, whatever was journalled
before it ran. It walks what an empty journal already made it walk; nothing
new is paid at start. `tests/directory_window.js` section M starts the real
directory over an empty store double in both modes and compares the rows.

### And the third, in the REALM shadow (GitHub Actions run #300, 2026-11-15)

The realm registry's shadow is the same idea one table over, and it was
advanced to the STORED row after every change-log apply, whatever the live
realm had taken. A stored override the live realm does not hold then reads as
one this process CLEARED, and the next flush that touched the realm deleted it
from the store for everybody. Two ways in: a value `restorableOverrides()`
leaves out (STS-CORE-0008, documented as "left in the store"), and a
replicated `realms.update()` the registry refused — silently, until this —
which run #300 hit when cfa8ca851 (#444's D12) re-judged a pair of signing
settings the writer had taken one at a time (`sts_signature_policy` H, every
mode with request workers; the reset of `oauth2.accessTokenSigningAlg`
refused STS-CORE-0007 on the writer too). Now a replicated or restored
realm's overrides are checked for what each value IS
(`config.checkStoredOverride()`, no rule between settings); a refused update
is STS-STORE-0174 and that realm keeps its old shadow; and every other
shadow is the stored row less what the live realm left out
(`heldShadowRowOf()`), bar what this process cleared and has not written.
`tests/realm_replicated_overrides.js`.

**The process-wide overrides took the same check on 2026-11-24** (GitHub
Actions run 45454368120): `config.applyPersistedOverrides()`, at a start and
at every change-log apply, ran `checkOverride()` with the rules between
settings, one key at a time in the order the store answered, against what
this process held before the set. MariaDB's one-second poll handed three
request workers `listeners.custom` and `listeners.applications` in one
change; the mapping was judged first, against a listener list without its
listener, refused STS-CORE-0008 and never asked again, and those workers
refused every request on the listener (STS-TLS-0047), so
`sts_openpgp_card_mail`'s Web Key Directory answered gpg 404. It is
`checkStoredOverride()` now. `tests/stored_override_order.js`.

**And a refused value is kept until somebody decides it (#3127).** The
process-wide shadow is the whole table, so a value `applyPersistedOverrides()`
refused was held and not live, which `appconfigDelta()` read as cleared here:
the next change of any other setting deleted it. The `ldif` driver, which
writes its whole file from what is live, lost a realm's too. `common/config.js`
now holds which stored keys each scope refused (`refusedStoredKeys()`), and:

* both deltas neither set nor clear such a key, so a value another node's newer
  build wrote is not written over with the old one this process still holds;
* the realm shadow keeps it (`heldShadowRowOf()`), so a reset can delete it;
* a set, a clear or a reset of everything takes the key out of the list, and an
  undone write puts it back (`refused` on the image);
* `delta.kept` names them for the `ldif` driver, which copies them from the file
  it replaces as they are there, a sealed one still sealed.

A name no row defines cannot be cleared alone in the service's settings
(`STS-CORE-0004`), only by a reset of everything.
`tests/refused_stored_settings.js`.

## When the flush happens

Both modes schedule; they differ only in the delay.

| Mode | Delay | Why |
|---|---|---|
| `postgres` | 0 | Every change made while handling one request coalesces into ONE transaction that runs the moment that request's synchronous work is done. Write-through at the granularity anybody cares about, and what stops a bulk SCIM import from becoming one transaction per entry. |
| `ldif` | `persistence.writeDelay`, 1500ms | The unit of writing there is a whole FILE. A realm build writes thirteen entries; three of those in one file rewrite is the point of the delay. |

A response that wrote waits for this flush in postgres mode (#351; the next
section): the zero delay is not waited out — the wait starts the flush.

Both flush on the way out: `server.js` traps SIGTERM and SIGINT and calls
`stop()`. `kill -9` sends SIGKILL, which cannot be trapped by anything, and what
that costs is up to `writeDelay` milliseconds in ldif mode and nothing in
postgres mode.

## A failed write is logged and never thrown — and in postgres mode never acknowledged (#351)

The service keeps answering out of memory, `GET /admin/ldap/service` and
`/admin/persistence` both carry the error, and the write is retried — **the
shadow is only advanced on success**, so the retry recomputes the same diff.

**What this section said until 2026-09-29, and why it stopped being true.** It
said the next CHANGE retries, and that refusing the operation whose write
failed "would make a database outage take down sixteen protocol families that
do not need a database". On testidp (#351) a SCIM Bulk load starved a request
worker's pool: its deletes were answered 204 while their writes failed
(STS-STORE-0002), the worker then exited on a lost origin claim
(STS-STORE-0061), and ~600 people it had reported deleted came back from the
database. No `try`/`catch` fixes that — nothing threw, and nothing survives a
SIGKILL, an OOM kill or a lost node. The guarantee that holds is **never
answer a write until it is committed**, and it is now the rule.

### A write is answered after its commit

* **Where it waits: `cluster/cluster_barrier.js`, rule 2** — the same
  `res.end()` hold active-active mode already had, installed in `common/app.js`
  directly below the request pool, so it runs in whichever process SERVES the
  request (a worker, or the front process for what it keeps) and covers every
  route, including redirects (`res.redirect()` ends through `res.end()`).
  `persistence.answersAfterCommit()` turns it on for every postgres process,
  one node or many. Rule 1 (catching up with other nodes) stays active-active
  only. There is no second mechanism: the request worker's commit
  announcement (`request_worker.ts`) is unchanged and still tells the front
  process which tickets committed.
* **Which flush carries a request's changes: the write position.** A request
  reads `writeGeneration()` — the directory generation (which the realm and
  settings writes move too) and the minted generation less its observation
  tallies — when it arrives and again when it answers; if it moved,
  `commitThrough()` waits for the flush in flight that took that position, or
  starts one. The position is process-wide, so a request that overlapped
  another's write waits for that too — conservative, never wrong. The call
  log's own success row is left out, as it always was for active-active.
* **No debounce is waited out.** In postgres mode the schedule's delay is 0,
  and `directoryThrough()` / `flushThrough()` call `flush()` at once rather
  than waiting for the timer; a commit is the cost of the rows written.
* **The stores it covers**: the directory, the realm registry and the
  settings overrides (one flush, one generation); every minted store
  (`flushThrough()`); and the keystore's queued rows — a key set or a
  certificate authority row whose write fails is now a failure of the
  request that caused it (its outcome's `error` was dropped before; a realm
  was answered as created and generated different keys at the next restart).
  Nothing a request writes goes to the store any other way.
* **A failed commit is 503 with `Retry-After`** (STS-STORE-0066, marked on the
  response and recorded as a second audit row carrying the 503) and the
  handler's response is discarded whole — its body, `Location`, `Set-Cookie`
  and `Content-*`; the security headers and CORS stay. A response whose
  headers already left (a handler that streamed or called `writeHead()`
  itself; none that writes does) is destroyed rather than completed. An
  **LDAP** operation is wrapped at registration in `ldap/ldap_server.js`,
  inside what a worker runs, and answered **`unavailable` (52)**
  (STS-STORE-0067) — RFC 4511's "a subsystem necessary to complete the
  operation is offline", which is true, where `busy` (51) is not; it is also
  what a worker that dies mid-operation is already answered. An LDAP read
  (search, compare) is held only for directory or key changes, never for its
  audit rows — the HTTP call log's reason.
* **The change a refused request made is still in memory, and is retried**:
  a failed flush puts its dirty bits AND ITS JOURNAL back (the journal was
  lost until #351, so the next journalled flush advanced the commit position
  past the failed DNs and they reached the store only if a full walk ever
  ran), and arms ONE retry of the whole flush — 1 s, doubling to 30 s, reset
  by the first success; the failed key rows are queued again with it
  (`keystore.retryFailed()`). It is the retry of one failed write, not a
  periodic job, and it exists only while a write is failing.
* **A client's retry must be safe against a change already in memory.** A
  retried DELETE finds the entry gone and answers 404, a retried create finds
  it and answers 409. So while a refused write waits for its retry
  (`commitBacklog()`), a request with a WRITING method (POST, PUT, PATCH,
  DELETE; add, delete, modify, modifyDN) is held for that retry's commit too,
  even when it changed nothing itself: its 404 then means the delete is in the
  store, or it is 503 again. Reads are answered from memory as always.
* **What is NOT waited for**: `ldif` (its unit is a whole file on
  `persistence.writeDelay`; waiting would put 1.5 s on every write of a
  development store) and memory mode. Both behave as before, except that a
  failed ldif write now keeps its journal and retries on its own.

`tests/answer_after_commit.js` holds each of these in process; what it cannot
hold is a real pool starved by a real load, which only a run against postgres
shows.

### The liveness connection

The origin-claim renewal, the cluster heartbeat and the lease statements run
on a connection of their own (`liveQuery()` in `persistence_postgres.js`;
outside the pool, made by the pool's own Knex instance since #326) —
like the LISTEN connection, opened on first use and again after it drops, with
no timer — so write load cannot starve the lease that keeps a process writing.
If it cannot be opened (a server at `max_connections`) the statement goes
through the pool once rather than failing (STS-STORE-0070). A write's own
fence checks stay inside its transaction; what they share-lock is a row of
`sts_cluster_locks` (#770, `cluster/CLAUDE.md`). Each process now holds up to
`poolMax() + 2` connections; `POOL_FLOOR` stays 4, argued above it.

**Nothing on it waits without a bound but `leaveCluster()` (#770's review,
2026-11-13).** The connection runs one caller at a time (`liveExclusive()`),
so a statement that waits holds every caller queued behind it, and a queued
heartbeat's own bound has not started. The heartbeat and the origin renewal
were bounded by #770; a lease taken over or given up is now too — the native
acquire as a bounded autocommit, the portable acquire and `releaseLease()`
as `liveTransact(fn, boundMs)`: `SET LOCAL lock_timeout` and
`statement_timeout` after BEGIN on PostgreSQL, the session's limits set
before BEGIN and put back after on MariaDB. `isBoundTimeout()` (55P03,
57014, 1205, 1969) is how the acquire tells "not yet" from a failure.
`cluster/CLAUDE.md`, *Leases and the fence*, argues it. **And MariaDB's
bound puts back the SESSION's limits** (`mariadbWithBound()`): it read
`@@GLOBAL` and wrote those into the session, which is the same number only
while nothing set the session's own.

**Key-row writes never hold the whole pool (#1590, 2026-11-10).**
`mergeKeys()` holds its `sts_keys` row FOR UPDATE while the caller's merge
runs, and in a certificate-authority rebuild storm several queued on one hot
row's lock, each keeping its pooled connection, until a flush timed out
acquiring one (STS-STORE-0002) and its requests were answered 503. The
driver now runs at most `pool size - 2` key-row transactions at once in a
process, never fewer than one (`withKeyWriteSlot()`); the rest wait in
memory holding no connection, so two are always left for the flushes and
the change-log pull. **Replaced on 2026-12-18 by one queue** (#1590 P4a
part 2 (b), below): the cap had nothing left to cap once key rows stopped
being a transaction each. `tests/key_rows_one_transaction.js`.

**And a key-row write reads only the data-key rows first (2026-11-11).**
`keystore.refreshDekRows()`, which runs before every key-set and hierarchy
write, read the WHOLE of `sts_keys` to keep its `dek:` rows — every realm's
key set and hierarchy, about 71 MB on fuzz run 16's stack of 165 realms. A
builder's writes queued behind that read, and its change-log pull, waiting
for them, spent 2-26 s on one "keys" row (STS-STORE-0039). The driver's
`loadDekRows()` (`WHERE realm LIKE 'dek:%'`, both engines, routed to the
global tier) is what it reads now; a driver without it is read through
`loadKeys()` as before. `tests/key_row_dek_reads.js`.

**A lapsed origin claim is not purged with the other claims** (for a day):
`purgeClaims()` deleted every expired claim, so a claim that lapsed during a
stall was deleted at the next purge, the owner's renewal matched no row, and it
exited reading "another process took it" when nobody had — a likely route to
the testidp STS-STORE-0061.

**And a late renewal says why**: `persistence.event-loop-lag`, a per-process
scheduler job, reads `perf_hooks.monitorEventLoopDelay()` every ten seconds
into `status().eventLoop` and warns STS-STORE-0068 past 5 s; a renewal that
started or answered more than half the claim's lifetime late logs
STS-STORE-0069 naming the loop's worst delay, so the next lost origin says
whether the loop, the pool or the database was the cause.

**And it says WHICH THREAD, and what that thread was running (#2614,
2026-12-10).** Every thread logged as pid 1, `sts-persistence`, so a CI run's
35 STS-STORE-0068 lines could not say whether the front or which request
worker was blocked. The line now names the node and the thread
(`common/thread_activity.ts`'s `label()`: `front`, or `protocol worker 3
(thread 9)`). Past `persistence.blockReportMs` (5000; 0 is off) a second
warning, STS-STORE-0192, lists the requests (method and path, no query
string, long segments replaced by their length) and job bodies that thread
had in flight and the five longest that finished in the window. **It is after
the fact and has to be**: a blocked loop runs nothing, so the register keeps
the longest finished rather than dropping them, and each report resets that
list with the histogram's window. A block inside no request or job (a
listener, a replicated change applied, garbage collection) shows as nothing
of the block's length in either list, which is itself an answer.

**And how long that thread sat in a synchronous store read (#2614's second
part, 2026-12-19).** Thirteen cluster runs of the first part named one
activity in 215 of 222 reports: the `ssf.internal-poll` job body, in flight
for 50–520 s while its worker was blocked about 10 s in every window. Whether
that was computation or `common/sync_query.ts`'s reads (each holds the loop
for a database round trip, and the runner's postgres was at 50–120 % CPU)
was not in the log. So `SyncQuery.query()` tells `thread_activity.ts`
(`noteSyncWait()`) every wait, by the question's name and, for a
`minted.*` question, the store it read — never an argument beyond that —
and STS-STORE-0192 ends with the window's count, total and the five kinds
that waited longest. Reads that add up to the block were the database;
reads that do not leave computation, which `ssf/CLAUDE.md`'s per-run line
of the poll then splits by step. **It was both, and is fixed (2026-12-24)**:
`ssf/CLAUDE.md`, *The poll held a request worker for up to 28 s*. A wait
counted here includes no unsealing: the rows a `minted.byIndex` answers are
opened after it, two AES decryptions each, and the asynchronous door
(`onDemandByIndexAsync()`) opens them a slice at a time
(`loop_slices.eachInTime()`). `minted.byIndexBoth` answers the rows filed
under two keys, walking the first key's: give it the narrower one first.

### IT BINDS NOTHING, AND IT STILL GOES FIRST — THE ORDERING IS A DEPENDENCY

**This moved here from the root `CLAUDE.md`'s *Four modules start listeners*
section when that file was broken up.** That section lists the four modules
whose listeners start from `listen()` rather than at require time; this one
is on it for the same SHAPE of reason and a different specific one.

**THE FIFTH IS `persistence/persistence.js` AND IT BINDS NOTHING, WHICH IS WHY
IT IS WORTH ADDING TO THIS LIST RATHER THAN A LIST OF ITS OWN.** It is here for
the same shape of reason and a different specific one: opening a PostgreSQL
connection pool is ASYNCHRONOUS, and a `require` cannot await. So the store is
opened, and the directory, the realm registry and the saved appconfig overrides
are read back, from `persistence.start()` — which `server.js` calls BEFORE the
HTTP listener binds, and before the four socket families above start.

**It goes first among the five, and that ordering is a dependency rather than
tidiness.** Between binding and restoring, this service would answer
`/oauth2/authorize` out of a seeded directory, `/admin/applications` out of an
empty registry and `/federation/acs/{id}` out of a register with no
relationships in it — and that last one is a SECURITY surface, where "not
configured yet" and "disabled" are the same refusal to a caller and very
different facts. There is no window in which that can happen.


### AND A FAILED OPEN IS FATAL, WHICH IS THE OPPOSITE AND IS NOT AN INCONSISTENCY

`start()` rejects, and `server.js` exits non-zero without binding a listener,
when a CONFIGURED store cannot be opened or read — a database that is not
there, a data directory that cannot be written, a driver that will not load.
The heading above still holds for every write AFTER that.

The two are opposite because the states are. **A running service that loses its
database has already restored everything it was going to restore and is still
telling the truth about what it holds**; refusing its LDAP operations would take
down sixteen protocol families that do not need a database, which is the
paragraph above. **A process that never opened its store is answering out of a
SEEDED directory while presenting itself as the one that was configured** —
every endpoint works, the console draws, and the realms, applications and
federation partners somebody creates are thrown away by the next restart, which
is the restart they will do precisely because they expected the work to survive
it. The fallback was reported on `/admin/persistence` and in the log, and
neither is where anybody is looking while the service appears to be working.

This REVERSES what this repository said until 2026-08-28 — *a mock that refused
to start because a database blinked would be the one failure mode a mock must
not have* — at rcbj's ask, and the reversal is scoped: it applies to a store
that was CONFIGURED, so `persistence.mode=memory` (the default) reaches none of
it and a service nobody asked to persist behaves exactly as it always has.
There is deliberately NO setting to turn the refusal off: the way to run
without a store is to say so, which is the same one setting.

The failure message is built rather than thrown bare, because it is the last
thing an operator sees: it names the mode, what actually went wrong, and that
`persistence.mode=memory` is the way to run without one. `server.js` logs it at
FATAL and exits 1 rather than letting the rejection escape, so a stack trace
does not print over the sentence that says what to do.

**The compose file's `depends_on: condition: service_healthy` is what keeps
this from being a startup race**, and it was already there — its comment had
anticipated exactly this and argued for the wait on the other half of the
reason. The parent project's `tests/sts_persistence_postgres.js` asserts the
whole of this: that the process exits non-zero, that it never answered a
request first, and that the message names the mode, the cause and the way out.

## The wiring: two slots, one event, one plain require

Rule 3e says a slot is what you reach for when a require would close a cycle or
move a route, and that a sixth must not be added by analogy. There are two here
and neither is an analogy.

* **`config.setOverrideStore()`** (rule 3q), filled by this module. It reads
  `persistence.mode` and four more settings through `config.value()`, so it
  requires `config.js`; a require back closes that cycle, and node answers a
  cycle with a half-initialised module whose exports are `undefined`. The
  symptom would arrive later as "notify is not a function" from inside a console
  Save — the one place nobody would look for a require-order problem. It is a
  NOTIFICATION and not a store: it takes a realm id and returns nothing, because
  which of the two places a write belongs in is the thing only `config.js` can
  say, and it already makes that decision for its own purposes.
* **`persistence.setDirectory()`**, offered here and filled by
  `ldap/ldap_server.js`. This one is about ROUTE ORDER rather than a cycle: that
  module registers `/ldap` and `/admin/ldap/directory` at its require time, and this
  module is required at #4a — far above `admin.js`. A require from here would
  drag both routes to the front of the express router, which is the exact
  failure rule 1 exists to prevent. It carries two functions, validated WHOLE
  when installed, for `admin.js`'s logout-reader reason: a half-filled slot
  would leave this module able to READ the directory and unable to restore it,
  which looks exactly like an empty database.

**`realms.onChange()` is an EVENT, not a third slot**, and the distinction is
worth keeping. A slot is a hole one module leaves for another to fill. This is
the opposite shape: this module REQUIRES `realms.js` in the ordinary direction
and subscribes. Nothing over there knows what persistence is, and a process that
never loaded this module has an empty listener list and behaves as it did.
`onChange()` exists because `onCreate()` and `onRemove()` covered only two of
the five doors into that registry — `update()`, `setOverride()` and
`clearOverride()` had no hook, because until a realm could be written down
nothing needed to know a name had changed.

**`realms.js` itself is a plain require** and fails rule 3e's test both ways
round: it registers no route, and it does not require this module.

## Restoring, and the one property that makes it safe to do it that late

`start()` runs from `server.js` after every module has been required and before
the HTTP listener binds. The order inside is a dependency order:

1. **The appconfig overrides**, first, because everything below reads settings.
2. **The realm rows**, because a realm has to EXIST before its directory can be
   loaded into it. They go back through `realms.create()` — the same function
   `/admin/realms` calls — so that every builder registered by every module
   fires exactly as it would for a realm somebody typed, including
   `ldap_server.js`'s, which seeds the realm's subtree. Anything else would be a
   second way to make a realm, and the second way is the one that is missing a
   step. `createdAt` is put back afterwards, because `create()` stamps it with
   now and for a restore that is a lie.
3. **The directory**, last, replacing what was seeded.

**Applying settings that late is safe for a reason that is a property of the
table rather than of the ordering.** Only a `runtime: true` setting can be
overridden at all — `checkOverride()` refuses every other by name — and a
runtime setting is BY DEFINITION one that is read per call rather than captured
at require time. So there is nothing in a saved override file that any module
could already have read and cached, and `global.https`, `oauth2.rfc9700`,
`ldap.port` and `global.domain` are exactly what the environment and the appconfig
file said. **A saved file cannot change the scheme this service answers on.**

Every saved value is re-checked rather than trusted: the file was written by
this service, but possibly by an older version of it, and a setting may have
been renamed, retyped, its enum narrowed or turned restart-only since.

## The bug the restore found, and it was not in this directory

A restored directory came back with twenty entries — `ldapsearch` and
`/admin/ldap/directory` showed all of them — and **`/admin/users` reported
`known: 0`**. It reads as a failed restore and is a page reading a different
store: `/admin/users`, `/admin-api/users` and the user drill-down are driven by
`admin_stats.js`'s identity register, not by the directory.

Until 2026-08-27 that register could only be filled by somebody
AUTHENTICATING, and that was a complete account of how a person came to be
known, because until then a person could only come to be known that way. **A
restored directory is the first thing that ever put an entry under `ou=users`
without a sign-in.**

`admin_stats.js` gained `noteKnownIdentity()` for it, and the sentence it fills
the register with is the true one: `authentications: 0`, `knownBy: 'restored'`,
and `authenticated` FALSE on the row — which is what keeps `authenticatedHere`
counting sign-ins rather than people. **The counts are deliberately not
restored**: how many times somebody signed in, when they first did, which
protocols they used and every event in their drill-down are statistics about a
process, and this service's statistics have always been per process.

**A SEEDED PERSON IS SKIPPED.** alice, bob and carol are written by `seed()` on
every start and have never been in that register, so registering them on a
restore would make a fresh service list nobody and the same service after one
restart list three people who had still done nothing. A restored process's
`/admin/users` is now identical to a fresh one's plus exactly the people
somebody created or who authenticated.

**AND THE SAME GAP WAS ALREADY THERE ON THE CREATE PATH**, which is the part
worth knowing because it was not caused by this work and was found by it.
`createUser()` — reached by the console, `POST /admin-api/users/create` and a
SCIM create — wrote a directory entry and never touched the register, so a
person created by hand appeared on `/admin/users` NOWHERE until they signed in,
while that page's own description said "a person can be created here ahead of
their first sign-in". It calls `noteKnownIdentity(name, 'created')` now. The
early return in that function is load-bearing on the authentication path:
`recordAuthentication()` builds the record before it reaches the user observer
and `autoCreateUser()`, so without it somebody signing in for the first time
would be marked as not having signed in.

**THE RESTORE HALF WAS TAKEN OUT AGAIN BY #613 (2026-10-13); the create half
stays.** `/admin/users` has listed the directory's people from the directory
since #610 (`admin-core/admin_views.ts`'s `peopleRows()`: a capped listing and
the store's count), so the `known: 0` page this section describes cannot
recur without the register's help, and the help had become the most expensive
thing a start did: `ldap/CLAUDE.md`, *Restoring*, has the figures. A restored
person is a `directory` row now, and the register holds what this service
observed.

## The seam is closed (2026-09-06)

**This section was a checklist of what a later phase would need. Every item on
it is done.** It opened *"the ask was persistence, and persistence is what this
is. It is not coordination"* — two processes pointed at one database each held
their own copy, and neither saw the other's until it restarted. That was written
here so it would be found rather than discovered, and it is what
`persistence_replication.js` reverses.

**THE ONE SENTENCE IS: THE CHANGE LOG IS THE CONTRACT AND THE NOTIFICATION IS
ONLY LATENCY.** `sts_changes` is a monotonic log — `seq bigserial`, an origin, a
kind, a realm and a key — **written inside the transaction that made the
change**. A process remembers the highest `seq` it has applied and asks for
everything after it. That single fact makes every hard part easy: a listener
that dropped for four seconds misses nothing, the 8000-byte `pg_notify` limit
stops mattering because the payload is a POINTER and never a row, and the
database can restart underneath it. So `LISTEN`/`NOTIFY` stays exactly what it
was — a nudge that wakes the poll early — and is allowed to be lossy. Since
#630 it is sent after the COMMIT and coalesced, one a 25 ms window per
process (*What the write path waited on*, below).

**THAT IS THE ARGUMENT `xacml-pep/` ALREADY MAKES ABOUT ITS OWN PULL**, and
citing it is the point rather than a flourish: this repository has run that
trade in production shape once already, in the one other place where the
alternative was a push nobody could guarantee. **`persistence.coordinate` turns
it off.**

**AN ORM WAS THE OBVIOUS ANSWER AND IT DOES NOT FIT**, for a reason about this
service rather than about any ORM. The authority here is an IN-MEMORY MAP, read
SYNCHRONOUSLY by every protocol module inside a request; the database is a
write-behind mirror of it. What is needed is cache coherence, not data access.
An ORM solves the layer below that, would put a second schema definition beside
`postgres/schema.sql` for the two to drift apart, and routing reads through it
would make every one of those synchronous lookups an `await` — a rewrite of the
service rather than a feature.

The old checklist, as it was answered:

* The `LISTEN` is on a connection of its own — a pooled client cannot hold one,
  because the pool hands it to somebody else. `watchChanges()`.
* The change is applied to the in-memory Map rather than reloading the realm,
  inside `realms.run()` so the ambient realm is right. **That is the single most
  likely bug in the feature and `tests/replication.js` asserts it**: an apply
  outside a realm context puts realm `acme`'s session in the default realm,
  silently, and the only symptom is somebody signed in to the wrong place.
* A process ignores its own rows — in the SQL (`origin <> $2`) and again in
  `applyRows()`. Belt and braces, because the failure it prevents is the one
  unbounded one: two processes exchanging one row for ever, both answering
  correctly the whole time.
* `ldap.maxEntries` is still a ceiling on what THIS PROCESS holds, and is
  reported as such.
* The group index is fed by `touchDirectory()`, and `applyEntry()` goes through
  it — a replicated write that skipped it would produce exactly the stale groups
  claim that function exists to prevent.
* **AND THE LAST ITEM IS REVERSED.** It read *"nothing about tokens, sessions or
  codes, which are not in this database and are not going to be"*. They are, in
  product mode, and they replicate through the same log — because a design that
  coordinated the directory and not the sessions would be a service where two
  processes agree about who exists and disagree about who is signed in.

### Last writer wins, and the two shapes where that is wrong

A row is whole-valued, so a later write replaces an earlier one — which is
EXACTLY the semantics a single process already has for two concurrent requests,
so nothing anybody relies on changes. (**Between NODES it is not**, and three
kinds of row no longer work this way — the directory, the realm registry and
settings, and ended or jointly edited minted rows: *Several nodes writing one
row*, below.) Two shapes are not like that, and both
declare it (`merge: 'own'` in `common/realms.js`):

* **A COUNTER.** `nums.callTotal++` is this process's tally. Two processes
  overwriting one row loses counts and the number stays plausible.
* **AN APPEND-ONLY RING.** The audit log is a sequence, not a value. Overwriting
  throws away another process's events; merging into memory and writing back
  makes each process re-report the other's as its own.

Both write ONE ROW PER ORIGIN and the fan-in happens where the value is
REPORTED — `audit.js`'s `list()` and `summary()`, `admin_stats.js`'s
`snapshot()`, `xacml_monitor.js`'s. The test for `own` is one question: **is a
write to this store an ASSIGNMENT or an INCREMENT?**

**SINCE #1616 (2026-11-24) THE AUDIT EVENTS ARE NOT A MINTED STORE AT
ALL** — see *The audit log, append-only* below. `audit.nums` keeps what this
paragraph says; `audit.events` is the OLD ring, read once to be copied.

**THE AUDIT LOG'S FAN-IN IS READ WHEN A PAGE ASKS, NOT AT EACH CHANGE
(2026-10-21, #820).** `audit.events` and `audit.nums` are declared
`contributionsOnRead`. Every event rewrote a sealed segment of up to 32
events, and every other process read, opened and parsed it: about 5,000 rows
a minute in each of 8081's nine processes under a password load, for a page
nobody had open. Now:
- the applier NOTES another process's change (`contributionStale()`);
- the audit and error-code operations, and the application drill-down
  (`GET /admin-api/applications?application=`, whose Authentication attempts
  tab is this log), wait for `audit.fresh()`, which reads every noted row in
  one batch (`refreshContributions()`, through `readContributions()`);
- a segment rewritten thirty times between two pages is read once;
- past 5,000 noted rows for a store, the refresh runs on its own, so a
  process whose page is never drawn stays bounded;
- a failed read leaves the rows noted (`STS-STORE-0087`).

A start still restores every origin's rows. Another accumulator qualifies
only if its other processes' rows are read by nothing but a page that can
wait for the refresh. `tests/audit_contributions_on_read.js` covers this.

**AND A THIRD SHAPE SINCE 2026-09-12: A ROW PARTLY BUILT FROM CODE.** Last
writer wins assumes the row is the only source of its value. `krb5.principals`
holds rows that are not: a configured Kerberos account is BUILT FROM SETTINGS at
require time and only then written down, so a restored or replicated copy is an
older answer to a question the settings already answered — and restoring it
whole undid a changed `krb5.servicePassword` and put back accounts the current
settings no longer create. `realms.sharedMap()` takes a `reconcile` option for
it, asked by the `restore` and `remove` accessors — **which are what both
`restore()` and `applyLocally()` in `persistence_minted.js` call, so a restart
and another process obey one rule and neither file changed**. A reconciler that
throws applies nothing. `common/realms.js` argues the hook and
`kerberos/CLAUDE.md` the rule it carries; nothing here writes a reconciled row
back, because two processes with different settings would then exchange it for
ever.

### ONE FLUSH QUEUED BEHIND THE RUNNING ONE, NOT ONE PER CALLER (2026-09-13)

`flush()` answered a caller that arrived while a flush was running with
`flushing.then(flush)` — a waiter per caller. `schedule()` arms a zero-delay
timer per write in postgres mode, so every write made during a transaction
added one; when it settled all of them ran, one started the next flush and the
rest chained themselves again. **Under a sustained load they never drained.**
A sampling heap profile of a single-process postgres service during
`sts_directory_bulk_load_ldap_50k` put over 3 GB of 6.6 GB allocated in fifteen
seconds in that line; RSS went 1 GB → 4.2 GB with 2.6s and 5.3s GC stalls, one
run ended in `JavaScript heap out of memory`, and the suite's `postgres` mode
reported it as `fetch failed` on the read-back. Now the first caller during a
flush creates ONE queued flush and every later caller is handed it; it takes
the whole journal when it starts, so every write made before any of those calls
is written when it resolves. The same load: 50.3s → 19.2s, 815 MB peak, worst
healthcheck 33ms. **Look for it next time as RSS climbing during a write load
and falling back when the load stops** — garbage, not a leak.

**AND `changeRowsWritten()` COUNTS AT COMMIT.** `persistence_postgres.js`
added a transaction's change rows to the counter when the INSERT was built, so
an open transaction or one about to roll back had already moved it. A request
worker reads it to say whether it `wrote` — since its LAST ANNOUNCEMENT now,
not either side of one flush — and the front process reads it to mark workers
stale. `tests/flush_waiters_and_commit_counts.js` pins both, four mutants caught.

### A FAILED MINTED FLUSH MUST NOT GROW, AND IT DID (2026-09-12)

Three faults compounded on one dispatched run, and each is fixed where it was:

* **`saveMinted()` took row locks in journal order**, upserts then deletes, so
  request workers flushing overlapping rows deadlocked (~112 times). The
  statements are sorted on (handle, realm, key) now, interleaved, so every
  transaction takes locks in one order.
* **the retry re-noted `storedKey()`'s answer.** For a `merge: 'own'` store
  that is the key base64url-encoded with the origin appended, so every
  consecutive failure encoded it again. Keys grew past the btree limit
  (`index row size 3880 exceeds … 2704`), which made every later flush fail by
  construction, and on into gigabytes — one worker at 5.6 GB spending a whole
  CPU profile in `note()`, its commit announcements and so the read barrier
  stalled behind it. Each row carries `journalKey` and the retry notes that.
* **`recordChanges()` put a whole batch in one INSERT**, four parameters a row,
  and past 16,383 rows the 16-bit count wrapped (`bind message has 63088
  parameter formats but 0 parameters`). It chunks at 5,000 rows.

`tests/minted_persistence.js` section 5a and `tests/postgres_minted_writes.js`
pin the three. **What to look for next time**: `STS-STORE-0021` repeating on one
pid while `STS-WORKER-0007` barrier timeouts pile up — the flush is failing, not
slow.

### A PERMANENT DATA ERROR IS ISOLATED BY A BISECT, NO GOOD ROW LOST (#1347, 2026-11-06)

**The paragraph above re-journals every failed batch — and for a value a column
can never hold, that is the wedge, not the fix.** The #1299 Schemathesis gate
fed a `ttl` of `9.22e21` into `sts_minted.expires_at` (a bigint); the commit
failed permanently (`22003`, or `22P02` once `String()` goes exponential), the
keys went back on the journal, and every later write of that realm failed the
same way — `STS-STORE-0066` fired 25,445 times in 77 minutes.

**The first fix DROPPED the whole batch (rcbj: "retain enough to post-mortem,
drop the rest"). rcbj then reversed the no-bisect part — "we can't have lost
revoked certificates" — because a REVOCATION is an UPSERT in the minted batch,
not a delete** (`admin_stats.revokedJtis`, `admin_stats.revokedArtifacts`,
`access_token_status.invalid`, `vc_status.entries`, `gnap.biscuitRevocations`;
`persistence/tiers.js`), so dropping the batch whole lost revocations. (Certificate
authority revocations are NOT in this path — they are unions in the `sts_keys`
row, `keystore.js`, retried by `keystore.retryFailed()`/`mergeKeys()` and never
dropped; a `sts_keys` write holds service-generated JSON, so a class-22 there is
not reachable from a request.)

So `flush()`'s catch asks `sql_dialect.isPermanentDataError(err)` FIRST —
SQLSTATE class 22, or MariaDB's strict-mode data errnos (1264, 1690, 1406, 1292,
1366) — and on a match `isolatePermanent()` BISECTS: the whole-batch transaction
already failed and committed nothing, so it splits the batch and flushes the
parts in SEPARATE transactions, down to single rows. A part that commits is done
(its change rows and merges are the driver's, per slice, through
`applyCommitted()`); a SINGLE row that still fails permanently IS the poison —
it is dropped, `STS-STORE-0092` names only it, the bounded ring
(`status().poisonDrops`, `droppedPoison`) records it, and the post-mortem audit
row is written. A deadlock (`40P01`), a serialization failure or a unique race
(`23505`) is NOT permanent: during the split it stops the bisect and
`reJournalAndReport()` puts the UNFINISHED rows back for the normal retry;
whole-batch, it re-journals as the paragraph above. Every path ends with the
poison gone and the rest committed or re-journalled, bounded by the batch size.

* **Bisecting cannot deadlock.** Each slice's own `saveMinted()` locks
  `ORDER BY handle, realm, key` in the SQL (both drivers), so two transactions —
  slices included — take a shared row's lock in the one total order; the
  `MINTED_FLUSH` header's "two flushes cannot deadlock" argument holds per
  slice, and the residual 40P01 is re-journalled.
* **The result is `written: true` with `permanent: true`** and
  `poisonDropped` the LIST of dropped descriptors (one per poison row), so the
  good-row requests are not answered 503 — and **the request that wrote the
  poison is refused, permanently (#1590's smaller option, 2026-12-01)**: see *A DROPPED VALUE
  FAILS THE REQUEST THAT WROTE IT*, below. `expiryOf()`/`sortAtFor()` still cap
  the one known bigint column to null before any engine sees it (*A FAILED WRITE
  IS LOGGED*, the expiry guard), so the bisect is the backstop for any other
  permanent error, not the first line.
* **The audit row is written by `persistence.js`, not here.** `persistence_minted.js`
  cannot require `common/audit.js` — audit requires `persistence_replication.js`,
  which requires this module, so the require closes a cycle — so the drop is
  carried out on the flush result and through a `setPoisonAuditor()` hook
  `persistence.js` fills beside `setScheduler()` (in every process, front and
  worker), whose `auditPoisonDrop()` requires audit LAZILY and writes one
  `error` row per affected realm, naming the SQLSTATE, the message (the
  offending VALUE, never a credential) and the stores dropped.
* **The door has a backstop (#1347 step 4).** `mgmt-api/admin_api.ts`'s
  `structureOnly()` bounds every request integer to ±`Number.MAX_SAFE_INTEGER`
  in the ajv copy, so a fuzzed magnitude is refused at `/admin-api` before it
  reaches a handler.

`tests/minted_persistence.js` section 5c, `tests/sql_dialect.js` section F and
`tests/admin_api_lazy_validators.js` section 4 pin it. **What to look for next
time**: `STS-STORE-0092` with a store name and a SQLSTATE, and the audit log's
`persistence.minted-drop` row — a realm dropped a write it can never commit, and
kept going.

### A DROPPED VALUE FAILS THE REQUEST THAT WROTE IT (ASVS 5.0.0 2.3.3; #1590, #2454)

**Until #1590 the bisect above, `isolateDirectory()` (#1391) and the realm and
settings backstop below (#1463) dropped the value and the request that wrote
it was answered 200**, partly applied by design. #1590's smaller option
(rcbj, 2026-12-01) kept that isolation and refused the request, and #2454
made one request's rows in a save stand or fall together. **That was the
first step, and it is no longer the whole of it** (#1590 P8, 2026-12-18):
the record below is a UNIT since P1, its rows are held out of the store
until it ends (P4a), its realm, setting and directory rows go in one
transaction with the rest of the flush (P4a part 2, #2904 and P4b, #2912;
key rows and the minted batch join it only when they can, #2928), and a
failed operation is rolled back whole, store included (*ONE BUSINESS OPERATION IS ONE UNIT OF WORK*, below). What this
section keeps is how a value the store can never hold is found and who it
refuses; `write_scope.js` is the mechanism and its header the argument:

* **A REQUEST CARRIES A RECORD OF ITS OWN KEYS.** The barrier makes one per
  held HTTP request, LDAP operation and KDC exchange and runs the work inside
  it (an AsyncLocalStorage context). `persistence_minted.js`'s `note()` adds
  the minted key (`demandId()`), `directoryChanged()` the DN (and a
  windowed entry's in-place edit, through the proxy `directory_window.ts`
  arms), `configChanged()` one process-wide setting by name and the realm
  watcher each field (`id` + NUL + field). A write made by another request
  or a job is in no record but its own, so a concurrent writer whose own
  rows committed is never refused — the generation windows first tried
  here did refuse it,
  because the generation is per process. A put-back (`requeuing`) records
  nothing.
* **A DROP IS NOTED BY KEY**, with a sentence naming the store and realm and
  never the key: the bisect's poison row (`recordPoisonDrop()`), a minted
  value that will not serialise (`rowsFrom()`, which was dropped silently
  before), a directory row (`isolateDirectory()`), a realm field or change
  and a setting (`saveRealmsIsolated()`, `saveOverridesIsolated()`). Kept two
  minutes and at most 10,000, deduplicated at the push, pruned when one is
  added or read; a record answers only drops made after it began.
* **`commitThrough(target, since, writes)` adds `{ written: true, lost }`**
  once every wait has resolved; no `error`, so nothing arms the retry.
  `cluster/cluster_barrier.js` answers it as a PERMANENT failure (rcbj's
  decision of 2026-12-01), ahead of any transient one beside it, and never
  with `Retry-After`: HTTP 500 `server_error`, LDAP `unwillingToPerform`
  (53), the KDC `KRB_ERR_GENERIC` (60). The drop carries the flush's take
  position, and only the request whose latest write of that key is the one
  taken is refused. The dropped row is kept OUT of the shadow, so an
  identical retry is sent again and refused again — a 500 is what a SCIM
  provisioner retries, and telling it the value was stored would be the
  lie. MIT's and Heimdal's clients loop on `KDC_ERR_SVC_UNAVAILABLE`, which
  is why the permanent case is not 29. Logged and marked `STS-STORE-0183`.
  A transient store failure is still 503 with `Retry-After`, LDAP 52
  (`STS-STORE-0067`), KDC 29 (`STS-KRB-0259`).
* **`{ written: true, replaced }` IS THE THIRD ANSWER, AND IT IS A 503
  (#3327).** `writeScope.replaced()` notes a change of a directory entry
  another process had deleted, or deleted and made again: not stored, and
  not a value the store can never hold, so sent again it meets the entry
  that is there. The unit is rolled back and the answer is 503 with
  `Retry-After`, LDAP 52, KDC 29 (`STS-STORE-0216`). A 0183 in the same
  commit is answered first, being permanent.

**A REQUEST'S ROWS IN ONE SAVE STAND OR FALL TOGETHER (#2454)**. That was
written as one save, not the request; with `persistence.atomicUnits` on the
request is one unit and its rows are not in any save before it ends, so the
save IS the request's (P4a). With it off, the #2454 limits are back: a
request that awaits between writes may be split across saves, and a crash
or a worker's death leaves an earlier save's rows stored. In both, a
transient failure is retried (503) and the audit ring is never undone;
outbound side effects are sent after the commit since P6. The image is
taken before the request's first write of a key (`remember`), and only while
a record is active. A permanent data error on a key that record still owns
writes none of that record's rows in the save and applies the image:

* **Minted.** `rowsFrom()` condemns a request that journalled a NUL key or a
  value that will not serialise, and withholds its other rows in the take.
  `isolatePermanent()` saves one request as one group. A permanent failure
  drops the group — a test may install `probeMinted`, which must not write,
  to name the one poison row — and `rollback()` restores each key the
  request still owns. Writer 0 stays the #1347 bisect (`isolateSlice`,
  "every other row committed"), and its poison stays in memory.
* **Directory.** The same split in `isolateDirectory()`. A request is one
  `saveSlice`. A permanent failure notes every DN of it, so the shadow skips
  the siblings, and restores each through `directory.restoreLocal`. The
  snapshot kept for the next request becomes that restored value, so a
  later failure does not put the failed write back. Writer 0 stays the
  #1391 bisect.
* **Realm and settings.** `saveRealmsGrouped()` and `saveOverridesGrouped()`
  run only when a request owns a field of the delta. The owners are read
  once, before any save: a rollback clears the live owner, and the next key
  of the same request would otherwise be saved as nobody's. A permanent
  failure, or a realm field `storableRealmChange()` already knows cannot be
  stored, restores that request. A field no request owns is still dropped on
  its own and left in memory. Writer 0 keeps the #1463 body, including the
  object the driver is handed.
* **A NUL key a request wrote** is refused with the rest of that request. A
  NUL key no request owns stays the memory-only row, warned once
  (`STS-STORE-0063`).

**The image is not a serialisation of the value, and it is taken on the
write.** An LDAP write and a KDC exchange run on the front process. That
thread holds the sockets, the heartbeat and the origin claim, which is
renewed every ten seconds and lost when the loop is held past the claim
(`STS-STORE-0069`, the 2026-09-29 bulk). `JSON.stringify` of a directory
entry, or `structuredClone` of a minted value, walks every byte of a
certificate or a photo on that turn. `freezeEntry()` copies the entry's
own keys and slices each attribute array; the bytes stay where they are.
A minted map value is the object the map already held. An array and a
counter object are copied one level by the caller (`slice`,
`Object.assign`), because the next line mutates that container. A realm
override and a setting are the same one-level copy (`snapValue()`). A
later in-place change of a nested object that is still that reference can
change the image; the containers the next line mutates are the ones
copied. `rollback()` does not yield between keys. A yield would let the
next turn of the same loop write the key before the old value was back,
and the note of a directory or minted write runs only after the mutation,
so the key cannot be locked in time. The shadow's JSON string is still
parsed when a failed operation's before-image is that string. That string
was made by the flush, not by the request. `restoreLocal` copies a frozen
entry's attribute arrays again before adopting it, so the live entry does
not share them with the image. A write made while a full directory walk
is already pending still takes the snapshot. Until that walk commits, the
shadow is behind the value the write left.

**What a refusal still leaves.** A write no request waits for — a scheduler
job's, a background sweep's — is isolated exactly as before and refuses
nobody, which keeps *No lost revocations*: only the row that fails alone is
lost. A key an earlier flush of the same request already released is not put
back: with `persistence.atomicUnits` off, that is. With it on, an open
unit's frames are not freed by a save (`releaseKey()`) and its rows are
not in one (P4a), so there is no earlier flush to have released them. The audit ring is a segmented array (`realms.segmentedArr`,
shape `'arr'`). Its restore rebuilds the ring from the restored map, so a
numeric key is not snapshotted and a dropped append is not put back. An
ordinary array is snapshotted whole before a mutation.
`tests/minted_persistence.js` 5c-i (a guilty request of one poison row, and
an innocent writer), 5c-i-b (a request's good row put back when a probe names
the poison), 5c-v (an unserialisable value put back), 5c-vi (the barrier's
500), the request-scoped NUL beside the writer-0 NUL, `tests/unstorable_text.js`
(writer 0 unchanged, and `theOperation`), `tests/operation_atomicity.js` and
`tests/answer_after_commit.js` B5.

**WHAT THE SCOPE HOLDS, AND WHEN IT LETS GO (#2483).** #2454 shipped with
every map unbounded and three of them freed only by a commit that, in some
processes, never came: in development mode on a database the minted journal
is discarded at every flush, unwritten, and every session, code and token key
a request wrote stayed in `frames`, `owners` and `writers` with the value it
replaced, for the life of the process; so did every realm and settings write
(nothing released a whole save), every application sighting committed as a
counter, and `directoryAfter`'s frozen copy of every DN ever written. Now:

* **A write with no request keeps nothing** unless a frame is held for the
  key, where it steals the owner (0) as before; and `writers` /
  `directoryWriters` hold a stamp only for a request.
* **A discarded key is released** wherever it leaves the minted journal
  unwritten: `flush()`'s not-persisting and no-KEK branches, a removed realm,
  a row ended elsewhere (`STS-STORE-0054`), `reset()` — `forgetJournal()`.
* **A commit releases by POSITION** (`releaseKey(kind, id, takenAt)`): the
  frames taken before the save read the key, and the owner if it was set
  before then. A later write of the key keeps its frame and owner, so its own
  refusal can still put it back — the whole stack used to go. Minted rows
  carry `takenAt`; the directory flush and the counter-only path pass their
  take; a realm or settings save that succeeded releases its whole kind
  (`releaseKind()`, one walk per save a person makes). A store that keeps no
  realm registry or no settings releases at the write. A committed DN that is
  not dirty again also drops its writer stamp and its after-image.
* **The backstop**: `MAX_FRAMES` (100,000 keys with an image) and
  `MAX_OWNERS` (200,000). A request that would pass one is DEGRADED, never
  silently: its frames and owner stamps go, `currentId()` and `writerOf()`
  read 0 for it, so its rows take the #1590 one-by-one path, and its record
  of keys stays, so a value the store drops still refuses it. Logged
  `STS-STORE-0187` once a minute with the count; `minted.scope` on the
  persistence status reports `frames`, `owners`, `writers`, `degraded`,
  `overflows`, `skipped` and the two bounds.

**A ROLLBACK DOES NOT RESTORE A KEY ANOTHER SAVE HAS SENT (#2483).** A
directory failure rolling back a request whose minted key is in a minted save
already sealed or sent would put memory back while the store commits the
newer value and the shadow advances to it, and nothing would ever bring the
three together again. `rollback(id, { kind, own })` asks each other kind's
`setBusy()` predicate — minted `heldIds()`, the directory's `sentDirectory`
(every row of the save out, deletes too), a realm or settings save out —
skips such a key (`STS-STORE-0188`, counted as `skipped`) and leaves its frame
for that save to release; the failing save's own keys (`own`) are always put
back. The request is still refused.

**A READ-MODIFY-WRITE IS UNDONE WHOLE, EXCEPT UNDER A JOB** (rewritten for
#1590 P8; until P1 it read *only partly undone, and cannot be more*). A
counter or a list appended to is put back to the image the refused
operation took while it still owns the key. **A later OPERATION that writes
the key is a dependency** (P1): it waits for the first, and when the first
is rolled back it is rolled back with it, in the same pass, and answered
503 (STS-STORE-0194), so nothing that read the refused result commits. **A
later JOB's write (writer 0) pins the key**: the job read the refused
result and its value stands (STS-STORE-0197). A counter that must not be
taken back at all is declared independent (P2) and never had an image.
With `persistence.atomicUnits` off the old rule is back: the refused frame
is spliced out and its image handed to the next frame, so a later refusal
restores the value before both, and a later write that stands keeps
whatever it read. `docs/v1.3.x/persistence.md` says both.

**A directory undo keeps the derived indexes.** `restoreLocal()` calls
`touchDirectory()` (the group reverse index, the subtree clocks, the
service-account, handle and certificate indexes, the console gate's names),
and `applyDirectoryUndo()` holds `restoring` around it, as the change-log
applier does, so the undo is not journalled as a new write.
`tests/write_scope_bounds.js` holds all of #2483.

**The per-operation compensations ask the unit first (#1590 P8).** An
operation that REFUSES after it has written answers a 4xx, and a 4xx
commits its unit, so the unit did not undo it unasked and each such
operation undid its own earlier step by hand. Each now calls
`writeScope.undoOperation(why, keys, tags)` first: when the open unit holds
a before-image of every key named and still owns it, and holds every
compensation named (`compensate(fn, tag)`; a realm's creation tags its
removal with `realms.createdTag(id)`), the unit is doomed as `abort()`
dooms it, the answer stands, and its end undoes EVERYTHING the operation
wrote, telling no account observer (a restore to absent touches only the
indexes), sending nothing queued for after the commit, and writing the
`persistence.unit-rolled-back` row with the reason. The hand undo only
ever put back the one thing it remembered. **Otherwise it answers false
and changes nothing, and the hand undo below runs**: no unit, units off, a
degraded unit, memory mode's directory (no image), a key a job has written
since, and a unit marked as carrying several operations
(`writeScope.carriesSeveral()`: a SCIM Bulk, whose every write runs as a
savepoint of it, so a refused create undoes itself and not the creates
answered 201 beside it; the review of #2933). The five that ask: SCIM's
create (`undoCreate()`), a registration
that did not finish (`Registration.compensate()`, whose hand delete still
tells observers), a service account that cannot be flagged, the LDIF
import, and a product realm whose administrator got no password.
`tests/unit_retires_compensations.js` runs each refusal inside a unit on
the ldif store (with `undoOperation()` answering false, the five sections'
second checks go red); the hand path's tests call the actions with no unit
and still pass through it. **What the operation writes AFTER asking is undone with it**, so a
count that must stand is written as writer 0: a registration's failed
attempt (`registration_signups.ts` `failed()`, `writeScope.independent()`),
which otherwise went with the undo and let a link be tried for ever.
**A new operation that refuses after writing
asks the unit the same way**, and keeps a hand undo only for the cases the
unit cannot cover.

**The hand undos, the fallback** (an earlier step undone when a later one
fails), beside the restore above: SCIM's create, the
dynamic registration, a reused realm id, and the LDIF application import
(`STS-REG-0352`: the entry deleted again, its fine-grained policy REMOVED
rather than retired, `FgaPolicies.discard()`, and the delete row marked as
the compensation), a service account's create (`STS-SVCACCT-0069`: deleted
with `deletePerson(dn, { undo: true })`, which tells no account observer and
ends nothing, so no RISC account-purged and no outbound SCIM delete for a
person who never stood) and a product realm's create whose bootstrap
administrator could not be made or given a password (`STS-ADMIN-0998`:
`realms.remove()`, whose keystore purge deletes the realm's key rows with
change rows every other node follows).

### ONE BUSINESS OPERATION IS ONE UNIT OF WORK (ASVS 5.0.0 2.3.3; #1590 P1)

**The record #2454 kept for a request is a UNIT since #1590 P1**, in every
mode, memory and ldif included, and `persistence.atomicUnits` (rcbj's Q9,
on by default) is the way back to #2454 for one release. `write_scope.js`
holds the lifecycle — `begin()`, `end()`, `unit(name, fn)` (nested, a
SAVEPOINT that merges into its parent on success and undoes only its own
frames on a throw), `abort()`, `afterCommit(fn)` (run after the commit,
dropped on an abort, at once with no unit), `independent(fn)` (a write no
rollback takes back) — and `cluster/cluster_barrier.js` decides the outcome
(rcbj's Q1): **an exception, a `next(err)`, any 5xx, an LDAP failure
(operationsError, busy, unavailable, other) or a KDC `KRB_ERR_GENERIC`
rolls it back; a 4xx commits.** Frames are held until the unit ends, not
until the save that read them.

**The shared state and how it is synchronised.** One thread's units live
in one `live` map and one frame journal; every change to them is
synchronous, so two units on one thread interleave only between awaits,
and the graph below is the whole of their coordination. Another thread or
node is the store's business, as before.

* **A WRITE ON A KEY ANOTHER OPEN UNIT OWNS IS A DEPENDENCY** (rcbj's Q3:
  the dirty read is accepted, no overlay). The writer's answer waits, at
  most `persistence.unitDependencyWaitMs`, until that unit ends. If it was
  rolled back, every unit that wrote on top of it is rolled back IN THE
  SAME NON-YIELDING PASS, dependants first, and answered 503 with
  `Retry-After` (STS-STORE-0194); past the wait, 503 too (STS-STORE-0196).
* **A WRITE THAT WOULD CLOSE A CYCLE DOOMS THE OPERATION ON IT BEGUN LAST**
  (wound-wait by age; STS-STORE-0195), whichever write closed it. CI's
  `authorization_code_once` showed why not by write order: of two
  presentations of one code, the first to arrive wrote the "redeemed"
  marker after the second had written "presented", and was the one rolled
  back, so nobody redeemed it. Its abort SPARES the others on the cycle:
  their frames take its before-image, so they commit with the value they
  wrote and, if they later fail, go back to the value before both.
* **WRITER 0 (a job, a sweep, a write after the end) ON AN OPEN UNIT'S KEY
  PINS IT**: the unit's abort leaves the job's value, counts it, and puts
  the rest back (STS-STORE-0197, not 0188: the key was not in a save in
  flight, a job read the value).
* **A WRITE AFTER ITS UNIT ENDED** is writer 0's and said once per call
  site (STS-STORE-0193); it is what `afterCommit()` is for. **Except after
  a SAVEPOINT (#2934)**: a write's consequence runs in a promise job that
  inherits the savepoint's context and often runs after it ended, so it is
  given to the open unit around it (`writerRec()`, `lateHome()`) — kept or
  undone with that unit when the savepoint committed, and undone in the
  next turn (or at that unit's end, first) when the savepoint was rolled
  back. Before it, an `account_review.activity` filing outlived a failed
  SCIM request, which is why single SCIM writes were not savepoints until
  then. A write after a TOP-LEVEL unit ended is still writer 0's, so an
  observer that awaits I/O before it files can still outlive a rollback
  (it can ask `writeScope.rolledBack()` first; not done yet).
  **What it costs, and what goes with it** (the review of #2937):
  * the doomed savepoint is not one of its operation's own: it is left out
    of `children` (so `outside()` does not refuse the operation as inside a
    savepoint, STS-STORE-0211) and out of `unitStats()`'s `begun` and
    `rolledBack`; `lateKept` and `lateUndone` count the late WRITES;
  * `compensate()` and `insideUnit()` ask `currentOrLate()`, the same walk,
    so a late job's compensation is registered with the unit its writes go
    to, and a direct send from it is refused as inside an operation;
  * a savepoint that was an operation of its own — doomed by
    `undoOperation()`, or one operation of a unit that `carriesSeveral()`
    — is audited when rolled back (`persistence.unit-rolled-back`, named
    `<operation> (<savepoint>)`), as a refused SCIM create was when it was
    its request's whole unit;
  * **a one-turn window of refusals**: an unrelated request that writes the
    same non-independent row in the same turn as the doomed savepoint's
    late write (`account_review`'s hint rows, a counter) depends on it, and
    is refused 503 `STS-STORE-0194` when it is undone, where before it
    would at most have waited. It is rare, and the refusal carries a
    `Retry-After`.
* **THE AUDIT ROW AND THE CALL METRICS ARE INDEPENDENT** (`audit.record()`,
  `app.js`'s call log): an attempt is a fact, and its sequence number and
  chain head would be reused by a rollback. **So are an accepted
  credential's record** (`admin_stats.recordAuthentication()`: the
  person's row, the family's and the application's counts — every
  authenticated request wrote them, so two at once in one realm closed a
  cycle and one answered 503 for a counter; full run 48882837985),
  **the SCIM monitor's row and a federation relationship's `lastError`**.
  A WS-Trust SOAP fault answered 500 for a refused request is marked a
  refusal (`clusterBarrier.noteRefusal()`) and commits as a 4xx does.
  **The barrier runs once per request**: a handler that calls it again
  (the certificate sign-in) stays in the request's unit, where a second
  unit waited on the first for ever. The rest of the inventory is the
  next section's (#1590 P2).
* **WHAT THE FAULT INJECTOR FOUND, AND WHAT CHANGED FOR IT.** A SCIM write
  handler's exception was answered 404 by scimmy (a 4xx commits), and is a
  500 now (`scim/CLAUDE.md`); SCIM's compensation for a failed create told
  the account's observers, and is an `undo` now; and the mail channel's
  first attempt ran inside the request, so a message queued by an operation
  rolled back was still sent and its row written back — `Mail.dispatch()`
  waits for `afterCommit()` now.
* **AN ABORT RESTORES A KEY A SAVE IN FLIGHT HOLDS**, and re-journals it:
  that save stores the unit's value and the next one the restored value.
  STS-STORE-0188's "left as that save will store it" is #2454's drop only.
* **AN ABORT DOES NOT PUT BACK WHAT ANOTHER PROCESS ENDED MEANWHILE.** The
  image of a session was taken while it was live, so a sign-out that arrived
  from another node during the operation was undone with it: this process
  honoured the session until its next save was refused (STS-STORE-0054),
  10 to 13 ms on two nodes over a healthy PostgreSQL, and 5 s with saves to
  `sts_minted` blocked, when a request was answered with the session live. `applyLocally()` makes the image absent
  (`endInImages()`), for a store whose keys leave a tombstone; another
  store's key may be written again, and is left as it was. **Two ways past
  it, closed after its review:** `applyChange()` reads no on-demand row this
  process does not hold, and an operation that had deleted one, or whose row
  the cache evicted, still held its image (`writeScope.hasImage()` asks
  now); and a revocation kept as a VALUE was undone, so an arriving row is
  merged into the image by the store's `mergeRow` (`mergeIntoImages()`),
  which is what the next save would make of the two. A store that declares
  no merge keeps its image: its rows have no order, and the arriving one may
  be the older. `tests/cluster_lww_stores.js`, section E.
* **A MINTED ROW IS A UNIT'S IN EVERY MODE.** With no store holding minted
  rows (memory, ldif) nothing journalled a write, so a unit kept the image
  and never owned the key, and its abort passed over it. `realms.js`'s
  `noteWriteIn()` now notes and releases such a write itself while a unit
  is open, and `realmMap()` wraps a persisted store in those modes too.
* **A RESTORE CAN WRITE**: putting an entry back tells the directory's
  observers, and one queued a notice inside the unit while its frames were
  being undone. `abortUnit()` undoes the unit again until it holds no
  frame, at most `MAX_UNDO_PASSES` (4) times.

**WHAT P1 DOES NOT CLOSE, said where it matters.** An abort puts memory
back and RE-JOURNALS the restore (the appliers' fourth argument), so a key
an earlier save already committed converges at the next flush: the store
is not yet in the unit (P4). **In memory mode the directory has no
before-image** (`directoryChanged()` keeps none without a store), so a
directory write is not put back there; ldif and the databases are. **A
caller that answers as if a savepoint had undone a directory write must
check**: the field-grid saves (`admin-core/admin_actions.ts`,
`eachFieldAtomic()` and `updatePersonFields()`) read a refused attribute
back after the rollback and write back by hand what still differs, which
with a store is nothing. Until they did, a person's refused save answered
"Nothing was saved" over a changed title in memory mode
(`tests/asvs_all_or_nothing.js`). A
realm's creation and `pki/build` entered the unit with P3, and the store
holds an open unit's rows out since P4a (both below).
`tests/unit_atomicity.js` holds the concurrency cases and the fault
injector.

### WHAT AN OPERATION SPENT STAYS SPENT (ASVS 5.0.0 2.3.3; #1590 P2)

**A value an operation SPENT is not put back when the operation is rolled
back**: a DPoP `jti`, a nonce, a replay-cache entry, a rate-limit count, a
revocation. Putting one back hands a replayed credential a second go for
the price of making its first attempt fail with a 5xx. **The store says so
ONCE, at its declaration** — `realms.map({ persist, independent: '<what
was spent>' })` — and every write of it is writer 0's in whatever unit it
is made: no before-image, no owner, no stamp, no dependency, and a dropped
row refuses nobody. A call site never has to remember to wrap it; a bare
`independent: true` is refused (STS-STORE-0198), so the undo is not turned
off by analogy. **A count on a person's entry is a declared ATTRIBUTE**
(`writeScope.declareIndependent('d', name, why)`, today only
`stsMailFactorFailures`): `applyDirectoryUndo()` hands the set to the
directory's `restoreLocal()`, which keeps those attributes at their live
value and puts the rest of the entry back, and re-journals the entry when
that made it differ from the image.

**A MONITOR'S COUNTER IS ONE TOO (2026-12-16), AND FOR A SECOND REASON.**
Every token issued wrote its realm's one `xacml_monitor.counters` row, and
every request of an OAuth client that client's one row. Inside the unit that
made each request depend on every other in flight: its answer waited for
them, and one that failed with a 5xx rolled the others back, answered 503.
The counters behind the OAuth, GNAP, XACML and enrollment monitors and the
certificate doors' are declared independent. **A row that requests which
have nothing to do with each other all write has to be.**
`tests/unit_shared_counters.js` drives the whole stack and fails on a key
two of one client's requests both write.

**THE REST OF THE SHARED ROWS, THE SAME DAY**, found by recording which keys
two units of one test both wrote, over every protocol family's tests:

* **declared `independent`**: `admin_stats.nums`, `.accountCounts`,
  `.agentCounts`, `.agentHostCounts` and
  `.artifacts`, `audit.nums`, `delegation.acts`, `passkey_report.changes`,
  `federation.unmapped` and `vc_issuer.lastCredentialRequest`. Each is a
  count, or a record of what was done whatever became of the request;
* **the AuthZEN index of pending access requests** is written through
  `writeScope.independent()`: a reader takes each id's task and skips one
  that is not there, and the sweep rebuilds the list from the tasks;
* **A ROW THAT IS ONLY USED IS TOUCHED** — `writeScope.touch(kind, id, fn)`.
  A SCIM client's session, a GNAP client instance and an application's
  sign-in counts on its directory entry (an `observation`, #878) are
  written by every request that uses them, while creating or raising one
  belongs to its operation. So the write runs outside the unit UNLESS an
  open operation has written the row, when it goes into the caller's unit
  and falls with that operation;
* **a certificate issued or revoked on a realm's `pki:` row** is touched too
  (`pki.recordOnRow()`): `undoPkiRow()` keeps both through a rollback, so
  the unit held them for nothing, and one enrollment that failed after the
  signature rolled back every other of the realm. An issuance under a
  hierarchy an open operation is changing still depends on it.

**What two requests may still share** is what one person, one session or one
record owns: an authorization request's pages, one stream's queue, one
person's consents. `tests/unit_shared_counters.js` holds ten families to it
for two people at one application.

**Independent BY CONSTRUCTION, and so not declared**: a claim
(`cluster_claims.js`) and a counter (`cluster_counters.js`) — a TOTP step,
an HOTP counter, a WebAuthn signature counter and challenge, a recovery
code — `used_assertions.js` and `transactions.ts` are statements on the
store or a plain map, never a write the scope sees.

**NOT independent, deliberately**: an authorization code's removal and its
courtesy record `oauth2.redeemedCodes` (a code's single use is its removal,
so a redemption answered 503 can be retried with the same code and one set
of tokens is ever issued: rcbj's Q2), `gnap.spend` (a failed operation
spent nothing of a budget), and `oauth2.authorizationRevocations` (the
consequence of an administrator's change, undone with it). A new store is
argued in `tests/unit_independent_writes.js`, which holds the inventory
both ways round and the forty-unit race on one jti.

### A CERTIFICATE AUTHORITY'S CHANGE, AND A REALM'S CREATION, ARE THEIR OPERATION'S (#1590 P3)

**A `pki:<scope>` row is a unit's write, of kind `p`.**
`keystore.holdAndWritePki()` keeps the row as the scope held it at its
PREVIOUS save as the before-image, because callers edit the held row in
place before they save it. The image is a structural copy, and a tier is
shared with it by reference, since its private key is held non-enumerable
(ASVS 11.7.2). `pki.js`'s applier puts the row back through
`pki_merge.merge(current, image, current)`. Tiers, slots and registers come
back. Every revocation and every issued serial stays, because both are
unions: an OCSP responder must never answer `unknown` about a certificate
that exists. The CRL number never goes down. **A tier that another row has
revoked does not come back.** A rebuild that failed after superseding the
Intermediate it replaced keeps the replacement, which is forward recovery:
`adoptPki()` would refuse to bring back a superseded tier anywhere else.
`keystore.restorePki()` writes the restored row as no unit's write.
**`ensureRoot()` and `ensureScope()` run as writer 0**: other requests
read and issue under a hierarchy built because something needed it from
the moment it exists, so it belongs to no operation. **Key sets are not
journalled, deliberately**: other requests sign with a new key without
writing, and a rotation is one synchronous replace that never stops half
way.

**What no image can put back is COMPENSATED**:
`writeScope.compensate(fn)` registers the step that undoes it. It runs
outside every unit, after the frames are undone, newest first. A
savepoint's commit hands it to the parent, and a commit drops it. A failure
is STS-STORE-0199. `realms.create()` registers its own `remove()`, with
every purge, so a realm created by an operation that is then rolled back is
removed again. A realm that was restored or replicated is not, because no
operation here made it. `tests/unit_pki_atomicity.js` covers each case,
plus a cascaded issuer answered 503.

### A ROW EDITED IN PLACE, AND A ROW NOT HELD HERE (#1590, 2026-12-16)

**The image of a minted row is the object the map held, uncopied.** Two
things broke it, and the store declares each at its `realms.map()`:

* **`editedInPlace: true`** for a store whose callers edit the held object
  and then `set()` it: `authn.sessions`, `authn.pendingMfa`,
  `authn.pendingPasswordChange`, `authorization_servers.profiles`,
  `gnap.grants`, `oauth2.cibaRequests`, `oauth2.deviceCodes`. They had
  edited the image, so a rolled-back step-up kept its `acr`, `authTime` and
  handle, and a rolled-back change of the signing algorithm stayed in force.
  Such a store keeps each row's JSON as it was last set, restored or merged
  (`noteClean()`), and the image is read from that. So an uncommitted edit is
  no longer sent in place of the earlier operation's row either. **An edit
  that is never `set()` is in no image** and is lost by a rollback.
* **A key this process does not hold is not an absent key.** An on-demand
  store's row may be in the store only, and so may a session with the
  session window on (`beside()`, which answers from the window first). The
  image said absent, so undoing the write journalled a DELETE: any request
  that failed with a 5xx after touching a session read from the store ended
  that session. Such an image is `unknown`, and its undo forgets the key
  here and in the journal and lets the next read ask the store. Only a unit
  that had handed its rows over still deletes it, since the row may be its
  own.

**What limits a guess or a reuse is not undone**, so it must not live in a
row that is: a wrong emailed code is counted on the second-factor step, and
`email_factor.ts` writes that count, and the end of a step that has used up
its guesses, through `writeScope.independent()`. Before adding
`editedInPlace` to a store, trace every field its callers edit for such a
count. `tests/unit_undo_images.js`.

### AN OPEN OPERATION'S ROWS ARE HELD OUT OF THE STORE (#1590 P4a)

**No row of an operation that can still be rolled back reaches the
store.** A minted key or a directory entry whose writer is an open unit
stays on the journal and out of the take
(`writeScope.heldBack(writer)`): `takeDisjoint()` keeps the key, and
`withoutHeldRows()` takes the entry out of the diff and puts its DN back,
without making the directory dirty. **It does not hold anybody else's
wait.** A take that kept only held keys still COVERS its generation, so a
request that wrote something else is answered. **The unit's own wait is
the one that has to cover them**, so `writeScope.handOver(unit)` runs
BEFORE the generation that wait targets is read. It is called at the
barrier's three store waits (`answerHeld()`, the LDAP `answer()`,
`commitAnswered()`) and at `persistence.flush()`, `flushMinted()` and
`commitThrough()` when they are called from inside a unit. Each held key is
noted again at a fresh generation, with its writer stamp kept, so a
dropped row still refuses its unit. A unit that commits without handing
over notes its keys again when it closes. A unit that is rolled back has
its keys put back by its appliers, as no unit's write, and the store never
held anything else.

**Two bounds, and what they leave.** A unit held for longer than
`MAX_HOLD_MS` (two minutes) without handing over is degraded
(STS-STORE-0187), and its rows are then written as P1 wrote them. Realm
fields, settings and `pki:` rows are not held: the first two are written
whole and the third by the keystore's own queue. For those, an abort's
restore is written back over what the store took, which is P1's
convergence. A failure to note a held key again is STS-STORE-0200.
`tests/unit_held_rows.js` covers the six cases and a twenty-unit race.

**THREE WAYS ROUND IT WERE FOUND ON 2026-12-16 (#2767) AND CLOSED.** The
test above covers minted stores only, so nothing held the directory to the
rule.

* **The window's rows were sent unfiltered.** On postgres every person and
  device is `directory_window.ts`'s, and only the resident diff was asked
  `heldBack()`. `collect()` takes the question now: a held key stays dirty
  and pinned, and its DN goes back on the journal. **Its undo image was
  wrong too**: `directory.entryAt()` answers null for a windowed key, on
  purpose, so the image said every windowed entry was absent. It is read
  through `liveEntryAt()`, or from the base the window kept (`baseAt()`),
  and put back by `undo()`. `adopt()` cannot do that: it KEEPS a change
  waiting for the flush, which is exactly the value being undone. An image
  goes when its write commits or is found equal to the store's; kept, it
  put back a value another node had since replaced.
* **A create's claim went before its entry** (#628 again): a flush that did
  not carry the held entry still covered its generation. The release now
  waits for the unit's rows through `writeScope.whenReleased(fn)`, which
  runs `fn` at the hand-over or at the unit's end, whichever is first. So
  it must not be AWAITED inside the unit, and no door awaits it.
  `cluster_claims.js` may not reach the write scope
  (`tests/unit_independent_writes.js`), so a claim given back after a flush
  asks `persistence.flushWhenReleased()` for it.
* **A guarded write (#2503) was "held" with the store never asked.** Its
  doors DO await the verdict inside the unit, so `guardDirectoryWrite()`
  hands the unit over. From there the unit's rows are written before it
  ends, and a rollback is written back over them, P1's convergence. A
  guard on a key that another open unit has since written is decided with
  the value under that unit's write (below).

**A HAND-OVER RELEASES THE WHOLE UNIT, NOT ONE KEY.** `handOver()` is per
top-level unit: from a guarded write on, everything the unit has written
goes to the store with the next flush, and so does everything it writes
AFTER that, to any key, before the unit has ended. Nothing is held for it
again. So a unit that asks for a guard's verdict early has, for the rest of
its life, P1's convergence and not P4a's hold: other nodes may read its
values, and a process that stops before its end leaves them stored.

**WHAT A ROLLBACK DOES AFTER ANOTHER NODE'S COMMIT (no. 4 of the #2767
review).** It undoes only what the unit left, and never what another node
committed since. Until 2026-12-16 the undo image was the entry as it was
before BOTH, so the other node's values were written away, in attributes
the unit never wrote as well. The worst case was a sign-in upgrading a
password's hash, which is guarded and so stored early: an administrator
resets the password at another node, the sign-in is rolled back, and the OLD
hash came back. Now:

* a change applied here goes into every undo image of its entry
  (`rebaseDirectoryImages()`), merged as the live entry is but with the
  sides exchanged: where both changed a single value, the COMMITTED one
  stands;
* a commit this node has not heard of yet is decided by the store: the
  undo's write carries a guard for each single value it puts back
  (`guardUndo()`), so a value replaced elsewhere is kept. A list is merged
  by value and needs none;
* **a rollback WHILE THE SAVE IS AT THE STORE** puts the entry back before
  the store's answer is here, and that answer is merged with the live entry,
  in which a difference reads as a newer change made here. So what was put
  back is kept (`undoneSinceSent`) and brought up to the answer first
  (`rebaseUndone()`). Until then a guarded write another node had beaten,
  rolled back in that window, put the value from before BOTH over the
  winner's: the old password hash, or the old service key;
* a windowed entry is let go once it is stored, so its image remembers what
  the unit stored (`left`) and is merged with the row as it is now.

An entry the unit CREATED is still deleted by its rollback, with whatever
another node added to it: a delete wins, as it does everywhere else. But
only THAT entry: its undo's delete names the entryUUID (`onlyUuid`,
`noteUndoDelete()`), and where another node has deleted it and made another
entry at the same DN, the driver leaves the row and answers it as the
outcome. An ordinary delete names none.

**AN EARLIER WRITE IS NEVER HELD FOR A LATER UNIT'S SAKE (no. 5 of the same
review).** A key a committed operation wrote, and a later unit still open
wrote again, was held with that later unit, though the first operation's
wait was answered as stored: a 200, and a crash would have lost it. The
first cannot wait for the second, because `ready()` already has the second
wait for the first to end. So the flush sends what the key held BEFORE the
open unit's first write of it, which is that unit's undo image:
`writeScope.underHeld()`, sent by `withoutHeldRows()` (resident),
`collect()` (windowed) and `takeDisjoint()` (minted). The key stays
journalled for the unit's own value.

* A directory row is sent where that value differs from the store's. A
  minted store has no shadow, so the frame records whether the value was
  still owed when the unit wrote over it (`setOwed()`), and it is sent once.
* A guard on such a write goes with the row, rather than waiting for the
  later unit.
* The ldif driver, which writes a realm whole, is given each held entry as
  it was. Until this, an uncommitted value could be written to the file.
* **A ring (`realms.arr()`) has no image and is as it was**: held with the
  later unit.

**AN IMAGE IS ONLY AS GOOD AS THE OBJECT IT KEEPS.** A map write replaces
the value, so the object the map held is the image, uncopied. A caller that
edits the object it read and then `set()`s it has changed its own undo
image, and nothing is put back. `noteRefreshRotated()` did, so a refresh
that was rolled back left its token marked as redeemed, and the retry was a
detected replay. Set a new object. The other stores that still edit in
place are listed on #1590.

**TWO LIMITS, STATED (the review of 2026-12-16).** An UNGUARDED write that
replaced another node's change this node had not heard of, rolled back
during its save or after it, ends at the value before both: the store kept
ours over theirs, last writer wins, and nothing then says theirs had been
there. A write that must not lose another node's is guarded. And a COMMIT
whose reply is lost though the database kept it, with the unit rolled back
in that window, where reading it back does not decide it either (P5, in
doubt): the store can hold the rolled-back value while memory holds the old
one, and the retry finds nothing to send.

`tests/unit_held_directory.js` and `unit_held_rows.js` cover all of it, each
part with a race.

### A PAGE OF THE CHANGE LOG ENDS WHERE ITS TRANSACTIONS END (#1590 P6, part 2)

A unit's rows commit together (P4a) and become visible together. The
applier read the log in pages of 500, though, and a page could stop
inside one transaction. The other node then applied half of the unit and
served requests before applying the rest a page later.

* **A full page is extended** (`persistence_replication.js`,
  `extendToGroupEnd()`) to the last row of every transaction it holds rows
  of, using `sts_changes.txn` (P5). The rows in between are taken in seq
  order, as the next page would take them. Concurrent transactions draw
  interleaved sequence numbers, so a transaction brought in by the
  extension can reach further still; it is followed too, until no new one
  appears.
* **The driver's `changesThroughGroups(after, groups, limit)`** answers
  everything after `after` up to the highest seq of those
  `(origin, txn)` pairs, searching at most `limit` past `after` by the
  primary key. That is why `txn` needs no index. It is one Knex statement,
  valid on both engines. A cell's log reaches the cell database through
  the cells driver's default forwarding, as `changesSince()` does.
* **The extension stops at GROUP_EXTEND_LIMIT** (ten pages). A page that
  was not full is never extended, because a transaction is visible whole
  or not at all. A row with no number is not part of any transaction
  group. If the extension fails, the page is applied as read.
* **Not done: applying a page in one synchronous turn.** Each applier
  still reads its own row from the store asynchronously, so a request can
  run between two rows of the same page. Doing it needs every applier
  split into a read step and an install step, which is a separate change.
  What this change guarantees is that every row of a transaction that had
  COMMITTED when the page was read is in the same page and is applied in
  one pass of it. **A transaction still committing when the page is read
  is not covered** (review of #2907): its early row is a hole in that page
  and its late row is in a later one, so it is applied in two passes, as
  before. The hole re-check does not extend the group; doing so is a
  separate change.
* `replication.groupsExtended()` counts the extended pages. It is kept out
  of `status()`, whose API answer is a closed model.
  `tests/replication_txn_groups.js` covers the cut transaction,
  interleaved transactions, a driver without the call, a page that was
  not full, a failed extension, and 4,000 rows of interleaved
  transactions from three origins. Against the old module, five of its
  seven checks fail.

### A COMMIT WHOSE ANSWER WAS LOST IS RESOLVED BY READING (#1590 P5)

**A COMMIT can fail after the server has done it**: the connection drops,
or the server shuts down, between the commit and its answer. Until P5 the
driver took every failed COMMIT as rolled back. The operation then
answered "failed" about writes that might be in the store, and #351's
retry wrote them again. That is harmless for an upsert, but wrong for an
operation that told its caller it had failed.

* **Every transaction has a number**, written as `sts_changes.txn` (schema
  version 35, nullable, on both engines) on each change row it records. It
  is origin-local: a random epoch drawn at each start (`TXN_EPOCHS`, in
  the high bits) and a count below it. A stable origin is taken back after
  a restart, and a clock-based start could repeat a number still in the
  log on a host whose clock went back, settling a lost COMMIT on the
  earlier run's row (review of #2906). No engine transaction id is needed,
  which is why MariaDB takes the same column. **A set
  `persistence.changeLogRetentionS` is never under 60 s**
  (`CHANGE_LOG_RETENTION_FLOOR_MS`), so the trim cannot remove the row
  before it is read back.
* **Only a failure with no rollback SQLSTATE is asked about**
  (`commitOutcomeUnknown()`). That covers no SQLSTATE at all (the socket
  failed), class 08, 57P01–57P03, 57014, MariaDB's 70100 and its `fatal`. A
  serialization failure or a deferred constraint at COMMIT is the server
  saying it rolled back, and goes on as before.
* **`commitOutcome()` reads it back** on the pool, in TWO autocommit
  statements: first whether the server process that ran it
  (`pg_stat_activity`, `information_schema.PROCESSLIST`) is still there,
  then the transaction's change row. One statement read the log in a
  snapshot from its start and the process list later, so a COMMIT that
  finished and whose process left in between read "not found, gone":
  rolled back, for a transaction that committed (review of #2906,
  `tests/commit_outcome.js` B2). Read after the process is seen gone, the
  row's absence is the answer:
  * Found means it committed (STS-STORE-0207). It is settled exactly as a
    commit: counted, announced, and the save resolves. The broken
    connection is discarded.
  * Not found with the process gone means it rolled back. The original
    error goes on.
  * Not found with the process still there is asked again, five times
    200 ms apart, because a COMMIT the server is still finishing must not
    be read as rolled back.
  * Unreadable, still undecided, or a transaction that recorded no change
    row is **in doubt** (STS-STORE-0206). The error is marked `inDoubt`
    and the flush keeps its rows and writes them again (#351), which is
    rcbj's Q2 answer for this case. **A unit is not rolled back over it**:
    the unit committed in memory, and only a permanent data error drops a
    unit's writes; an in-doubt error is never one (`commit_outcome.js` D).
* **A connection pooler or proxy between this service and the database
  (PgBouncer, RDS Proxy, MaxScale) is not supported for this**: the
  server process the driver names is the pooler's, so "still there" means
  nothing, and a rolled-back COMMIT could read as in doubt or worse.
* **A store at version 34 is brought to 35 BEFORE the first 35 node
  starts** when the application role may not ALTER (the least-privileged
  arrangement): the owner runs `upgrade-1.1.0.sql` (or `schema.sql` again)
  first. A role that may ALTER adds the column at open; older nodes ignore
  it, and their rows carry no number.
* **Not yet covered**: the minted flush's single statement outside a
  transaction writes its change rows with `txn` NULL (choice (b) brings
  it inside), and the applier does not group by `txn` yet (P6 part 2).
* **MariaDB gained its first added column.** `schema_mariadb.SCHEMA_COLUMNS`
  comes from the model's `added`, as PostgreSQL's does, and
  `open_mariadb.addColumns()` adds it, so a store built from the 1.2.0
  develop schema needs neither script. Both `upgrade-1.1.0.sql` files add
  it and record version 35.
* `driver.commitOutcomes()` counts the questions and their three answers.
  `tests/commit_outcome.js` covers the number on every row, committed,
  rolled back, a live process then in doubt, an unreadable store, a
  rollback SQLSTATE not asked, twenty lost answers at once (each resolved
  by its own number) and the schema. Against the old driver, seven of its
  twelve checks fail.

### THE REALMS, THE SETTINGS AND THE DIRECTORY OF A FLUSH ARE ONE TRANSACTION (#1590 P4a, part 2)

**rcbj's choice (a) of 2026-12-14.** A unit whose writes span the realm
registry, the settings and the directory reached the store in up to three
transactions. A failure between two of them left part of the unit committed
and the rest waiting for a retry. The PostgreSQL driver's `saveTogether()`
now sends all three in one `withTransaction()`. `saveDirectory()` takes a
`before(client)` that runs the realm and settings rows first in its own
transaction, in the order the steps commit them (realms before the
directory, for the restore's reason above). A deadlock retry runs them
again with it.

* **`flush()` builds the directory's payload once** (`prepareDirectory()`)
  and calls `sendTogether()` before the steps. When it commits, each step
  only SETTLES: the shadows advance, the frames are released and the
  outcomes are applied, in the steps' order and after the one COMMIT. A
  flush that fails therefore settles nothing, and the next one sends all
  three again.
* **Only when two or more parts have rows.** One part alone is already one
  transaction and goes as it always went.
* **A permanent data error falls back to the steps** (STS-STORE-0205, a
  warning). The steps isolate one poison row (#1391) or one request's rows
  (#2454). **The merges of rows another node changed are OUTSIDE the one
  transaction**: `mergeLostRows()` runs them after its COMMIT, each its own,
  so an error there arrives after the rest committed, and the steps write
  those rows again, which an upsert makes harmless.
* **Sealed like the two saves** (`sealed_settings.wrap()` wraps
  `saveTogether()` too, the realms' rows and the settings' map and delta):
  without it a flush that held a secret setting and a directory write
  wrote the secret in the clear (#222). `tests/sealed_settings.js` H.
* **`persistence.atomicUnits` off turns it off**, the way back to the
  separate steps (`tests/flush_one_transaction.js` G).
* **The realm and settings rows are written in id and key order**, because
  they stay locked for the whole directory write, and two nodes taking
  them in opposite orders could deadlock.
* **MariaDB has it since P4b** (next section). **The cells driver does not
  offer it.** The cells driver deletes the copy it would forward to the
  cell, which would put global rows into the cell database. Cross-tier
  atomicity is rcbj's Q5, a compensating rollback.
* **Choice (b) is done since 2026-12-18** (next section but one): the key
  rows waiting in the process and the minted batch ride the same
  transaction.
* `persistence.togetherStats()` counts the flushes committed together and
  those that fell back. `tests/flush_one_transaction.js` covers one
  BEGIN/COMMIT, the single part, a failed COMMIT, the fallback, the driver
  and ten flushes raced. Against the old flush, A, C and D fail. Its
  database double ignores BEGIN and ROLLBACK, so C proves what the flush
  settles and sends again, not what a server would roll back.

### THE SAME ONE TRANSACTION ON MARIADB (#1590 P4b)

**Until P4b a MariaDB flush was up to three transactions**: `saveTogether`
was `undefined` wherever the portable statements run, so `sendTogether()`
found nothing to call. The same was true of PostgreSQL under
`persistence.sqlDialect=portable`. Both use it now, and nothing is copied:
`saveTogether()`, `withTransaction()`, the fence, the change rows' number
and `commitOutcome()` are the one driver's. `store_portable.js` offers
`realmsOn(client, …)` and `overridesOn(client, …)`, which its `saveRealms()`
and `saveOverrides()` also run, and `saveDirectory()` runs `before(client)`
ahead of `directory_portable.js`'s `flushBody()`.

* **The session is READ COMMITTED** (`knex_store.js`, `MARIADB_SESSION`), not
  InnoDB's REPEATABLE READ, so the locking reads take no gap locks for an
  ordinary search. A unique-key check still takes them.
* **A deadlock (1213) or a lock wait timeout (1205) runs the whole body
  again**, four tries in all, as the directory's flush always did. 1213 has
  already rolled the transaction back on the server; 1205 has undone only its
  statement, and the driver's ROLLBACK takes the rest. **No statement in the
  body may catch either and go on**: after a 1213 its next statement would
  commit on its own. Nothing outside the body changes before the COMMIT:
  the claims are released in it, and `flush()` settles after it.
* **THE REALMS ARE WRITTEN IN ID ORDER AND THE SETTINGS IN KEY ORDER, ON BOTH
  ENGINES** (`realmUpserts()`, `overridesOn()`). A process's own order is its
  registry's, so two nodes locked the same rows in opposite orders. In short
  transactions that was rare. Held through the directory's writes, four
  writers met 120 deadlocks in 320 flushes, and five flushes ran out of
  tries. In one order the same load met none.
* **A DN too long for MariaDB's key (STS-STORE-0140) falls back to the
  steps** too. The driver refuses it before sending, on every try, so the
  realms and settings beside it would never have been stored.
* **SQLSTATE 70100** (a statement or connection killed) at COMMIT leaves the
  outcome unknown, like PostgreSQL's 57014 and 57P01, and is asked about.
  What the asking can tell depends on what was killed (the review of
  #2912). A change row found is committed either way. Otherwise, after
  `KILL CONNECTION` the server process is gone and the answer is rolled
  back; after `KILL QUERY` (or `max_statement_time`) the connection is
  still in the process list, so a COMMIT that did not land is **always in
  doubt**, never rolled back, and its writes are written again. That is
  the safe answer, and the one cost is the STS-STORE-0206 line. No test
  kills a live MariaDB statement: the double answers the process list as
  it is told to, which is what `commit_outcome.js` uses.

**Measured on MariaDB 11.8 (2026-12-16)**: two, four and eight writers in
processes of their own, three runs of 80 flushes a writer in each of four
patterns, beside other work on one laptop. All 13,440 flushes of each kind
committed. The one transaction met 19 deadlocks and the steps 105, with no
1205, and no flush in one transaction needed more than two tries. Writers
with realms of their own are faster than the steps (median p50 14, 16 and
20 ms against 20, 22 and 27): one COMMIT, not three. **Writers on the SAME
three realms are slower** (33, 53 and 82 ms against 28, 38 and 65), because
the first realm's row is held through the directory's writes and the flushes
queue behind it. That is the price of the one transaction.

`tests/flush_one_transaction_mariadb.js` holds it over
`tests/tools/mariadb_double.js`, which holds rows, locks and rollbacks.


### THE KEY ROWS AND THE MINTED ROWS RIDE IT TOO (#1590 P4a part 2 (b), 2026-12-18)

**rcbj's choice (b) of 2026-12-14, measured against P0 first as he asked.**
Until this, a key row (`sts_keys`, through `mergeKeys()`) was a transaction of
its own, about ten round trips (BEGIN, the fence, the locking read, the write,
the change row, COMMIT) holding a pooled connection while the row lock was
waited for, and the minted batch was a statement of its own after the
flush's COMMIT. The pool running dry under a certificate-authority rebuild
storm, which is what opened #1590, was these key rows.

* **ONE QUEUE OF KEY ROWS PER PROCESS, ONE TRANSACTION AT A TIME**
  (`persistence_postgres.js`, `queueKeyRow()`). A merge is queued and
  answered after the COMMIT that carried it. What waits when the queue's
  transaction starts goes in it, in realm order (the same order on every
  node), and what arrives meanwhile waits for the next. Key rows never hold
  more than one connection beside the flush's, so `withKeyWriteSlot()` (the
  cap of 2026-11-10) is gone. Both engines: `store_portable.js`'s
  `mergeKeysOn()` is the portable body.
* **ONE ROW CANNOT FAIL THE OTHERS.** A merge that throws, or a row inserted
  and removed under the merge twice (STS-STORE-0050), is that row's answer,
  and the rest commit. A STATEMENT that fails aborts a PostgreSQL
  transaction, so a group that fails is sent again one row per transaction,
  which is what it was before.
* **A FLUSH TAKES WHAT IS WAITING** into its own transaction, after the
  realms and the settings and before the directory: the order of every
  transaction that holds more than one of them is realms, settings, keys,
  directory, minted. The waiting key rows count as a part, so a flush with
  only a directory write and key rows waiting goes as one transaction. A
  flush that fails gives its key rows back to the queue, whose own
  transaction writes them — one whose COMMIT went through and whose
  lost-insert merges after it failed included, so a key row can be written
  twice (a merge: the same row), and a data-key row then reserves a second
  block of its encryption count. **Key rows join a flush only when they are
  waiting as it starts**: a unit's key rows are not promised its
  transaction, so this is a cost measure, not a part of the unit's
  atomicity.
* **THE MINTED BATCH JOINS WHEN IT CAN BE HANDED STRAIGHT OVER**
  (`minted.joinable()`, `minted.flush({ via })`): nothing else of it is in
  flight or waiting in an open batch, so the take neither waits for a slot
  nor joins a batch, and a flush never waits for another minted save. The
  minted module sends nothing itself then; it is answered with the
  transaction's answer or its failure, which it handles as the driver's: a
  permanent data error isolates its poison rows in transactions of their
  own, anything else journals the batch again. A batch that cannot join, and
  a minted write with nothing else to send, go as they always went, the one
  statement. `persistence.togetherStats().mintedJoined` counts the joins.
* **What the old argument for a separate minted write said, and why it no
  longer decides**: "a failed session write rolling back a directory change
  that succeeded" is a unit's rows committing together, which is #1590's
  point; and "the audit log inside the transaction" is not so, since the
  audit log has its own store (#1616).
* **The cost is the one the design named**: a realm's `sts_keys` row is held
  for the whole flush transaction when the flush carries it. Measured, it
  did not show (below).

**THE MEASUREMENT** (`tests/tools/store_cost_bench.js`, which is P0's
method as a tool): one product-mode service with every request in the front
process, PostgreSQL 18 over TLS, a fresh database for each run, develop's
four persistence files swapped in for the run before. Counts are
`status().flush`'s, over the operation.

| Operation | Key rows: transactions / round trips / hold ms (before → after) | Pool wait of everything else (before → after) |
|---|---|---|
| realm create ×3 | 67 / 670 / 2880 → 38 / 386 / 2790 | 448 → 319 ms |
| pki/build, 3 realms at once | 23 / 230 / 724 → 18 / 192 / 413 | 276 → 10 ms |
| storm: 10 rounds of 3 rebuilds + 20 tokens | 243 / 2430 / 8469 → 108 / 1224 / 4160 | 50.9 → 48.0 s |

Deadlock retries 0 in both; no 503, no STS-STORE-0002 in either. The
rebuild's latency was unchanged within noise (p50 895 → 915 ms, p95 1012 →
994 ms), and so was a token's (p50 348 → 331 ms). **What still waits for the
pool is not key rows**: the `other` statements (claims, counters, reads,
the change-log pull) are most of the storm's pool wait, before and after,
and are a sizing question of their own (#1590's item 5, `poolMax()`).

`tests/key_rows_one_transaction.js` reproduces the storm in process (twelve
key rows on a held lock, a pool of two, a short wait: the old arrangement
fails with knex's own "Timeout acquiring a connection", this one lends the
flush its connection) and holds the realm order, the per-row answers, the
row-by-row resend, and the flush carrying key rows and minted rows.
`tests/flush_carries_minted.js` holds `persistence.js`'s half: one BEGIN and
COMMIT for an entry and a minted row, a minted row alone as before, a failed
COMMIT journalling it again, and `persistence.atomicUnits` off.

### WHAT AN OPERATION SENDS LEAVES ONCE IT COMMITS, AND A ROLLBACK IS RECORDED (#1590 P6)

**An outside party hears of an operation only once the operation stands.**
Every outbound path that a request queues starts its first attempt through
`writeScope.afterCommit()`. A rolled-back operation's queued row goes with
it, and its attempt never runs. Outside a unit, which covers a sweep, a
retry timer and a job, the attempt starts at once.

**Work that goes on after its operation's end follows the operation** (the
#2767 review, no. 6). A signature can finish after the rollback. An
`afterCommit()` asked for then is dropped, and after a commit it runs at
once; a savepoint's answer is that of the unit around it.
`writeScope.rolledBack()` is for a caller that does more than send. Past
`MAX_HOLD_MS` an ended unit is nobody's, because a connection or a timer
first opened in a request inherits its context for good.

**An effect, a compensation and a release each run in the trust realm they
were asked in** (no. 7), not in the one the unit happens to end in.

* **Mail**: `Mail.dispatch()` (P1).
* **Back-channel Logout Tokens, CIBA notifications and provider
  commands**: `OutboundDelivery.dispatch()`, the queue all three share.
* **Outbound SCIM**: `ScimClients.deliverSoon()`'s sweep.
* **SET pushes**: `SharedSignals.transmitNow()`. The answer says the SET is
  queued (`deferred: true`).

**An operator's own SSF send pushes at once** (`now: true`), with its unit
committed first and none open during the push (`outside()`, below). These are the
verification event, a status change's `stream-updated`, the console's
transmit, a CAEP or RISC event emitted by hand and an announcement. The send
is the whole operation, and its answer reports whether it arrived. The last
three were missed at first, and `caep/emit` to a push stream answered 500:
`deferred` is no member of that answer's model (STS-API-0139), so the
operation was rolled back and nothing was sent. `tests/unit_outbox.js` holds
exactly those sites, so a new one has to be argued there, and
`tests/ssf_operator_emit.js` sends them over HTTP. **A RISC event ANOTHER
operation raises through the same door waits for it**: an emergency key
rotation passes `riscAction()` `{ raised: true }`.

**What became of a push is no operation's**: the stream's `push`, `held`,
`failing` and `dead` lines and its run of failures are written by
`touchAside()`. A push made inside an operation wrote the stream's row again
afterwards, so of twenty emits at once to one stream some were answered 503
for an event that had been delivered.

**A rolled-back operation is recorded once.** The audit rows of its steps
stand, because an attempt is a fact. So `abortUnit()` tells
`onRolledBack()`'s listener about each top-level unit that had written.
`audit.js` writes ONE `persistence.unit-rolled-back` row naming the
operation and the reason, with the doom's code or STS-STORE-0201. A unit
that wrote nothing writes no row.

**Not yet here**: the replication applier's `txn` grouping (it needs P5's
column), and the protocol job.

### NO UNIT IS OPEN AROUND A CALL THAT CHANGES SOMETHING ELSEWHERE (#1590)

**rcbj, 2026-12-16: "Our local database transaction shouldn't have a remote
call wrapped up in it."** A request's unit is in memory and holds no
database transaction: the row locks and advisory locks are inside the
drivers' own flush, claim and merge transactions, and a merge callback runs
synchronously under its row lock, so it can await nothing. What a unit
around a remote WRITE does cost is the rollback: the partner keeps what
this service has forgotten. So a write at another party takes one of three
shapes, and `write_scope.js` offers one call for each.

| Shape | When | Sites |
|---|---|---|
| `afterCommit(fn)` | the operation's own answer does not depend on the call | every queue above, the GNAP push finish, the AuthZEN callback, a forwarded CSP report, an `AUDIENCE` provider-command run, an XACML PEP nudge |
| `outside(name, fn)` | the answer reports the call, and nothing has to be undone if what follows fails | an operator's SSF push, verification, status and subject calls, the console's test message, a secret pushed to a destination, the PEP sync |
| `checkpoint()`, through `remote_intents.perform()` | the call MAKES, replaces or deletes something at a partner | federation registration, the three SSF stream acts, and at ANOTHER CELL (rcbj's Q5, 2026-12-17) GNAP's grant pull and PAR's hand-over |

* **`outside()` commits what the unit has written, closes it, runs the call
  with no unit, and opens the SAME unit object again** under a fresh id, so
  the door that holds it needs no change. A commit that fails dooms the
  operation, and the call is not made (STS-STORE-0210). It is refused inside
  a savepoint, which cannot be committed before its parent
  (STS-STORE-0211). With no unit, with atomic units off and in memory mode
  the call simply runs. A unit that was degraded stays degraded. A unit its
  door has already answered (`answered()`, called by every door in
  `cluster_barrier.js`) is not opened again behind the answer.
* **`insideUnit(what)` is the guard every funnel asks** before it sends a
  write: with a unit open it logs STS-STORE-0212 and the call is not sent.
  `federation_http.ts` refuses every method but GET and HEAD that way. A
  POST that stores nothing anybody must undo (a token request, a PAR, a PDP
  question) says so with `exchange: '<what it is>'`.
* **`remote_intents.js` is the durable half.** It writes the intent, calls,
  writes the handle that undoes it, and settles in a second unit that also
  deletes the row, so a row left always means a result NOT recorded here
  (#2919's review). Its header argues the order, the claim, the lease and what no
  order can close. Recovery is the cluster job
  `persistence.remote-compensate`, and one that cannot succeed ends as
  STS-STORE-0213 with a `persistence.remote-compensation` audit row.

**A new outbound call owes a row in `tests/outbound_calls.js`**, which
scans the source for them and fails on one it does not list. A new call that
makes something at a partner owes a `remoteIntents.define()` with a
`recover()` that asks first whether the result stands here.
`tests/unit_checkpoint.js` holds the primitive and the crash, and
`tests/unit_remote_acts.js` the sites.

**A secret pushed to a destination (#221) has no compensation.** The push
goes before the commit because #2220 chose that order: the destination never
lags a password that is in force here. If the commit after it fails, the
destination holds a password this service did not keep, and the next
rotation replaces it.


### ONE ITEM OF A MULTI-STEP JOB IS A UNIT OF ITS OWN (#1590 P7)

**A scheduler run stays writer 0** (rcbj's Q6). A sweep's rows are
independent, and *No lost revocations* wants one poison row to lose only
itself. But an item that takes several steps is `writeScope.item(name,
fn)`: a unit of its own, undone when `fn` throws or answers `{ ok: false }`.
A commit the store refuses, because the item wrote on top of a unit that
was rolled back, answers `{ ok: false }` with the cascade's code and is not
a rejection, so the job goes on to its next item.

| Job | The item |
|---|---|
| krbtgt rotation | `rotateKrbtgt()`: an entry made and then a key it could not store |
| Kerberos service keys | each `rotateServicePrincipal()` |
| CA renewal | each `renewCaCertificate()`, tier by tier |

**A ROTATION OF A REALM'S KEY SET IS NOT AN ITEM** (the #2766 review, no.
2): the signing rotation, the credential signers and the request-decryption
keys. `keystore.replaceKeySet()` puts a set in use, queues its row and
publishes its keys at once, and none of it is a unit's write, so an item
round it undid nothing while this file said it did. **None needs one since
#2781**: each rotation makes every key first, builds the new set on one
copy and offers it once (the credential signers join every family in one
write), so a refusal at any step writes nothing at all and the realm keeps
the set it had (`common/CLAUDE.md`, *One rotation is one generation*).

**The service-account rotation is not an item.** It pushes the new password
to its destination first and commits it second (3cd/3ce). Undoing the
commit after the push would leave the destination holding a password the
directory does not, and its own `failed()` records are what must stand.
`tests/unit_job_items.js` holds the item semantics, these sites, and a real
krbtgt and a real signing rotation refused; `unit_held_directory.js` (N)
three service keys rotated as items with one beaten by another node.

**Not yet here: cells across tiers** (rcbj's Q5, a compensating rollback of
the cell half). It needs one transaction per tier's flush, which is P4a's
second part.

### A REALM OR SETTINGS VALUE THE COLUMN CAN NEVER HOLD (#1463, 2026-11-09)

**The realm and settings save runs ahead of the directory and the minted rows,
and it was the one save with no answer to a permanent data error.** The #1299
run stored a NUL in `saml11.nameIdFormat`; `jsonb` refuses it (22P05, and a lone
surrogate 22P02), every later flush re-sent it, and nothing committed in that
process again. Each write was answered 503 with `Retry-After`, which the fuzz
gate allows, so the outage passed as a clean cell.

`checkOverride()` and `realmTextErrors()` refuse such text at the door
(STS-CORE-0167). `saveRealmsIsolated()` and `saveOverridesIsolated()` are the
backstop: each part its own transaction, the value that cannot commit dropped
(STS-STORE-0169) and kept out of the shadow, so the next flush sends it again,
and a non-permanent error thrown to the flush's retry. A realm drop is per
field and a settings drop per key. A request that owns a field of the delta
is the exception in the section above: that request's fields are one save,
and a permanent failure puts them back. The fuzz kit now reads
`/admin-api/persistence` when a cell ends, and a store still failing fails
the cell.
`tests/unstorable_text.js` holds the writer-0 backstop and that exception.

### ONE MINTED FLUSH PER KEY, OR THE OLDER VALUE CAN WIN (2026-09-13; #877)

**A flush READS a value when it takes the journal and WRITES it when its
transaction commits.** Until #877 `minted.flush()` had two callers that did
not wait for each other — `persistence.js`'s scheduled flush and
`request_worker.ts`'s commit announcement (`flushMinted()`) — so two
transactions from ONE process could be open at once, a key written between
their journal takes was in both with two different values, and
`ON CONFLICT DO UPDATE` kept whichever COMMITTED last. Sorting the statements
(above) stops a deadlock; it does not stop a wait, and a wait is exactly what
reverses the order.

**It is the whole of `sts_global_logout`'s intermittent `dispatch` failure.** A
browser arriving at `/wsfed` gets an ARRIVAL session (`anonymous`,
`chosen: false`) and the sign-in upgrades the same row in place. On worker 34
the arrival went out in a transaction that began at 15:00:44.079 and the
upgrade in one that began at 15:00:44.267; the first waited on a lock the second
held and committed after it. `sts_changes` shows it: the two rows for that
session have their `seq` the opposite way round from their `at` (41715 at .267,
41778 at .079). Every other process applied an anonymous row nobody had chosen,
worker 34 held the signed-in session in memory, and the global sign-out —
answered by worker 33 — listed seven sessions of eight, ended seven, and left
the eighth authorising `prompt=none` at worker 34. **The read barrier worked**:
worker 33 caught up correctly, to a store that was wrong. So neither a barrier
change nor a sign-out that syncs first could have fixed it.

**The same key is still one flush at a time.** A second write of a key that is
already in a save stays on the journal until that save settles, and the value
is read then, so within a process the value that commits last for that key is
the newer one. **A second flush of keys that save does not hold may start
beside it** (#877). At most two minted saves are in flight: the pool's floor
of four is the directory flush, these two, and the change-log pull. Callers
in the same turn whose keys are still free join one unsent batch, so five
disjoint flushes are one extra write, and that write starts while the first
is still open. A key already snapshotted into a batch is never joined into it.

**`committedAt` is the prefix below the oldest take still in flight.** A later
flush of other keys that finishes first releases its own caller and does not
move `committedGeneration()` past the older open take. A take that did not
empty the journal is not covering (`takenAt` stays 0). When nothing is in
flight, the journal is empty and no batch is waiting to be sent, the prefix
catches up to the generation. `flushThrough(target)` returns the earliest
in-flight covering save whose take is at or past the target, or the unsent
batch when that one covers, and otherwise `flush()`. A response waits for the
save that holds its keys. **Whether a take covers is the TAKE's, not the
batch's (2026-11-12)**: a request that rewrote a key the head still held and
wrote one more key had the free key joined to an unsent batch whose `covers`
came from that batch's own first take, and was handed the batch's promise —
answered, its ticket announced, while the held key's newer value was in no
save. Another worker then read the older row: `sts_gnap_core`'s single-node
failure, a GNAP grant continued 22 ms after its approval without the
interaction reference the approval wrote (STS-GNAP-0135). A non-covering take
now chains until its held keys have gone out, and a chain that finds the
journal empty with saves still out (another caller's save took its key)
waits for them, as does `flush()` with nothing journalled beside an unsent
batch. Those are the rare paths. `tests/minted_flush_order.js` section 3a. `stop()` still waits for every save already sent,
including an older disjoint one a covering second batch did not.

**AND A COVERING TAKE WAITS FOR THE OLDER SAVES THAT TOOK AFTER ITS CALLER
ARRIVED (#1923, 2026-11-20).** A covering take emptied the journal at its own
generation, so a key journalled at or below the target that is not in it is
committed or in an OLDER save still out — and one request journals across
several turns. The token endpoint notes the access token's
`oauth2.grantIssued` row, awaits the refresh token and the ID Token, then
writes the grant; another request on the worker answering in between flushed
the token rows, the grant went out in a second save that covered the answer,
that save committed first, and the answer and its ticket were released
(`announceAnswered()` names the ticket at the answer). The worker that served
the DELETE caught up to a store holding the grant and none of its tokens:
"0 token(s) revoked with it", `sts_grant_management` in run #532's mariadb
mode, where a minted flush is a locking, retryable transaction that outlasts
a later one. `flushThrough(target, since)` now also waits for every save still
out whose take (a non-covering one's read) is above `since` and below the
chosen save's; `persistence.commitThrough(target, since)` passes the minted
half of `since`, and `cluster/cluster_barrier.js` passes the request's
arrival position, so a save taken before the work arrived — #877's case, the
queue a sign-in paid — is still not waited for. A caller with no arrival
waits for every older save still out, which is only slower.
`tests/cluster_barrier_throughput.js` section 2b.
**Two different processes writing one key is untouched** and is still
last-writer-wins, as above.

**A FLUSH THAT TAKES NOTHING, WITH NO SAVE OUT, ANSWERS AT ONCE (run #551).**
The gate `flush()` hands a caller whose keys are all in a save
(`deferUntilSlot()`) is woken only by a save finishing. The realm-removal
handler dropped a removed realm's keys and left the handle's EMPTY map in the
journal, so `dirty()` said there was work, the take found none, and with no
save out the gate never woke. `persistence.js`'s flush awaits the minted one,
so its `flushing` never cleared, and `applyDirectoryChange()`, which waits on
that flush for a key it carried, held the change-log pull for ever: in run
#551's cluster mode a request worker on node b stopped catching up at
22:16:21Z, one second after `sts_worker_pools` removed its realm (the removal
arriving from node a, so nothing else was journalled here), and every
read-your-write request it was routed was refused (STS-WORKER-0053, its
STS-STORE-0039 naming one directory row "for" ever-growing milliseconds) for
44 minutes, until the suite restarted the cluster. The handler now deletes an
emptied handle, and `flush()` answers "nothing journalled" when a take finds
nothing and no save or batch is out. `tests/minted_removed_realm_flush.js`.

**AND THE WAIT ON ONE'S OWN FLUSH IS BOUNDED, WHATEVER HOLDS THE FLUSH
(#1934).** #1933 fixed that cause; any other flush that never settles would
wedge the pull the same way, silently. `applyDirectoryChange()` now waits
through `waitForOwnFlush()`:

* **The bound is `workers.readBarrierTimeoutMs`**, read at each wait. No save
  has a timeout of its own to borrow — the driver bounds a connection and a
  pool slot, never a transaction — so the bound is the point past which the
  wait has already cost every read-your-write request its whole wait: a
  flush still out then is the wedge, not a slow save.
* **Past it the apply rejects with `STS-STORE-0176`, and the PAGE fails, not
  the row.** Every other applier failure is the row's (STS-STORE-0042) and
  that row is never applied again; `persistence_replication.js` rethrows
  this one, so `highest` does not move and the next pull reads the same rows
  (a row held for its realm is held again). If the flush has settled by
  then, they apply. One error line a flush, however many pulls wait it out;
  the pull's own STS-STORE-0038 is debug for this code.
* **A request worker asks to be replaced**, once, over the worker channel
  (`{ replaceWorker }`, `reportLag()`'s arrangement); `common/CLAUDE.md` has
  the front process's half. The replacement restores from the store and
  follows the log from there, so the rows this worker could not apply reach
  it. The front process has nobody to replace it: its pulls go on failing a
  bound at a time, and the line says so.
* **SLOW IS NOT STUCK (the #1934 follow-up, 2026-11-23).** The ask waited
  for nothing but the first bound, and the front ended the worker 8 s after
  it: a flush whose statement was only slow (a lock held for a minute, a
  failover) was killed mid-commit, and this worker's unflushed writes — a
  revocation among them, which rcbj's rule says is never lost — with it.
  So the ask (STS-STORE-0177) waits until the flush has been out
  `OWN_FLUSH_STUCK_FACTOR` (4) bounds since it began (`flushingSince`), and
  carries `flushing: { since, giveUpAt }`, `giveUpAt` being
  `OWN_FLUSH_HARD_FACTOR` (10) bounds after it began. The worker's drain
  waits for that flush to land or fail before it exits
  (`settleOwnFlush()`, called by `request_worker.ts`'s `releaseThenExit()`,
  which until then exited 2 s after its listener closed whatever was in
  flight), and the front does not end it before `giveUpAt` plus its own
  8 s. Past that the flush has had no answer from the driver for 5 minutes
  by default and is abandoned, said as STS-WORKER-0057. Factors of the
  bound rather than settings, so a stack that shortens the bound shortens
  them with it.
* **The STS-STORE-0039 line says it**: the directory applier carries
  `ownFlushWait()` beside itself (the `prepare` arrangement), and the line
  names the entry, how long the apply has waited on this process's own flush
  and the bound — or, between two pulls, that the latest apply ran out and
  the flush is still out.

`tests/own_flush_wait_bound.js` holds a flush open at its COMMIT over
`cluster_lww_stores.js`'s double and asserts all four, then lets the flush go
and shows the other node's row applied.

**`stop()` WAITS TOO, AND THAT MOVED A TEST ORDERING.**
`appconfig_persistence.js` calls `persistence.stop()` without awaiting it, and
`minted.stop()` marks the module stopped after its flush — so the mark can land
inside a later file that shares the process. `tests/minted_flush_order.js` runs
its assertions in a child for that reason. (`minted_persistence.js` run
immediately after `appconfig_persistence.js` with `--only` fails section 3 the
same way, with or without this change; in the full ordering files between them
absorb it.)

**What to look for next time**: the same minted key in `sts_changes` with `seq`
and `at` in opposite orders from ONE origin — the query is
`lag(at) over (partition by origin, kind, key order by seq) > at`. It found 18
across a whole dispatched run, one of them a session.
`tests/minted_flush_order.js` pins the same-key wait with a store that commits
when told to, and that five disjoint keys become one write that starts while
the head is still held. `tests/cluster_barrier_throughput.js` pins that a
later flush finishing first does not move the commit position past the older
open take. Four mutants of the same-key wait were caught when it was written,
two recorded as equivalent (both clear a marker in a branch the waiter's own
clear makes redundant).

### SEVERAL CONTAINERS, NOT ONLY SEVERAL PROCESSES (2026-09-14, #46)

Everything above was argued for the processes of ONE container, which agree
through the front process's IPC. `cluster/CLAUDE.md` carries what several
containers against this store need, and three things changed here for it:

* **The origin is a UUID** (`pid-<uuid>`), not `pid-Date.now()`: identical
  containers hold identical pids, and a shared origin silently drops the other
  node's rows for ever.
* **`withTransaction()` checks the cluster fence first** when `cluster/cluster.js`
  has installed one — the node's membership, and any lease the write needs, under
  `FOR SHARE` of a `sts_cluster_locks` row (#770, `cluster/CLAUDE.md`) — and a
  fenced transaction calls back into cluster.js, which exits the process or
  fails the one write.
* **The pull no longer stops at a hole.** It applies everything visible above
  `highest`, remembers each hole, re-asks for them with `changesAt()` on every
  pull, and gives one up only when the database says nothing can still write
  it (`STS-STORE-0049`, #3459 below) rather than after four seconds — which is what "### ONLY THE CONTIGUOUS RUN" in the replication file's
  history used to do, and why a transaction slower than four seconds used to be
  lost in every process that skipped it. `applied` is a low-water mark now and
  `highest` is beside it; `/admin/persistence` reports both and the hole count.

`persistence.clusterStore()` hands the driver to `cluster/cluster_claims.js` and
`cluster/cluster_secrets.ts`. The four `sts_cluster_*` tables are schema version
5.

**A CREATE'S CLAIMS GO BACK IN THE FLUSH THAT COMMITS IT (#628, 2026-10-14).**
`releaseClaimsAtCommit(rows)` queues claim rows with the directory generation
of the moment; the first `saveDirectory()` whose take covers that generation
carries them as `change.releaseClaims`, and the driver deletes them as the
last statement before COMMIT (the tiered driver sends each to the tier its
scope is claimed in). Rows whose writes committed earlier are deleted alone
— on the "nothing is dirty" path, or after a directory step that carried
none. **A transaction that fails rolls them back, and they are not queued
again**: the claims stay until they expire (`STS-CLUSTER-0164`), the cost
rcbj accepted. `cluster/CLAUDE.md`, *Claims and shared secrets*, and
`ldap/CLAUDE.md`, *SEVERAL NODES: A CREATE CLAIMS ITS NAME*, have the rest.

**WHAT THE CLUSTER BARRIER HOLDS A RESPONSE ON (2026-09-14, #46 follow-up).** It
was `persistence.pendingWrites()` — anything dirty, journalled, scheduled or in
flight anywhere in the process — and that held nearly every request behind the
previous request's audit row. Now there are WRITE POSITIONS:
`persistence.writeGeneration()` is `{ directory, minted }`, each a counter bumped
wherever a dirty bit is set (persistence.js) or a key journalled
(`persistence_minted.js`'s `note()`); a flush records the generation its take
covered and, on success, the highest such is the COMMITTED generation.
`persistence.commitThrough(position)` resolves once both halves have committed
that far: `directoryThrough()` waits on the flush in flight when its take covers
the target and otherwise asks `flush()` (the queued flush takes the target);
`persistence_minted.flushThrough()` returns the minted flush in flight when its
take covers the target — not the one queued behind it, which under concurrent
writers is a second transaction holding none of that response's writes — and
`flush()` otherwise. A failed write resolves its waiters with `error`; a
position already committed costs no flush. `pendingWrites()` is kept for a
persistence double with no positions. `tests/cluster_barrier_throughput.js`
sections 2 and 4.

**AND AN OBSERVATION IS COUNTED APART (2026-09-15, #46).** A store declared
`observation: true` at `realms.map()` (`common/realms.js`) holds tallies of what
requests did — `xacml_monitor.counters`, and since #1882 a remote PEP's
last heartbeat, `xacml_pep_registry.liveness` (`xacml/CLAUDE.md`) — and
`persistence_minted.js`'s `note()` counts its keys in `observedGeneration` as
well as `generation`, cached per handle because `note()` is on every store
write. `writeGeneration()` carries it as `observed`; the barrier subtracts it
before asking whether a request WROTE (`cluster/CLAUDE.md`, *What the barrier
cost*). The rows are journalled, flushed and replicated exactly like any
other; only the barrier's question changes.
`tests/cluster_observation_counters.js` section 2.

**AND `syncNow()` NO LONGER READS THE LOG'S HEAD.** A pull that STARTED after the
call reads with snapshots taken after it, so its pages and its hole re-check
apply everything committed before the call; `highest >= latestBlockingChangeSeq()`
added nothing to that, and the query (`MAX(seq) WHERE kind <> 'minted-own' AND
origin <> $1`) walked back past every row the node itself had written — on a
node answering alone, the whole log: a read went from 4ms to 68ms as the log
grew. A pull in flight at the call is waited out on its promise (it was polled
every 5ms) and is not accepted as the proof; section 3 of the test pins that
with a page read before a row committed, which `cluster_foundation.js` section 2
recorded it could not time. The driver keeps `latestBlockingChangeSeq()`;
nothing in the barrier calls it.

**A pull in flight is waited out only until the barrier's deadline
(2026-10-07).** Until then the barrier waited for the running pull to
finish and checked its deadline (`SYNC_DEADLINE_MS`, 4.6 s) only after
that. A pull applying a burst of rows therefore held every reader for as
long as it ran. In the `cluster` mode the leader rotated the signing keys of
dozens of realms at once, and the other node's pull took about 17 s. A
Kerberos AS-REQ waiting on that barrier was answered 20 s late, after its
client had given up (`sts_kerberos_rc4`). The barrier now waits for whichever
comes first, the pull or the deadline. At the deadline it answers from what
the process has (`STS-STORE-0039`), and the pull goes on.
`tests/replication.js` section 8c covers it.

**AND "ANSWERS FROM WHAT THE PROCESS HAS" IS NOW THE CALLER'S DECISION, AND
THE REQUEST POOL'S IS TO ASK AGAIN AND THEN REFUSE (2026-11-14).** The
deadline still returns `caughtUp: false`, but a worker's sync round carries
that (and `coordinating`) to the front, which no longer stamps a worker
current on an `ok` that says it is behind: it asks again, round after round,
for up to `workers.readBarrierTimeoutMs` (30 s), and then answers 503
(`STS-WORKER-0053`; the front's own kept requests `STS-WORKER-0054`).
GitHub Actions run 43622250478 is why: a worker 7–22 s into a global logout's
8,000 minted rows answered a just-created realm 404 and a just-declared scope
403. `common/CLAUDE.md` (*A RUN-OUT BARRIER IS A REFUSAL*) and
`request_pool.js`'s header above BARRIER_ROUND_MS argue it. The other callers
of `syncNow()` (SPIFFE, the cluster barrier, `oauth2.ts`) are unchanged. A
Kerberos client that gives up at 10 s still gives up; what changed is that
the KDC no longer answers it from a copy it knows is behind.

**THE LINE NOW ACCOUNTS FOR THE APPLYING TIME (2026-11-14).** That run's
STS-STORE-0039 said `18643 ms applying 8000 row(s)` with 508 ms of it in the
per-kind row timings and nothing about the rest. `pullCostText()` now splits
the applying time into the rows (by kind), each kind's `prepare` (the minted
page's batched read), the turns of the event loop the apply yields every
`APPLY_YIELD_EVERY` rows (with the longest — time OTHER work on that thread
held it), and a remainder named `otherwise`; the hole re-check is separate.
In that run the same thread reported its event loop blocked for 6,874 ms
(STS-STORE-0068) in the same second, with no row being applied, so the
untimed time was a synchronous block on that thread between rows: the new
line says whether it was a prepare or another task taking the loop at a
turn, which the old line could not. `tests/read_barrier_slow_apply.js`
holds the split.

## The audit log, append-only (#1616, 2026-11-24; ASVS 5.0.0 16.4.2)

**Every audit event is ONE sealed row of `sts_audit`, where the application
role holds INSERT and SELECT and nothing else.** Until then the ring was the
segments below, in `sts_minted`, which that role may UPDATE and DELETE like
any minted row: the keyed chain on each row (`common/CLAUDE.md`, audit) said
a row had changed, and nothing prevented it. rcbj's decisions are on the
ticket; what a reader of this directory needs:

* **`audit_store.js` is the store; `audit_portable.js` its MariaDB
  statements.** `common/audit.js`'s ring is now this process's events in
  memory (`realms.arr()` with no `persist`), each one also queued by
  `audit_store.append()` and written a turn later with the rest of its
  burst, `INSERT … ON CONFLICT DO NOTHING` (`INSERT IGNORE` on MariaDB): a
  retried write or a second copy needs no UPDATE. A refused write is kept
  for the next, to a bound (`STS-AUDIT-0018`). **So is a refused SEAL**
  (ASVS 5.0.0 11.3.4, no encryptions held under the data key): a flush
  reserves its burst's encryptions per realm first, seals in order, and
  stops at the first refusal; that row and every one after it go back to
  the head of the queue, and the flush is asked for again when the
  reservation lands (`flushWhenEncryptionsArrive()`, a promise, not a
  timer). A row's `seq` and chain checksums are set when it is recorded,
  so the row written later is the same row, once. The first start's copy
  of the old ring (`insertRows()`) is refused whole after a few rounds
  rather than written in part, so the segments stay for the next start.
  `tests/audit_append_only.js` H. `audit.fresh()` reads the
  realm's newest `audit.maxEvents` rows, every process's, and `merged()`
  shows them beside this process's own, each once by (origin, seq).
* **ACTIVE EXACTLY WHERE MINTED STATE PERSISTS** (`persistence_minted`'s
  `enabled()`), on a driver with the `audit*` methods. Memory and LDIF stores
  have neither, and the ring is the process's own, as before.
* **ROWS LEAVE THROUGH THE OWNER'S TWO SECURITY DEFINER FUNCTIONS** (MariaDB:
  SQL SECURITY DEFINER procedures), never a DELETE of this role's:
  `sts_audit_retain(realm, keep)`, which keeps at least 1000 whatever it is
  asked because the caller is the role the table is protected from, and
  `sts_audit_purge_realm(realm)`, which deletes only a realm gone from
  `sts_realms` or retiring, and only once `sts_audit_realm_gone` says it
  went more than thirty days ago (#2585, below), never the default one. The
  `audit.retain` cluster
  job (service scope, ten minutes) calls the first for every live realm and
  the second for every realm the table holds and the service does not.
* **NEITHER FUNCTION DELETES A ROW YOUNGER THAN THIRTY DAYS (#2403).** The
  role they protect the table from holds UPDATE and DELETE on `sts_realms`,
  so it could mark a live realm retiring, or delete its row, and have the
  purge erase that realm's log; and it could pass any `p_keep` and cut a
  live realm to its newest 1000. So both delete only rows whose `at` is
  older than `sts_audit_floor_age_ms()` (2592000000 ms; MariaDB writes the
  constant into both procedures, because a stored FUNCTION needs SUPER
  there with binary logging on), measured on the database's clock. Realm
  removal still works: a removed realm's rows go at the job's runs as they
  pass the age. A column grant on `sts_realms` was not taken (the service
  writes `retiring_at` itself, from the realm registry's flush); the purge
  delay with a mark table this paragraph once declined is #2585's, below,
  because the floor alone still let that role erase a live realm's rows
  past thirty days at once. The cost: the
  table holds at least thirty days of events whatever `audit.maxEvents`
  says; the reader still shows only `audit.maxEvents`. An owner who wants
  another age replaces the function (both procedures on MariaDB), again
  after any run of `schema.sql`. `upgrade-1.1.0.sql` carries the same
  statements, so a store already at version 33 takes it by running that
  file again; no schema version moves. **A store that ran the earlier copy
  is detected**: `auditPrivileges()` answers `floor` (PostgreSQL: the
  function exists and both bodies name it; MariaDB: both procedures carry
  the COMMENT `sts-audit-floor-ms=<ms>` the scripts write — a body is shown
  only to its definer, so the application role, holding EXECUTE alone,
  cannot read one, while every role that may call a procedure reads its
  comment and none without ALTER ROUTINE can change it; a body the role
  can read and that holds the constant counts too), the front process
  logs `STS-AUDIT-0024` once, and `/admin/mode`'s `audit-append-only` row
  carries `audit-retention-floor` as not met. MariaDB reads the clock with
  `UNIX_TIMESTAMP()` and no argument, the epoch whatever the session's
  time zone.
* **A REALM'S ROWS GO ONLY AFTER A REMOVAL THE DATABASE RECORDED (#2585).**
  The purge believed `sts_realms`, which this role writes, so the role
  could mark a live realm retiring, or delete its row, and erase its log
  past thirty days at once. Now `sts_audit_realm_gone` (realm, `gone_at`)
  is written only by the owner's trigger on `sts_realms` (MariaDB: four
  single-statement triggers), with the server's clock: a deletion or a
  rename away stamps it, the first write with `retiring_at` set stamps it,
  a later one keeps the earlier time, and a write with it NULL (a realm
  defined again) clears it. The role may SELECT it, nothing more, and the
  purge deletes nothing until `gone_at` is past the floor. **The table is
  in the model marked `ownerOnly`**: both drivers' open() skip it, because
  made by this role it would be this role's to write; a store without it
  purges no realm, and the drift check and `auditPrivileges()` report it.
  Two holes the floor had are closed with it: every SECURITY DEFINER audit
  function's fixed path now ends `pg_temp` (the role keeps TEMPORARY, and
  a temporary `sts_realms` of its own shadowed the real one inside the
  purge), and MariaDB's procedures and triggers read `SYSDATE()`, because
  `UNIX_TIMESTAMP()` reads the session's `timestamp`, which an account
  holding SELECT and INSERT alone may SET (measured on 11.8). `floor` in
  `auditPrivileges()` now also asks for all of it (PostgreSQL: the
  table, the trigger enabled, no write on the table, `pg_temp` in each
  function's `proconfig`, the purge naming the table; MariaDB: the
  comments `sts-audit-clock=sysdate` and `sts-audit-realm-gone`, the table,
  no write on it — the triggers are shown only to an account with TRIGGER
  on `sts_realms`). What stays: a role that deletes a realm and leaves it
  deleted for thirty days — which the service sees as a removal — then
  purges it; a transaction held open across the thirty days stamps the
  time its statement ran, not its commit; a realm removed before the
  trigger existed is never purged (no backfill: 1.1.x has no `sts_audit`
  rows to leave behind); and a cell's database (#98) is not the realm
  registry, so its trigger never fires and a removed realm's rows stay
  there until the owner deletes them. `tests/audit_realm_gone.js` runs it
  against both engines.
* **A REALM DEFINED AGAIN READS NONE OF ITS PREDECESSOR'S ROWS (#2403).**
  The floor keeps a removed realm's last thirty days, and a realm removed
  and defined again under the same id would read them. `audit.js` keeps
  only the rows recorded since the realm's `createdAt` (the registry's own
  name for which realm of an id this is; `instanceSince()`, the per-row
  test inlined in `merged()` and `restoreFromStore()`), and the default
  realm, never removed, keeps everything. **Two clocks**: `createdAt` is
  the defining node's and a row's `at` the recording node's, so where nodes'
  clocks disagree, rows recorded within that skew of the definition may be
  shown or hidden. **And every node holds the same `createdAt`**: a node
  that replicates a realm removed and defined again before it ever saw the
  id missing reads a stored `createdAt` that differs from its own, and
  `restoreRealms()` treats that as the removal and the creation
  (`realmInstance()`): the predecessor is removed here `replicated` — its
  partitions purged, nothing deleted from the store, whose rows under the id
  are the new realm's (the keystore's and the used-assertion history's
  purges skip the store for a replicated removal) — and the new realm is
  created from the stored row. A stored `createdAt` this process lacks is
  copied onto its realm. `tests/realm_recreated_across_nodes.js`. A read filter rather than an
  instance written into each row, so the row, its chain checksums and the
  API's closed model are unchanged and the rows already stored are covered.
  rcbj approved keying by the realm instance. `tests/audit_realm_instance.js`.
* **A ROW IS NEVER RE-SEALED.** `sts_audit` is in `EXTRA_SEALED` marked
  `countOnly`: counted against its data key and skipped by the re-seal pass.
  A key is destroyed only on a count of zero (`common/data_key_rotation.ts`),
  so a retired key stays while an audit row names it, and goes when
  retention has removed them.
* **THE SERVICE CREATES THE TABLE LIKE ANY OTHER, WHICH ONLY A ROLE THAT
  COULD ALSO ALTER IT CAN DO.** Every process asks `auditPrivileges()` at its
  start (`has_table_privilege`, which an owner always has; on MariaDB
  `information_schema`'s grants on the table, the database and globally);
  where the role can change the table, the front process logs
  `STS-AUDIT-0019` and `/admin/mode`'s `audit-append-only` row is reported
  not met. The service runs (rcbj's decision 7). The ordinary case — a role
  without CREATE — refuses to start without the table (`STS-STORE-0029`), so
  `upgrade-1.1.0.sql` runs first.
* **MARIADB'S GRANTS ARE PER TABLE SINCE SCHEMA 33** (`--@grant-tables` in
  the template, one line per table of the model): MariaDB cannot take one
  table out of a database grant. A new table is granted with the model.
* **THE OLD RING IS COPIED AT EVERY START OF THE FRONT PROCESS**
  (`audit.js`'s `migrateLegacy()`): `legacyEvents`, declared under the old
  handle and shape so the minted restore and the fan-in still read it, is
  written into `sts_audit` with its chain checksums, and only then are the
  `audit.events` rows of `sts_minted` deleted (`auditDropLegacy()`). Asked
  every start, so a node still on 1.1 during a rolling upgrade is caught.
* **A PROCESS TAKES ITS OWN NEWEST ROWS BACK** into its ring at its start
  (`restoreFromStore()`), because `audit_export.ts` walks `localEvents()`
  with a cursor per origin, and the segments used to restore them.
* Tests: `tests/audit_append_only.js` (the store against a stand-in
  driver), `tests/postgres_schema.js` and `tests/mariadb_schema.js` (the
  grants, the functions, the upgrade's statements). The role's refusals were
  run against PostgreSQL 18 and MariaDB 11 when this was written.

**`audit.events` IS STORED IN SEGMENTS OF 32 — UNTIL #1616, ABOVE**
(`realms.arr({ segment })`,
`common/CLAUDE.md`): a whole-array `merge: 'own'` row was 2.3 MB sealed and
written per flush and read back by every other process. Another origin's
segments are put back together by `persistence_replication.remoteSegmentedRows()`;
a whole-array row an older build wrote is read as one list beside them and ages
out under `persistence.mintedRetention` like any dead origin's row.

### A MINTED WRITE ASKS FOR A FLUSH (2026-09-14)

**Nothing ever called `persistence.mintedChanged()`.** It was written as "the
one door that marks nothing and only schedules", and `persistence_minted.js`'s
`note()` journalled every key without asking for a flush — so a minted row
reached the store only when something else flushed: a directory, realm or
settings change in the same process, or an explicit `flushMinted()` (the
cluster barrier's commit-before-respond, a request worker's commit
announcement, a credential spend). A sign-in usually writes the directory, so
sessions were stored; a SIGN-OUT writes nothing else, so its tombstone waited
in the journal and the ended session stayed live in `sts_minted` — for the next
node to read and for a restart to restore.

It was the unexplained half of section 3's session probe (the cluster OFF: 8 of
8 revoked sessions live in the store), and it was not a race: with no other
node touching the session 4 of 4 stayed live, on ONE node alone 4 of 4, and in
single-container dispatch mode (two request workers) 8 of 8. Active-active
read 0 of 8 only because its barrier flushes every writing response. Now the
first key journalled after a flush calls the scheduler `persistence.js` hands
over with `minted.setScheduler(mintedChanged)`: 0 of 8 with two nodes off, 0 of
4 untouched, 0 of 8 in dispatch, 0 of 4 on one node. Once per flush rather than
per write (`flushAsked`, cleared where the journal is taken), and a key put
back after a FAILED write does not ask, so a database outage is not a loop of
zero-delay retries — the next write retries, as `STS-STORE-0021` says.

**So the tombstone and the merge hold whenever processes share a postgres
store**, cluster or not: neither was ever gated on the cluster mode (the SQL is
the driver's, the declarations the store's); what failed was the write that
carries them. Two NODES with `cluster.mode=off` remain unsupported for every
other reason `cluster/CLAUDE.md` gives.

### SEVERAL NODES WRITING ONE ROW (2026-09-14, #46 section 3)

Last writer wins (above) was the semantics of one process and became data loss
with two: the later write carried the writer's whole copy of a row or a table,
and what another node had put there went with it. Three families of it, and
the capability rows are `store.no-foreign-deletes` and
`directory.concurrent-writes` (both provided by `persistence_postgres.js`) and
`sessions.no-resurrection` (`persistence_minted.js`).

**A SAVE NEVER DELETES A ROW FOR BEING ABSENT FROM THIS PROCESS'S COPY.**
`saveRealms()` and `saveOverrides()` ran `DELETE … WHERE NOT (id = ANY(<what I
hold>))`: a realm created on node B was deleted by any realm change node A saved
before B's row reached it, and a setting written on B by A's next save of any
setting. And `diff()` reported as REMOVED every realm in the directory shadow
that the registry lacked — which is also a realm another node created whose
entries replicated here before its registry row — so the same flush deleted its
directory and everything it had minted. Now:

* the realm registry and the settings each have a SHADOW (`realmShadow`,
  `appconfigShadow`) primed from the restore and advanced by every write and
  every apply, and a flush sends a DELTA against it: the realms whose name,
  description or overrides moved (overrides set and cleared BY KEY and merged in
  SQL — `(stored - cleared) || set` — so a setting another node made on the
  same realm stays), the settings set and cleared. The driver interface grew a
  second argument, `saveRealms(rows, delta)` and `saveOverrides(map, delta)`;
  the `ldif` driver writes its whole file, which is right for a store one
  process owns, and reads only `delta.kept` (#3127).
* a realm is DELETED only when `realms.remove()` was called in this process
  (`removedHere`, filled by the `onChange()` watcher unless restoring), and the
  directory's `removedRealms` is the same list.
* a stored realm this process could not restore (`STS-STORE-0007`) is left out
  of the shadow, so it is neither overwritten nor deleted — the wholesale write
  used to delete it at the first flush.
* the appliers merge what this process has changed and not yet written ON TOP of
  what they read (`applyRealmsChange()`, `applyAppconfigChange()`,
  `applyDirectoryChange()`): each used to apply the stored value whole, which
  erased a local change made a moment earlier and left the diff with nothing to
  write. And a realm another node REMOVED is removed here, which nothing did
  before — this process's next save used to write it straight back.
  **A stored row equal to what this process holds is not applied at all
  (2026-11-18).** `applyRealmsChange()` loads EVERY realm row whenever any
  realm row changes and hands them all to `restoreRealms(…, true)`, which
  called `realms.update()` on each — so one change to one realm was one
  `realms.onChange()` round per realm in every process: SPIFFE's and the
  listeners' reconciles, the TLS policy, Kerberos and this module's own
  watcher, and one info line each. The cluster mode of GitHub Actions run
  #468 logged 554,190 `realms: "<id>" updated.` lines on node A for 252
  realms, about 2,200 per realm, and the cost grew with the square of the
  realm count. `restoreRealms()` now compares the stored row with
  `liveRealmRow()` through the same `realmChangeOf()` the flush uses, and an
  unchanged row is counted and skipped (`tests/realm_replicated_overrides.js`
  B5).
  **A realm list read that this process's own realm write overtook is read
  again (GitHub run 45732176952).** The list is read whole while this
  process's flush may commit a realm row and advance `realmShadow`; the
  answer then predates the write it is judged against, and a realm created
  HERE a moment before was in the shadow and not in the answer — "removed by
  another node". In `single-node` worker 5 created `p644-…`, its flush
  landed while a pull it was late with had the list out, and the stale
  answer removed the realm from worker 5 and, through the keystore's purge,
  its signing keys and data keys from the store: `sts_pseudonyms` got
  express's `Cannot POST` from worker 5, and every other process met
  entries sealed under destroyed keys (STS-KEYS-0092). `advanceRealmShadow()`
  counts its moves; `applyRealmsRead()` reads again while the count moved
  under it (up to four reads), and past that applies the answer with no
  realm removed whose shadow changed during the read (STS-STORE-0182).
  `tests/realm_replicated_overrides.js` B6 holds a read open across a flush
  here.
  **The directory applier's base is what a RUNNING flush sent for that key,
  not the shadow (2026-09-23)**: the shadow advances only when the flush
  settles, so a change made while it was out that UNDID the flush's own change
  (a disable in flight, an enable after it) matched the shadow, looked like
  nothing this process had changed, and lost to a replicated row still holding
  the old value — the enable was never written anywhere. `inFlightDirectory`
  holds the sent JSON until the flush settles; `tests/cluster_lww_stores.js`
  section D holds a COMMIT open to reproduce it.

A reset-all in one process still clears every stored setting, because there the
shadow is the table; in a cluster it clears what this node knew was stored.

**A DIRECTORY UPSERT IS A THREE-WAY MERGE WITH THE ROW AS IT IS NOW.** An upsert
carries `base` (the shadow's JSON, or null), and `saveDirectory()` locks every
existing row the flush touches with ONE `SELECT … ORDER BY realm, dn_key FOR
UPDATE` before it writes — a single lock order, `saveMinted()`'s deadlock
argument — then writes `directory_merge.js`'s answer: an attribute one side
changed takes that side; both changed, a list (`member`, `objectClass`, the
security keys, or any attribute with more than one value on some side) is merged
by value and anything else takes mine, a credential never becoming a union; two
adds of one DN under different `entryUUID`s keep the FIRST committed as the
entry — its `entryUUID` and its single values (`STS-STORE-0052` when mine adds
nothing) — **plus, since 2026-10-02, what mine added: an attribute only mine
holds and a list value theirs lacks** (`mergeCreations()`; two nodes seeding a
realm's role group lost a grant's member otherwise); a change to an entry
deleted elsewhere is dropped
(`STS-STORE-0053`). A new row is inserted in that same key order. A merged
insert that meets a row committed between the lock and the insert is not
locked inside the flush: after the flush commits, each such row is merged
in a transaction that locks only that row (#447). The driver answers
`{ outcomes }` —
what the store decided that this process does not hold — and
`applyDirectoryOutcomes()` puts each into the live directory with the journal
suppressed and the shadow set to the STORED row; a local write made while the
flush was out is merged once more and journalled, not overwritten.

**WHETHER THE STORE EVER HELD THIS PROCESS'S COPY IS THE EVIDENCE OF A DELETE
(#3327).** A pull that reads a delete and the creation after it together sees
one row, of another entry. A copy the shadow (or a window slot's `base`) holds
under the SAME `entryUUID` was the store's, so it was deleted there: nothing
of it is carried to the new row, and a change of it is `replaced`, above. A
copy with no base, or a base of another entry, is a creation of this
process's that lost: `applyEntry()` is told `racing`, and only then keeps its
`entryUUID` as an alias. Until #3327 sixty seconds between the two creations
decided it, so a worker that had not seen the delete wrote the old
`entryUUID` over the new entry (one round in four of `tests/protocol/
sts_directory_made_again.js`, three workers on MariaDB). What follows from it:

* **The committed row's `entryUUID` never changes.** The lower of two raced
  values was made primary until #3327, which changed the identity of a row
  others were already changing.
* **A base is the ancestor of the live copy or it is null.** The window moved
  the base to the store's row and left the entry as it was, in `adopt()` and
  in `committed()`; the next flush then read another process's additions as
  removed here, and wrote a deleted entry back.
* **What was done while a save was out is looked at before its answer is
  applied**: a delete stays a delete, an entry made again here is a creation,
  and a change of a creation that lost goes to the winner
  (`directory_merge.mergeIntoWinner()`).
* **A cell half has no `entryUUID`**, so the global half decides for both:
  where it answers `deleted`, or `theirs` for a change, the cell half is not
  sent (`persistence_tiered.js`, `withoutReplacedGroups()`).
* **A delete made here still wins** over a change, or a re-creation, made
  elsewhere: the DN is deleted, which is one valid order of the two. Only an
  undo's delete names its entry (`onlyUuid`).
* Not covered: a save whose COMMIT was answered as failed and had landed,
  followed by a delete and a creation elsewhere before the retry. The retry
  has no base, and is a creation.

`tests/directory_entry_made_again.js`.

The merge cannot tell a client that its add lost. So the create DOORS claim
their names first — `ldap/CLAUDE.md`, *Several nodes: a create claims its name*.

**AN ENDED MINTED ROW STAYS ENDED, AND A ROW TWO NODES EDIT IS MERGED.** A
session ended on A was written back by B's older copy the next time B touched it
(`noteSessionUsed()`, `touchArrivalSession()` re-set the row), so a sign-out
did not hold; B's arrival copy undid A's sign-in upgrade; and a relying party A
added to the session's front-channel list was lost to B's write. A store now
declares two things at `realms.map()` (`common/realms.js`):

* `tombstone: true` — a delete is written as a row whose body is the marker
  `$tombstone$1`, an upsert of a key holding one does nothing (`… DO UPDATE …
  WHERE sts_minted.body <> $tombstone`), every reader (`loadMinted`,
  `readMinted`, `readMintedMany`) treats it as absent, and what was refused is
  dropped from this process too (`STS-STORE-0054`). ONLY for random-handle keys
  that are never legitimately written again: `authn.sessions`,
  `oauth2.authzCodes`, `oauth2_bcp.refreshTokens`. A counter, a per-origin row
  or anything keyed by a name must not. **Two stores did until #2787**
  (`openpgp.challenges`, `credential_expiry.due`), and the second write of a
  key was dropped at the save with nothing failing. `tests/tombstone_keys.js`
  now fails on a store with a tombstone until its `KEYS` says why its key
  never comes back. A store where only SOME keys are random gives a function
  of the key (`ssf_streams.streams`, #1590).
* `mergeRow(mine, theirs)` — the driver reads the row `FOR UPDATE`, hands it to
  a closure `persistence_minted.js` builds (open, merge, seal: the driver never
  holds a key), writes the answer and reports it, and this process takes it
  unless a newer local write is already journalled. `authn/CLAUDE.md` carries
  the session rule; `oauth2_bcp.refreshTokens` keeps `rotated` moving forward
  only. A merge that cannot open the row writes this copy (`STS-STORE-0056`).
* **A key ended here is not put back by a row read before it** (2026-12-16,
  #1590). A tombstone refuses a key in the STORE and says nothing to memory:
  another process's older row, read before a delete committed and applied
  after it, was restored, and the process that had deleted the key alone went
  on serving it. `endedHere()` skips such a row: the key is one of the last
  20,000 ended here, or its delete is still in the journal. Every store with
  a `tombstone` has it. Found by `sts_ssf_cluster_streams.js` on two nodes.
* `mergeOnApply: true` (2026-11-17), beside `mergeRow` — another process's
  row is MERGED into the copy this process holds when it is applied
  (`applyLocally()`'s `mergedWithHeld()`), not put over it. **Until then
  every applied row replaced the held copy whole**, and a row is read when
  its change-log page is prepared and applied later, so it can be older than
  a write this process committed in between, or than one still in its
  journal — the first was gone from this process until the next change, the
  second was then flushed as the older row. The session window had merged
  into its own copies since 2026-11-14/16 (`authn/session_window.ts`,
  `considerApply()`), but the window is off in a service of several cells
  (or with `authn.sessionWindow: off`), and there an arrival could go back
  over a sign-in and an account set lose the session that had just joined
  it — the selection ticket then names a session not live here
  (STS-AUTHN-0346). Found while chasing `sts_jar_admin_client` in the cells
  mode, whose cells are one process each. Declared by `authn.sessions`,
  `authn.accountSets`, `ssf_streams.streams`, `oauth2.cibaRequests` and
  `oauth2.deviceCodes` (the last two since 2026-12-16,
  `oauth-oidc/polled_request.ts`), `authzen.accessRequests` (2026-12-17,
  `AccessRequests.mergeTasks()`, a decision kept by its claim),
  `ssf.relationshipStreams` (2026-12-17, each field by its stamp,
  `ssf/ssf_transmitters.ts`), `scimClient.deliveries` (2026-12-23, #1906,
  `ScimClients.mergeDelivery()`, each process's last change kept),
  whose merges never keep an older state over a newer one (a state that only
  moves forward, removals as tombstones). With the window on, the window's
  own decision stands for sessions. The row is merged into an
  open operation's undo image as well (#1590, `mergeIntoImages()`): put back
  whole, a rollback took the other process's change out of this copy with its
  own. A merge that throws takes the arriving
  row (`STS-STORE-0175`). **The other `mergeRow` stores still take the
  arriving row whole** — `oauth2_bcp.refreshTokens`, `admin_stats.tokenHolders`,
  `oauth2.opaqueAccessTokens`, the delivery queues
  (`oauth2.cibaDeliveries`, `oauth2.backchannelDeliveries`,
  `oauth2.commandDeliveries`, `cells.deliveries`,
  `mail.outbox`) and `scheduler.runs` — and a store that declares it owes a
  merge that converges from an OLDER arriving row too.
  `tests/session_window.js`, `windowOffMergeCase()`.

**A DEVELOPMENT REALM IN A PRODUCT PROCESS PERSISTS, AND ITS FLUSH NO LONGER
EMPTIES THE JOURNAL (2026-11-17).** `persistence_minted.js`'s `enabled()`
asked `mode.isProduct()` — the AMBIENT realm's mode — so in a product
process with no workers and no cluster (each cell of the `cells` mode, a
single-process product service) a realm switched to development read "not
persisting" inside its own requests. A flush scheduled from one of them took
`flush()`'s "not persisting" branch and CLEARED THE WHOLE JOURNAL — every
realm's pending writes, never written — and that is the root of
`sts_jar_admin_client`'s STS-AUTHN-0346 in the cells mode (runs 43762819441,
43996600299, 44025839154): the sign-in's own journal entry went with the
rest while an older flight still held the arrival, and `settleDecided()`,
finding the key no longer journalled, applied that flight's merged answer —
the arrival — over the sign-in. Its on-demand stores read as held whole and
the session window went off inside it as well. `enabled()` now also asks the
PROCESS's mode (`processIsProduct()`); a product realm in a development
process keeps the ambient arm. A process of several workers or nodes was
never affected (`severalProcesses()`, `severalNodes()`).
`tests/session_window.js`, `devRealmFlushCase()`; `mergeOnApply` above
closes the second half (an applied answer older than the held copy) for the
two stores that path reaches.

Tombstones expire with `persistence.mintedRetention` (0 keeps them with
everything else): `purgeTombstones()`, at most every ten minutes from a
successful minted flush, any node (`STS-STORE-0055` when it fails). In a
service deployed as cells each tier has its own sweep since #1313 — see
*Each tier is purged by a job of its own*, below.

`tests/cluster_lww_stores.js` holds all three against a `pg` double both
"nodes'" drivers share, and `persistence.js` itself over it; five mutants
caught (the wholesale realm delete, `removedHere` ignored, the tombstone guard,
the list merge, the session rank).

### A GUARDED DIRECTORY WRITE: THE COMPARE DECIDED BY THE STORE (#2503, 2026-12-08)

**A door that reads an entry, compares, and writes in one turn is a
compare-and-set in ONE process, and the directory has as many processes as
there are request workers and nodes.** Each process holds its own copy, so
two workers could both find the hash they verified, or a `seen` token they
were sent (#2484, #2492), still in place and both write. The flush's merge
then kept the later write and the earlier one's caller had been told it
succeeded. The two-step argument "nothing yields between the read and the
write" was true and was not enough.

**The fix uses the row lock the flush already takes, not a new claim.** The
driver already reads the stored row `FOR UPDATE` and merges against it
(`directoryMerge.mergeEntry(base, mine, theirs)`). A guarded write adds the
question "is every attribute I compared still what my base says?" to that
same merge:

* **The door writes as before, then in the SAME synchronous turn calls
  `persistence.guardDirectoryWrite(key, compared, written)`** (through
  `ldap_server.js`'s `guardDirectoryWrite(dn, …)`, which every slot that
  needs it is handed: `person_editor`'s `guard`, credentials' and
  `krb5_person_keys`' `guardWrite`). The guard records the `dirGeneration`
  its write moved, so the flush that carries the write also carries the
  guard (`takeGuards(takenAt)`). It returns a promise of
  `{ held, conflicts }`.
* **The flush attaches `guard`, one clause per guarded write, to a COPY of
  the upsert row**, and both drivers (`persistence_postgres.js`,
  `directory_portable.js`, the two halves under `persistence_tiered.js`)
  pass it to `mergeEntry`. A clause fails when a compared attribute in the
  stored row is no longer what the base held. A failed clause's compared AND
  written attributes take the stored values, the rest of the entry still
  merges, and the outcome is `merged` with `conflicts` naming them, which
  `applyDirectoryOutcomes()` writes back into this process's memory. A row
  deleted or replaced by another entry fails every clause.
* **The change-log applier asks the same question first.** A row from
  another process applied here BEFORE this process's flush advances the base
  to it, after which the flush could not see the change; so
  `applyDirectoryChange()` hands the pending guards to its merge and breaks
  the ones it overtook (`breakGuards()`).
* **A store no other process writes decides at once**: memory and ldif
  (one process) answer `held: true` without waiting, as does a write that
  changed nothing.
* **A failed flush returns its guards** to the pending list with its
  journal; a row the poison-row bisect drops answers `held: false`; the
  pending list is bounded at 10,000 (`GUARDS_MAX`) and refuses the next
  guard at once (`STS-STORE-0190`). A guard that did not hold is an info line
  (`STS-STORE-0189`); the door decides what the caller is told.

**A write without a guard is last-writer-wins, exactly as in 1.1.** Nothing
is changed for a caller that does not ask, there is no schema change and no
upgrade script: the guard travels in the flush's payload, never in a
column. The cost is one comparison per guarded attribute inside a merge the
flush already does on a row it already holds; nothing is scanned.

**Where it is used.** The password-hash upgrade on sign-in
(`common/credentials.ts`, compared `userPassword`: the Kerberos re-stamp and
its info line wait for `held`), the Kerberos key derivation and re-stamp
(`kerberos/krb5_person_keys.ts`, compared `userPassword` and the two key
attributes), the keytab mark and an administrator's "drop previous
versions" of a person's, a service principal's or the krbtgt's keys
(compared the key attributes, the service ones by the entry's DN; a drop
overtaken elsewhere is refused `STS-ADMIN-0999`), and **the portal's `seen`
token** (#2484, `PersonEditor.replaceValues()`): `directory.guard(person.dn,
[attribute])` right after its `write()`, answering `STS-LDAP-0303` 409 when
`held` is false, the audit row after the answer.

**A guarded write to a person PROJECTED into a visiting cell is decided at
their HOME cell** (rcbj, 2026-12-08). The entry is never written in the
visiting cell, so its store cannot decide it. `persistence_tiered.js` keeps a
guarded projected row out of the fire-and-forget `projection-write` and hands
it to the `projectionGuardedWrite` hook (`common/cell_sessions.ts`). The hook
sends `projection-write-guarded` home, with the changed values, the clauses
(with their `yields`) and the values the compare READ (what was projected).
Home compares those with the entry it holds, writes the rest, and has its OWN
store decide the holding clauses (`ldap.guardDirectoryWrite()`, the same guard
at home, under home's row lock). It then answers `{ held, conflicts, yielded,
current }`. **The visiting flush WAITS for that answer**, and that is the one
flush that waits on another region. Only guarded rows to projections do it,
and the channel's own timeout bounds it. A row that did not hold becomes a
`merged` outcome with `conflicts`, and the `yielded` names take home's
`current` values. `settleGuards()` then tells the door as it would here.

**Home that cannot decide is a REFUSAL, never an unguarded write**
(`STS-CELL-0214`). Home may be unreachable, answer without a decision, or be
an older version that does not know the operation (404, `STS-CELL-0035`
there). The guarded attributes then go back to what was projected
(`directoryMerge.refuseGuarded()`), and nothing is sent. This is why it is a
NEW OPERATION and not a field on `projection-write`: an older home would
ignore a field it did not know and write the change unguarded. A clause that
did not hold at home is logged there as `STS-CELL-0215`. Today no caller
writes a projected person under a guard: credentials are left out of a
projection, and a sign-in restarts at home. The path is there for the first
profile door that does.

**An unguarded write keeps last-writer-wins even beside a failed guard.**
There is one row per key per flush, so a guarded write and a later write of
the same attribute in this process ride together. Each guard records what its
write left in every attribute it names (`left`), and `guardOf()` gives the
driver as a clause's `yields` only the attributes the row still holds as
the guard left them: one a later write changed again keeps that later value
when the clause fails, while the clause still fails and its door still
hears `held: false`. An entry not found when the guard is made records
nothing, and a failed clause takes back everything it names.

`tests/directory_guarded_writes.js` holds the rule, two store clients racing
(exactly one of four guarded writers holds, 60 rounds), this process against
two others (one of three, 40 rounds), the applier path, an unguarded write
winning last alone and beside an overtaken guard, the projected person at
the visiting driver (section D: sent with its guard, home's answer, every way
home cannot decide), and a visiting cell racing two processes of the home
cell through `cell_sessions.ts`'s own operation (section E: two
`CellSessions` built with their channel and directory as constructor
dependencies, #50, the home's operations installed on an in-process channel;
one of three holds, 40 rounds, a loser handed home's value).
`tests/directory_portable.js` C22g races four guarded writers over two pools
against a real MariaDB (`STS_TEST_MARIADB_URL`), and
`tests/kerberos_person_keys.js` the refused drop.

### The front process catches up on a settings write (#2019; rcbj, 2026-11-23)

**A realm row or a setting a request worker wrote reached the front process
only at its next change-log pull**, and the front decides some things before
dispatch on its own copy (the RFC 9440 proxy's pins and ranges,
`common/forwarded_client_certificate.ts`). On PostgreSQL that pull is the
LISTEN/NOTIFY nudge, sent after the COMMIT and coalesced 25 ms; on MariaDB
the one-second poll; so `tests/protocol/sts_cert_sign_in_profiles.js` E3,
sending the proxy's request the moment `/admin-api/realms/set` answered, met
the replaced range in single-node and mariadb. rcbj chose **catch up on
change**, with no per-request store round trip. `persistence.js`'s header
block *THE SETTINGS GENERATION* argues it; the facts:

* **`settingsGeneration()`** moves in `realmsChanged()` and
  `configChanged()`, where a realm row or a process-wide setting is marked
  dirty — every create, update, removal and override, nothing else.
* **The answer carries it.** A worker marks an answer during which it moved
  (`x-sts-pool-settings`, set in `writeHead()`, which on every database store
  runs after the commit, `cluster/cluster_barrier.js` rule 2), and the front
  forwards none of it until `syncSettingsNow()` — this module's log and the
  global tier's, where a realm's row lives in a service of cells — has
  pulled. One catch-up in flight and at most one queued behind it, shared.
* **The commit nudges.** After a worker's `saveRealms()` or
  `saveOverrides()` commits, `announceSettingsCommitted()` posts
  `{ settingsCommitted }` on the worker channel and the front wakes its
  pulls (`nudgeSettingsPull()`, which `wake()` coalesces) — for a write
  with no answer to ride on, a cluster job's body.
* **Every store mode**: memory and ldif have no request workers (dispatch
  without coordination is refused), so the front is the writer; postgres,
  mariadb and each cell's front catch up as above.
* **What it does not cover: another NODE.** In cluster mode a write on node
  A reaches node B's front only by the log's own nudge (NOTIFY, or MariaDB's
  poll), because no answer from A passes through B. That is why E1/E3's
  retry stays: the balancer may send the proxy's request to B.
* A catch-up that runs out (syncNow()'s own deadline) forwards the answer
  anyway, logged once a minute under STS-WORKER-0058.
* `tests/front_settings_catch_up.js`; it is not periodic work
  (`tests/no_periodic_timers.js` sees no timer).

### What still does not coordinate

* **The sockets.** The KDC, both LDAP listeners, the main port and SPIFFE's
  sockets are bound per process (the two TLS ports were deleted on
  2026-09-16). Coordination is about state.
* ~~**The replay caches and DPoP `jti` sets CONVERGE rather than synchronise,
  and that is a security statement.**~~ **Nothing is left on this line since
  #46: every single-use value is spent through `cluster/cluster_claims.js`'s
  atomic claim on a database store**, the Kerberos acceptor's replay cache
  included (`kerberos.replay-cache`, `kerberos/krb5_service.js`; a replay seen
  by another node is `KRB_AP_ERR_REPEAT`, `STS-KRB-0116`). The history: between
  a write in one process and its arrival in another there was a window the size
  of `persistence.pollInterval` in which a proof one process refused was
  accepted by another. Sticky sessions close it;
  nothing here does. **The RFC 7523 / RFC 7522 used-assertion history left this
  list on 2026-09-13**: it was three journalled caches and a replay to a second
  worker inside that window was accepted, and it is a table claimed with one
  atomic statement now, under the primary key's own lock. Measured against a
  real server: twenty-five concurrent claims of one assertion, one accepted.
  What is left here is the Kerberos acceptor's replay cache and SCIM's Digest
  and HOBA state. **SCIM's Digest and HOBA state left it too on 2026-09-14
  (#46 section 5)** — `scim/CLAUDE.md`, *Several nodes*. **The DPoP `jti` set
  left the list on 2026-09-14 (#46)**, with
  the authorization code, the PAR `request_uri` and the rotated refresh token:
  each is spent through `cluster/cluster_claims.js` on a database store —
  `oauth-oidc/CLAUDE.md`, *Several nodes*. **The Kerberos acceptor's replay
  cache left it in the same change (#46, merged 2026-09-15,
  `kerberos.replay-cache`)** —
  `kerberos/CLAUDE.md`.
* ~~**A realm's signing keys are not adopted mid-life.**~~ **Reversed
  2026-09-14 (#46 section 1)** wherever the store arbitrates (`cluster.mode`
  not `off`): `applyKeysChange()` hands every `keys` change to
  `keystore.applyStoredChange()`, which reads the current row and adopts a key
  set or a certificate authority another process wrote — a rotation included,
  because `deleteKeys()` now logs a change row. The argument that it strands
  what this process signed is answered in `common/CLAUDE.md` (*Between nodes the
  store is the arbiter*): the set adopted away from is one the store already
  refused. With the cluster off it still logs and does nothing.

### THE SEQUENCE IS DENSE, AND A JUMP IS A RANGE (#677, 2026-11-03)

**rcbj's decision: a store whose change-log sequence leaves gaps by design is
refused at open** (`checkChangeLogDense()`, STS-STORE-0091): `sts_changes.seq`
must be INCREMENT 1 CACHE 1, which `bigserial` is. The refusal is on evidence
only (`pg_sequence`, readable by every role); an answer with no row opens. A
gap does not corrupt the store, because every applier reads the current row.
What it costs is the readers: a cache above one hands each session a block it
commits out of order, and an increment above one makes every row a hole.

**A jump is one range, not a hole per number.** The pull used to remember every
number it stepped over, one Map entry each, in a synchronous loop. A `setval`
forward, or a sequence restored out of step with a dump, held the event loop
until the heartbeat lapsed. Now a gap wider than `HOLE_SPAN_LIMIT` (1000) is
one `{ lo, hi }` range, logged STS-STORE-0090. `tests/change_log_jump.js`. This is phase 1 of #677: the MariaDB driver
(`cluster/CLAUDE.md`'s primitives, spelt per engine) has to meet the same
rule, with `innodb_autoinc_lock_mode = 1`.

### EVERY CHANGE BEHIND A LATE COMMIT IS APPLIED (#3459, 2026-12-25)

A missing number is a transaction still open or one that rolled back, and a
large transaction is thousands of them. The rules, all in
`persistence_replication.js` (`gaps`) and the driver:

* **An entry is read to its end.** Narrow runs are asked for by number, wide
  ones and spans page by page from where they begin, in every pull. The end of
  a pull is the read barrier's proof, so nothing is put off to a later pull.
  What a page read finds is taken out (`readRun()`), and what is still missing
  stays with the time it was first seen and what the database said of it.
* **A number is given up only when nothing can still write it**
  (`changeGapsGone()`): nobody who could write a row of it is left, AND the
  log holds exactly the rows of it this process has read (none, for a run),
  asked in that order. "No row" alone is not enough, because a number is drawn
  BEFORE its row exists. On PostgreSQL the writers are who holds the INSERT's
  lock on `sts_changes`, not the oldest transaction id: a transaction between
  `nextval()` and its row may have no id yet (`nextval()` gives one once in 32
  numbers). On MariaDB they are the statements running now, named by
  connection and query id, and the look at the log reads uncommitted rows.
  No answer rests on a time, so no lock wait setting of the server matters.
  A question that fails keeps the entry (STS-STORE-0217).
* **MariaDB, and what the service's account cannot see.** Without the PROCESS
  privilege an account lists only its own statements. Every thread whose
  command is not Sleep is counted in `Threads_running` (`calc_sum_callback()`,
  `sql/sql_show.cc`, MariaDB 11.8, the version the `mariadb` mode runs), and a
  number is kept while the count is above what is listed. What is taken as
  listed is never more than what was counted: a thread is taken only when both
  lists of one look show it under the same query id and command, running a
  statement or being one of the server's own that never sleeps, because the
  server sets a new command before its query id. The server's own threads the
  account does not see are taken off the count where the server says how many
  there are: the event scheduler, and a sender per connected replica. So an
  idle server, or one with replicas, answers that nothing runs unseen.
  **A SHARED SERVER** — another application's account, somebody at a prompt,
  the owner running an upgrade script — makes every statement of theirs an
  unseen one, and numbers wait until a look finds none running; on a server
  that is never quiet, or one that is itself a replica (its applier runs on
  unseen), they wait for good and the trim stops above them (STS-STORE-0219
  says so and names the remedy). GRANT the service's account PROCESS there:
  it then lists every statement, nothing is unseen, and a number waits only
  for the statements running when it was first asked about. PROCESS also
  shows that account every other account's statement text, values included,
  so the choice is a server of its own or accepting that.
  `change_gap_writers.js`; `docs/v1.3.x/persistence.md`.
* **The bounds keep the oldest and make the youngest one span**
  (`boundGaps()`): at most `CHANGE_MISSING_MAX` numbers asked for one by one
  and `CHANGE_WIDE_RUNS_MAX` wide entries, each a statement a pull. Past them
  the youngest entries become one span (STS-STORE-0218) that keeps the oldest
  time and, when all have one, the union of their marks; the entries below it
  keep theirs, so they are proven and the position moves while new numbers
  keep arriving and some writer is always there. The span holds rows this
  process applied too, and is given up when nobody can write in it and the
  log holds the rows it was read with. Nothing is dropped, which is why a
  process never has to call itself not ready over it.
* **A start looks below the head** (`changeGapsBelow()`), from the lowest
  position a reader reported and VOUCHED for (what the trim removed is no
  run), and puts the lowest run to `changeGapsGone()` once when it starts
  there. A reader vouches by writing `-applied - 1` into `started_at`, which
  nothing reads; an earlier release writes a time there and leaves it alone
  when it moves `applied`, so its rows never match and each release works
  with the other's. No schema version moves. With no vouched row the start
  looks from the window's edge.
* **An entry nothing has appeared in is not read again**: before a wide
  entry or a span is read page by page, one index count and sum over it is
  compared with its `present` and `presentSum` (`changeGapsMoved()`; the
  proof in `changeGapsGone()` asks the same), and only one that differs is
  read. The log is only inserted into and the trim stays below every
  reader's position, so the same count is the same rows, and a writer that
  never ends costs a count a pull rather than a read of all it holds back.
  The sum covers a process declared gone meanwhile (STS-STORE-0057), whose
  entries the trim may have reached: a row taken out and a late one
  committed leave the count alone and change the sum. Such a process also
  forgets what it read of every wide entry and reads each again.

The position a process reports stays below its first missing number, so the
trim keeps every row it may still need. A transaction nobody ends therefore
holds the trim back, and so does anybody who holds that lock and writes
nothing; STS-STORE-0219 says so after ten minutes and names it
(`changeGapHolders()`), since only an operator can end it. A stepped
sequence (a Galera cluster, a replication pair) is refused at open, above. A
transaction pooler changes nothing here on PostgreSQL, where no question
needs a session; the persistence page of the documentation says what one is
not supported for.

**A change names a row, and the row is read when the change is applied**, so
one that becomes visible after a newer one applies the state the store holds
then (`tests/cluster_lww_stores.js` D and F). `tests/change_log_jump.js` holds
the bounds and the proof over a double, `tests/change_log_late_commit.js` the
rest on both databases.

### THE CHANGE LOG IS TRIMMED (2026-09-14, #46 section 8)

`sts_changes` grew for ever: `purgeChanges()` existed and nothing called it.
`persistence_replication.js`'s RETENTION block argues the design; the facts:

* **Every process that reads the log reports its low-water mark** into
  `sts_change_readers` (`reportChangeReader()`) — at start, after a pull at most
  every 15 seconds, and removed at a clean stop. A request worker reports its
  own: it is an origin with its own `applied`, and its front process cannot see
  it.
* **The trim is one statement** (`purgeChangeLog()`): readers that have not
  reported for `max(retention, 2 minutes)`, or that name a cluster node which is
  no longer a live member, are declared gone; a change is deleted only below the
  lowest remaining mark AND older than `persistence.changeLogRetentionS` (3600
  by default, 0 turns it off) by the database clock; with no reader, nothing.
  Every five minutes, as the scheduler job `persistence.change-log-purge`
  (#49 P5) — on the scheduler's leader in a cluster (it replaced the
  `ops.change-log-purge` lease), and in every front process outside one — two
  trims agree, because the bound is the readers' and not the trimmer's.
* **A process declared gone that was only paused** finds its row missing on its
  next report and logs `STS-STORE-0057`: trimmed changes may be missing from what
  it holds, and a restart restores from the store.
* **Measured against a real postgres** (2026-09-14, the driver against
  `sts_ops_agent`): with no reader nothing was trimmed; with readers at 6 and 13
  the rows below 6 went and 6 stayed; rows younger than the retention stayed
  below the bound; a reader backdated past its lifetime was declared gone and
  the next report re-inserted it (`inserted: true`); a reader naming a node
  that is not a member was declared gone.
* **And against two live active-active nodes** (2 request workers each, a
  private postgres): six readers reported; four rows left by the previous run's
  request workers — a worker is stopped by its front process and never runs
  `leaveChangeReader()` — were declared gone by the node rule on the first trim,
  because their nodes had left. A trim run by hand with a one-second retention
  removed 2426 of 2427 rows below the lowest live mark while both nodes served,
  and afterwards a user created on one node was seen on the other 20 of 20 and
  no node logged `STS-STORE-0057`. So a stopped worker's row is removed by the
  node rule in a cluster, and by the reader lifetime outside one.
* **What is NOT trimmed**: `sts_minted`'s `merge: 'own'` rows. Since
  2026-09-18 a restarted process takes its origin back (below), so a restart
  no longer leaves one behind; an origin whose node never returns (a scale-in)
  keeps its rows, which every fan-in goes on reading — they are the history
  that node wrote, and `retain` keeps them. Nor `sts_cluster_nodes` rows,
  which `joinCluster()` sweeps.
* The capability `ops.change-log-retention` is provided by
  `persistence_replication.js`, not `persistence.js` as the row first named.

## EVERY DIRECTORY ENTRY IS SEALED (#391 phase 6, 2026-10-01)

rcbj's decision on #391: an entry's attributes are stored as ONE sealed blob
under its realm's `directory` data key, in `sts_ldap_entries.attrs` — the cell
tier's key for a cell's people, the service's for the global tier's entries —
and the DN stays readable. `directory_codec.js` is the whole of it; the
postgres driver writes and reads every entry through it.

* **THE BLOB NAMES ITS DN** (`{ dn, a }`), and an open refuses a blob whose
  DN is not its row's: a blob copied onto another entry's row does not open
  as that entry.
* **THE LOOKUPS ARE KEYED DIGESTS THE SERVICE WRITES** (schema version 14):
  `name_keys`, `mail_keys`, `uuid_keys`, `class_keys` stopped being generated
  from `attrs`, and `value_keys` (the `byAttribute()` attributes:
  `VALUE_INDEXED`) and `attr_names` (the NAMES, in the clear) are new.
  `parent_key` and `rdn_value` are still generated from the DN. A database
  built before version 14 is refused at open (STS-STORE-0074): #391 recreates
  rather than migrates, and the service's role may not alter the schema.
* **`value_keys` HOLDS A DEVICE'S FOUR LOOKUPS SINCE #636 (2026-10-14)**:
  `stsDeviceKeyThumbprint`, `stsDeviceSecretHash`, `stsDeviceCredentialId`
  and `owner` joined `VALUE_INDEXED`, so a windowed process recognises a
  device, and lists an owner's, with one `byAttribute` rather than a walk of
  `ou=devices` (`ldap/CLAUDE.md`, *`ou=devices`*). `byAttribute` takes an
  optional parent (`parent_key = $4`): `owner` is also a group's, and an
  owner's devices are the rows directly under `ou=devices`. **`keyArgs()`
  refuses `byAttribute` for an attribute `value_keys` does not hold**, as it
  refuses `classesUnder` for a class `class_keys` does not: either would
  answer "nobody" to a question that looks right. No schema version: the
  column and its index are unchanged, only what the service writes into
  them, and a row written before is not rewritten (it is found again once
  next written).
* **AND ONE DERIVED KEY SINCE #1061 (2026-10-27): `usercertificatesha256`**,
  the SHA-256 of each certificate stored in `userCertificate` (either
  spelling; `certificateDigestsOf()`), not the base64 value itself, which is
  a kilobyte. No attribute of that name exists on any entry; it is an index
  key only, and the same no-schema-version reasoning holds. Why a presented
  certificate is looked up by it is `ldap/CLAUDE.md`, *`userCertificate`*.
* **AND A SECOND SINCE #1306 (2026-11-04): `grantinggroup`**, every value of
  the six attributes that confer something on a group's members
  (`GRANTING_ATTRIBUTES`: `roleMemberGroup`, `owner`, `appOwner`,
  `stsServiceAccountOwner`, `appDelegationSubjectGroup`, `fedSubjectGroup`),
  trimmed and lower-cased, and a DN-shaped value in its normalised form as
  well (`grantingKeysOf()`). Federated provisioning asks it before it creates
  or joins a group a partner named, so a name an entry this process does not
  hold makes grant is still refused — `federation/CLAUDE.md`, *A partner's
  token never buys a group that grants something*. Index key only, same
  no-schema-version reasoning. **A row written before it is keyed by a
  one-time backfill since #1311** (*The `grantinggroup` keys of rows
  written before #1306*, below) — the one exception to the
  no-migration rule, by rcbj's decision, because a missed key here lets a
  partner's token buy a group that grants something.
* **A QUERY IS KEYED AND OPENED ON THE THREAD THAT HOLDS THE KEYS.** The
  windowed directory's bridge thread builds a statement and shapes its rows
  with no keystore, so `persistence.js` wraps the bridge: `keyArgs()` before
  the question, `openAnswer()` after. The driver's own `directoryQuery()`
  does the same.
* **AN ENTRY THAT DOES NOT OPEN IS NEVER TAKEN FOR ONE THAT IS ABSENT.**
  `readEntry()` and the flush's lock read THROW (STS-STORE-0072) rather than
  answer null — the change applier would remove it, a merge would write over
  it. The restore leaves it out and says how many.
  **One exception, a merge into an entry of a realm this process saw
  REMOVED (#2597, rcbj 2026-12-10):** the removal's purges destroy the
  realm's `directory` key, so a flush already holding a change to one of its
  entries could not open the row, and the throw rolled back the whole flush
  and answered every realm's writes in it 503 (STS-STORE-0066; the cells
  run where a `users/create` failed on another job's realm being removed).
  Such a row is superseded instead (`removed_realm_rows.js`, STS-STORE-0191),
  in both engines' flush and lost-row merge: only when it does not open AND
  `realms.acceptsRows()` is false for its realm. A live realm's row, or one
  of a realm defined again under the same id, still throws, so no live row
  is dropped. `tests/directory_unopenable_rows.js` C–E.
  **And a process the removal has not reached yet asks the STORE (#2621,
  rcbj 2026-12-10).** On STS-STORE-0072 for a realm this process holds live,
  the driver asks, on the transaction that holds the row's lock (a
  SAVEPOINT on PostgreSQL), whether `sts_realms` has no row for it AND
  `sts_audit_realm_gone` holds its tombstone (#2585's trigger: set by a
  DELETE, cleared by the realm written again). Both, and the row is
  superseded. An id the store never had (no tombstone), a live or retiring
  realm (row present), a realm defined again (row present, tombstone
  cleared) and a probe that fails all keep the throw. A realm's registry row
  commits before any of its directory rows (`persistence.js`), so a change
  cannot belong to an incarnation the store does not list yet.
  **A cell never asks its own database**, whose `sts_realms` is the
  conversion's snapshot: `persistence_tiered.js` sets the cell driver's
  `setRegistryProbe()` to the global driver's `realmGoneInRegistry()`.
  `removed_realm_rows.js`'s header argues the orders;
  `tests/directory_removal_window.js` F–I (two drivers on one store).
* **THE RE-ENCRYPTION JOB WALKS THE DIRECTORY.** A blob hides the values
  sealed inside it (a TOTP secret, Kerberos keys) from LIKE, and a key counted
  as unused is destroyed. `countSealed()`, `countAllSealed()` and
  `resealSealed()` open every entry, a page at a time, and count or re-seal
  the blob's key and every key inside it (STS-STORE-0073 if the walk fails).
* **The keystore starts before the directory is restored** (see
  `persistence.js`): a blob cannot be opened before the key-encryption key is
  read.
* **A REALM'S `directory` KEY IS MADE BEFORE THE FLUSH WAITS FOR THE KEY ROWS
  (2026-10-27).** `flush()` waited for `keystore.settleDeks()` and then
  sealed inside `saveDirectory()` — where a NEW realm's key was first made,
  so its row was queued after the wait and committed after the entries
  sealed under it. Every other process's change-log reader met the entries
  first, re-read the key rows once, still lacked the key and dropped them for
  good (STS-STORE-0042 over STS-STORE-0072): a new realm's role groups, in
  hundreds of realms of the full run on 086c421b, which is how the console
  roster and the scheduler's job lists read differently per process.
  `flush()` now asks the driver's codec to `prepareKeys()` for every realm
  with an upsert (`keystore.ensureDek()`) before the settle. And the reader
  (`persistence_replication.js`) tries a sealed row up to five more times, a
  pause between, after re-reading the keys, before it reports the drop — the
  key's transaction may still be committing. `tests/replication.js` 5b.
* **A REALM'S ROW COMMITS BEFORE ITS DIRECTORY, AND A READER HOLDS A ROW OF A
  REALM IT DOES NOT DEFINE YET (2026-10-27).** `flush()` wrote the directory,
  then the realms, then the settings, so a new realm's entries reached the
  change log ahead of the realm's own row. Every other process applied them
  in seq order before it knew the realm: a windowed process as RESIDENT
  entries (its `isWindowed()` knew no containers for the realm), which it
  forgot once the realm's row made its people windowed — and its next
  flush's diff read "in the shadow, not in memory" as a deletion and
  removed the person from the store. The console bootstrap job's
  administrator disappeared that way after its first sign-in, in every
  product mode (`sts_console_bootstrap_product`). Now `flush()` saves the
  realms, then the settings, then the directory — the restore's order — and
  `persistence_replication.js`'s `applyRows()` applies a page's realm and
  settings rows first and HOLDS a directory row of a realm this process
  does not define (`deferForRealm()`), applying it after the realm's row
  has been (`applyDeferredRows()`), or dropping it after ten minutes
  (STS-STORE-0088: a realm removed elsewhere before its rows arrived).
  `tests/replication.js` 5c, `tests/cluster_lww_stores.js` (whose double's
  registry read had silently stopped matching the driver's statement).
  **And a replica no longer SEEDS the realm it just learnt of** (the same
  day, run #4): with the realm row applied ahead of its directory rows,
  `ldap_server.js`'s builder seeded an empty tree milliseconds before the
  creator's rows arrived — STS-STORE-0052 for every seeded entry on every
  replica, and a write made on the replica's losing copy was lost
  (`sts_worker_pools` regenerated sts-management-api's secret there). So
  `restoreRealms(rows, true)` creates the realm `replicated: true`,
  `realms.create()` hands its builders `{ restored, replicated }`, and the
  directory's builder stands aside for a replicated realm.
  `tests/realm_replicated_seed.js`.
* `cell_convert.js` opens the source entries to plan them (a group's members
  split between tiers) and seals what it writes for the tier it writes to.
* A file (ldif) store is not sealed.

### The `grantinggroup` keys of rows written before #1306 (#1311)

`granting_index_backfill.js` argues it; this is what a maintainer looks for.

* **AND A SECOND WALK SINCE #2012.** The candidates are the rows naming one of
  `directory_codec.BACKFILL_ATTRIBUTES` — the six granting attributes and
  `userPrincipalName` / `stsCertificateBinding`, which the `certificatebinding`
  key is derived from — and each candidate's whole `valueKeys` is recomputed,
  so one walk keys both. A store that finished #1311's walk runs again under
  the new mark and cursor (`$index-complete-2$`, `$cursor-2$`, same handle);
  the old two rows are left. Same job id, same budget.

* **A CLUSTER SCHEDULER JOB, `persistence.granting-key-backfill`, NOT A STEP
  OF THE START.** The session index's backfill (#350) is a start step because
  a window cannot answer a session walk without it, and a throw there is
  fatal; this index is not needed to start, and a walk of every directory
  row at 50M is hours. #820's minted backfill was a start step first and ran
  8081's front out of heap; #623's data-key catch-up runs in jobs under a
  budget. So: every two minutes until done, at most 45 s of work a run, the
  scheduler's claim is the exclusion between nodes, the body runs in a
  request worker where there is one (#408). Registered from
  `common/protocol_stack.ts` (23b-iii-b) in every process.
* **EVERY ROW, IN PRIMARY-KEY ORDER, 500 A PAGE.** No index selects "holds a
  granting attribute": `attr_names` is indexed only for ASKED_ATTRIBUTES (an
  expression index, a schema version to change), and `value_keys` holds
  digests. So a page is the next 500 rows after the cursor by `(realm,
  dn_key)`, and the statement hands back the blob and the held `value_keys`
  only for a row whose clear `attr_names` names one of the six
  (`?|` here, `JSON_OVERLAPS` on MariaDB); the rest cost a key and a name
  list. Constant per page, asynchronous, a yield between pages; never a
  request's path.
* **ONLY THE INDEX IS WRITTEN, COMPARE-AND-SET.** A candidate is opened and
  given to `indexOf()`; where its `valueKeys` differ from the row's,
  PostgreSQL sets `value_keys` while `attrs` is still the blob read
  (`indexSealed()`'s rule), and MariaDB locks the candidates in key order,
  compares the blob, and replaces `value_keys` and the entry's `value` key
  rows in one transaction. No body is rewritten and no change row logged:
  no process holds `value_keys`.
* **THE CURSOR AND THE DONE MARK ARE `sts_minted_index` ROWS** under the
  handle `ldap.grantinggroup`, which no minted store declares, realm '', keys
  with a `$` (`$cursor$` holding `realm\ndn_key`, `$index-complete$`): the
  table both engines and both tiers have, holding #820's marks already, so
  no schema version. **One mark per database, not per realm** — the walk is
  one keyset over the table, and a realm made after this build is written
  with its keys. The cursor is written after each page has committed, so a
  restart, a lost claim or the budget resumes after the last finished page;
  a run that finds the mark is that one read. In a service deployed as
  cells the tiered driver walks the global tier and then the cell's
  database, each to its own mark; two cells' leaders on the global tier cost
  time, never keys (compare-and-set, and every cursor names a finished
  prefix).
* **A BLOB THAT WILL NOT OPEN IS SKIPPED** after the data-key rows are read
  again once a run (`STS-STORE-0167`, the first ten by key, then a count),
  and the walk still writes its mark — #695's argument: no process holding
  these keys can answer about that entry anyway (`openAnswer()` drops it),
  and it is keyed when next written. A store error stops the run
  (`STS-STORE-0166`) and the next resumes.

* **THE FINISHED JOB IS OFF IN EVERY PROCESS (#1316, rcbj's decision on
  #1311).** Until then only the process that ran the body knew — usually a
  request worker — so the front scheduled it every two minutes for good and
  `/admin/scheduler` showed it on until a restart. Its `off()` now answers
  from the MARK: the driver's `grantingKeysComplete()` (the same indexed
  read as the walk's `readState()`; in cells the tiered driver's, true only
  when the global tier's AND the cell's marks are written), remembered once
  true, since the mark is never removed. `off()` is synchronous, so the
  read is PRIMED and not awaited: at `install()` (where the store is open by
  then; at the stack's start it is not, and that read is skipped) and from
  `off()` itself, at most once an interval (two minutes) while the mark is
  unseen — the scheduler asks `off()` at its ticks, so a process learns at
  the latest one interval after the walk finished, and there is no timer
  of its own. Until the read answers the job is on, as before #1316; a
  read that fails leaves it on and asks again an interval later (no code:
  the job's own run reports a store that is down, `STS-STORE-0166`). The
  reason is English, "finished: every directory entry has its
  grantinggroup keys": a job's own `off()` reason is not in the scheduler's
  prose catalog (`cluster/scheduler.ts`'s SENTENCES header).

`tests/granting_index_backfill.js` holds both engines against doubles that
keep the table, and (K) the job off in a second process loaded afresh over
the same store, and in cells only once both tiers are marked.

### The second walk: `usernamefold` and `registrationpending` (#1395)

**`persistence.username-fold-key-backfill` is the same walk** — made by
`granting_index_backfill.js`'s `keyBackfill(spec)`, with the drivers'
statements built per walk (`backfillOps(walker)` in both engines) — under a
job, a handle (`ldap.usernamefold`), a mark (`$index-complete-1$`) and a
cursor (`$cursor-1$`) of its own, and the drivers' own pair
`indexFoldKeys()` / `foldKeysComplete()` (both tiers in cells). Its
candidates are the rows whose clear names hold `uid` or
`stsRegistrationStatus` (`directory_codec.FOLD_BACKFILL_ATTRIBUTES`) — every
person, so most of the table, each opened once. Why it exists: a windowed
process asks the store whether a name folds to a person's
(`ldap_server.js`'s `personFoldTaken()`), and self-registration is new in
1.2.0, so every person on an upgraded deployment was written without the
key; the no-migration rule would have left the lookalike refusal blind to
exactly them. Kept apart from the granting walk so that its new mark does
not reset the granting one, which a low-affinity `upn` binding waits on
(#2012). Its codes are `STS-STORE-0202` (a run stopped) and `STS-STORE-0203`
(a blob skipped). `registrationpending` rides along: only #1395 writes the
status, but an earlier build of it wrote rows without the key, and such a
row holds a `uid` anyway. Until the mark is seen, `personFoldTaken()` says
so in a debug line; the answer is unchanged. Section F of
`tests/granting_index_backfill.js` holds it on both engines.

## A MINTED ROW'S NAME IS A DIGEST, AND THE NAME IS SEALED (#222, 2026-10-01)

`sts_minted.key` held the name a store filed a record under, and that is
often the credential: a session id (the cookie), a SAML artifact. It is now
the name's KEYED DIGEST (`persistence_minted.js`'s `keyColumnOf()`, under the
keystore's digest key, the same on every node), and `key_sealed` (schema
version 14) holds the name sealed (label `minted-key`). Three readers, three
answers:

* **a reader that has the name** (a change's reader, read-your-write) asks for
  the digest of it;
* **the restore** has no name to start from, and opens `key_sealed`;
* **a change-log row** carries the SEALED name (the driver's
  `recordChanges()`), not the digest, because a reader told of a DELETE must
  drop that name from its own store and a digest cannot say which.

A row with an empty `key_sealed` (written with no key held, or by a test) is
read with its `key` as its name. Both new places are on `EXTRA_SEALED`, so the
re-encryption job re-seals them. `cell_convert.js` carries `key_sealed` with
the row.

**A CHANGE'S SEALED NAME UNDER A DATA KEY NOT HELD YET IS WAITED FOR, NOT
DROPPED (#1070, 2026-10-28).** A worker that defines a realm makes its data
keys and seeds its stores in one second, every seed name sealed under the new
key; the data-key rows land first (`flush()` waits on `settleDeks()`), but the
pulling process has not read them, and `keystore.open()` answers null for
"not held" and for "malformed" alike. So `applyChange()` reported every such
change as STS-STORE-0014 at error (~1,400 lines a full run, half of them
`ssf_streams.streams`) and dropped it: the new realm's seed rows never
arrived by the log. Now `keystore.namesUnheldDek()` tells the two apart: a
name under a key not held reads the data-key rows again
(`keystore.refreshDekRows()`, `keystore.writeAfterDeks()`'s remedy) and is
applied once more; `prefetch()` does that read ONCE for the page before it
splits the keys, so the page's rows stay in its one batched read. A key still
not held after a read is another build's or a removed realm's: the change is
skipped under STS-STORE-0089, said once per key, and changes under it for the
next two seconds are skipped without another read.

**ONE READ WAS NOT ENOUGH (#1118, 2026-10-28).** Run #7's cluster mode
skipped a new realm's first minted change (`audit.nums`) on node-b under
STS-STORE-0089 for a key node-a had made 0.8 s earlier: the one read could be
a refresh already in flight, sent before the key's row committed
(`refreshDekRows()` hands back the running one), or the page's read in
`prefetch()`, which noted the key unheld. Now `waitForDek()` reads up to five
times, each `refreshDekRows({ fresh: true })` — a read that starts after the
call, waiting out one in flight — 200 ms apart, the directory applier's
`keyedRetries` shape; every change under one key shares the wait, and only
then is the key noted for the two-second skip. `prefetch()` notes nothing. `nameOfChangeHalf()` does
not remember such a name as unopenable, or the second asking would hit the
remembered null. STS-STORE-0014 keeps its meaning — a key not of the shape
`recordChanges()` writes. `tests/minted_unheld_dek.js`.

**THE BODY TOO, AND NOTHING FOR A REALM REMOVED HERE (run #532,
2026-11-19).** The body is sealed under another class's key (`minted-rows`)
than the name (`minted-key`), so a name that opens says nothing about the
body; a body under a key not held yet was STS-STORE-0016 and dropped. It now
takes the name's `waitForDek()` and is applied once more (U7). And a change
whose realm this process REMOVED (`realms.acceptsRows()` false) is dropped at
the top of `applyChange()` and left out of `prefetch()`, before its name is
opened: the removal reaches the other processes before the flush deleting
the realm's minted rows commits, and late flushes for it still land, so its
rows were read under the data keys the removal destroyed — 4,140
STS-STORE-0016 lines in run #532's mariadb mode (170 in single-node), every
one within ten seconds of a removal, and a name under such a key cost the
page five reads of the data-key rows first (U8). **STS-STORE-0016 now means
what it says**: a body that will not open under the keys this process holds.

## SECRET SETTINGS ARE SEALED AT THE DRIVER'S DOOR (#222, 2026-10-01)

A runtime setting marked `secret: true` in `common/config.js` (today only
`scim.digestPassword`) is sealed when `sts_appconfig` or a realm's
`sts_realms.overrides` is written, and opened when it is read —
`sealed_settings.js` wraps the four settings methods of whatever driver
`openStore()` made (the tiered one in a cell, whose settings go to the global
tier). **Not earlier**: the settings are saved as a delta against a shadow of
plaintext values, and a fresh ciphertext per flush would make every flush a
change. A value that does not open is dropped (STS-STORE-0071) and the setting
falls back to its configured value. Both columns are on the postgres driver's
`EXTRA_SEALED` list, so the re-encryption job counts and re-seals them — **a
column that holds sealed values and is not on that list is one whose data key
the job destroys with the values still in it**.

## THE BULK IMPORT (#629, 2026-10-14)

`node persistence/bulk_import.js --file=… [--realm] [--batch] [--skip]
[--report]`, in the image, with the service's own settings, **with the
service stopped**. rcbj asked for it to take the directory from 10M to 50M
and on toward 200M; an LDAP add is hundreds a second at best. The design is
on #629 (the comment of 2026-10-14). What a maintainer needs:

* **OFFLINE, AND REFUSED WHILE THE SERVICE RUNS (STS-LDAP-0153).** A running
  window holds ABSENCES, and a whole-directory process sees nothing it was
  not told through the change log — one change row an entry would be 200M
  rows. Every postgres process reports into `sts_change_readers` every 15 s
  and a clean stop deletes its row, so a report in the last 60 s is a
  running service; asked after `open()` and before every batch.
* **A ROW IS EXACTLY WHAT AN ADMIN WRITE BINDER'S LDAP ADD WRITES**:
  `putEntry()`'s attributes in its order (timestamps, the locale policy's
  `preferredlanguage` through `localePolicy.populationFor('')` fed the
  realm's `ou=localePolicies` rows from the store, a random v4 `entryuuid`,
  `stsmailverified`), sealed and indexed by `directory_codec`'s
  `sealAttributes()`, `index()` and `dekKeys()` — the three calls
  `entryParams()` makes — origin `bulk import`. **A change to what `putEntry()`
  or `entryParams()` writes is owed here too**; `tests/bulk_import.js` D1
  opens rows and recomputes their columns, and A5 pins the order.
* **A LIVE `stsPseudonym` IS A NAME IN THAT LOAD (#644).** Its shape is the
  writer's. An email-shaped value is refused when the mail of an entry, or of
  a record accepted earlier in the file, folds to it. The import does not
  call `writePseudonyms()`. `tests/bulk_import.js` A holds the shape.
* **THE CHECK IS THREE STATEMENTS A BATCH, NEVER A CORRELATED EXISTS A ROW.**
  The first version guarded the insert with `EXISTS (… name_keys @>
  jsonb_build_array(x))` per row; the planner prices jsonb containment at a
  default selectivity, chose a scan per row, and one 5,000-row batch took
  79 s against 30,000 entries. Now: `dn_key = ANY()`, `rdn_value = ANY()`
  and `name_keys @> ANY($::jsonb[])` (a bitmap scan, one GIN probe a digest),
  matched in JavaScript — `byName()`'s rule for every name of every record.
  **Two more planner traps, both measured:** with `realm`/`parent_key` in
  the same WHERE as `@> ANY()` the planner walked the `(realm, parent_key,
  rdn_value)` btree and compared every person with every digest (14.7 s a
  batch at 20,000 entries), so the digests go through a MATERIALIZED CTE on
  the GIN index alone, with `SET LOCAL enable_seqscan = off` in the batch;
  and on schema 17 the name index's `fastupdate` pending list is read whole
  by every probe (25.8 s for 5,000 probes at 25,000 entries, 13 ms merged),
  so it is merged after every batch where permitted (`namePendingMerger()`;
  schema 18 has `fastupdate = off` and nothing to merge).
* **THE FIRST LOOK IS ONE SNAPSHOT (#3429, 2026-12-24)**: `REPEATABLE READ
  READ ONLY`. Its three statements under READ COMMITTED each saw their own
  moment, so a person another import committed between them was absent by DN
  and held by name, and was reported as taken (STS-LDAP-0160, exit 3) while
  present. `tests/bulk_import.js` D8 makes it happen; D9 and D10 compare
  every stored row with both files after many races.
* **A REFUSED RECORD HOLDS NOTHING, AND THE BATCH SIZE CHANGES NOBODY
  (#3434, 2026-12-25).** The names within a batch were claimed before the
  store was asked, so a record the store then refused kept out a later one
  nobody conflicted with, and the reason named a person who was not in the
  directory. Now the store is asked about every record first and `decide()`
  walks them in the file's order, as if each were a batch of its own; only an
  ACCEPTED record holds its DN, names and addresses. That supposes every
  accepted record is committed, which only another import can prevent; so
  `settle()` walks them again under the lock. A record whose holder was lost
  there is OPEN, and so is every record behind an open one, inserted or not
  (`DROP_OWN` takes it out), and one whose mail an open one uses as a name:
  they go to another round (`commitRound()`), so a later record never beats
  an earlier one of its file. **A chain costs no
  rounds** (1,000 records in one batch: one round, E13); a round more is
  needed only after one in which another import took a name, and that record
  is settled by it. **A
  reason names only an entry that is there**: an accepted record's once it is
  committed, or the store's, asked before the batch's own rows can be seen
  (`settleStored()`), since a LATER record may be imported under a name of
  the refused one. The ceiling cuts in the file's order. An
  address used as a name is held against EARLIER records' mail only: a batch
  of one never saw a later one. `tests/bulk_import.js` E10 to E14 and D11.
* **A BATCH IS ONE TRANSACTION, OR ONE A ROUND** where another import took a
  name meanwhile (above), so a fault in a later round leaves the earlier
  rounds of the batch committed. `committedThrough`, and the `--skip` the
  error names, move only when the whole batch is settled: they are the last
  record of the batch BEFORE. Running again from there is safe, since what
  was committed is counted as present (`tests/bulk_import.js` E14).
* **EVERY ROUND IS COMMITTED UNDER THE REALM'S IMPORT LOCK** —
  `pg_advisory_xact_lock(629, hashtext(realm))` — taken AFTER the insert,
  held through the authoritative check to the commit (see *THE INSERT AND
  THE SEAL ARE OUTSIDE THE LOCK*, below). The insert is `INSERT … SELECT
  FROM unnest($n::text[]…) ON CONFLICT DO NOTHING RETURNING dn_key`; a DN it
  did not insert is one another import inserted meanwhile, and counts as
  present. No `COPY`: the image has no COPY client, and the application
  role cannot create a staging table.
* **IT WAS `LOCK TABLE … SHARE ROW EXCLUSIVE` UNTIL #637, AND THAT IS WHAT
  KEPT AUTOVACUUM OFF THE TABLE.** Every table lock mode that keeps writers
  out conflicts with autovacuum's SHARE UPDATE EXCLUSIVE, and a lock request
  that waits `deadlock_timeout` behind an autovacuum CANCELS it. Measured on
  postgres 18 against a crawling autovacuum: the `LOCK TABLE` request, then
  `ERROR: canceling autovacuum task` one second later. During a multi-file
  import the table's autovacuum never finished (#637: 12M rows inserted
  since the last vacuum at 22M). #637 blamed the end-of-run
  `gin_clean_pending_list()` and `ANALYZE`; the same probe, as a role that
  owns neither, cancelled NOTHING — neither waits on a lock autovacuum holds
  (`ANALYZE` as a non-owner is a WARNING and a skip on 18). **Do not put
  a table lock back** for any reason that a lock between imports serves.
  What the table lock seemed to add — holding a RUNNING service's add out —
  it never did: a running process decides an add against its own window
  before its flush, so a duplicate could arise on its side with or without
  the lock. The guard against a running service is the refusal
  (STS-LDAP-0153), asked before every batch and again under the lock.
* **THE INSERT AND THE SEAL ARE OUTSIDE THE LOCK (#637), SO SEVERAL IMPORTS
  PAY.** A batch: (1) a FIRST LOOK, the three statements without the lock —
  present and taken records dropped and reported, so a re-run still seals
  nothing; (2) the seal and `settleDeks()`; (3) `BEGIN`, the INSERT in
  `dn_key` order; (4) the lock; the live check; the three statements AGAIN
  ON A SECOND CONNECTION; `DROP_OWN` of the batch's rows whose name another
  import committed first, and of any past the ceiling; `COMMIT`. **Why it
  holds:** every import commits under the lock and a commit is visible
  before its lock is released, so a batch holding the lock sees every other
  import's committed rows; their uncommitted rows will see this one's once
  it commits. Two batches never both commit a name. **Why a second
  connection:** it cannot see the batch's own uncommitted rows. Asked in the
  batch's own transaction, every one of its digests matched its own row and
  the name check took ~580 ms a batch under the lock against ~60 ms finding
  nothing, and a WHERE `NOT (dn_key = ANY($own))` compared each own row with
  the whole array (both measured; a lone import fell to 2,600 a second).
  **Why `dn_key` order:** the primary key is the one unique index, so the
  only wait between two inserts is on another import's uncommitted row of
  the same DN (overlapping files), and two batches taking the same keys in
  the same order cannot wait on each other in a cycle; D7 runs the same
  people in opposite orders. **Measured** (postgres 18 with 4 cores, 5,000 a
  batch, as a non-owner): one import 4,200 a second holding the lock 14% of
  its run (develop's: 4,750, since it checks once); two 6,400; four 10,500;
  six 11,800, the database the limit. Under the old table lock, with the
  seal and the insert inside, four ran at 1.6 times one. The report's
  `lockSeconds` and `lockWaitSeconds` say how much of a run could not
  overlap. **Mixing builds is NOT safe**: an older import takes the table
  lock, does not take this one, and checks before it inserts, so it and a
  new one over overlapping files could both admit a name.
  `docs/v1.3.x/bulk-import.md` (*Several imports at once*) is the operator's half.
* **WHAT ELSE SEVERAL IMPORTS SHARE, AND WHY EACH IS SAFE** (read for #637):
  `sts_change_readers` — an import never reports there (only
  `persistence_replication.js` does, and the import does not start it), so
  imports never refuse one another; the #618/#623 counters — the deltas are
  keyed by `txid` and folded at COMMIT into this connection's shard, and
  batches of one realm commit one at a time anyway; `REALM_COUNT` — summed
  over the sixteen shards (it read ONE shard from #630 until #637, so the
  ceiling was checked against a fraction of the realm — D6 fails with the
  old statement) and read under the lock, so the ceiling is exact across
  imports, the rows past it deleted before the commit; the realm's `directory`
  data key — two imports making the first one at once each queue a row
  write, and `mergeKeys()` UNIONS the row under `FOR UPDATE`, so both keys
  are kept and each process seals under its own (no key lost; the service
  then picks one by `chooseActive()`); the digest key — made at most once at
  `keystore.start()`, first writer wins and the loser adopts and prunes
  before any digest is taken; `entryuuid` — `crypto.randomUUID()`, random
  rather than process-local; `createtimestamp` — a clock reading, which
  need not be unique; `sts_changes` — written only by a data-key row write,
  through the `seq` sequence, which readers already treat as having holes;
  the realm's row — read once, never written.
* **THE #618 AND #623 COUNTERS NEED NOTHING.** Their triggers are statement
  level over transition tables, so one insert of N rows writes one delta per
  parent and per data key, folded at commit. D2/D4/D6 compare every counter
  with a fresh count.
* **DATA KEYS**: a seal that makes the realm's `directory` DEK queues its row;
  `keystore.settleDeks()` is awaited before the insert (the order rule). The
  keystore is handed the driver's own key functions, as `persistence.js`
  hands them.
* **AFTER THE LAST BATCH** it merges the GIN pending lists
  (`gin_clean_pending_list()` on each GIN index of the table that keeps one)
  and ANALYZEs it: forty million rows in `fastupdate` pending lists make
  every lookup scan them. **ASKED BEFORE IT IS ISSUED (#637)**:
  `maintenanceRights()` asks `pg_has_role(current_user, relowner, 'USAGE')`
  (the merge needs the index's OWNER — MAINTAIN on the table is not enough,
  measured on 18) and, from postgres 17, `has_table_privilege(…,
  'MAINTAIN')` (enough to ANALYZE); what the role may not do is skipped with
  one STS-LDAP-0161 line naming the owner's `VACUUM (ANALYZE)`, and the
  import is still done. The per-batch merge on schema 17 asks the same, once.
  `ANALYZE (SKIP_LOCKED)`, so that the owner's ANALYZE never waits for, and
  so cancels, an autovacuum of the table already running.
* **IT DOES NOT REQUIRE `ou=users` AS A ROW.** Every process seeds the
  containers in memory at start. **A windowed front process on an EMPTY
  store was seen to write the seed's people and not its containers** (the
  base, `ou=users`, the groups): 24 rows where a whole-directory process
  writes 59. Not this tool's to fix, and recorded here because the test's
  seed child uses `ldap.workerDirectory=memory` to get a whole tree.

## A WINDOWED WORKER'S DIRECTORY (#349, 2026-09-29)

With `ldap.workerDirectory=postgres-lru` the directory slot carries a
`window` (`ldap/directory_window.ts`) and a `forgetEntry()`, and this module
does four things differently. `ldap/CLAUDE.md` argues the window itself.

* **`start()` refuses** postgres-lru without a postgres store or with cells
  (`STS-LDAP-0133`), in every process, before anything is opened; and on
  postgres it hands the window its bridge (`common/sync_query.ts`, dialled
  with the driver's `bridgeConnection()`) BEFORE the restore. `stop()` ends
  the bridge's thread after the last flush. **The bridge also carries
  `queryAsync()` since #615**: the same question through the driver's
  `directoryQuery()` (same builder, same keyed values, same opened answer)
  on the read pool, for a scheduler job that can wait —
  `DirectoryWindow.holdersAsync()`, the Android recheck's holders.
* **The flush asks the window first** — `collect()`, with the journal or null
  for a write that named nothing — before deciding whether anything is dirty:
  an entry edited in place is found only by comparison, and the window lets go
  of what it handed out only when a flush has looked. Its upserts (each with
  its own base) and deletes go in the SAME `saveDirectory()` transaction as the
  resident diff; `committed()` or `failed()` answers them, and the write
  shadow is never advanced by them (a windowed key is never in it:
  `realmEntries()` and `entryAt()` answer the resident half).
* **`directoryTouched()`** is a fifth door: an entry was handed out, so a
  flush is scheduled; it marks nothing and moves no generation, because a
  read is not a write and the barrier must not wait on one.
* **`applyDirectoryChange()` merges nothing for a windowed key**: it reads
  the row, as it always does, and hands it to `forgetEntry()` — which notes a
  person another process made in the identity register, as `applyEntry()`
  does — and a busy key (changed, in flight or handed out) is left for this
  process's own flush, which the store merges against the window's base,
  while any other is forgotten and read again when asked for.
  `applyDirectoryOutcomes()` leaves windowed
  keys to `committed()`.

* **The restore reads the RESIDENT entries only** (`loadDirectoryRows()`,
  the `residentOnly` question with each realm's windowed containers from the
  slot's `windowedContainers()`): the people and devices are read when first
  asked for, which takes the directory out of a worker's start (#333 measured
  it at a fifth of a sixty-eight-second start). The identity register was
  still filled with every restored person, from their NAMES read a page at
  a time, until #613 removed that pass (`ldap/CLAUDE.md`): nothing under a
  windowed container is read at start now. A realm's seed is still built at
  require time in every process.
* **AND THE RESTORE READS ONLY THOSE ROWS (#638, 2026-10-14).** The
  `residentOnly` statement answered "every entry except those under the
  windowed containers" by reading EVERY row and testing `right(dn_key, …)`
  against the list, which no index narrows: seconds of an 11 s start at
  10M entries, minutes with nothing listening at 50M (53 GB of heap read,
  and every row's hint bits set on the first read after a bulk import).
  It now reads the table's DISTINCT `(realm, parent_key)` pairs with a
  loose index scan — a recursive CTE whose each step is one descent of the
  `(realm, parent_key, …)` index to the next pair — drops a pair whose
  parent is a windowed container or under one, and reads each kept pair's
  rows as one range of that index, in a LATERAL with its own `ORDER BY`
  (without one the planner pulled it up into a hash join over a
  sequential scan of the table). The cost is the number of distinct
  parents plus the rows answered; a person with children (nothing this
  service writes) is one more parent. **The answer is the old statement's,
  row for row and in its order**, because both ask of a row only its key:
  a key is strictly under C exactly when its `parent_key` is C or ends
  with `,C`. **It is NOT a walk down from each realm's base**, which is
  what #638 proposed and would have lost every orphan (an entry whose
  parent is missing), every entry outside the base, a second root and a
  realm nobody lists — the parents scan reads the parents rows NAME, not
  the entries that exist. Two things it is not proof against, stated
  rather than found: a windowed container '' (none is; it would drop the
  keys with no comma, which the suffix kept), and the planner's estimate
  — the recursive CTE is guessed far larger than it is, so with `jit` on
  the statement can pay JIT's compile (~0.2 s measured), once a start,
  where the scan paid minutes. On a scratch postgres:18, for the same
  2,755 resident rows: at 372,757 rows in the table the old statement
  touched ~109,600 buffers and the new ~3,000; at 2,072,757 rows (2.9 GB)
  the old touched 609,459 in 1.5 s and the new 3,047 in 8 ms — 13 ms from
  the client, ~125 ms with `jit` on.
  `persistence/directory_queries.js` (*A subtree is read through its
  parents*) argues it; `tests/directory_resident_walk.js` holds it, and
  runs both statements against a database when `STS_TEST_POSTGRES_URL`
  names one.

`tests/directory_window.js` section F drives all of it through this module
over a `pg` double, including a change made here and one made there to the
same entry both surviving, and the resident-only restore.

## WHAT A RESTART MUST NOT LOSE (2026-09-18)

A redeploy of the testidp cluster showed `/admin/users` with one authenticated
row of 423. Tracing it found four ways a restart lost data, and each is fixed
where it was:

* **RETENTION WAS BY AGE FOR EVERY STORE.** `persistence_minted.restore()`
  dropped, and `purgeMinted()` DELETED, every row whose `written_at` was older
  than `persistence.mintedRetention` (seven days) — and a row is rewritten
  only when it changes. So a named authorization server, a custom claim set,
  an ACME account, a status-list entry, a revocation or a runtime Kerberos
  principal made more than a week ago and not touched since left the
  database at the next start of ANY node, and every other node at its own.
  Now a store declares `retain` at `realms.map()` (`common/realms.js`):
  `'keep'`, the default, is never dropped by age; `'age'` is the short-lived
  stores — nonces, codes, pending flows, in-flight transactions — whose rows
  are left behind only by a process that stopped before sweeping them, and
  whose every lifetime is far below the retention. (Since #333 the restore
  only SKIPS those rows, in its query, and the `persistence.minted-expiry-purge`
  job deletes them — see the next section; `purgeMinted(before)` is now only
  the ephemeral-key clear, where nothing in the table can be opened anyway.) An
  unknown word is `STS-CORE-0098` and read as `'keep'`: a retention policy
  that fails must keep data. Forty-three stores are `'age'`.
* **A RESTARTED PROCESS WAS A NEW ORIGIN.** The origin was `pid-<uuid>` per
  start, so what a container's previous life wrote to a `merge: 'own'` store
  became another origin's contribution, read only by fan-in readers — and
  then deleted by the rule above. Now `persistence.js`'s
  `adoptStableOrigin()` names the origin `n:<cluster.nodeName()>:<slot>`
  (`front`, or `protocol-N` / `surfaces-N` from `STS_REQUEST_WORKER_SLOT`,
  which `request_pool.js` hands each worker) and the postgres driver's
  `adoptOrigin()` takes it through a claim in `sts_cluster_claims` (scope
  `persistence.origin`, 30 s, renewed every 10 s, released at a clean stop).
  A live holder is waited out for 35 s — a crashed one's claim lapses in
  that time — and after that the process keeps a random origin
  (`STS-STORE-0060`), which is safe because the fan-in reads it. **Every
  transaction checks the claim** (`checkOriginFence()`, under `FOR SHARE` of
  its `sts_cluster_locks` row, #770, `cluster/CLAUDE.md`, before the cluster
  fence; a lapse is extended by a bounded autocommit on the liveness
  connection), so a process paused past its claim finds its
  writes refused rather than overwriting its successor's rows; outside a
  cluster it exits (`STS-STORE-0061`), inside one the cluster's fail-stop
  does. **LAPSED IS NOT TAKEN (2026-09-21)**: ownership is the RESERVATION
  on the row, which a process that takes the claim replaces — so the
  renewal and the fence's `reassertOrigin()` extend a claim that still
  carries this process's reservation even after it lapsed, and only a
  reservation that is somebody else's is fenced. Until then both asked for
  a LIVE claim, and the suite's first product-mode run killed its own
  service: under the SCIM bulk load the pool (`max: 4`) had no connection
  for two renewals, the claim lapsed with no other process anywhere, and
  the process exited saying another one held it
  (`tests/persistence_origin.js` section B2). The membership node id is still random per start: a node whose
  membership lapsed must not come back as itself. **Since #617 a request
  worker gives its claim back as it exits, and a claim whose node membership
  has LEFT or EXPIRED is taken over rather than waited out** — see *What a
  start waits on*, below. A platform that gives each
  container a random host name needs `cluster.nodeName` set for any of this
  to apply.
* **TWO ACCUMULATORS WERE NEVER FANNED IN** — `admin_stats.scimCounts`
  (`scimCountsAll()`, a deep merge) and `ssf_streams.received`
  (`listReceived()`, deleted with `POST /ssf/receive` by #593). The users register had the same defect and was fixed in
  its own change (`tests/user_register_fan_in.js`).
* **THREE STORES WERE NEVER PERSISTED** — see the table above.

`tests/persistence_origin.js` holds B, C and D against a fake `pg` whose
claims table two drivers share; `tests/minted_persistence.js` section 6 holds
retention both ways. Ten mutants across the two, all caught.

## A START READS ONLY LIVE ROWS OF DEFINED REALMS (2026-09-28, #333)

Measured on testidp (build c8a2327b): each process — front, three request
workers and a surface worker, on every node — spent **31 s** in
`persistence_minted.restore()` reading `127131 minted row(s) … across 138
declared store(s)`, which pushed a request worker's start past its 60 s limit
and made the pool give up. `loadMinted()` was a `SELECT` of the whole of
`sts_minted` with no `WHERE`; every row was fetched, decrypted and parsed, and
the only filter was in JavaScript — `retain: 'age'`'s seven days of WRITE age.
Rows of the 132 realms the suite had left behind, and every code, nonce and
pending flow that had expired days earlier but was written within the week,
were all read back. The pool's give-up is no longer for the life of the
process (`workers.giveUpRetryMs`); `common/CLAUDE.md` argues that half.

rcbj's decision: **the startup query asks only for currently valid data in
currently defined realms.** Four parts:

* **The read says what it wants.** `restoreFilter()` in
  `persistence_minted.js` hands `loadMinted(filter)` the realm partitions that
  exist (`''` for the shared stores, the default realm, and `realms.list()` —
  the registry `persistence.start()` has already loaded), the instant, and the
  `retain: 'age'` handles with the retention cutoff. The driver turns it into
  `realm = ANY($2) AND (expires_at IS NULL OR expires_at > $3) AND NOT
  (expires_at IS NULL AND handle = ANY($4) AND written_at < $5)`. The filter is
  REQUIRED: a caller that does not say what it wants is refused rather than
  handed the table. A realm created on another node in the seconds between
  this process loading the registry and reading its rows is not in the list;
  that window is the one that already existed between the restore and
  `coordinate()`'s starting sequence number, and the realm's later writes
  arrive through the change log as before.
* **A row carries its own expiry.** A store declares `expiresAt(value, key)`
  beside `retain` (`common/realms.js`; `realms.expiryField(field, scale)` is
  the common shape), the flush writes its answer to `sts_minted.expires_at`
  (epoch ms on the writing process's clock, compared with the reading
  process's `Date.now()` — `sts_used_assertions`' arrangement), a merged row
  writes the MERGED record's answer, and a tombstone writes NULL so only its
  own purge ever takes it. The hook runs inside the row's realm, so a lifetime
  setting is read for the realm the row belongs to. A hook that throws writes
  NULL (`STS-STORE-0064`, once per store): kept is the safe failure. **The rule
  a hook must keep: never earlier than the store itself would drop the row.**
  So a store that keeps a record past its expiry on purpose answers that later
  instant — `admin_stats.tokens` its `exp` plus the skew plus
  `oauth2.expiredTokenRetentionS`, CIBA and device codes a finished request's
  end plus their hour of retention — and a record whose ending does something
  has NO hook: a pending CIBA request (its expiry sends the push client
  `expired_token`), `authn.sessions` (the sweep audits, signals CAEP and plans
  back-channel logout for each), the three outbound delivery queues and
  `mail.outbox` (a stale pending row becomes a dead letter, audited, first),
  `gnap.tokens` (RFC 9635 section 6.1.1 lets an EXPIRED token be rotated,
  and this AS does), and `vc_status.entries` (a dropped entry would publish
  its bit as VALID). Those stores' own sweeps delete their rows, and each
  delete reaches the table like any other write. Schema 21 does not give
  `authn.sessions` an `expiresAt` hook: the session's expiry is
  `sts_sessions.expires_at`, and `sts_minted.expires_at` stays NULL so this
  purge cannot end a session.
* **The restore deletes nothing.** It used to purge stale rows in EVERY
  process at every start; now the CLUSTER job `persistence.minted-expiry-purge`
  does (every five minutes): expired rows, rows of a realm not in `sts_realms`
  written over an hour ago (a realm another node is creating writes its minted
  rows and its registry row in two transactions, and the grace covers the
  gap), and stale short-lived rows with no expiry. Each batch is one `DELETE …
  WHERE ctid = ANY(ARRAY(SELECT ctid … LIMIT 5000))`, so a row rewritten
  between the two halves has a new ctid and is left alone; at most twenty
  batches of each kind per run, the rest left for the next — a start skips
  them meanwhile, so a backlog costs disk and never start-up time. One summary
  line per run that deleted anything; `STS-STORE-0065` when it fails.
  `STS-STORE-0025` (the restore's purge failing) is retired.
* **A removed realm's rows.** `realms.remove()` already deletes its
  `sts_minted` rows in the directory transaction (`saveDirectory()`'s
  `removedRealms`), for a realm this process removed. What could still leave
  one behind is another process's flush in flight for that realm; the
  orphan clause of the job collects it.

**Schema version 12**: `sts_minted.expires_at bigint` and the partial index
`sts_minted_expires ON sts_minted (expires_at) WHERE expires_at IS NOT NULL`
(`postgres/CLAUDE.md` for the upgrade). Existing rows get NULL and fall under
the write-age rule once; there is no other migration. The index is partial
because the rows with no expiry are never looked up by it, and every INSERT
into this, the busiest table, pays for an index.

**`scheduler.runs` has a hook too, and it is not a record's own expiry
(#338).** A run row has no lifetime of its own; what ends it is the history's
BOUND — per job, its last `scheduler.runHistoryCount` runs or its last
`scheduler.runHistoryHours`, whichever keeps more — and `scheduler.history`,
not the expiry purge, deletes a row the process holds (tombstoned, so every
process drops it). Since #883 that job only walks resident rows, and the
front's restore leaves an expiring `scheduler.runs` row in the table
(`restoreExpiring: false`). The table's bound for a finished interval run is
therefore the hook's instant, and the minted expiry purge is what deletes it.
The hook answers an instant past the first moment the history job could
delete the row, and the purge PINS (`keepUntil`) a kept row whose instant is
near — a job that stopped running, a bound raised later — so the hook's rule,
never earlier than the store would drop the row, holds. `cluster/CLAUDE.md`,
*The scheduler*, argues it. Rows written before #338 carry NULL and are read
until the history walk has deleted the ones it holds.

**What is still read whole, and why.** (Since #1616 `audit.events` is the
old ring, emptied at the first start; what follows describes it before.)
The `merge: 'own'` accumulators —
`audit.events` above all — carry no expiry: a row is a process's share of a
ring or a counter, not a record with a lifetime. `audit.events` is one row per
32-event segment, per realm, per ORIGIN, up to `audit.maxEvents` (5000) events
each — about 157 rows per origin per realm that has any events — and a start
decrypts every origin's: its own into its ring, every other origin's into the
replication fan-in (`replication.contribute()`), which the console reads. With
five processes per node, a three-node cluster has fifteen origins, and a
random origin left by a process that could not take its stable one is never
aged out. That is kept as it is here and reported on #333.

**A removal from the fan-in takes its empty levels with it (#618,
2026-10-14).** `contribute(handle, realm, key, origin, null)` deleted the
origin and left the key's Map behind, empty, for ever; a removal of something
never held MADE the levels to empty them. `admin_stats.users` notes every
replicated create in every process and journals the eviction of each note past
its `MAX_USERS` cap, so a bulk load left one empty Map, its table and its key
string per person ever added in every process. A heap snapshot of a request
worker on 8081 at about 974K people held 798,858 keys under
`admin_stats.users`, 796,728 of them empty: about 300 bytes a person per
isolate, the live-heap growth #618 measured, and `everyUserRecord()` walked
them all on every read of the users register. Now a removal looks up without
creating and deletes each level it empties, all O(1), so what is held is
bounded by what the other processes HOLD (origins x the store's own cap).
`contributionCounts()` counts it; `tests/replication_fan_in_bounded.js` drives
thirty thousand notes and evictions through three origins and holds the count
at the cap.

**And a dead process's contributions go (#618 phase 2, 2026-10-14)**, which
closes the "never aged out" above for the fan-in in memory. The cap is per
ORIGIN, and a random origin, or a node that left the cluster, never removes
its rows — so every such process left up to a cap of each store in every
other process until that one restarted, and the restart read them back.
`pruneFanIn()` drops an origin that has not been a LIVE READER of the change
log (`liveChangeReaders()`: `sts_change_readers`, reported within the reader
TTL and naming no node that left — the trim's own test, read without
deleting) for the grace, `max(reader TTL, 15 minutes)`. The floor is because
most origins are stable since 2026-09-18: a process restarting under its
name takes its origin back, and anything dropped while it was away returns
only as it is rewritten (a counter on its next change, an audit segment
never) or when the reading process restarts. **It is not a job of its own**:
the change-log pull's per-process job runs it after a pull, at most once a
minute, one read of a table with a row per process, and a walk of the fan-in
only when an origin is dropped. A failed read drops nothing
(`STS-STORE-0082`): an origin is dropped on the readers' evidence, never on
its absence. Only memory is dropped; the rows stay in `sts_minted` under
`mintedRetention`. `tests/replication_fan_in_bounded.js` section 6.

**The second map the heap snapshot saw growing** (4K to 6.4K slots in 21
minutes, mostly deleted-entry slots) is THIS process's own
`admin_stats.users` partition (`realms.map`, the one `userRecord()` caps):
the same 3,987 live records in both snapshots of 8081's worker, and 4,840
holes in the second. The holes are V8's: an ordered hash table marks a
deleted entry and reclaims it at its next rehash, so note-then-evict churn
fills the table with holes up to its capacity, which is bounded by about
twice the live count. It is bounded, and nothing was changed for it. (Why a
worker holds 3,987 records under a cap of 2,000 was not settled: `restore`
writes a row without the cap, and a row whose origin is this process's is
restored rather than fanned in.)

`tests/minted_persistence.js` sections 6 and 6b hold it against a stub driver
that applies the same WHERE: the filter's realms, cutoff and short-lived
handles; an expired row not restored, a live one and a non-expiring one
restored; the undefined realm's row left out and purged; the hook's value
written, NULL for a hook that throws; the job a cluster
job; one run bounded at 100,000 rows with `more`, the next finishing.

## WHAT A START COSTS THAT GROWS WITH THE DATA (#613, 2026-10-13)

Measured on 8081 (product, postgres, the window on, 131,546 people in the
default realm, front + 2 protocol workers): about 1 m 35 s from the first log
line to the second worker ready, each process's event loop held 14–18 s at
once, a heartbeat 15 s late (STS-CLUSTER-0025) and an origin-claim renewal
that took 22.5 s of a 30 s claim (STS-STORE-0069). A larger directory would
have cost the node its membership. Four costs, and what became of each;
`tests/tools/startup_profile.js` measures the first three above the SQL
(`docker run --rm <tests image> node tests/tools/startup_profile.js`):

| Cost on 8081 | Cause | Now |
|---|---|---|
| 14–18 s held, per process, in `replaceRealm()` | the identity register pre-fill: every restored person's name read through the synchronous bridge (263 pages of 500) and noted | **gone** — `ldap/CLAUDE.md`, *Restoring*. The notes alone are 0.43 s for 131,546 names in the profile; the rest was the bridge |
| the 11.2 s gap after `sts: persistence is postgres` | the same pass's journal: the register is a minted store capped at `MAX_USERS`, so the pre-fill journalled 131,546 keys (2,000 writes, 129,546 deletes of rows that never existed), and the bootstrap's `flushMinted()` (`credentials.bootstrapOnce()`) waited for them to be sealed, written and appended to the change log — which moved ~132K positions per process start and was then pulled by every other process | **gone** with it. The profile holds the loop 2.6 s for that flush against a `Map`; on postgres it was the gap. Attributed from the change log's movement and the profile, not re-measured on 8081, which was not restarted |
| ~4–5 s per process restoring ~48K minted rows | `restore()`'s loop — open, parse and restore every row — was one synchronous `forEach` | **sliced**: `restoreInSlices()` in `persistence_minted.js` yields every 50 ms; writes between slices are kept aside like the writes made while the rows were loading, and flushed after. 48K small rows: 0.60 s in one piece before, under 60 ms at a time now. The total is unchanged and still linear in the rows (the #333 filter is what bounds the rows) |
| ~2 s per process publishing 279 CRLs | every process signed and wrote every authority's CRL into the shared directory at start | **once a node**: a request worker publishes none (`common/pki.js`, `start()`); the front did before forking it — and since #617 after its listener binds (next section) |

**The workers still started one after another** (`workers.startConcurrency`,
default 1) until #639, which measures a start and starts the rest as many at
once as memory holds (*What a start costs at fifty million entries*, below):
#342's reason is the node's memory, not time. With the pre-fill
and the CRLs gone a worker's start loses ~18 s, and the listener already binds
after the first worker of each pool (`common/CLAUDE.md`, *Workers start one at
a time*). An operator with memory to spare raises the setting.

**What is still linear and was left**, and why: a store WITHOUT the window
(memory, ldif, cells, or `ldap.workerDirectory=memory`) restores every entry in
`replaceRealm()` in one pass — the directory is the data there, held whole by
choice (40,000 people: ~0.2 s in `tests/startup_large_directory.js`). The
replication appliers' note of a person ANOTHER process created, which was the
next candidate named here, is gone (#618 phase 2, *WHAT ONE ADD WRITES TO THE
CHANGE LOG*, below).

`tests/startup_large_directory.js` holds the fix: 40,000 people behind a
window restore with the loop held under 250 ms, no person read from the store
and the register the same size as with 400; the whole directory in memory
leaves the register empty; 40,000 minted rows restore with the loop never held
250 ms.

## WHAT A START WAITS ON (#617, 2026-10-14)

Measured on 8081 (product, postgres, 23 realms, ~200K entries, 52K minted
rows, two request workers): 31.7 s from container start to the listener —
about 18 s in the front process before its first worker was forked, then 13.5
s of that worker, because the listener binds once the first worker of each
pool is ready. Four things on that path were not needed there, and each moved:

* **The CRLs** (4.2 s of the front, 279 lists): published after the listener
  binds, from `server.js`'s `announce()`, yielding between lists —
  `common/pki.js` (`publishStartupCrls()`) argues why nothing before the socket
  needs them.
* **The origin claim** (2 s of the first worker, and up to the claim's 30 s):
  a worker held its claim until it lapsed, because only the front process
  ever released one (`stop()`). Now `common/request_worker.ts` calls
  `persistence.releaseOrigin()` once its server has closed — the journals
  written first, the claim given back last, the thread exiting at once — and
  the postgres driver's `adoptOrigin()` TAKES OVER a claim whose node
  membership has gone: a claim records the membership that took it (after an
  `@` in the row's informational `origin` column, so the schema version is
  unchanged), and one whose membership's `sts_cluster_nodes` row has left or
  expired is replaced in one statement. A claim of a LIVE membership —
  another container under this node name, a sibling worker of the same front
  still draining — and one naming no membership (clustering off, or a front
  that has not joined yet) are waited for exactly as before, and the old
  holder is fenced as after a lapse. A front process joins under the id it
  took its claim with (`cluster.plannedNodeId()`). `tests/persistence_origin.js`
  section B3.
* **`scheduler.runs` in a request worker** (42,740 of the 52,234 rows): not
  restored — `restoreInWorkers: false` at its declaration, the page and its
  API pinned to the front process (`cluster/CLAUDE.md`, *A request worker does
  not read the history back*). Why not lazily, or every store: a minted store
  is a synchronous `Map` every request reads in memory, so a row a worker did
  not restore is a row it answers WITHOUT — the change log brings only what
  is written after the worker's start. A store can be left out only where
  nothing a worker answers reads it whole, and the run history is the one
  that is true of and worth it; `admin_stats.users` (8,177 rows) and
  `audit.events` (594 rows, 13.6 MB, the fan-in) are read by console pages a
  worker answers, and stay. Since #883 the front also leaves an expiring
  `scheduler.runs` row in the table; those two stores are still restored
  whole, for the reason just given.
* **The management API's request validators** (~1.3 s of every process's
  module load): compiled on first use (`mgmt-api/CLAUDE.md`).

| Process, phase | 8081 before (log) | After | How the after was got |
|---|---|---|---|
| front: module load | 5.7 s | ~4.4 s | management API load and wire 1,250–1,431 ms → 37–49 ms, tests image, three runs each |
| front: open, origin, join | 0.1 s | 0.1 s | unchanged (its predecessor's `stop()` released the claim) |
| front: keys | 2.0 s | 2.0 s | unchanged |
| front: directory | 1.4 s | 1.4 s | unchanged |
| front: minted restore (52,234 rows) | 3.0 s | 3.0 s | the #617 measurement: the front restored every store. Since #883 it leaves expiring `scheduler.runs` rows in the table. Not re-measured on 8081. `audit.events` and `admin_stats.users` stay fully restored |
| front: PKI | 0.4 s | 0.4 s | unchanged |
| front: CRLs into the directory | 4.2 s | 0 before the listener | after it, yielding (`tests/crl_directory_publication.js` F) |
| **front: to the first fork** | **~18 s** | **~12.5 s** | sum |
| worker 1: module load | 5.3 s | ~4.0 s | as the front's |
| worker 1: waiting for its origin claim | 2.0 s (up to 30 s) | 0 | `waitedMs: 0`, B3 |
| worker 1: keys | 1.7 s | 1.7 s | unchanged |
| worker 1: directory | 1.3 s | 1.3 s | unchanged |
| worker 1: minted restore | 2.5 s (52,234 rows) | ~0.5–0.9 s (9,494 rows) | above the SQL, `tests/tools/startup_profile.js` `split`: 900 ms → 161 ms; the query reads 18% of the rows and about 37% of the bytes |
| **worker 1: to ready** | **13.5 s** | **~8.5 s** | sum |
| **container start to listener** | **31.7 s** | **~21 s** | front + worker 1 |

**The after column is measured in process and summed, not measured on a
stack**: the 8081 container was not restarted, and a private product stack
with 52K minted rows and 200K entries was not built for this. A second worker
(and every worker the pool forks later) saves the same ~5 s, behind the
listener.

**Found on the way and left, with why:**

* **The change log's starting point is taken AFTER the restore.**
  `coordinate()` asks `latestChangeSeq()` once every store is restored, and
  `replication.start()` treats everything at or below it as applied — so a
  change committed after a restore's own read and before that call is in
  neither, and a process that starts behind a live listener (every worker
  after the first) can answer without it. Taking the mark BEFORE the minted
  restore's read would close the minted half (re-applying a minted change is
  idempotent: the applier reads the current row) and shrink the rest; it was
  not changed here because it moves the replication contract every process
  starts on, and wants the full suite.
  **Closed later.** The mark is taken when the store opens, before any
  read (#804, 2026-10-21, the cell's log; #619, the global tier's log too).
  A change committed during the restore is above that mark and is applied.
  Re-applying one the restore already read is the applier reading the
  current row. `tests/directory_window.js` F0c holds the single log;
  `tests/replication_restore_floor.js` holds both logs of a cell.
* **The keystore's start** (2.0 s front, 1.7 s each worker: 25 authorities,
  204 data encryption keys) and **each process writing the default realm's
  certificate authority back to the store at every start** ("written to the
  store, encrypted", and "built by worker 2; every process here now agrees"
  eight times on 8081) — not looked into.
* **`audit.events`' 594 rows (13.6 MB)** decrypted into every process's fan-in
  at every start — the next-largest cost, read by the console's audit pages,
  which workers answer.

## WHAT A START COSTS AT FIFTY MILLION ENTRIES, AND WHAT WAS TAKEN OUT (#639, 2026-10-15)

The 50.2M-entry stack (product, postgres, the window on, OpenBao Transit
KEK, 23 realms, 25 certificate authorities, 204 data keys, 104,138 minted
rows, six protocol workers), develop 5a788b31 with the owner's hand fix
(above): about 23 s from container start to all six workers serving —
8.4 s to the listener (the front to its first fork, 5.6 s, then the first
worker), and five more workers at about 2.9 s each, one after another.
Nothing in a start reads the people any more (#613, #617, #638), so none
of it grows with the directory; what it grows with is realms, keys and the
minted rows the #333 filter keeps.

**Measured again in a private stack of the same shape** — `docker-compose.yml`
under its own project name, 23 realms, 25 authorities, 279 CRLs, 73 key rows
(204 data keys), 10,500 minted rows, six workers — restarted three times on
develop's image and three times on #639's, timed from the container's start
to each log line:

| Step | develop (live stack) | develop (private) | #639 (private) | What changed |
|---|---|---|---|---|
| front: keystore (25 CAs, 204 data keys) | 0.55 s | 0.78–0.88 s | 0.18–0.20 s | the unwraps share kept-alive connections and go eight a row, four rows at once |
| front: to the first fork | 5.6 s | 3.5–3.6 s | 2.9–3.1 s | the keystore |
| worker: keystore | 0.6–0.7 s | 0.80–1.0 s | 0.18–0.36 s | as the front's |
| worker: start, alone | ~2.9 s | 2.7–3.0 s | 2.0–2.3 s | the keystore; the restore's walk |
| **listener** | **8.4 s** | **6.0–6.6 s** | **4.9–5.3 s** | front + first worker |
| workers 2–6 | one after another | 2.7–3.4 s each, in turn | together, 2.7–3.6 s | `workers.startConcurrency` 0 |
| **all six serving** | **~23 s** | **19.6–21.2 s** | **8.7–9.4 s** | |
| CRLs into the directory (after the listener) | 279 signed and written | 279 | 0 written, 279 kept | `pki_revocation.js`, `stillCurrent()` |

**What each change is, and where it is argued:**

* **The workers start as many at once as memory holds** — the first alone
  and measured (389 MiB added to the process, in the private stack), the
  rest together where the room under the container's limit, or with none
  the available memory, holds them at one and a half measured starts each
  (`common/CLAUDE.md`, *Workers start one at a time*). #342's reason for
  the gate was memory, and since #613/#617/#638 a start reads its resident
  entries and its minted rows rather than restoring the store; the steady
  state is the same whatever the width.
* **A start's KMS unwraps** (`common/keystore.js`, `adoptDekRow()`; and
  `common/secrets.js`, `vaultTls()`): one network call per data key,
  awaited one after another, each over a new TLS connection with the
  client certificate. Now eight of a row at once, four rows at once, over
  connections kept alive; each answer applied in the row's order, and the
  first failure still stops the start.
* **The CRLs the start republished** (`common/pki_revocation.js`,
  `stillCurrent()`): a list the directory already holds that verifies
  under the authority's current certificate, lists exactly its
  revocations, was made for the lifetime in force and has more than half
  of it and a minute left — so it is current until the refresh job's next
  run — is left alone. The rest are published as before; the refresh job
  is unchanged. It was after the listener since #617, so it cost the
  workers rather than the socket: 279 signatures, CRL numbers, directory
  writes and change rows each start, which every starting worker pulled.
* **The restore's walk and no JIT** — the section above.

**Left as they are, and why:**

* **The front's module load and boot** (0.5 s to the first log line, ~0.9 s
  of requires) and **a worker's** (~1.2 s): the stack's code, not its data.
* **The minted restore** (0.3 s for 10,500 rows here; on the live stack 2.1 s
  for 104,138 in the front and 0.5 s for 11,698 in each worker): already
  sliced (#613), filtered (#333) and split (#617); it is linear in the rows
  that are live, which is what it has to read.
* **`admin_rbac`'s per-realm bootstrap** (~15 ms a realm in the front, 0.35–
  0.5 s at 23 realms): it decides whether a realm's console window opens,
  a behaviour, and grows with realms, not the directory.
* **Each worker writing the default realm's certificate authority back and
  broadcasting it** ("written to the store, encrypted", "built by worker
  N; every process here now agrees"), which #617 also saw: a few writes and
  messages per start, behind the listener; it is the PKI's agreement
  between processes, and changing it wants its own ticket.
* **The realms' seed before the restore replaces it** (0.3 s at 23 realms):
  a realm with nothing stored keeps its seed, which is the restore's rule.

## A STORE THAT GROWS WITH EVERY PERSON IS READ ON DEMAND (#820, 2026-10-21)

**Every process used to read every live minted row back at every start** —
2.1 million on 8081 at 300,000 signed-in people, about 30 s of opening sealed
bodies per process, growing with the population. A store declared
`realms.map({ onDemand: { maxEntries } })` is not read back at all: the
restore leaves it out (`skipHandles`), and each process holds a **bounded
cache** of its rows and reads one it does not hold from `sts_minted` by key
when somebody asks (`persistence_minted.js`'s on-demand reader, through a
synchronous bridge thread of its own and `minted_queries.js` — the session
window's arrangement, generalised). Only while the reader is `active()`: a
database driver that lends a bridge connection, minted state persisted, a
key to open rows with. Otherwise it is an ordinary Map read back whole —
memory mode, development, and every in-process test.

**The rules that keep it correct**, each a way it was easy to get wrong:

* **A key with a write not yet committed is never evicted, and never read
  from the store.** The flush reads a journalled key's value from the Map,
  so evicting it would turn a write into a delete; and until the commit
  lands the store holds the OLD row, so a pending key that is not held is a
  delete not yet written and reads as absent. `pendingWrite()` is the
  journal **or a flush in flight** — the journal is cleared when a flush
  TAKES it, long before its commit.
* **Another process's change replaces a held row and is otherwise skipped,
  unread** (`applyLocally()`, `applyChange()`, `prefetch()`): whoever asks
  for that row next reads it as it then is.
* **A walk sees only what is held.** `forEach`, `size`, `values` and the rest
  are the cache; a store declared on demand is not walked for what it holds.
  What a walk was for is an **index**: with `indexBy`, each row's index
  values are written as keyed digests to `sts_minted_index` (schema version
  24) in the same transaction as the body, and `lookup(value)` asks it — a
  refresh token family's members, for instance, which `membersOf()` found by
  walking every token. A bound kept by walking (`forgetStaleRefreshTokens()`'s
  cap) is the cache's business on demand, and `onDemandLive()` says so.
* **A read that fails answers absent** (STS-STORE-0084), and so does a body
  that will not open (STS-STORE-0085): the readers of these stores refuse
  what they cannot find, which is the safe side. **It is not REMEMBERED as
  absent** (#3219): only the store's own answer is, and a key-resident store
  keeps the key. It is remembered as UNREAD, per key and realm for
  `UNREAD_MS` (five seconds, `common/realms.js`), because each ask holds the
  event loop for a round trip and a row that will not open stays so: until
  then nothing is asked again, `getOrThrow()` and a strict store throw, and
  `get()` answers absent. A write or delete of the key, another process's
  change and the realm's removal forget it. Both codes are logged once per
  row in the same time (`sayUnread()`). A reader to whom absent lets
  something in asks `getOrThrow()`, and one that acts on "there are none"
  asks the index with `lookupOrThrow()`: a failed query and a row that will
  not open throw there, with what was read on the error (`keys`).
* **An indexed store is not on demand until its index is COMPLETE.** A row
  stored before schema version 24 has no index row, so a lookup would miss
  it — a revoked family's older tokens among them. Until the store's
  completion mark is in `sts_minted_index` (realm `''`, `index_key = key =
  '$index-complete$'`) it is read back whole, as before, and `active(handle)`
  says no; the front process then files every row it restored and commits
  the mark, and the NEXT start reads it on demand. **The filing is a
  scheduler job, `persistence.minted-index-backfill`, never a step of the
  start**: run from the restore, the first start of #823 on 8081 ran out of
  heap copying two million rows (`dump()`) beside four restoring workers. The
  job walks each partition in place (`handle.partition()`), a batch at a time
  with a pause, and stops for the run past 85% of the heap limit.
* **An indexed store the restore finds EMPTY is on demand from that start**
  (`liveIfEmpty()`): it holds no row written before the index, so there is
  nothing to backfill, and the front process writes its mark at once. Until
  2026-11-10 a new install ran its whole first life with `admin_stats.tokens`
  held whole under its 5,000 bound, which forgot the oldest tokens and their
  rows, so a session's revocation no longer found them.
* **An on-demand store keeps no index in memory**: `lookup()` walks what is
  held. Held whole, a family-to-keys Map over every token cost each process
  hundreds of MB; on demand, what is held is bounded. A row written meanwhile files
  itself in the flush; one deleted meanwhile leaves an index row the
  lookup's join does not answer. A failure is STS-STORE-0086 and the next
  start tries again. The integrator found the gap on #823, before it ran
  anywhere.

* **A key the store said is absent is remembered** (part 2), for 60 s and at
  most `maxEntries` of them, so a usually-"no" question is not a read per
  request. Everything that could make it present forgets it: a `set()`
  here, and the appliers' `forgetAbsent()` for another process's change to
  a row this process does not hold. A read that FAILED is not remembered.
* **A KEY-RESIDENT store holds its keys, not its rows** (part 2,
  `onDemand: { keysResident: true }`): the key column of every live row,
  loaded at a start by `loadMintedKeys()` without reading a body, so
  `has()` is answered from the digests with no read and `size` counts them.
  For membership on a hot path: `admin_stats.revokedJtis`, asked "is this
  token revoked?" on every token check, almost always of a token that is
  not. The digests are kept exact — the appliers READ another process's
  change to such a store (prefetched with the page) and add or remove the
  digest by whether it is a tombstone — except for what the expiry purge
  deletes, which is a row past its own expiry: a revocation of a token no
  verifier accepts anyway. Its cap and the hourly purge's walk are off on
  demand; its rows carry their token's `exp` as `expiresAt`.

* **On demand, only the store's expiry purge deletes a dead row**, since a
  sweep that walks the store sees only what is held. A store whose rows
  were written before it declared an `expiresAt` declares
  `onDemand.expiryFromWrittenMs` and waits for the same completion mark as
  an indexed one: the backfill job gives those rows `written_at` plus that
  much, by statement in the store (`backfillMintedExpiry()`, no body read,
  no change written), then marks it.

* **A walk that must see everything uses `scan()`** (part 3): the held rows,
  then the store a page at a time (`minted.page`, in key-column order),
  synchronously through the bridge, a page that cannot be read THROWING
  rather than ending the walk early. For the rare caller that has to —
  an administrator's revoke-all, a reshaped claim's bearers — and never a
  request's path. A caller that knows where its rows are filed asks the
  index instead (`revokeWhere()`'s `candidates`). A walk a request waits on is
  `scanAsync()`, which gives the event loop back between pages: /admin-api's
  revoke-all, by kind and by user (`revokeWhereAsync()`, which also yields
  every 500 revocations), so the process answers others meanwhile. A
  callback answering `false` ends `scanAsync()`'s walk (#1110): the reports
  application's `postLoginProgress` source stops at its limit or its time
  budget without paging the rest of the store.

**WHAT AN ON-DEMAND STORE HOLDS IS INDEXED, FROM THE FIRST QUESTION ASKED OF
IT (#2614, 2026-12-24).** `lookup()` and its kin answer the store's rows and
the held ones, and found the held ones by walking the whole cache: 70 ms a
question over 20,000 tokens. `DemandMap` (`common/realms.js`) files what is
held once a lookup asks, and keeps that through every write and eviction. A
store still held WHOLE is walked as before (#823). `tests/on_demand_store.js`,
D15.

**ONE QUESTION ANSWERS A BOUNDED NUMBER OF ROWS, SO A CALLER THAT NEEDS THEM
ALL ASKS AGAIN (#2614).** `minted.byIndex` and `minted.byIndexBoth` answer in
the order of the key column, a range of the index table's own primary key, and
take the last key read as a cursor. The bodies are sealed, so the store cannot
leave out rows a caller has dealt with; the cursor passes each of them once.
`lookupPageAsync()` (`common/realms.js`) is that for a realm's map: a page of
`PAGE_LIMIT`, `next`, and how many rows would not open; `also` names a second
index key. The synchronous `lookup()` answers at most `BY_INDEX_LIMIT`:
strictly asked, a full answer throws as one that could not all be read, and
`lookup(key, must, true)` asks to the end, standing still for each question.
`tests/on_demand_store.js` D16 to D18, `tests/minted_portable.js` 7a and 7b.

**A PER-ORIGIN STORE ON DEMAND (#1001, 2026-10-27).** `admin_stats.users`
is the first store that is both `merge: 'own'` and `onDemand`, and the reader
had three things to learn (`persistence_minted.js`, *A PER-ORIGIN ROW ON
DEMAND*): a read of a bare key asks for `<key>.<origin>`, this process's own
row (`onDemandRead()` applies `storedKey()`, as `onDemandReadMany()` did);
an index answers every origin's row for the person, each split into key,
origin and `own`, and the facade's new `lookupEntries()` /
`lookupEntriesAsync()` hand another origin's rows over WITHOUT caching them
(a foreign row cached under the bare key would be written back under this
origin at the next flush; `lookup()` skips them); and another process's
change to such a row is neither fanned in nor held (`applyChange()`,
`prefetch()`) — the index is where a reader finds it, and the fan-in would
have grown with every sign-in anywhere once #999 rewrote the row per
sign-in. The index backfill files the held-whole start's fanned-in foreign
rows too (`replication.remoteContributions()`), under their own stored
names, or a lookup would answer only this process's share. The cap bounds
the cache and deletes nothing. `tests/user_register_on_demand.js` and
`tests/on_demand_store.js` D13–D14.

The stores on demand: `admin_stats.users` (#1001, per origin, filed by the
person, sorted by `lastAt`), `oauth2_bcp.refreshTokens` and `oauth2_bcp.grantTokens`
(filed by family), `oauth2_bcp.refreshFamilies`, key-resident
`admin_stats.revokedJtis`, `authn.accountSets` (after its legacy
expiries; `authn/account_sets.ts` argues the expiry), and
`admin_stats.tokens` (part 3, filed by name, subject, session, client and
bound key; the console's lists and counts are of what a process holds —
rcbj's hybrid — and `snapshot().tokens.heldOnly` says so; every
token's holder is kept apart, one small row each, in
`admin_stats.tokenHolders`, so `/admin/users` still lists them all), and key-resident
`access_token_status.entries` (part 3, filed by jti; the list is built from
`access_token_status.invalid`, the revoked bits `admin_stats`'
`setStatusMarker()` keeps, filled once from every entry by the store's
`onDemand.beforeLive` before it goes on demand).

**Measured on 8081 (2026-10-21, part 1 only)**: rows restored per worker
3.56M → 1.71M, front 3.76M → 1.91M; heap at ready 4.2–4.3 GB → 2.6–3.1 GB
per worker, 4.6 → 1.3 GB in the front; listening 76 s → 42 s; all four
workers 4 min → 80 s; the container 21.5 → 12.4 GB. `tests/on_demand_store.js`
holds the map's rules; `tests/session_index.js` the index rows' writes.

### Three console questions on the read pool (2026-10-22, #820)

`realms.map()` grew `lookupEntriesAsync(indexKey)`, `newestAsync(limit)` and
`countAsync()` for console pages about an on-demand store. They ask the
driver's READ POOL (`mintedQuery()` on the postgres driver, by its tier on a
tiered one) through `minted_queries.js`' `minted.byIndex`, `minted.newest`
(highest `sortBy` value first, capped at `NEWEST_LIMIT`, 1,000; below) and
`minted.count`,
never the synchronous bridge, and merge what this process holds as `lookup()`
merges it: a held row is the fresher, and a key with a write not yet committed
answers from here or not at all. Each REJECTS where the store cannot be
asked; the caller says the list was not read. Held whole, they answer from
the Map. Monitoring → Tokens is the first caller (`common/CLAUDE.md`).

### The newest rows by an index, never by `written_at` (2026-10-22, #820)

`minted.newest` was `ORDER BY written_at DESC` over `sts_minted`, and
`written_at` has only a BRIN: every page of Monitoring → Tokens sorted the
1.7M token rows of 8081's default realm, 13-14 s. A btree on `written_at`,
even a partial one, is ruled out by #630: `written_at` changes on every
write, so any btree naming it makes every update of `sts_minted` non-HOT,
and WAL is the throughput bottleneck.

**A store declares `sortBy: (value, key) => number | null` at `realms.map()`**
(on demand only; `admin_stats.tokens` declares the record's `issuedAt`), and
the flush writes ONE more `sts_minted_index` row per stored row: `index_key`
`minted_queries.SORT_INDEX_KEY` (`$sort$`, which no `indexBy` digest can be),
`sort_at` the value (schema version 25: a nullable `bigint`, every other
index row NULL). `sts_minted_index` is written by INSERT and DELETE only, so
its partial index `sts_minted_index_sort (handle, realm, sort_at DESC, key
DESC) WHERE sort_at IS NOT NULL` costs no HOT update. `minted.newest` walks
that index and reads each row through a `LATERAL (… LIMIT 1)` probe of
`sts_minted`'s primary key, repeating the partial predicate. **The LATERAL is
the point**: a plain JOIN's GENERIC plan (a prepared statement's, after five
runs) scanned the whole store and sorted — 52 s on a copy of 8081's index —
where the LATERAL's generic plan is the ordered index walk, 16 ms for 500
rows. A store with no `sortBy` is refused `newestAsync()`.

**The sort row lives and dies with the row's other index rows**: written in
the flush's replace, deleted by the flush with the row or its
tombstone, skipped by `unchangedLookups()` only when the index keys AND the
sort value are what this process last committed (`filedFingerprint()`),
recomputed from a merged row, and filed by the backfill job with the rest. A
row whose body the expiry purge removed leaves a sort row the join passes
over, like every other index row. No migration: rows written before version
25 have no sort row and are not in the list until next written.
## A MINTED FLUSH IS ONE STATEMENT (2026-10-22, #820)

**Why.** On 8081 every writing request holds its answer until its writes
commit (#351). The lines below were read while a request worker ran one
minted flush at a time. Since #877 two flushes of keys the other does not
hold may overlap, and a response waits for the save that holds its own keys.
The `FLUSH minted` phase lines (#858) put `saveMinted()` at 23 ms at the median
for about ten rows, while `pg_stat_statements` counted about 5 ms of
statements. The rest was about eleven round trips (BEGIN, the fence, the
lock, seven writes, the change log, COMMIT), each an event-loop turn on a
worker ~85% busy.

**What.** `persistence_postgres.js`'s `MINTED_FLUSH` is the whole flush as
one statement of data-modifying CTEs over unnest()ed arrays, sent outside a
transaction (a statement is its own). It is a NAMED (prepared) statement:
planned afresh it took 3–4 ms for ten rows, prepared 0.6 ms. Its
parameters are the table `MINTED_FLUSH_LAYOUT`, and the text takes its `$n`
from that table. Every parameter is present in every flush, so there is
one statement text. The order inside it is made of data dependencies:

1. `fence`: the origin's and the leases' rows of `sts_cluster_locks` FOR
   SHARE (#770, `cluster/CLAUDE.md`), and the membership.
2. `lk`: every existing row locked FOR UPDATE in (handle, realm, key)
   order. `ok` reads its count, so it is read to the end.
3. Every write reads `ok`; the side tables and the change log read `done`
   (the bodies' writes counted). They write only for a body `ins` returned.

**One difference in how, none in what:** an index row the flush files
again is kept rather than deleted and inserted again, and a sort row whose
`sort_at` moved is updated in place (`ON CONFLICT … DO UPDATE … WHERE …
IS DISTINCT FROM`). The rows left are the same; fewer are rewritten.

**What stays the same.** Every table write, the tombstone guard, a merge,
`key_sealed`, `expires_at`, the unchanged-lookups skipping, the change rows,
the counts by kind (#626), and the notify after the commit (#630). The
answer is still `{ refused, merged }`.

**THE LOCK ORDER.** Rows that exist are locked in one total order before any
write, as since 2026-09-12. All upserts, tombstone writes included, are ONE
INSERT in that order; they were three INSERTs. Side-table rows are written
only after their minted row is held. **Not proven, here or in the
statements this replaced:**
* a key that exists for one flush and is new to another (a third
  transaction committed it between their snapshots) is locked at different
  phases by the two;
* a hard delete of a minted row already gone still deletes its side rows.

Postgres answers such a cycle 40P01. The statement rolls back whole and is
sent again (`retryingConflicts()`), as a deadlocked transaction always was.
Advisory locks on every key would close the first case. They were refused:
a large flush would fill the shared lock table.

**A MERGING STORE (`mergeRow`) IS A COMPARE-AND-SET**, because its merge is
JavaScript and needs the stored body. The statement names the body it merged
with (`cas_*`): the body this process last committed for the key, or no row
(a session just made). `chk` compares that with the locked row. On a miss,
the statement writes nothing and answers the stored bodies; the merges are
done again and the statement is sent again. Under the lock, the merge is
exactly the one the read-then-write made. The memory of committed bodies
(`mintedBodies`) is bounded at 2,048 entries and is only a guess. A failed
flush forgets what it touched.

**THE TRANSACTION IS STILL THERE** (`flushMintedInTransaction()`): BEGIN,
`checkFence()`, the merging rows locked and read, `MINTED_FLUSH`, COMMIT.
It is used when:
* the fence did not hold — `checkFence()` re-asserts a lapsed origin claim
  of ours, or fails the write as before;
* or the compare-and-set missed twice.

**UNDER A CLAIM FENCE THE SAME RULE HOLDS, ON THE FENCED CONNECTION
(2026-11-12).** A flush that publishes an access-token status index (#884)
runs `MINTED_FLUSH` inside the transaction that share-locks the block
claim's fence (`flushMintedOn()`), and until this date a compare-and-set
miss there THREW: the transaction rolled back and the request whose rows
were in it was answered 503 (STS-STORE-0021, STS-STORE-0066). It needs no
second node: `admin_stats.tokenHolders` is a merging store each request
worker writes blindly at its first token for a holder, so the fuzz stage's
four concurrent `client_credentials` grants on one node met it. A miss is
now sent again with the bodies it answered, and after two misses the rows
are locked and read (`flushMintedLocked()`, the transaction's own half) —
all on the connection that holds the fence, never a second one. Only a
fence that did not hold still throws. `tests/minted_flush_one_statement.js`
section G.

**Measured on postgres 18** (scratch schemas beside 8081's, since dropped):
* the same 2,200 random flushes through the old driver and the new gave
  identical tables (`sts_minted`, `sts_minted_index`, `sts_sessions`,
  `sts_changes`) and identical answers. Some rows were rewritten behind the
  drivers' backs to force misses, and one run was forced through the
  transaction path;
* four concurrent flushers over overlapping existing rows: 6,000 flushes,
  0 deadlocks (as before);
* over keys that are made and hard-deleted all the time: 103 deadlocks
  retried, against 324 for the old statements, with no flush failing;
* `EXPLAIN (GENERIC_PLAN)` against 8081's statistics: primary keys and
  `sts_minted_index_key` everywhere, and no sequential scan of a large table.

**For a test's `pg` double**: `tests/tools/minted_flush_double.js` plays the
statement from its named parameters against Maps.
`tests/minted_flush_one_statement.js` counts the round trips;
`tests/postgres_minted_writes.js` reads the lock order and the gating off
the statement.

## WHAT ONE ADD WRITES TO THE CHANGE LOG (#618 phase 2, 2026-10-14)

**Every minted row a flush writes is a row of `sts_changes` too**: sealed,
inserted, NOTIFY'd, and then pulled, opened and applied by every other
process. On 8081 (about 3M entries, 55 LDAP adds a second) one LDAP add cost
about 9.7 of them, and PostgreSQL spent about 1.6 cores on it.

| Store | Before | After | Why it was written |
|---|---|---|---|
| directory | 1 | 1 | the entry |
| `admin_stats.users` (own) | 4.0 | 0 | every OTHER process noted the replicated create in its identity register, and past `MAX_USERS` journalled the eviction |
| `risc.register` | 2.3 | 0 | a blank row per account created, and past `risc.maxAccountsTracked` the eviction of the oldest |
| `admin_stats.nums` (own) | 0.9 | 0 | `usersForgotten`, bumped by those evictions |
| `audit.events` (own) | 0.8 | ≤ 1 | the add's audit event |
| `audit.nums` (own) | 0.7 | ≤ 1 | its counter |

The two fixes are argued where they live: the appliers' note in
`ldap/CLAUDE.md` (the creator's record reaches every process through the
fan-in) and the RISC row in `ssf/CLAUDE.md` (a row is kept when it says
something an absent row does not).

**A COUNTER IS ALREADY ONE ROW PER FLUSH**: the journal is a Set of keys, and
a `realms.obj()` store journals its one key, so ten audit events in one flush
write `audit.nums` once. What makes it one row per ADD is the cadence — in
postgres mode the flush delay is 0 and a request worker flushes at every
commit announcement — and that cadence is the read-your-write barrier's, so
it stays. `audit.nums` could leave the change log only by being derived from
the ring (its `recorded` is the ring's absolute end); that is not done.

**AN EVICTION FROM A CAPPED STORE IS STILL JOURNALLED AS A DELETE**, and has to
be: a row not deleted stays in `sts_minted` and in every other process's
fan-in for ever, which is the store and the heap growing with the directory
— the defect `tests/replication_fan_in_bounded.js` holds. The fix was to stop
writing the rows that were evicted, not to stop deleting them. What still
pays it: a person made through a DOOR (`createUser()`: the console,
`/admin-api/users/create`, SCIM) is noted `created` in the creating process's
register, and past `MAX_USERS` that is a note and an eviction — two rows, in
that one process only.

`tests/change_rows_per_add.js` counts what the stores journal (a persist
observer) with a flush after every operation, past both caps, in a process
holding the whole directory and in a windowed worker: a replicated create
journals nothing, a local LDAP add at most the audit event and its counter,
ten adds in one flush the counter once; a door create is still `created`, and
an account created disabled, a service account and an update of a held
account still have their RISC rows. Seven mutants, all caught.

## Adding a driver

Implement the contract `persistence.js` calls — `open`, `close`,
`loadDirectory`, `loadRealms`, `loadOverrides`, `saveDirectory`, `saveRealms`,
`saveOverrides` — and add the mode to `MODES` here AND to `enumValues` on
`persistence.mode` in `common/config.js`.

**TWO GROUPS ARE OPTIONAL AND ARE TESTED FOR BY NAME**, which is what lets the
`ldif` driver have neither and be a smaller store rather than a broken one:
`loadMinted`/`saveMinted`/`purgeMinted` (minted state — `persistence_minted.js`'s
`supports()`), and `origin`/`latestChangeSeq`/`changesSince`/`readEntry`/
`readMinted`/`watchChanges`/`purgeChanges` (coordination —
`persistence_replication.js`'s; `reportChangeReader`/`leaveChangeReader`/
`purgeChangeLog` beside them since 2026-09-14, and a driver without them is
never trimmed). **A THIRD SINCE 2026-09-13**, and it is
two alternatives rather than one list: `claimUsedAssertion`/
`settleUsedAssertion`/`listUsedAssertions`/`purgeUsedAssertions`/
`removeUsedAssertions` for a DATABASE store, or `loadUsedAssertions`/
`saveUsedAssertions`/`removeUsedAssertions` for a SNAPSHOT store —
`common/used_assertions.js`'s `setStore()` tests for them by name and a driver
with neither is WARNED about (`STS-STORE-0044`) and the history held in memory.
A driver missing either of the first two groups is REPORTED on
`/admin/persistence` with the reason rather than silently doing less. Those two
lists are two copies of one fact; `start()` checks them against each other and
says so rather than trusting them.

**THE SAVES TAKE A DELTA AND ANSWER WHAT THE STORE DECIDED (2026-09-14, #46).**
`saveRealms(rows, delta)` and `saveOverrides(map, delta)` — a snapshot driver
writes the first argument, a database the second and must delete nothing the
delta does not name; `saveDirectory()` may answer `{ outcomes }` and
`saveMinted()` `{ refused, merged }`, and a driver that answers nothing is read
as having written exactly what it was handed. See *Several nodes writing one
row*.

`saveDirectory()` is handed both a per-entry diff and the whole live picture. A
database driver uses `upserts`/`deletes`; a snapshot driver uses `all` and reads
the diff only for `touched`, the list of realms something actually happened in.
Rewriting only those is what stops a change in `acme` from rewriting the default
realm's file — which matters because these files are meant to be diffable, and a
rewrite with no change is still a new mtime.

**Require the driver's own dependency LAZILY**, the way the postgres driver
reaches Knex (`knex_store.js`, required in `create()`, loads `knex` in
`loadKnex()`, and Knex loads `pg`). A person running `ldif` — or the default
`memory`, which is everybody who has not asked for any of this — must not be
stopped by the absence of a package they will never use.

## TLS TO THE DATABASE, REQUIRED AT BOTH ENDS (2026-08-30)

The postgres mode dialled its database in the clear until this date, on a
compose bridge, while every other socket in this stack had been TLS since
2026-08-30 that morning. It is encrypted now, and **required rather than
merely available** — which is the distinction that matters, because `ssl=on`
alone lets a client use TLS and does not make one.

### Both ends say it, so neither can be quietly relaxed

* **The server refuses plaintext.** `postgres/require-tls.sh` runs as an initdb
  script and rewrites every `host` rule in `pg_hba.conf` to `hostssl`. A
  plaintext client is then refused BY THE DATABASE with `no pg_hba.conf entry
  for host …, no encryption`, which names the cause. `local` rules are left
  alone deliberately: they are unix-socket connections inside the container,
  which is what `pg_isready` and the entrypoint use, and TLS on a socket that
  never leaves the filesystem buys nothing and would break the healthcheck the
  stack waits on.
* **The client refuses to make one, IN EVERY MODE AND WHATEVER THE STRING
  SAYS (#273, 2026-10-07).** `dialOptions()` dials every connection over TLS:
  a string with no `sslmode` is `require` (the default
  `persistence.databaseUrl` has none, and until #273 it connected IN THE CLEAR
  with a warning, against any database that allowed it), and `prefer` is TLS
  too. A string whose `sslmode` is `disable` or `allow`, or that is not a
  `postgres://` URL (a libpq keyword/value string cannot be edited safely, so
  what `pg` would do with it cannot be told), is REFUSED with
  `STS-STORE-0078` — not overridden, because passing `ssl` regardless would
  make `sslmode=disable` mean its opposite, a connection string saying one
  thing while the client does another. `persistence.start()` is the one fatal
  open, so the service does not start. The same holds for the read and global
  databases and for `cell_convert.js`, which dial through the same function.
  A Unix socket has no TLS: postgres answers the request with "N" and the
  connection fails.

### The key pair is generated at container start

`postgres/generate-tls.sh`, and it is the decision `helpers.js` and
`tls_server.js` already make about every other key here: nothing about a mock
is worth persisting, and a certificate committed to a repository is a private
key committed to a repository.

**IT IS NOT REGENERATED PER START**, and that is the one place it differs from
the STS's own keys. Those are remade every boot on purpose — the `kid` is
derived from the material and clients are expected to refetch. A database
client is not: `sslmode=verify-*` pins this certificate, and a stack that
handed out a different one every morning would be teaching people to turn
verification off, which is the habit this change exists to break. Delete the
volume for a new pair.

**It is openssl and not the STS's own generator**, which could mint it — but
would have to be RUNNING to do it, and this key is needed by the database the
STS refuses to start without. A circular dependency at boot is worse to own
than four lines of openssl in an image that already ships it.

### ENCRYPTION AND AUTHENTICATION ARE TWO ANSWERS

`/admin/persistence` draws them as one *Transport* row saying both, because
"encrypted" and "authenticated" are different facts and a single tick would
have to round one of them.

**AUTHENTICATION IS ON BY DEFAULT, IN EVERY MODE (rcbj, 2026-10-12).**
`persistence.databaseTlsRejectUnauthorized` defaults to `true`. It was off,
argued as "a statement about the stack rather than a weakened default": the
compose certificate is self-signed, so there was nothing to verify it
against. That argued from one stack to the default every deployment gets,
and an unauthenticated database is one anything at its address can
impersonate, reading and writing every row — so the stack was changed
instead of the default:

* **`persistence.databaseTlsCaFile` — the database's own trust anchor.** A
  PEM file, or a directory whose `.crt` and `.pem` files are all read,
  trusted for the database connections ONLY: `databaseTlsCa()` reads and
  checks it, and `dialOptions(url, verifyTls, ca)` puts it on the `ssl`
  option as `ca`, which REPLACES node's default store for that connection
  and no other. `NODE_EXTRA_CA_CERTS` would have worked and was refused for
  the stack: it trusts the anchor for every outbound connection this process
  makes. Every dialler gets it — both tiers' pools and LISTEN clients and
  the read pool (`create()`'s `tlsCa`), the directory bridge's thread (PEM
  text crosses; `bridgeConnection()` keeps `ca` when it rewrites verify-ca
  as data, and `common/sync_query_thread.ts` keeps it when it puts the hook
  back), and the two processes that are not the service through
  `databaseConnection()` / `globalDatabaseConnection()` (the risk loader,
  `cell_convert`). **A file named and unusable is FATAL**, `STS-STORE-0079`,
  read inside `openStore()`'s `try`: falling back to the default store would
  dial with a trust anchor nobody chose and then fail with "self-signed
  certificate", pointing at the wrong thing. The status report catches it
  and says the store is not dialled rather than throwing.
* **The compose stacks share the certificate, never the key.**
  `postgres/generate-tls.sh` copies `server.crt` to
  `${POSTGRES_TLS_PUBLIC_DIR}/<CN>.crt` on every start (`postgres/CLAUDE.md`);
  `sts` mounts that volume read-only, names it in `STS_DATABASE_TLS_CA_FILE`
  and dials `sslmode=verify-full`. The test stack names the DIRECTORY, so
  the cells layer's two cells trust `postgres-global.crt` and their own
  database's from one setting — the reason a directory is accepted at all.
* **Turning it off is loud.** `create()` logs a WARNING rather than an info
  line, the status prose for an unverified connection begins `WARNING` and
  says what it costs, Monitoring → Database draws it as a warning box and
  `/admin/persistence`'s *Transport* row in red.

**The connection is encrypted either way** (#273, above); this decides only
whether the server is believed.

**`sslmode=verify-ca` AND `verify-full` VERIFY, WHATEVER THE FLAG SAYS (rcbj,
#543 round 2, 2026-10-12).** Until then `dialOptions()` stripped the
parameter and the flag alone decided, so a string that said `verify-full`
beside the default flag dialled an unauthenticated server — the string saying
one thing and the client doing another, the shape #273 removed for
encryption and had left standing for authentication. Now the verify modes
mean what libpq means: `verify-full` checks the chain and the host name,
`verify-ca` the chain only (a `checkServerIdentity` that checks nothing,
because node checks the name whenever it checks the chain). The flag decides
only for no sslmode, `require` and `prefer`, both halves together; it can add
verification there and never take it from a verify mode. A certificate that
fails is a connection `pg` refuses, and at start that is the fatal open,
`STS-STORE-0006`, with node's reason. **A function cannot be posted to a
thread**, so the directory bridge's options (`bridgeConnection()`) say
verify-ca as `hostnameUnchecked` and `common/sync_query_thread.ts` puts the
hook back — dropping it instead would make the thread check a name the pools
do not, and refuse a server they accept. `dialOptions()` answers
`verifyChain` and `verifyHostname`, and `describeDatabase()` reports from
those, so the *Transport* row says what the driver checks.

**An address is checked as that address (#951).** `pg` sets TLS `servername`
only when the host is not an IP and passes no `host` to `tls.connect`, so the
default check — including this process's RFC 9525 replacement of it — ran
against `localhost`. A certificate naming `localhost` was accepted for every
address. When the host name is checked, `dialOptions()` supplies a hook that
calls `tls.checkServerIdentity` with the host from the connection string and
ignores the name node would have used. The bridge carries that host as
`checkHost` and the thread puts the same hook back. `verify-ca` is unchanged.

The flag and the CA are READ in `persistence.js` and PASSED IN to the driver,
rather than read there: that module takes its url and its logger as options and reaches for
nothing, which is what lets a test construct one against any database without
this file's settings existing.

### A CLIENT CERTIFICATE, PRESENTED BY EVERY DIALLER (#2254, ASVS 5.0.0 12.3.5)

The server was authenticated (above) and this service was authenticated by a
password only. `persistence.databaseTlsClientCertFile` and `…KeyFile` name a
PEM certificate (leaf first) and its unencrypted key, and
`databaseTlsClient()` reads them through `OutboundTls.readNamedFile()`
(`security.fileRoots` in product, #2247) and checks them as a pair through
`crypto.tlsClientKeyPairProblem()` (rule 3r). The pair is TEXT and goes where
`tlsCa` goes: `dialOptions(url, verifyTls, ca, engine, client)` puts it on
`ssl` as node's `cert` and `key`, which `pg` and `mysql2` both hand to TLS
as they are; `create()`'s `tlsClient` reaches both tiers' pools (and so every
dedicated connection, which is the pools' own), the read pool, the bridge's
thread (`postableSsl()`/`restoredSsl()` carry it), and
`databaseConnection()`/`globalDatabaseConnection()` hand it to the tools
(risk loader, bulk import, cell conversion).

* **Files, not a provider reference, and argued in `persistence.js`'s
  header of `databaseTlsClient()`**: the CA beside it and the secret-store
  client identity (`keys.vaultClient*`) are files, and a client certificate
  is issued and renewed into files by an agent, cert-manager or a CSI
  driver; the provider mechanism reads one string, and a pair renewed
  together and checked against each other is not that shape.
* **Nothing requires a password once a certificate is given**: the string
  is dialled as written, and whether the certificate alone (`cert`,
  `REQUIRE X509`) or the certificate and the password
  (`clientcert=verify-full`) are asked for is the database's decision.
  `refuseDefaultDatabasePassword()` never asks about an empty password.
* **Unusable is FATAL at start**, `STS-STORE-0180`, inside `openStore()`'s
  `try` like `STS-STORE-0079`: one setting without the other, unreadable,
  no certificate, an encrypted or unparseable key, or not the certificate's
  key. An EXPIRED certificate is a warning only: the database decides, and
  a renewal may be on its way to the file.
* **Read again by #2220's job** (`persistence.database-password-refresh`,
  every `persistence.databasePasswordRefreshS`, and on a refused login),
  not a job of its own: one credential, one interval, and the job's
  translated title stays. `refreshDatabaseCertificate()` compares the PEM
  text with what it last handed out and gives a changed pair to every
  driver in `certificateDrivers` (this process's database and, in a cell,
  the global tier's — whose password is still read only at start). The
  driver's `useClientCertificate()` decides the options again and
  `StorePool.setSsl()` replaces Knex's `connectionSettings` the way
  `setConnectionString()` does: a NEW ssl object each time, which matters
  for MariaDB — `mysql2` caches its secure context by the ssl object. A
  failed re-read is `STS-STORE-0181` and keeps the pair held. The bridge's
  thread keeps the pair it was started with.
* **Said**: `describeDatabase()` answers `clientCertificate` and
  `clientCertificateFile` and adds a sentence to `tls`;
  `databaseCredential()` answers `/admin/mode`'s *Database credential*.
* **Tested against a real PostgreSQL** by
  `tests/database_client_certificate.js` F when `STS_TEST_PG_CLIENT_CERT_URL`
  names one (`postgres/CLAUDE.md` says how to start one).

### The upgrade to 18, and the mount that changed with it

`postgres:16-alpine` became `postgres:18` — Debian rather than alpine, because
the two scripts are bash and alpine ships busybox.

**THE VOLUME MOUNT MOVED FROM `/var/lib/postgresql/data` TO
`/var/lib/postgresql`, and getting that wrong is fatal rather than untidy.**
From 18 these images keep the cluster in a major-version-specific directory
(`/var/lib/postgresql/18/docker`) so `pg_upgrade --link` works across one mount
point; a volume at the old path makes the container REFUSE TO START with a
message about an "unused mount/volume", which reads as a warning. See
docker-library/postgres#1259. The TLS pair lives inside that single volume for
the same reason — a second mount underneath it is the shape the image refuses.

**A major upgrade does not read the old data directory.** A `sts-db` volume
written by 16 stops an 18 container with "database files are incompatible with
server". `docker compose down -v` is the answer and costs nothing here: that
volume holds the directory, the realm registry and the appconfig overrides —
the three things somebody TYPED — and never anything this service minted.

## A FOURTH THING PERSISTS, AND IT IS THE FIRST THAT IS A SECRET (2026-09-06)

This directory's header has said since it was written that **three things
persist** — the embedded directory, the trust realm registry and the runtime
appconfig overrides — and that **nothing this service MINTS ever does**, because
the signing key is regenerated on every start and a token that outlived it would
verify against nothing.

**The second half of that is now conditional on the MODE.** In `product` mode
the signing keys are generated ONCE and read back, because a token issued
yesterday has to verify today — which is most of the difference between a mock
and an identity provider. In `development` mode nothing changed and nothing
will: a key regenerated per start is what makes two instances impossible to
confuse, since the `kid` is derived from the key material.

### What goes in the store is CIPHERTEXT, and neither driver ever holds a key

`common/keystore.js` encrypts with AES-256-GCM before anything reaches a driver,
so `keys.json` and `sts_keys.material` hold `$aesgcm$2$<dek id>$iv$tag$body`
and, beside them, the `dek:<scope>:<realm>` rows of DATA ENCRYPTION KEYS each
wrapped under the key-encryption key (#391, `common/CLAUDE.md`) — nothing
else. That is what makes it acceptable for private keys to live beside
the directory in the same store — and it is asserted rather than assumed:
`tests/keystore.js` checks that no `BEGIN` survives into the stored form.

**The key that opens it is never in the store, never in the configuration and
never generated by this service.** `common/secrets.js` reads it from one of five
places — a mounted file (the default), AWS Secrets Manager, GCP Secret Manager,
Azure Key Vault or HashiCorp Vault.

### Product mode REQUIRES a store, and this is where that bites

`persistence.mode=memory` with `keys.source=persisted` is a configuration that
cannot work, and `keystore.start()` refuses it by name rather than starting and
generating a key every time. That is the same decision this directory already
made about a store that was configured and could not be opened — see the
*failed-open-is-fatal* argument above — and it is sharper here:

> **A service that cannot read its own signing key must not come up generating a
> new one.** Every token, assertion and signed document it ever issued stops
> verifying at that moment, silently, at somebody else's relying party, with
> nothing in any log here to point at.

So a KEK that does not decrypt the stored material is FATAL, and the message
says so at length and names both fixes: correct the key, or set
`keys.source=generated` to accept a new key on every start, which is what
development mode does.

### A realm being retired is a column of its row (#262, schema version 10)

`sts_realms.retiring_at` is `realms.retire()`'s mark (`common/CLAUDE.md`,
*`retire()` and `onRetire()`*). It rides the realm row rather than a minted
store because the realm registry is replicated in BOTH modes and minted state
only in product. `realmRows()` carries it as `retiringSince`,
`realmChangeOf()` reports a mark the shadow lacks as `retiring`, the upsert
writes it with `COALESCE(sts_realms.retiring_at, EXCLUDED.retiring_at)` so no
write ever clears one, and `restoreRealms()` hands it to a replicated
`update()` (or sets it on a realm restored at start, whose removal was begun
and not finished). This module's `realms.onRetire()` hook is a `mark` that
flushes, so the row and its change-log row are committed before `retire()`
ends anything. The ldif driver needs nothing: it writes the rows as JSON.

### Each node's snapshot is a table of its own (#332, schema version 11)

`sts_node_snapshots` holds each cluster node's latest Monitoring → Worker
Pools and → Node Health views, one row per node NAME, overwritten every
fifteen seconds by `cluster/node_snapshots.ts`'s per-process job and read by
whichever node draws those pages. The driver's `putNodeSnapshot()` (one
upsert at the database's clock), `nodeSnapshots()` (every row, at most 64,
with the database's `now`) and `purgeNodeSnapshots(olderThanMs, keepNames)`
(one DELETE of the rows older than the age by the database's clock whose name
is not kept, answering the names; an empty keep list is refused, because it
means a membership read that failed) are the whole interface, reached through
`clusterStore()`; memory and ldif have neither, and the pages say there is
no cluster store. **Not `sts_cluster_nodes.info`**, which is where another
node's cache figures ride: that column is rewritten on every heartbeat and
read, for every retained row, on every heartbeat — a snapshot is kilobytes,
and the heartbeat is what a node's life depends on. The write is not fenced:
it is a report, not state anything acts on, and its age is drawn.
`schema.sql` adds it with `CREATE TABLE IF NOT EXISTS`, and the grants on
every table in the schema cover it.

### The directory's counts are kept by the database (#618, schema version 16)

`sts_ldap_counts` holds, per realm and per base (every ancestor of a row's
DN, and `''` for the realm), the entries strictly under it and those holding
a counted attribute (`directory_queries.COUNTED_ATTRIBUTES`: `userpassword`,
the one the #610 tiles ask). `count` and `countHolding` read it — one
primary-key read where each was a `count(*)` linear in the realm's rows, on
`DirectoryWindow.capCount()`/`sizeIn()`/`exactCount()` (`ldap.maxEntries`),
`recentCountUnder()`/`countUnder()` and `countHolding()`.

**TRIGGERS, NOT THE DRIVER**, because the driver is not the only writer: the
flush's per-row statements, the merge, a removed realm's DELETE, a cell
conversion's upserts and a hand-run statement all land in the same table, and
a counter kept by one of them is wrong the first time another writes. Each
statement-level trigger reads its transition tables, so it counts its own
rows, never the directory.

**AND NOT DIRECTLY INTO THE COUNTERS.** Every write of a realm touches the
same rows (`''`, the base DN, `ou=users`). A trigger updating them would hold
that lock from a flush's first statement to its commit, serialising every
flush of the realm across processes, and would close a deadlock with the
entry locks the flush takes in key order (`saveDirectory()`'s *one lock order*).
So a statement appends its net per parent to `sts_ldap_count_deltas`
(insert only), the transaction's first delta also appends a row with `fold`
set, and that row's deferred constraint trigger folds the transaction's
deltas into the counters at COMMIT: one statement, in key order, after every
entry lock is taken. A rollback (whole, or to a savepoint) takes its deltas
with it. Nothing periodic is involved, so there is no scheduler job.

**ONE COUNT, ONCE.** `open()` probes the functions and triggers by name
(`pg_proc`, `pg_trigger`: `to_regclass()` knows only relations) and creates
what is missing. When it created a trigger, it LOCKs `sts_ldap_entries`
(SHARE ROW EXCLUSIVE, which every writer waits on) and runs `COUNTS_BACKFILL`
while the counters are empty. `postgres/schema.sql` does the same. That is
the only count of the directory, and an operator upgrading a large store pays
for it once. `tests/directory_counts.js` holds the statements, the window's
arithmetic and the one count in process. With `STS_TEST_POSTGRES_URL` it also
checks exactness against a real postgres under eight concurrent writers (run
on #618 against a scratch postgres:18). `tests/postgres_schema.js` holds the
script and the driver together, functions and triggers included.

### What the directory holds under each data key (#623, schema version 17)

`sts_ldap_entries.dek_keys` is `{ "<dek id>": <values> }` — the sealed
blob's own data key once, and the key of every value sealed INSIDE the blob
(a TOTP secret, Kerberos keys) once per value: `directory_codec.js`'s
`dekKeysOf()`, written by `entryParams()` beside the lookups, by the
re-seal's UPDATE and by `cell_convert.js`. It replaced the directory WALK of
the re-encryption job and the data-key count (`walkDirectory()`, every row
opened on the front process, twice an hour while any key was superseded:
about 90 s of the thread at 1.5M entries on 8081), so:

* **A re-seal reads `dek_keys ?| <superseded ids>`** (GIN, default operator
  class), in key order after a cursor, and opens only those rows.
* **A count reads `sts_ldap_dek_counts`**, kept by triggers on
  `sts_ldap_entries` exactly as `sts_ldap_counts` is, for the same two
  reasons above (every writer, and deltas folded at COMMIT so no flush holds
  the realm's `directory`-key row): `sts_ldap_dek_note()` appends each
  statement's net per key to `sts_ldap_dek_deltas`, `sts_ldap_dek_fold()`
  folds it in. Functions and triggers with NAMES OF THEIR OWN rather than more
  statements in #618's: `open()` probes routines by name, so a changed body
  under an old name would never reach a store that has the old one.
  `DEK_COUNTS_BACKFILL` runs under the same lock, on the same condition.
* **NULL IS "NOT KNOWN", NOT "NONE"**, which is why the column has no
  default: adding it rewrites nothing, and every row written before it reads
  NULL. `indexSealed()` (both jobs call it first, through
  `keystore.sealedStore().index`) reads those through the partial index
  `sts_ldap_entries_dek_unknown`, opens them a page at a time with a yield
  between pages, and sets their keys COMPARE-AND-SET (still NULL, same blob),
  for at most the budget the job gives it. Until none is left the driver
  REFUSES a count (`STS-STORE-0080`): a count missing them could read 0 for a
  key still in use, and a key is destroyed on 0. A blob that does not open,
  after the data-key rows are read again once a pass, gets its own key only,
  which is what the walk counted.
* **A NODE ON AN OLDER BUILD** writes `attrs` and leaves `dek_keys` as it
  was, so a cluster upgrades whole (as with every schema version). The
  catch-up's compare-and-set on `attrs` keeps it from stamping keys on a
  blob another writer changed under it.

`tests/data_key_index.js` holds it counted (no statement of either job reads
`sts_ldap_entries` without naming `dek_keys`) and, with
`STS_TEST_POSTGRES_URL`, the triggers' exactness against a real database;
`tests/no_full_directory_walk_in_jobs.js` holds that the walk stays gone.

### Only the asked names and the group classes are indexed (#618, schema version 18)

**Two GIN indexes took a key for every name and every class of every entry,
and nothing asked about most of them.** On a copy of 8081's 1.2M-entry store:
`attr_names` averaged 15.2 names a row, twelve of them in 99.9% of rows and
fourteen more in a sixth; `class_keys` held four classes a row, each in more
than 99%. So a person insert wrote about nineteen GIN entries that no
question could narrow by — nobody asks "who holds a `mail`" or "who is an
`inetOrgPerson`". Version 18 replaces both, PARTIAL, with nothing a person
writes to:

* **`sts_ldap_entries_asked_names`** is a GIN over
  `directory_queries.ASKED_NAMES`, an IMMUTABLE `jsonb_path_query_array()`
  of `attr_names` keeping only `ASKED_ATTRIBUTES` — the names
  `withAttribute()` and `anyWithAttribute()` are asked about, read from their
  callers — `WHERE directory_queries.ASKED_NAMES_HELD`
  (`attr_names ?| ARRAY[…]`).
  Every query spells both from those two constants, because the planner uses
  an expression index only for its own expression and a partial one only
  where the query repeats its predicate. **The predicate is `?|` and not
  `<expression> <> '[]'`, and that was measured**: the database checks a
  partial index's predicate on every insert and computes the expression only
  for a row that passes, and the jsonpath cost about 30 µs a row where `?|`
  over the same names cost about 2. **A name not in the list is still
  answered**, by `attr_names ? $n` with no index (said once in the log),
  because a holder question that answered "nobody" would be worse than a
  slow one; a new caller adds its name to the list, which changes the index
  expression and so is a schema version. `tests/directory_asked_names.js`
  reads the names out of the call sites and fails on one the list lacks, or a
  listed name nobody asks. **Schema version 31 (#1290, 2026-11-03)** swapped
  `stsassertionjwks` and `stssamlassertioncertificate` for
  `stsassertionkeypair` and `stssamlassertionkeypair` — a person's signing key
  pairs became one record each — and the advisory step
  `sts_ldap_entries_asked_names_v31` rebuilds an index whose definition lacks
  the new name. **Schema version 34 (#1328, 2026-12-01)** added
  `stslocalizedclaims` to that list, and the same step rebuilds an index
  whose definition lacks it. **`postgres/upgrade-1.1.0.sql` takes that step
  too (#2662)**, gated on the same names, and records 34: the step is
  advisory and the application role never takes it, so a 1.1.x store
  upgraded with the script kept the old index until then.
* **`userpassword` is not in the list**: nearly every person holds one. The
  two questions asked about it are the counters' — `countHolding()` already,
  and `anyWithAttribute()` (`anybodyHoldsACredential()`) now reads the
  realm's counter row instead of the index.
* **`sts_ldap_entries_group_classes`** is a GIN over `class_keys` `WHERE
  class_keys <> '[]'`, and `directory_codec.js` writes into `class_keys`
  only the GROUP classes (`CLASS_INDEXED`, which is `ldap_server.js`'s
  `GROUP_CLASSES`): `classesUnder()`, the one question asked of the column,
  is only ever asked for those. **It is the column that is narrowed, not an
  expression**, because the values are keyed digests the database cannot
  read. `keyArgs()` refuses `classesUnder` for any other class rather than
  answer "nobody". An entry written before version 18 holds all its classes
  until it is next written; the question answers the same over either, so
  nothing is migrated — it only stays in the index until then.
* **The two indexes they replace are RETIRED** (`SCHEMA_RETIRED`): an index
  nothing reads is still written on every insert. `schema.sql` drops them
  after building their replacements, and `open()` drops any still in the
  catalogue (probed through `pg_class`, so a fake `pg` answering every
  `to_regclass` as present issues no DROP) — which only a role that may
  will; the least-privileged role finds none once the script has run, and
  is refused with `STS-STORE-0029` on a version-17 store, whose new indexes
  it cannot build.

Measured on the 1.2M-entry copy (EXPLAIN ANALYZE of a 20,000-person INSERT
inside a rolled-back transaction, alternated): about 265K WAL records and
80 MB for version 17's indexes, about 222K and 58 MB for version 18's — the
same as with neither index — so about 2.1 WAL records and 1.1 KB of WAL less
per person. The names' index went from 23 MB to 16 kB; the classes' stays at
6 MB until the old rows are rewritten. Every query still plans on its index
(bitmap scans on `sts_ldap_entries_asked_names` and
`sts_ldap_entries_group_classes`, custom and generic plans), and the
password question is a primary-key read of `sts_ldap_counts`. The figures
are on #618.

### The directory's GIN indexes have no pending list (#618, schema version 18)

**Every directory GIN index but `dek_keys`' is `WITH (fastupdate = off)`.**
With the default, an insert lands in the index's pending list, merged only at
`gin_pending_list_limit` (4 MB) or by a vacuum, and EVERY SEARCH READS THE
WHOLE LIST. On 8081 under the bulk load the names', uuids', mails' and
values' lists held about 205,000 tuples (503 pages) each, so every `byName()`
and `byUuid()` probe read ~500 buffers, 8.9–17.6 ms, beside 0.02 ms for the
RDN branch of the same query; when autovacuum flushed them the add rate went
from 45 to 73 a second and the database CPU per add halved
(`load-users/dbperf/`). Off, an insert pays its entries at once — about
0.04 ms a person for the four on the 1.2M-entry copy — and a probe after
60,000 committed inserts read 4 buffers in 0.01 ms with no pending tuple.
The two partial indexes above take it too: a person writes nothing to them,
so a list there would buy nothing and only be read. `dek_keys`' keeps the
default: one or two keys a row, searched only by the hourly job.

An existing store is switched by `SCHEMA_RELOPTIONS` — `ALTER INDEX … SET
(fastupdate = off)` and one `gin_clean_pending_list()`, because turning the
option off stops the list growing and does not empty it. `open()` probes
`pg_class.reloptions` and issues them only where the option is missing (so
the least-privileged role issues none once `schema.sql` has run);
`schema.sql` carries the same statements after the CREATEs.
`tests/postgres_schema.js` and `tests/directory_queries.js` (C8) hold it.

### The data-key index catches up in hours, not days (#618)

On 8081 `sts_ldap_entries_dek_unknown` (#623) was 245 MB over 2.93M entries
still NULL. The catch-up WAS running — the 13:00Z re-encryption pass logged
46,500 entries indexed in its ten seconds — but the job was hourly, so the
rest would have taken about 62 hours, every data-key count refused
(`STS-STORE-0080`) meanwhile; and the pass returned before indexing at all
when no key was superseded, leaving a store that never rotated the daily
count's ten seconds (~60 days at that size). `data_key_rotation.ts` now
indexes on every re-encryption pass, superseded keys or none, and the job's
interval is `INDEX_CATCHUP_MS` (five minutes) while the last pass left
entries unindexed — ten seconds of the front process in every three hundred,
about five hours at 2.9M — and an hour again once it is complete.
`tests/data_key_rotation.js` K5 and K6.

### What the write path waited on, measured, and taken out (#630, schema version 19)

From 8081 under the LDAP bulk load (`load-users/dbperf/` on the host; a
pgbench replay of one add's statements against a copy of that database).
Each item is a lock or a write every add paid that bought nothing:

* **THE NOTIFY GOES OUT AFTER THE COMMIT, AND AT MOST ONE A 25 MS WINDOW.**
  A transaction that has called `pg_notify` takes the server's notify-queue
  lock at COMMIT and holds it through its WAL flush, so every writing
  transaction of every process committed one after another: `Lock:object`
  at COMMIT held 0.34–0.58 backends, and the replay went from 42 to 108
  adds/s with the notify moved out. `recordChanges()` now holds a
  transaction's kinds against its client beside its rows (`written`'s
  arrangement, counted at commit), and `transactionOnce()` hands them to
  `announce()` once COMMIT returns. `announce()` sends at once when the
  last notify is a window old, and otherwise joins the one notify the
  window's end sends (the union of kinds, the sum of rows), on the pool.
  **Nothing about correctness moved**: the change-log row is still written
  in the transaction, a rolled-back transaction still wakes nobody, and a
  nudge lost between a COMMIT and its notify (the process died, the pool
  refused) is a lost nudge, which the poll was always the answer to. The
  timer is a debounce armed by a commit — never self-re-arming, so not a
  scheduler job — and `close()` sends a nudge still due before the pool
  ends. `tests/notify_after_commit.js` counts it.
* **THE COUNTERS ARE SHARDED.** With the notify gone, every add still
  updated four `sts_ldap_counts` rows and one `sts_ldap_dek_counts` row at
  its COMMIT, the same rows for every add of a realm, and the replay's
  ceiling was those row locks (`Lock:transactionid` at 4.4 backends, 104
  adds/s; 326 with sixteen shards). `shard` is in both keys and the folds
  (`sts_ldap_count_fold_sharded()`, `sts_ldap_dek_fold_sharded()`) add to
  `pg_backend_pid() % 16`; `count()`, `countHolding()` and
  `directoryDekCounts()` sum. **New routine NAMES, because routines are
  probed by name**: a new body under `sts_ldap_count_fold` would never reach
  a store that has the old one. The old trigger and function are
  SCHEMA_UPGRADES' to drop, in the same transaction that creates the new
  ones, so no commit ever sees both folds (which would race for a
  transaction's deltas) or neither.
* **`sts_minted` UPDATES ARE HOT.** 2.2 updates an add, 0% HOT: every upsert
  sets `written_at = now()`, and the btree on it made each update a new row
  version on a new page with an entry in every index. The btree is a BRIN
  now (`sts_minted_written_brin`) — a summarizing index, which PostgreSQL 16
  and later leave out of the HOT decision — and the fillfactor is 80, so
  the next version fits on the page: 99% HOT in the replay and about nine
  fewer WAL records an add. **What it costs the sweeps** (`purgeTombstones()`,
  `purgeMinted()`, the 'orphan' and 'stale' batches of the expiry purge, the
  only readers of `written_at`): a BRIN range only widens as its rows are
  rewritten, so on a churned table `written_at < x` reads most ranges, and a
  sweep tends towards a scan of the table — off the request path, in
  batches, on the scheduler. `sts_minted_expires` is still a btree; an
  `expires_at` that moves (a sliding session) makes that update non-HOT,
  and the purge it serves needs the ordered index.
* **AUTOVACUUM PER TABLE**: `sts_changes` at a 2% scale factor and a cost
  limit of 2000 (its workers sat in `VacuumDelay` with 287,263 dead rows
  waiting), and `sts_ldap_entries` at an insert scale factor of 1% (it
  waited for about 600,000 inserts at 2.9M rows).

**SCHEMA_UPGRADES** (new with this version) is how an older store is owed
more than a missing object or column: a primary key that takes in `shard`,
routines replaced under new names, an index retired, storage parameters.
Each step is probed by a SQL condition in one query and run where owed,
after the columns and before the routines, in `open()`'s one transaction. A
required step a role may not take fails the open (STS-STORE-0029, as a
missing object does); an advisory one (the storage parameters and the
retired btree) is skipped and logged (STS-STORE-0083), because it is a cost
and never a wrong answer. `postgres/schema.sql` carries every statement and
condition, and `tests/postgres_schema.js` holds the two together. It runs
after #618's SCHEMA_RELOPTIONS and SCHEMA_RETIRED, which it is the general
form of: `sts_minted_written` is retired here rather than there because
dropping it is a tuning a non-owner may skip, where #618's retired GIN
indexes are dropped by whoever may — so `checkTheRetiredAgree()` counts the
script's `DROP INDEX` statements against both lists.

**An existing store needs two things**: `postgres/schema.sql` run again as
the owner (the shards, the routines, the BRIN, the storage parameters and
`pg_stat_statements`; the service's own role is refused at start with
STS-STORE-0029 until then), and the compose stack's postgres restarted for
its new server settings (`postgres/CLAUDE.md`).

### `parent_key`'s `n_distinct`, said rather than sampled (#639, schema version 20)

At 50.2M entries (50M people under one `ou=users`) the 30,000-row sample
ANALYZE takes held ONE `parent_key`, so `pg_stats` said `n_distinct = 1`.
A parent bound as a CONSTANT is judged by the most-common-values list (the
one parent the sample saw has frequency 1, every other value the residual,
0) and was never misplanned. A parent the planner CANNOT see — a LATERAL's
`k.parent_key`, a generic plan's `$2` — is estimated as `rows / n_distinct`:
the whole realm. #638's resident restore read each kept parent as
`e.realm = k.realm AND e.parent_key = k.parent_key ORDER BY e.dn_key`, and
the planner took the primary key `(realm, dn_key)` with `parent_key` as a
filter (the ORDER BY made it look free): the realm, once per parent, at
every start of every windowed process. The start hung. The owner's hand fix
on the test stack was this step.

**The step** (`SCHEMA_UPGRADES`' `sts_ldap_entries_parent_ndistinct`,
ADVISORY): `ALTER TABLE sts_ldap_entries ALTER COLUMN parent_key SET
(n_distinct=100000)`, then `ANALYZE sts_ldap_entries (parent_key)` so it
takes effect at once rather than at the next autovacuum analyze. Owed
while `pg_attribute.attoptions` lacks the value. **Why an absolute value
and why 100,000**: the parents are containers (and any entry with
children), which do not grow with the people, so a fraction of the rows
(a negative `n_distinct`) would be wrong in the other direction as the
people grow. What the figure decides is how many rows an UNKNOWN parent
is estimated to hold, and every unknown parent a statement here reads is a
resident container or the base of a page: 100,000 makes that a container's
worth (502 rows at 50.2M — the hand fix's measured estimate — a handful
below a million), and the parent index wins every such plan. The true count
is hundreds, a few per realm; a figure at the truth would estimate a
parent at a hundred thousand rows at 50M, near where a sort of the realm
starts to compete. Too high costs nothing: a constant parent is the MCV
list's business, not this figure's.

**And the statements no longer depend on it.** A missed upgrade (a store
the owner has not re-scripted, a role that cannot take an advisory step) is
exactly how the hang would come back, so every statement that reads a
parent's rows where the parent is not a constant reads them as a WALK:
`directory_queries.js`' `childrenRange()`, one descent of the parent index
a row — `(realm, parent_key, dn_key) >` the last key, `ORDER BY realm,
parent_key, dn_key LIMIT 1`, kept while it is still the realm's and the
parent's (tested outside the LIMIT, which the planner may not push
through). It is the loose index scan `parentsOf()` already was, and for the
same reason it cannot be misplanned: for one row the parent index costs a
descent and every other path a sort of everything after the position. Two
other shapes were tried on a postgres:18 table whose sample saw one parent
and failed: `ORDER BY realm, parent_key, dn_key` beside the equality (an
equality makes `parent_key` a constant of the ordering, so the primary key
still serves it), and a RANGE of the parent index under a LIMIT of a page
(with a page's worth of rows estimated, the planner sorts them — the realm
index with an incremental sort, or `(realm, parent_key, rdn_value)` with a
sort of the whole parent; and a row comparison beside `realm =` is no scan
boundary for a btree, which then starts at the realm's first key). The
walk costs about five buffers a row where a range costs one: 9 ms for a
page of a thousand, measured; the resident restore at 50M reads about
1,200 rows. The restore, a one-level page, `page`, `keysUnder` and
`namesUnder` under a base all read through it. `hasChild`, `byName`,
`withNames` and `byAttribute` bind the parent as a constant and keep their
equality.

**The other skewed columns**, checked: `realm` (`n_distinct` 1 at 50.2M,
23 realms) leads every index on the table, so its estimate never chooses
between them; a realm the sample did not see is estimated as nearly empty,
which is true unless it was written since the last ANALYZE — and the bulk
import (#629), the one door that writes millions, ANALYZEs after it. An
override would not help either: a constant is judged by the residual of
the MCV list, which `n_distinct` does not move. `origin` (2) is filtered
only by `/admin/ldap/directory`'s `realmPage`/`realmCount`, with no index
to choose. `rdn_value` is -1 (every value distinct), which a sample sees
correctly. `dek_keys`, `class_keys`, `attr_names` are jsonb read through
GIN, whose estimates come from the element statistics, not `n_distinct`.

`tests/directory_parent_statistics.js` reproduces the trap on a real
postgres (`STS_TEST_POSTGRES_URL`): 300,000 people under one container and
about forty rows elsewhere, the two columns' statistics target at 1 (a
300-row sample, which is 30,000 beside 50M), ANALYZE until `n_distinct` is
1; #638's restore and subtree page ARE planned on the primary key there;
every statement above plans through a parent-led index with no sequential
scan, primary key or realm index, before the step and after it; after it
`n_distinct` is 100,000 and #638's old restore is right too; and a resident
container written after the ANALYZE, larger than a page, comes back whole.

**THE RESTORE IS PLANNED WITHOUT JIT.** Its estimate passed
`jit_above_cost` at 50M with #638's statement, and every process compiled
it (0.1–0.2 s of its start) to read about a thousand rows.
`residentOnly()` marks its statement `jitOff`, and the driver's
`directoryQuery()` runs such a statement in a read-only transaction of its
own after `SET LOCAL jit = off` (`queryWithoutJit()`). The walk's estimate
at 50M is about 28,000, under the threshold anyway (EXPLAIN on the 50.2M
stack); the setting is the statement's, so nothing else this service asks
loses the compiler.

### The session index, beside the sealed body (#350, schema version 21)

`sts_sessions` holds the columns a walk needs, written and deleted in the
same `saveMinted` transaction as the sealed `authn.sessions` body. It is
not columns on `sts_minted`, and that row's `expires_at` stays NULL so the
generic purge cannot end a session. A start opens the sealed bodies in
batches of 500 until a completion row commits with the last page. A
non-empty table is not that mark: another node may already have written a
live row, and a throw leaves the mark unwritten so the next start walks
again. A throw is fatal, and a page that has committed is not reported as
nothing changed. **A body that will not open is not a throw (#695, rcbj's
decision)**: one that will not open, will not parse or yields no index
columns is logged under `STS-STORE-0161` (the first ten by key, then the
count), skipped and left in `sts_minted`, and the walk finishes and writes
its mark. Until #695 one corrupt row stopped every start. Done with skips is
done: a re-run with the same keys reads the same bytes, so an unwritten mark
would only re-walk every session on every start. Those sessions are lost —
a restore leaves an unreadable row out and the window answers a failed
read, never a session — and the person signs in again; the last line says
how many. **Except when not one body could be read (#1312, rcbj's
decision)**: stored sessions that are ALL unreadable are a key that is not
the store's, not lost sessions, so the walk throws under `STS-STORE-0163`
before the last page's transaction, the mark stays unwritten, and the start
fails saying so; the next start with the right key walks again. An empty
store still finishes. A store or driver failure is still a throw. The last page's transaction deletes index rows whose
session body is missing or a tombstone, and does not delete the completion
row: a resume's new head would hide an older build's delete, and a body
`purgeTombstones` already removed is not in the change log. That head is
published as the follower's floor only after the transaction commits. The
follower starts at the change seq taken before the walk, so a commit during
it still reaches the index repair. SQL cannot
open the bodies. Memory and LDIF are unchanged. Where the window is on,
one process holds a bounded set and the walks read this index; the
argument is in `authn/CLAUDE.md`.

**Schema version 23 (2026-10-20) is `sts_ldap_entries_uid_trgm`**, a
`pg_trgm` GIN over `rdn_value`, partial on the children of a realm's
`ou=users`, for `/portal/delegate`'s search. It is the one index here with
an extension behind it, which the driver creates first where it may. How a
large store builds it without holding writes is in `postgres/CLAUDE.md`, and
the search itself is in `ldap/CLAUDE.md`.

**Since #1310 (2026-11-04) it also serves the role chooser's needle**, the
capped `rdnCount` and `rdnPage` of `directory_queries.js`, which were
`position()` and read every child of the parent. No schema version: the
index was already the right one, and a composite `btree_gin` index of
`(realm, parent_key, rdn_value gin_trgm_ops)` measured worse (179 buffers
to 56 for a selective needle; its realm and parent entries are posting trees
of every row). What changed is the statements: LIKE with the needle
escaped, the index's condition repeated, and a `MATERIALIZED` CTE so a
LIMIT does not price the rdn index's ordered read as cheap. A needle with
no run of three ASCII letters or digits keeps `position()` — pg_trgm has no
trigram for it. **On MariaDB a needle is still a bounded scan** of the
parent: no substring index exists there (`mariadb/CLAUDE.md`).
`ldap/CLAUDE.md` has the measurements and the page's rule.

**`sts_sessions_subject_band` is the eighth index (#876), and it is not a
schema version.** `session.overCapRows` groups one base64url first character
of `subject_key` per sweep, in `COLLATE "C"`, which `sts_sessions_subject`
cannot serve. The upgrade is still `schema.sql` run again as the owner;
`sts_app` cannot build it and the driver refuses (`STS-STORE-0029`) until
then. A store that is already release 1.0.0 is the exception in
`postgres/CLAUDE.md`: `postgres/upgrade-1.0.0.sql` builds this index and
`sts_sessions_started` and does not run `schema.sql`. Why the sweep asks
a band is in `authn/CLAUDE.md`.

**`sts_sessions_started` is the ninth index (#882, schema version 32).**
`session.livePage` orders `started_at DESC, key`. The index is
`(realm, started_at DESC, key) WHERE chosen`, so that page can walk one
realm newest first and stop. `started_at` is set when the row is created
and no later write assigns a new value, so the index does not newly make
an update non-HOT: a chosen-row touch already changes `last_seen_at`,
which `sts_sessions_subject` indexes. `session.liveTotals` is still a
count of every matching row. The query stays unnamed, so `$3 = ''` folds
and the empty search keeps the ordered walk. How a large store builds the
index is in `postgres/CLAUDE.md`.

**`sts_sessions_surface` is the seventh index (#754, schema version 22).**
`session.surface` — a hosted surface's relying-party sessions, which
`Authn.endRelyingPartySessions()` asks for every signal the surface
receives — had none, so it scanned the realm's sessions. A password change
sends CAEP `credential-change` and both hosted surfaces receive it, so a
password load asked it twice per write: 0.6 ms at 4,500 sessions, about
130 ms at a million. Partial (`rp_surface <> ''`), because a sign-on
session has no surface. The upgrade is `schema.sql` run again as the owner
before the version-22 image starts (`postgres/CLAUDE.md`); `sts_app`
cannot build it and the driver refuses.

### The schema version moved to 2

`sts_keys` is the fourth table and the first with a `PRIMARY KEY` that is a realm
id. `SCHEMA_VERSION` was 1 over three tables and is 2 over four — nothing reads
it yet, which is exactly why leaving it behind would have made the one thing it
is for useless.

### The write is queued, not awaited, and the window is the one already there

`helpers.js` builds a key set inside a PROPERTY READ — `STS.privateKey` on a
Proxy — so it cannot await a write. A realm created at runtime therefore
generates its keys synchronously and has them written a moment later; if the
process dies between the two it generates different ones next time. That is the
same window `schedule()`'s write delay already gives everything else in this
store, and it is stated rather than closed because closing it would mean making
every signature in this service asynchronous.

## THE SCHEMA IS BUILT BY SOMEBODY ELSE NOW, AND THIS SERVICE CANNOT CHANGE IT (2026-09-06)

**Until this date the role this service dialled with had to be able to `CREATE
TABLE`.** `persistence_postgres.js` carried the whole schema as `CREATE TABLE IF
NOT EXISTS` and ran the list on every `open()`, and `docker-compose.yml` dialled
as `sts` — the cluster's bootstrap superuser. Nothing was wrong with the schema;
what was wrong is that a mock identity service which can create a table can also
alter, truncate and drop one, and the only thing standing between the two was
that this driver happened not to.

There are two roles now and the split is the whole change:

| Role | What it is | What it may do |
|---|---|---|
| `sts` | the OWNER — the cluster's bootstrap user, what `postgres/schema.sql` is run as | everything, and it is used ONCE |
| `sts_app` | what `persistence.databaseUrl` dials | `SELECT`, `INSERT`, `UPDATE`, `DELETE` on the six tables; `USAGE` and NOT `CREATE` on the schema |

`postgres/schema.sql` creates both halves and is the file to read; it is plain
SQL taking psql variables, so an operator runs it by hand against their own
database and `postgres/apply-schema.sh` runs the same file inside the compose
stack's database on the start that creates the cluster. **`postgres/CLAUDE.md`
carries the deployment half and this section carries the driver half.**

### `open()` probes, and it had to

The obvious reading is that `IF NOT EXISTS` already handles a schema somebody
else built, so the driver could be left alone. It does not:

> **`CREATE TABLE IF NOT EXISTS` checks `CREATE` on the schema BEFORE it checks
> whether the table exists.** PostgreSQL's `parse_utilcmd.c` says so in a
> comment on the line that does it — *"this also checks permissions on the
> creation namespace, possibly causing a permission failure before the IF NOT
> EXISTS test is performed"*. `CREATE INDEX IF NOT EXISTS` is worse by one step:
> it takes the table's OWNERSHIP first.

So the old `open()` would have been refused on every single start, by six
statements that had nothing to do, with `42501 permission denied for schema
sts`. That is measured rather than reasoned: as `sts_app`, against the schema
this script builds, `CREATE TABLE IF NOT EXISTS sts_keys` is refused and `CREATE
INDEX IF NOT EXISTS sts_ldap_entries_realm` is refused with *must be owner of
table*.

`open()` therefore asks `to_regclass` for the whole list in one query — which
needs no privilege at all and answers NULL rather than raising — and issues a
`CREATE` only for what is missing. **The CREATEs stay and must stay**: `node
server.js` against an empty local database, which is what the default connection
string is for, has no script to have been run and builds its own schema exactly
as it always did. What changed is only that it stops doing so when there is
nothing to build.

**A `42501` out of `open()` is caught and re-thrown with the answer in it** —
build the schema with `postgres/schema.sql`, and if the objects ARE there check
the search path. It stays fatal, because a failed open has been fatal since
2026-08-28 and this changes what is SAID rather than what happens.

### An index marked `online` is never built in `open()`'s transaction (#876, #882, 2026-11-13)

**The one exception to "a missing object is created or the open fails", and
it is backwards compatibility from 1.0.0 on.** `sts_sessions_subject_band`
(#876) and `sts_sessions_started` (#882, version 32) came after release
1.0.0, on a table a live store already fills. The open created a missing one
with a plain `CREATE INDEX` inside its one transaction — a `SHARE` lock that
held every session write for the build, minutes at a million sessions,
while the start waited — and `sts_app`, which does not own the table, was
refused `STS-STORE-0029`: the 1.1.0 image did not start on a 1.0.0 store
until the owner had run `postgres/upgrade-1.0.0.sql`.

Each is a COST and never a wrong answer — every statement that reads it asks
the same question without it, by a slower plan — so the model marks both
`online` (`driver: #{…, online: true}` in `models/persistence/*.tsp`) and
`persistence/online_indexes.js` settles them AFTER the open commits:

* `open()` leaves a missing online index out of its CREATEs, and asks inside
  its transaction which are missing or INVALID (`pg_index.indisvalid` — a
  dead `CREATE INDEX CONCURRENTLY`) and whether this role owns the table.
* **Not the owner** (the product split): start, and log `STS-STORE-0172`
  once, naming the indexes and the upgrade script.
* **The owner**: build in the background, not awaited, on a
  `pool.dedicated()` connection outside every transaction —
  `pg_try_advisory_lock(876, hashtext('sts-online-index-build'))`, the
  validity asked again under it, an invalid one `DROP INDEX CONCURRENTLY`,
  then `CREATE INDEX CONCURRENTLY IF NOT EXISTS` (the upgrade script's text,
  `tests/postgres_schema.js` holds the two lists equal). A process that does
  not get the lock leaves it to the one that did — an index still being
  built reads as invalid, and only the lock holder may drop one. A failure
  is `STS-STORE-0173`; `close()` ends the connection, and the next start
  rebuilds what that left invalid.
* **MariaDB**: `open_mariadb.open(pool, log, online)` leaves the online index
  to the driver, which sends `ALTER TABLE … WAIT 5 ADD INDEX IF NOT EXISTS …,
  ALGORITHM=INPLACE, LOCK=NONE` in the background: InnoDB builds it without
  blocking writers, and `WAIT 5` bounds the metadata lock so a long
  transaction cannot queue every write behind it. An account that may not
  alter is `STS-STORE-0172` naming `mariadb/upgrade-1.0.0.sql`.

**Not a schema version.** Every open still records version 32, as it does
while an advisory step (`STS-STORE-0083`) is owed: the version is the shape
the tables answer to, and these indexes change no answer. A version 33 would
cost a MariaDB twin and leave the owner's script, which records 32, a
version short. **A future index on a table a live store fills is `online`
too**, and owes its line in the next release's upgrade script.
`tests/online_session_indexes.js` holds all of it against a `pg` double.

### A schema of its own, and the search path that goes with it

The tables are in a schema called `sts` rather than in `public`, for one reason:
**a schema is where `CREATE` is granted**, so "read and write the rows and do not
change the shape" is expressible as `USAGE` without `CREATE` on a schema this
service owns, without touching a `public` that every database has. The script
sets `search_path` on the DATABASE, so every role that connects finds the tables
and this driver goes on naming them unqualified — which is what keeps it a
driver for PostgreSQL rather than for this stack.

**The default `"$user", public` would have been a trap and not an error**: the
owner is called `sts` and so is the schema, so the owner would have found the
tables through `"$user"` and `sts_app` would not.

### Two copies of the DDL, and what pays for them

`tests/postgres_schema.js` reads `postgres/schema.sql` and this module's
exported `SCHEMA`, and fails on a `CREATE` either one has and the other does
not, on a schema version they disagree about, on a grant to the application role
that is not exactly those four verbs, and on the role name having moved in one
of the three files that spell it. Without it, a column added here and not there
gives a database one column short and a service that is not allowed to add it —
arriving at a person as a permission error naming neither the column nor the
file.
## ENCRYPTION BELOW THIS DRIVER IS THE OPERATOR'S LAYER (2026-09-12)

**This directory encrypts nothing.** What arrives sealed arrives sealed —
`keystore.seal()` is applied by the modules that own the values, above the
driver — and everything else is written as it was handed over. So the directory
entries, the realms, the settings and (in development mode) the lot are
plaintext in whatever store is configured, and the answer to *encrypt the rest*
is underneath: LUKS or an encrypted ZFS dataset under `PGDATA`, a cloud disk
with a customer-managed key, or one of the forks that has TDE — community
PostgreSQL has none.

`docs/v1.3.x/encryption-at-rest.md` is the whole argument, including what column-level
encryption misses that block-level does not (the WAL, spilled sorts, `pg_dump`
output, replicas, query logs) and why a key-encryption key kept in a file
must not sit on the same unencrypted disk as the database (the compose stack
keeps none since #254: its key is OpenBao's Transit key, `openbao/CLAUDE.md`). **One fact from it
belongs in a reader's head before they get there**: there is ONE
key-encryption key for the service, not one per trust realm, so a realm is not a
cryptographic boundary at rest — `common/CLAUDE.md` carries that argument beside
`keystore.js`.


## THE DATABASE PASSWORD DOES NOT HAVE TO BE IN THE CONNECTION STRING (2026-09-12)

`persistence.databasePasswordProvider` reads it from the five places
`common/secrets.js` already reads the key-encryption key from — a mounted file,
AWS Secrets Manager, Google Secret Manager, Azure Key Vault, HashiCorp Vault —
and by default out of the SAME file or secret, told apart by a field. That
module owns *what the password is* and this one owns *where it goes*.

**`start()` SPLIT IN TWO FOR IT, AND THE SPLIT IS A FUNCTION RATHER THAN AN
`await`.** Reading a secret is a network call to somebody else's service and the
pool is built synchronously out of a finished string, so the string has to be
resolved first — the same ordering `keystore.start()` has with its own secret.
What decided the shape is the driver-load `try`: a rejection raised inside the
promise chain is caught at the foot of this file and wrapped in *the store could
not be read*, which for a missing `pg` package is the sentence twice — exactly
what the comment on that catch says not to do. So `resolveDatabaseUrl()` runs
BEFORE `openStore()`, which is the old body under a new name.

**IT IS INJECTED INTO THE STRING AND NOT PASSED BESIDE IT, AND THAT IS `pg`'s
DOING.** `ConnectionParameters` does `Object.assign({}, config,
parse(config.connectionString))` — everything parsed out of the string wins over
an explicit field — and `pg-connection-string` returns `password: ''` as an own
property even for a string that carries none. So a `password` passed beside a
`connectionString` is silently overwritten with the empty one, and there is no
arrangement of those two options that works.

**`encodeURIComponent` FIRST, WHICH LOOKS LIKE FUSSINESS AND IS NOT.**
`URL.password = value` percent-encodes the userinfo set and leaves `%`, `&` and
`+` alone; `pg` then runs `decodeURIComponent()` over what it finds. A password
containing a `%` therefore arrives mangled, or throws `URI malformed` inside the
driver. Encoding first and letting the setter pass the escapes through
round-trips every byte, and `tests/database_password.js` asserts it **through
`pg`'s own parser** for every character that has ever caused this.

**A PASSWORD ALREADY IN THE URL IS REPLACED** and the log says so without saying
what with; two passwords for one connection is a question with no good answer,
and the configured provider is the one somebody chose deliberately. **A string
in libpq's keyword/value form is REFUSED** rather than dialled without the
password somebody configured: `pg` accepts that shape and this cannot edit one
safely.

**A FAILED READ IS FATAL**, through the same path an unopenable store takes —
a process told where the password lives that carried on with the one in the URL
would be ignoring the configuration that exists to keep it out of the URL.
`describeDatabase()` reports WHERE it came from and never what it is, which is
the Password row on `/admin/persistence`.

**A PROCESS THAT IS NOT THE SERVICE DIALS THE SAME WAY (#213, 2026-09-26).**
`databaseConnection()` answers `{ url, verifyTls, tlsCa }` —
`resolveDatabaseUrl()`, `verifiesDatabaseTls()`, the one reading of
`persistence.databaseTlsRejectUnauthorized` that `openStore()` and
`describeDatabase()` now use too, and `databaseTlsCa()` (2026-10-12) — for an out-of-process tool to hand
`persistence_postgres.create()`. Its first caller is the install-time risk
loader (`risk/risk_install.ts`), which dialled `STS_DATABASE_URL` alone and so
could not sign in to any shipped stack. **A tool that dials the database
calls this rather than copying the injection**, because the encoding above is
exactly the kind of detail a copy gets wrong. Requiring this module does not
open anything (only `start()` does), so a CLI may load it.


**READ AGAIN WHILE RUNNING SINCE #2220.** A password rotated in the secret store
used to need a restart of every node. Now each process reads it again every
`persistence.databasePasswordRefreshS` (the per-process job
`persistence.database-password-refresh`, registered by `start()`) and at once
when the database refuses a login (28P01, 28000, MariaDB's 1045 — seen as
tarn's `createFail` on the writer's pools, at most every 30 s), and a changed
string is handed to the driver's `useConnectionString()`. **That replaces
Knex's `client.connectionSettings` on the writer's pools** (`StorePool.
setConnectionString()`), which Knex dials every new connection with — pooled
and dedicated alike — and leaves open sessions alone. Not a connection
FUNCTION: Knex resolves a function lazily in the pool only, and
`acquireRawConnection()` (the LISTEN and liveness connections) would read an
unset value. Rotating the password AT the database stays the operator's or the
secret store's job (OpenBao's database engine), and the old one must outlive a
refresh interval there. The global tier's password is still read at start
only.
## THE `ldif` STORE HAD STOPPED WRITING THE DIRECTORY (fixed 2026-09-12)

The journalled flush (2026-09-08) hands the driver `all: null` when it knows
which DNs moved, which is right for `postgres`. The `ldif` driver writes a WHOLE
FILE per touched realm and read `change.all.get(realmId)` to do it — so every
flush that named its DNs failed with *Cannot read properties of null (reading
'get')*, was logged, and was retried on the next change, which failed the same
way. The service answered correctly out of memory the whole time and the file on
disk stopped moving: in `ldif` mode, anything written to the directory by a
writer that named its DN was lost at the next restart.

**Nothing saw it** because `tests/appconfig_persistence.js` fills the directory
slot with a stub that never names a DN, so every flush it drove took the
full-walk path. `tests/truststore_persistence.js` found it by writing a real
entry through the real directory and reading it back from a second process.

`flush()` now builds the snapshot for the TOUCHED realms only when the driver is
`ldif`, which keeps the journal's saving for every realm nothing happened in.

**AND THE DIRECTORY NOW CARRIES THE CLIENT TRUSTSTORE'S RUNTIME ANCHORS**, in
`ou=trustAnchors` in the default realm — so "the embedded directory persists"
includes them. `tls/CLAUDE.md` argues it.

## TIERS: A CELL'S STORE IS TWO DATABASES (#98, 2026-09-28)

**A service deployed as cells** (`common/cells.ts`, `cells.id` set) keeps its
store in two places per cell, and this directory is where the split lives.
The design and its decisions are issue #98's body; this section is the part a
maintainer of this directory has to know.

| Tier | Where | What |
|---|---|---|
| GLOBAL | one writer for the service (`persistence.globalDatabaseUrl`), read from this cell's replica (`…ReadUrl`) | realms, settings, signing keys and the certificate authorities, the shared cluster secrets, the used-assertion history, the transaction registry (`sts_transactions`, #2447), the routing index, applications, policies and the other configuration entries, and the minted stores `tiers.js` lists as global |
| CELL | this cell's own database (`persistence.databaseUrl`) | the people homed here and their devices, group membership of those people, and everything this cell mints — sessions, codes, tokens, deliveries, the audit log, risk history, the cluster's membership and leases |

**`tiers.js` IS THE ONE PLACE A STORE'S TIER IS DECIDED, AND EVERY STORE IS
IN IT.** A directory entry's tier comes from where it sits (below `ou=users`
is a person, cell tier; a device by its owner's kind; a group is SPLIT — its
definition global, its person members in their cell — `splitGroup()` and
`joinGroup()`); a minted store's from its handle, listed global or cell by
name. `tests/cell_tiers.js` reads every `persist:` in the tree and fails on
one in neither list: a default tier would be a default answer to a residency
question, and the wrong default is a person's data in another country with
nothing failing. **The scan reads LITERALS**: a handle passed as a constant
is invisible to it. `passkey_report.baseline` and `passkey_report.changes`
(#942) are declared that way, are in neither list, and are sealed for the
cell tier only through `tierOfHandle()`'s unclassified fallback; #1109's
`passkey_report.history` is written as a literal for that reason and is
listed. A GLOBAL minted store is the exception that is argued beside
its name — configuration, a revocation every cell must see, or a replay set a
CLIENT chooses the keys of (a DPoP `jti`, a Kerberos authenticator), which a
per-cell set would accept once per cell.

**`persistence_tiered.js` IS THE DRIVER THE SERVICE SEES**, with the postgres
driver's whole interface: the cell driver's methods bound by default (the
cluster is the cell's), the global ones over them, and the directory and the
minted rows split row by row. Three things it does beyond routing:

* **The routing index** (`sts_cell_routing`, schema version 11) is kept at the
  flush, the one place every person passes: a person written for the first
  time claims their login name and entryUUID as keyed digests
  (`common/cell_routing.ts` makes them), a delete releases both, and a claim
  answered with another cell is counted (STS-CELL-0020) rather than failing
  the flush — creation paths claim first, and this is the race that check
  cannot close. The index remembers every live sign-in name, the filing
  name and each `stsPseudonym`, and a rename releases the names that left.
  A pending verification address is absent from it.
* **A projected entry is never written here** (origin `projection:<home>`,
  `common/cell_sessions.ts`); a change to one is handed to the sessions module,
  which sends it home. `persistence.materializeEntry()` is how a projection
  enters the directory without becoming a row: `restoring` set and the shadow
  advanced, exactly as a replicated entry is applied.
* **What is not atomic across the two databases** is said in its header: a
  flush touching both tiers is two transactions, global first, and a failure
  between them is written by the next flush because the shadow only advances
  on success. A global write is not fenced by the cell's membership.

**THE EXPIRY PURGE FOLLOWS THE ROWS (#360).** `purgeExpiredMinted()` runs in
both databases. `'expired'` names no handle, so each database deletes its
own rows; a `'stale'` batch's handles are split by `byHandleTier()`, as a
minted write is. It had been the cell driver's method — an unlisted method is
bound to the cell — so a global store's expired rows stayed in the global
`sts_minted`, refused at every read and never deleted.

**AN ORPHAN IS JUDGED AGAINST THE GLOBAL REGISTRY, IN BOTH DATABASES.** The
realms are global (`loadRealms` is a global method; the conversion moves
`sts_realms`), so a cell's own `sts_realms` is empty or the snapshot the
conversion left. The postgres clause used to ask the database it ran in, and
in a cell that made every row of a realm created after the conversion an
orphan: its sessions and tokens were deleted an hour after they were
written. The tiered driver reads the global realms first and hands the list
to both tiers (the postgres driver's `realms` option); when the registry
cannot be read, neither tier purges an orphan.

**EACH TIER IS PURGED BY A JOB OF ITS OWN, AND THE GLOBAL ONE BY ONE CELL
(#695, 2026-11-04).** #360's purge sent one call to both databases through
`Promise.all` with one `limit` and summed the counts: a batch could delete
twice the limit, `purgeKind()`'s short-batch stop test was asked of the sum,
an unreachable global database rejected the whole call and lost the cell's
count with it (and the kinds after it in the run were never tried), and —
the job being a `cluster` job and a cell being a cluster — every cell's
leader purged the one shared global `sts_minted`. Now:

* the purge names a tier (`options.tier`, consumed by the tiered driver), so
  a batch's limit, its count and its stop test are ONE database's;
* `persistence.minted-expiry-purge` purges this cell's database, and
  `persistence.minted-expiry-purge-global` the global one — the latter in
  `tiers.js`'s `GLOBAL_JOBS`, so its run is claimed under
  `scheduler.run.global` in the global database. **Which cell purges the
  global tier is whichever wins that claim for the slot** (the run id is the
  same digest in every cell): the cells design names no owner of the global
  tier, and a lease follows the cells that are alive where a configured
  owner would stop purging when its cell went. The argument is at the
  constants in `persistence_minted.js`;
* each KIND is settled on its own: a run tries all three, reports every
  count, and fails once with its tier's code — STS-STORE-0065 for the cell's
  (or the only) store, STS-STORE-0162 for the global tier's. The cell's
  orphan kind still needs the global registry, so with the global database
  down it is the one kind that fails there; the cell's expired and stale
  rows are deleted and counted;
* asked with no tier, the tiered driver still asks both, each with the whole
  limit, settled separately: a failure rejects carrying the other's count as
  `removed` and the failed tier as `tier`. Nothing batching calls it so.

A single-database store is untouched: no tier is named, the global job is
off ("this store has no global tier"), and the one job purges the one
database as it did. `tests/cell_tiers.js` and `tests/minted_persistence.js`
(6c) hold it.

**AN UNREADABLE GLOBAL REGISTRY SKIPS THE ORPHAN CHECK; IT DOES NOT FAIL THE
RUN (#1313, rcbj, 2026-11-04).** Until then the cell's run was recorded
failed (STS-STORE-0065) every five minutes of a global outage although its
expired and stale rows had been deleted. The tiered driver now marks the
refusal (`registryUnreadable`, no tier asked — still no deleting on a
guess), `purgeExpired()` lists it under `skipped` rather than `failures`,
and the job's run SUCCEEDS with `orphanCheck: 'skipped'`, the outage's
skipped-run count (`orphanSkippedRuns`) and a `why` the scheduler writes on
the run row (`cluster/CLAUDE.md`, *A success may say why it did less*).
STS-STORE-0164 is logged once when the skipping starts and one info line
when the check is made again, with how many runs skipped it — per tier, in
the process that ran them (the no-per-event-failure-logs rule). A failure
of the tier's own deleting still fails the run, its message naming the
skip as well.

**THE TOMBSTONE SWEEP IS PER TIER TOO (#1313).** `purgeTombstones()` was
the last purge the tiered driver sent to both databases through
`Promise.all`: a down global database lost the cell's count, and every
cell's leader swept the shared global `sts_minted`. It takes
`{ tier, limit }` now, with `purgeExpiredMinted()`'s rule — one database
when a tier is named, the limit that database's, the two settled apart when
none is (`removed`, `tier` on the refusal). `persistence.tombstone-purge`
sweeps this cell's database in batches of 5000, at most 20 per run, with
its own short-batch stop test (STS-STORE-0055); the new
`persistence.tombstone-purge-global` is in `GLOBAL_JOBS` and sweeps the
global one the same way (STS-STORE-0165). They are a pair of their own
beside the expiry pair, not folded into it: another schedule (ten minutes
against five), another rule (the retention alone, against three kinds and
an orphan grace) and a failure code of their own since #46 — folding would
change a cadence nobody asked to change and put two failures under one
code. The postgres and portable statements take the limit as the expiry
purge's do (ctid; MariaDB's `DELETE … LIMIT`). **A single database is
bounded the same way since #1315 (rcbj's decision)**: no tier is named, the
limit is, so it too is swept in batches of 5000, at most 20 a run, and a
backlog larger than that waits for the next run rather than one statement
holding its locks. The STS-STORE-0165/0055 line quotes the database's own
error once (the tiered driver's refusal carries it as `cause`). `tests/minted_persistence.js` (6d) and
`tests/cell_tiers.js` hold it.

**TWO CHANGE LOGS, TWO FOLLOWERS.** `persistence_replication.js` is a factory
since #98: the module's own exports are the instance for the process's main
log (the cell's, or the only one), and `persistence.js`'s `coordinate()`
builds `createReplication('global')` on the global driver itself, so its own
rows are skipped by the origin the global driver stamps. Its pull and trim
jobs carry `global` in their ids. **Each follower starts from the head its
own log had when the store opened, before any restore read (#619).** The
two sequences are not comparable: a cell seq is never the global floor. A
change committed on either log during the restore is above that log's mark
and is applied; one the restore already read is applied again by reading
the current row. The two may pull at once; the one thing they
share, `persistence_minted.js`'s page prefetch, never answers across them
because a handle is in exactly one tier. **The read barrier waits on the
cell's log only**: a global change made in another cell arrives after the
replica's lag, which `/admin/cells` shows — a barrier on it would put a
cross-region round trip on every request, which #98 D3 declined.

**THE READ POOL.** `persistence_postgres.js` takes a `readUrl`: every
statement that only reads (the restore, the change log, the row a change
points at, the routing lookups) goes to it, and everything that writes, locks
or claims stays on the writer. A change row and its data row are read from the
same replica, which replays the writer's commits whole and in order, so a
pointer is never read ahead of what it points at.

**A GLOBAL JOB RUNS IN ONE CELL, NOT IN EVERY CELL.** A cluster job claims its
run in its cluster's database, and a cell is a cluster — so a job whose work
is the global tier's (a realm signing-key rotation, the krbtgt key, a SPIFFE
authority, the OpenID Federation key, a client secret's expiry, the global
used-assertion purge; `tiers.js`'s `GLOBAL_JOBS`) claimed there would run once
per cell. In multi-cell mode the scheduler claims those runs under
`scheduler.run.global` (`tiers.GLOBAL_RUN_SCOPE`), and the tiered driver keeps
that scope in the global database (`claimTierOf()`); `purgeClaims()` runs on
both. A new job that writes global state belongs on that list.

**SO IS THE CLAIM OF THE START THAT WRITES THE ROOT'S REVOCATION LIST (#3228)**
(`tiers.ROOT_REVOCATIONS_SCOPE`): it writes the service's own row.

**AND `pki.js`'s BUILD CLAIM IS THE GLOBAL TIER'S TOO (2026-11-14)**
(`tiers.PKI_BUILD_SCOPE`, `pki.build`). Every certificate authority row is
`sts_keys`, a global table, so the builders `oneBuildInTheCluster()` must
exclude are every cell's. Kept in the cell's database it excluded one cell's
processes only, two cells each built a branch of one realm, and the row's
first-writer-wins merge was the only arbiter: GitHub Actions run 43642810770's
`cells` mode published two Intermediates, two JOSE and two XML Signing CAs of
one name in three realms (`sts_pki_distribution_points`). A new claim scope
that guards a write to a global table belongs in `GLOBAL_CLAIM_SCOPES`.
`tests/cell_tiers.js` (`pkiBuildClaim()`).

**SEALING BY TIER.** A cell-tier minted row is sealed under the cell's own
key-encryption key (`keys.cellKek*`, `keystore.seal(…, 'cell')`), which lives
only in the cell's region and has no fallback; `keystore.open()` tries the
cell key and then the service key, since AES-GCM's tag makes the wrong one
fail rather than answer. Single-cell mode seals everything under the service
key, as it always did.

**WHAT A CELL REFUSES AT START** (`checkCells()`): inconsistent cell settings
(STS-CELL-0001), a store that is not postgres or no global database (0002), no
cell key in product mode (0003), keys that are not persisted or no operator
key-encryption key (0004 — every cell must sign with the same realm keys, #98
D8), and no `global.publicBaseUrl` (0005 — a relayed request reaches the
owning cell under a private name).

### Converting a single-cell store (#98, 2026-09-28)

**`cell_convert.js` turns a single-cell deployment's database into a cell,
ONCE** — `node persistence/cell_convert.js [--dry-run]`, run in the image and
configured exactly as the cell it becomes (`cells.id`, the cell's
`databaseUrl` pointing at the old database, the global database built empty,
the service KEK). It dials both through `databaseConnection()`,
`globalDatabaseConnection()` and the driver's `dialOptions()`, and holds the
KEK through `keystore.start()`, which also proves that key opens the stored
key sets — a routing digest under the wrong key would route nobody.

**IT WRITES WHAT THE TIERED DRIVER WOULD HAVE.** Every row of the tables
whose methods are in `GLOBAL_METHODS` moves (realms, appconfig, keys, used
assertions, cluster secrets), the directory is split by
`tiers.directoryTierOf()`, a group into its `splitGroup()` halves (a cell half
that is empty is DELETED, as `splitChange()` deletes it), a minted row moves
when `mintedTierOf()` says global (an unclassified handle stays, as
`byHandleTier()` keeps it), and a `scheduler.run.global` claim moves. The
routing index is backfilled through `persistence.routingDigest()` — the one
digest, now also the one the tiered driver is built with — from
`persistence_tiered.loginNameOf()` and `uuidOf()`, so a backfilled row is the
row `indexPeople()` writes. Rows are copied verbatim, jsonb as parsed values
and timestamps as UTC text; nothing is re-sealed (`keystore.open()` falls back
to the service key). `sts_risk_*` is only ever counted.

**COPY, VERIFY, THEN DELETE**, one transaction each on the global and then
the cell database, so the only states a failure leaves are *not started*
(global empty), *copied* (global holds exactly the cell's realms and keys: a
re-run copies again and finishes) and *converted* (the cell holds no realm and
no key: nothing moves, a missing index row is claimed, exit 0). A global
database whose realms or keys differ, or whose index names another cell, is a
second source and is refused (STS-CELL-0203); STS-CELL-0200 to 0209 are its
codes.

**THE CHANGE LOGS ARE NOT COPIED.** Nothing runs across a conversion, and a
process that starts restores the tables and follows each log from its end —
so the global database's `sts_changes` and `sts_change_readers` start empty,
and the old deployment's readers and nodes in the cell database are dropped
by the next trim and the dead-node purge like any dead node's.

`tests/cell_convert.js` holds the rules over two in-memory databases;
`tests/tools/rehearse-cell-conversion.sh` rehearses it against real
PostgreSQL (`tests/CLAUDE.md`).

## THE BULK IMPORT AND THE ATTRIBUTE POLICY (#396, 2026-10-19)

`requirementFor()` reads the realm's `ou=attributePolicies` and
`ou=attributeDefinitions` rows from the store (and the default realm's
profile), as `languageFor()` reads the locale policy, and installs them into
`common/attribute_policy.ts` read-only. In a product-mode realm a record
without a value of a required attribute is refused (STS-LDAP-0163) in
`candidateOf()`; nothing is derived, as at an LDAP add. Where the person
editor cannot be loaded in this process the policy keeps every stored name
rather than dropping one it cannot check (`offeredNames()`), so the import
never requires LESS than the realm says.

## properties.js: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`PersistenceProperties` (`properties.js`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.
