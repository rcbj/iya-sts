// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence/persistence.js
//
// ---------------------------------------------------------------------------
// THE ONE PLACE THIS SERVICE WRITES ANYTHING DOWN, AND THE FIRST TIME IT EVER
// HAS.
//
// Every other document in this repository said, in one wording or another,
// that this service "persists nothing at all" and that everything is gone on
// restart. That was true until 2026-08-27 and it is not true any more. What
// changed is bounded and worth stating exactly, because a half-remembered
// version of this sentence is worse than either version of it:
//
//   * THE EMBEDDED DIRECTORY persists — every entry under every realm's base,
//     which is to say people, groups, applications, federation relationships
//     and the SPIFFE registry, because in this service those four registries
//     ARE directory entries and nothing else.
//   * THE TRUST REALM REGISTRY persists — the rows, their names and their
//     per-realm overrides.
//   * THE RUNTIME APPCONFIG OVERRIDES persist — the top of `config.js`'s five
//     layers, the one a console Save or `POST /admin-api/config/set` writes.
//
// AND IN DEVELOPMENT MODE NOTHING ELSE DOES. Sessions, access tokens,
// authorization codes, pre-authorized codes, SAML artifacts, Kerberos tickets,
// replay caches, statistics and the audit log are in memory and gone on
// restart, and that is deliberate rather than unfinished: a development-mode
// signing key is regenerated on every start, so an issued credential that
// outlived the process would be a token signed by a key that no longer exists.
//
// **THAT PARAGRAPH WAS THE WHOLE STORY UNTIL 2026-09-06 AND IS NOT ANY MORE.**
// In PRODUCT mode on a postgres store the signing keys are kept (sealed, in
// `sts_keys`) and so is what this process MINTS (`persistence_minted.js`);
// and since 2026-09-13 the used-assertion history persists in every store and
// both modes (`common/used_assertions.js`). `persistence/CLAUDE.md`'s *The
// sentence this directory reverses* is the exact current wording, and
// `docs/v1.3.x/persistence.md` the operator's.
//
// ---------------------------------------------------------------------------
// WHY THIS IS NOT A node-ldapjs FEATURE, WHICH IS THE FIRST QUESTION ANYBODY
// ASKS.
//
// It cannot be. `ldapjs` is a PROTOCOL library: a BER codec, a client, and a
// `Server` that parses an operation and routes it to a handler you wrote. It
// ships no storage of any kind and never has.
// (`node-ldapjs/lib/persistent_search.js` is the LDAP *persistent search*
// change-notification control — the name is a trap, and it is about telling a
// connected client that something changed, not about a disk.) The store in this
// service is ours and always was: `ldap/ldap_server.js`'s `const entries =
// realms.map()`, a Map of normalised DN to `{dn, attributes, createdAt,
// modifiedAt, origin}`.
//
// THE ALTERNATIVE WAS A REAL DIRECTORY, AND IT WAS REFUSED. Standing up
// OpenLDAP beside this service and proxying to it would give persistence for
// nothing — and would end the service. This directory is schemaless on
// purpose, accepts any bind, creates a person on first sight of any name in any
// protocol, and is written into DIRECTLY by six other modules
// (`admin_stats.js`, `applications.js`, `federation.js`, `spiffe_registry.js`,
// `scim.js`, `group_claims.js`) as ordinary function calls. Against slapd every
// one of those becomes a network round trip against a schema that would refuse
// half of what they write. So: the store stays ours, and it learns to write
// itself down.
//
// ---------------------------------------------------------------------------
// THREE MODES, AND THE MIDDLE ONE IS THE ONE MOST PEOPLE WILL USE.
//
//   memory    What this service has always done. Nothing is written, nothing
//             is read, and this whole directory is inert. THE DEFAULT, so a
//             run that says nothing about persistence behaves exactly as every
//             run before 2026-08-27 did — including every job in the parent
//             project's test suite, which is why none of them had to be told
//             about this.
//   ldif      LOCAL DEVELOPMENT, where there is no database and nobody wants
//             one. Each realm's directory is an RFC 2849 LDIF file in the data
//             directory, the realm registry and the appconfig overrides are
//             JSON beside them. LDIF rather than a JSON dump of our own
//             invention because the file is then something else can read:
//             `ldapadd -f`, `slapadd`, a diff in a review, an eyeball.
//   postgres  THE SHARED STORE. One row per entry, keyed by (realm, normalised
//             DN), attributes as JSONB. This is the mode that is also the first
//             half of the scalability work — see THE SEAM below.
//
// ---------------------------------------------------------------------------
// THE WRITE PATH GOES THROUGH ONE FUNCTION, AND THAT IS THE WHOLE REASON THIS
// IS SAFE TO ADD TO A FILE OF 6,500 LINES.
//
// `ldap/ldap_server.js` already required every writer to call
// `touchDirectory()` — the rule is stated at length above that function and
// exists because a reverse index of group membership goes stale otherwise. So
// there is already ONE choke point that every add, modify, delete, modifyDN,
// attribute append and typed delete in this service passes through, already
// documented, already enforced by prose, and already the thing a new writer is
// told to call. This module hangs off it.
//
// The alternative was to instrument the fifteen-odd writers individually with a
// "this DN changed" call. It would be more precise and it would be forgotten:
// a new writer that forgets `touchDirectory()` produces a stale groups claim,
// which is bad; a new writer that forgets `persist(dn)` produces an entry that
// is in the directory until the process restarts and then is not, which is
// worse and takes a day to find. One rule, already written down, already being
// followed, is worth more than a more precise one nobody remembers.
//
// WHAT THE CHOKE POINT COSTS IS THAT IT DOES NOT SAY WHICH ENTRY CHANGED, and
// the answer is a DIFF. This module keeps a shadow of what it last wrote — one
// string per entry — and on each flush compares the live stores against it.
// That produces exactly the upserts and deletes a database wants, catches an
// entry a writer changed in place, and catches a realm going away (its whole
// store is dropped by `realms.map()`'s purge, so there is nothing left to walk;
// the shadow is where the rows-to-delete come from).
//
// ---------------------------------------------------------------------------
// WHEN THE FLUSH HAPPENS, AND WHY THE TWO MODES ANSWER DIFFERENTLY.
//
// Both modes schedule; they differ only in the delay.
//
//   postgres  Delay 0 — a `setTimeout(…, 0)`, so every change made while
//             handling one request coalesces into ONE transaction that runs
//             the moment that request's synchronous work is done. That is
//             write-through at the granularity anybody actually cares about,
//             and it is what stops a bulk SCIM import or a realm build from
//             becoming one transaction per entry.
//   ldif      Delay `persistence.writeDelay`, 1500ms by default, because the
//             unit of writing there is a whole FILE. A realm build writes
//             thirteen entries; three of those in one file rewrite is the
//             point of the delay.
//
// And both flush on the way out: SIGTERM and SIGINT are trapped in
// `server.js`, which calls stop(). A `docker kill -9` is not, and cannot be —
// what that costs in postgres mode is nothing, and in ldif mode it is up to
// `writeDelay` milliseconds of writes.
//
// A FAILED WRITE IS LOGGED AND REPORTED AND NEVER THROWN — and, since
// 2026-09-29 (#351), in postgres mode NEVER ACKNOWLEDGED. The service keeps
// answering out of memory, `GET /admin/ldap/service` and `/admin/persistence`
// both carry the error, and the write is retried on its own with a backoff
// (`retryAfterFailure()`), its journal put back (the shadow is only advanced
// on success). What changed is the request whose change was in the failed
// write: it was answered with its success before the flush ran, so a process
// that died before the retry lost a change its client had been told was
// done — ~600 deleted people came back on testidp. A request that changed the
// store is now answered only once that change has COMMITTED, and 503 (an LDAP
// operation `unavailable`) when it did not: `cluster/cluster_barrier.js`'s
// rule 2, which `answersAfterCommit()` turns on for every process on a
// database store (postgres or MariaDB, `store_modes.isDatabase()`).
// This file's old argument against refusing — "a database outage would take
// down sixteen protocol families that do not need a database" — is answered
// by what is refused: a request that WROTE, which a database outage cannot
// make durable; a read is still answered from memory. ldif keeps the old
// behaviour, because its write is a file on a debounce.
//
// ---------------------------------------------------------------------------
// TWO INVERTED HOOKS, AND EACH PASSES RULE 3e's TEST INDEPENDENTLY.
//
// Rule 3e says a slot is what you reach for when a require would close a cycle
// or move a route, and that a sixth must not be added by analogy. There are two
// here and neither is an analogy:
//
//   * `config.setOverrideStore()`, filled below. This module READS
//     `persistence.mode` and four other settings through `config.value()`, so
//     it requires `config.js`. A require back — so that `setOverride()` could
//     write the override down — closes that cycle, and node answers a cycle
//     with a half-initialised module whose exports are `undefined`. The symptom
//     would arrive later as "persist is not a function" from inside a console
//     Save.
//   * `persistence.setDirectory()`, offered below and filled by
//     `ldap/ldap_server.js`. This one is about ROUTE ORDER rather than a cycle:
//     `ldap_server.js` registers the `/admin/ldap/*` console pages at its
//     require time, and this module is required at #4a — far above `admin.js`.
//     A require from here would drag those routes to the front of the express
//     router, which is the exact failure rule 1 exists to prevent.
//
// `realms.js` is a PLAIN REQUIRE in the ordinary direction, and it is worth
// saying why it is not a third slot: that module requires only `config.js`,
// `error_codes.js`, `async_hooks` and bunyan, it registers no route at all, and
// it does not require this one
// — so a require of it here closes nothing and moves nothing. It fails rule
// 3e's test in both directions, which is what makes it a require. What it needs
// FROM here — "a realm changed, write it down" — arrives through
// `realms.onChange()`, which is an event this module subscribes to rather than
// a slot that module offers.
//
// ---------------------------------------------------------------------------
// THE SEAM IS CLOSED (2026-09-06).
//
// This block said the module was persistence and NOT coordination — two
// processes against one database each held their own copy and neither saw the
// other's until it restarted — and that nothing LISTENed to the driver's
// notification yet. `persistence_replication.js` closed it: a change log
// written inside each transaction is the contract, `LISTEN`/`NOTIFY` is only
// latency, and the appliers below reconcile every process — request workers
// and, since #46, other containers. `persistence/CLAUDE.md` (*The seam is
// closed*) argues it.
// ---------------------------------------------------------------------------

const path = require('path');
// Node's event-loop delay sampler and its monotonic clock (#351): see
// startLagMonitor() and checkRenewalTiming().
const perfHooks = require('perf_hooks');
const performance = perfHooks.performance;
const bunyan = require('bunyan');
const config = require('../common/config');
// The keystore, so this module can hand it the driver the moment one is open.
// A LEAF (rule 3) that registers no route; it requires `config`, `crypto`,
// `mode` and `secrets` and none of them requires this module back.
const keystore = require('../common/keystore');
// WHERE A SECRET COMES FROM (2026-09-12). A LEAF (rule 3) requiring only
// `config` and its own logger, and this module reaches it for ONE thing: the
// database password, when a deployment keeps it in the same place it keeps the
// key-encryption key rather than in the connection string. `keystore.js`
// already requires it for the key itself, so this is a second reader of one
// mechanism rather than a second mechanism.
const secrets = require('../common/secrets');
// WHAT THIS PROCESS MINTED, in product mode. A LIBRARY (rule 3) that registers
// no route and requires this module for nothing — it is HANDED the driver
// below, the way `keystore.setStore()` is, so the two can be tested apart.
const minted = require('./persistence_minted');
// THE USED-ASSERTION HISTORY (2026-09-13): every RFC 7523 and RFC 7522
// assertion this service has accepted, persisted in EVERY store and both modes
// rather than as minted state — see that module's header for why. A LIBRARY in
// `common/` that requires `config`, `realms` and `error_codes` and nothing that
// requires this file, so the require closes no cycle.
const usedAssertions = require('../common/used_assertions');
// SEVERAL PROCESSES AGAINST ONE STORE. A LIBRARY (rule 3), handed the driver
// and the appliers below — it requires this module for nothing, which is what
// lets `tests/replication.js` drive it against a stub with no database.
const replication = require('./persistence_replication');
// The ordinary direction, and the header above argues why it is a require
// rather than a third slot: realms.js requires config.js, error_codes.js and
// async_hooks, registers no route, and does not require this module.
const realms = require('../common/realms');
// A LEAF with no requires: the failure codes on the log lines and the fatal
// refusals below. See common/error_codes.js.
const errorCodes = require('../common/error_codes');
// A LEAF: the per-request phase timers (#820), which the directory flush and
// the commit wait below report into.
const requestPhases = require('../common/request_phases');
// A LEAF: the two shadows below, described to `/admin/caches` (#74).
const cacheRegistry = require('../common/cache_registry');
// THE CLUSTER GATE (2026-09-14, #46). A LIBRARY that is handed the open driver;
// it requires config, the capability table and the error codes, and nothing
// that requires this module back. See cluster/cluster.js.
const cluster = require('../cluster/cluster');
// A LEAF (#2614): which thread this is, and what it had in flight, for the
// event-loop delay report below.
const threadActivity = require('../common/thread_activity');
// A LEAF with no requires: the three-way merge of one directory entry, which
// the postgres driver applies inside its transaction and this module applies
// again to a local write that raced a flush or a replicated row (#46 sec. 3).
const directoryMerge = require('./directory_merge');
const sqlDialect = require('./sql_dialect');
// Which request wrote which key, and what of it the store dropped (#1590's
// smaller option). A leaf: async_hooks and bunyan.
const writeScope = require('./write_scope');
// What each flush and key row asks of the store, counted (#1590 P0).
const storeMetrics = require('./store_metrics');
// WHICH CELL THIS IS (#98). A LEAF (config, error codes, a logger), so a
// require from here closes nothing; it is how start() knows the store is two
// databases.
const cells = require('../common/cells');
// The store over those two databases, and the second change-log follower it
// needs. Both LIBRARIES that register nothing.
const tiered = require('./persistence_tiered');
// The GLOBAL tier's change-log follower (#98): built by coordinate() when the
// store is tiered, null otherwise. The module's own `replication` follows the
// cell's log, which is the only log a single-cell store has.
let globalReplication = null;

const log = bunyan.createLogger({ name: 'sts-persistence' });
config.registerLogger(log);

// The three modes, spelt once. `config.js`'s row for `persistence.mode` carries
// the same list in its `enumValues`, which is the copy a caller is validated
// against; this one is what the code branches on, and the two are checked
// against each other at start() rather than trusted.
/**
 * The persistence modes this module knows: `memory`, `ldif`, `postgres` and,
 * since #677, `mariadb` — the same database store on a second engine.
 */
const storeModes = require('./store_modes');
const MODES = storeModes.MODES;

// ---------------------------------------------------------------------------
// THE DIRECTORY SLOT. See the header — it is a slot rather than a require
// because a require would move two routes.
//
// `ldap/ldap_server.js` fills it at its own require time with three functions,
// and it is validated WHOLE when it is installed rather than member by member
// at each call. A partial one would leave this module able to READ the
// directory and unable to restore it, which is the shape of failure that looks
// like an empty database rather than like a missing function.
// ---------------------------------------------------------------------------
let directory = null;

/**
 * Installs the directory hooks `ldap/ldap_server.js` fills this module with.
 *
 * A slot rather than a require, because a require would move routes. The
 * hooks are validated whole: `realmEntries` and `replaceRealm` are required,
 * and `applyEntry` and `removeEntry` are what coordination needs.
 * @param hooks - the directory's functions
 * @throws when a required hook is missing
 */
function setDirectory(hooks) {
  log.debug('Entering setDirectory().');
  // `applyEntry` and `removeEntry` are NOT on this list, deliberately: they
  // are what cross-process coordination needs, and a build without them is a
  // build that persists correctly and does not coordinate — which is what this
  // service was until 2026-09-06 and is a smaller service rather than a broken
  // one. `persistence_replication.js` checks for them by name and reports the
  // absence instead of failing.
  const needed = ['realmEntries', 'replaceRealm'];
  const missing = needed.filter(function (name) {
    return !hooks || typeof hooks[name] !== 'function';
  });
  if (missing.length) {
    // Thrown rather than logged, and this is the one throw in this file. It can
    // only be reached by a maintainer changing ldap_server.js's call, it is
    // reached at require time so the process has not started serving anything,
    // and the alternative is a service that silently persists nothing.
    throw new Error('persistence: setDirectory() needs ' + needed.join(', ') +
                    '; missing ' + missing.join(', ') + '.');
  }
  directory = hooks;
  log.debug('Leaving setDirectory(). The directory hooks are installed.');
}

// ---------------------------------------------------------------------------
// State. All of it process-wide rather than per realm, and deliberately: this
// module is about the PROCESS's relationship with a disk or a database, and a
// realm does not have one of those. Every per-realm thing here is keyed by
// realm id inside these structures instead.
// ---------------------------------------------------------------------------

// The chosen driver, or null in memory mode and before start().
let driver = null;
// The directory bridge of a windowed worker (#349), or null.
let bridge = null;
// Which mode start() actually ran in. Read rather than re-derived, so that
// "what is this process doing" and "what is the setting set to" cannot
// disagree after a start that fell back.
let activeMode = 'memory';

// WHAT WAS LAST WRITTEN: realm id -> Map(normalised DN -> a string). The string
// is `JSON.stringify(entry)`, which is a cheap and sufficient equality test —
// two entries whose attributes were built in a different order compare unequal
// and produce one redundant UPSERT, which costs nothing and is the only way
// this can be wrong.
const shadow = new Map();

// ---------------------------------------------------------------------------
// AND THE SAME FOR THE REALM REGISTRY AND THE SETTINGS (2026-09-14, #46).
//
// Both were written WHOLESALE — every realm this process held, every override
// it held, and a DELETE of every row that was not in the list. That was exact
// for one process and it is data loss for two: a realm created on node B, then
// any realm change saved on node A before B's row had replicated, deleted B's
// realm across the cluster; a setting written on B was deleted by A's next
// save of any setting. **A SAVE MUST NEVER DELETE A ROW MERELY BECAUSE THIS
// PROCESS'S COPY DOES NOT HOLD IT.**
//
// So each has a shadow — what this process knows the store holds, primed from
// the restore and advanced by every write it makes and every change it applies
// — and a flush writes the DIFFERENCE between the live copy and it: the realms
// whose name, description or overrides moved (each override set or cleared by
// key, merged into the stored row in SQL), the settings set and the settings
// cleared. A DELETE is written only for what this process removed:
// `removedHere` names the realms `realms.remove()` was called for here, and a
// cleared setting is one the shadow says is stored and the live map no longer
// has. A reset-all still clears every stored setting in one process, because
// there the shadow IS the table.
//
// The `ldif` driver writes its whole files, which is right for it: a file
// store is one process's and cannot be shared. Of the delta it reads only
// `kept`, the stored overrides this process refused (#3127).
// ---------------------------------------------------------------------------
// realm id -> JSON of { name, description, overrides }
const realmShadow = new Map();

// Described to `/admin/caches` (#74, rule 3ap): one row per directory entry
// and per realm record this process last wrote. A hit is an entry found
// unchanged, so not written again; a miss is one written.
const shadowCount = cacheRegistry.register({
  name: 'persistence.write-shadow',
  title: 'Unchanged-write shadow',
  description: 'The last copy of each directory entry and realm record this ' +
    'process wrote to the persistence store, so a flush writes only what ' +
    'changed.',
  owner: 'persistence/persistence.js',
  scope: 'realm',
  settings: ['ldap.maxEntries'],
  // STRUCTURAL (2026-09-18): one row per directory entry written, plus the
  // realm's own record, so it cannot outgrow the directory — which
  // `ldap.maxEntries` caps for the whole process.
  maxEntries: function () {
    return Number(config.value('ldap.maxEntries')) + 1;
  },
  bound: 'Structural: one row per directory entry written and one for the ' +
    'realm record, so at most ldap.maxEntries + 1 in a realm.',
  lifetime: function () {
    return 'No expiry: refreshed at each flush, one entry per directory ' +
      'entry and realm written. Empty in memory mode.';
  },
  entries: function () {
    const out = [];
    shadow.forEach(function (rows, realmId) {
      rows.forEach(function (json, key) {
        out.push({ realm: realmId, key: key, validUntil: null,
                   basis: 'until the next write' });
      });
    });
    realmShadow.forEach(function (json, realmId) {
      out.push({ realm: realmId, key: 'realm record', validUntil: null,
                 basis: 'until the next write' });
    });
    return out;
  }
});
// key -> raw value, or null before a restore primed it
let appconfigShadow = null;
// How often each shadow was advanced by this process's own committed write,
// so an applier can tell its read was overtaken by one
// (`applyRealmsRead()`, `applyAppconfigRead()`).
let realmShadowMoves = 0;
let appconfigShadowMoves = 0;
// The realms removed in THIS process and not yet written down.
const removedHere = new Set();

// The three dirty bits. Separate rather than one flag because the three things
// are written to different places and a change to one must not rewrite the
// other two — in ldif mode that would mean rewriting every realm's file
// because somebody changed a log level.
let directoryDirty = false;
let realmsDirty = false;
let configDirty = false;
// DN -> the record that last wrote it, or 0. Stamped in directoryChanged
// and read when the flush groups rows. A background write is 0 and stays
// on the #1391 bisect (#2454).
const directoryWriters = new Map();
// DN -> { realm, json } after the last write, so the next request remembers
// the value it replaced. json is a frozen entry (freezeEntry: the entry's
// keys and a slice of each attribute array, not a serialisation), the
// shadow's JSON string when a restore put that string back, or null when
// the DN was absent. The name stays json: restoreLocal reads both shapes
// (#2454).
const directoryAfter = new Map();
// ---------------------------------------------------------------------------
// THE SETTINGS GENERATION, AND THE FRONT PROCESS CATCHING UP ON IT (found in
// #2019; rcbj, 2026-11-23: "catch up on change").
//
// A realm or a process-wide setting written in a request worker reached the
// front process only at its next change-log pull — the LISTEN/NOTIFY nudge
// on PostgreSQL (sent after the COMMIT, coalesced 25 ms), the one-second poll
// on MariaDB — and the front decides some things BEFORE dispatch, on its own
// copy: `common/forwarded_client_certificate.ts` reads
// `tls.trustedProxyCertificates` and `tls.trustedProxyAddresses` there, and
// so does every other middleware above the pool in `app.js` that reads a
// realm setting. So a proxy's request sent the moment `/admin-api/realms/set`
// answered was decided on the value the write had just replaced
// (`tests/protocol/sts_cert_sign_in_profiles.js` E3, single-node and mariadb).
//
// Two halves, neither a per-request store round trip and neither a timer:
//
//   * THE ANSWER CARRIES IT. `settingsGen` moves wherever a realm row or a
//     setting is marked dirty (`realmsChanged()`, `configChanged()`), and a
//     request worker reads it when a request arrives and again as its
//     answer's headers go: moved, the answer is marked
//     `x-sts-pool-settings` (`request_worker.ts`), and the front process
//     catches up (`syncSettingsNow()`, both tiers' logs) BEFORE it forwards a
//     byte of that answer (`request_pool.js`). The answer goes out after its
//     commit (`cluster/cluster_barrier.js` rule 2, every database store), so
//     the catch-up pulls the write, and every request the client sends after
//     reading the answer meets the new value in the front.
//   * THE COMMIT NUDGES. A settings write with no answer to ride on (a
//     cluster job's body run in a worker, #408) is announced once its save
//     commits (`announceSettingsCommitted()`, `{ settingsCommitted }` on the
//     worker channel), and the front wakes its pull at once
//     (`nudgeSettingsPull()` — `wake()`, which coalesces into the pull in
//     flight, so a burst is one or two pulls).
//
// WHAT IT DOES NOT COVER: another NODE's write (cluster mode). That reaches
// this node's front as it always did — PostgreSQL's NOTIFY within tens of
// milliseconds, MariaDB's poll within a second — because no answer of
// another node passes through this front. Nor a store with no coordination
// (memory, ldif): there are no request workers there, and the front is the
// process that took the write.
// ---------------------------------------------------------------------------
let settingsGen = 0;

// The pending flush, and the promise anybody waiting on it holds.
let timer = null;
let flushing = null;
// When `flushing` was set: how long this process's own flush has been out,
// which is what decides whether it is slow or stuck (#1934's follow-up,
// `ownFlushStuckMs()`).
let flushingSince = 0;
// The ONE flush queued behind `flushing`, shared by every caller that arrives
// while it runs. See flush().
let flushQueued = null;
// WHAT THE RUNNING FLUSH HAS SENT, realm \n key -> the JSON of each upsert,
// from the moment it is handed to the driver until the flush settles
// (2026-09-23). `applyDirectoryChange()` WAITS for the flush when the entry
// it is about to apply is in here, and merges once it has settled — against a
// shadow that then says what the store holds. It merged against the sent JSON
// at first, which fixed a change undone while its flush was out (a person
// disabled, the flush, and enabled again) but not a change that WAS the flush
// (the enable itself out, the committed row still locked): with live equal to
// the sent JSON nothing looked pending and the locked row was applied over the
// enable (`sts_second_factor_doors`, single-node, both times).
const inFlightDirectory = new Map();
// realm + '\n' + DN of every row a directory save has SENT, deletes too,
// until it settles (#2483): what a rollback of another kind must not put
// back under that save. `inFlightDirectory` holds upserts only, because its
// value is the base a replicated row is merged against.
const sentDirectory = new Set();
// True while a realm or settings save is out (#2483), for the same question.
let realmSaveOut = false;
let settingsSaveOut = false;

// True while start() is loading. Every changed() call is a no-op then: restore
// writes into the live stores through the same functions an operator does, and
// without this the first act of a restored process would be to write back
// exactly what it just read.
let restoring = false;

// THE CHANGE LOG'S HEAD WHEN THIS PROCESS OPENED THE STORE, before it read a
// row back (2026-10-21, #619): where `coordinate()` starts following from, so
// that a change another process commits WHILE this one restores is applied
// rather than marked as seen. Null where the driver has no change log. The
// second is the GLOBAL tier's log when the store is two databases (#98).
// The two sequences are not one number and are never compared.
let restoreFloorSeq = null;
// Each driver's numbers missing below its floor when that was taken (#3459).
const floorGaps = new WeakMap();
let globalRestoreFloorSeq = null;

// True once stop() has run. A flush scheduled by a late timer after the pool is
// closed would log an error about a closed client on every shutdown.
let stopped = false;

// What /admin/persistence, GET /admin/ldap/service and GET
// /admin-api/persistence report.
let lastWriteAt = null;
let lastError = '';
let writes = 0;
let failures = 0;
let restoredAt = null;
let restoredCounts = { realms: 0, entries: 0, overrides: 0 };

// ---------------------------------------------------------------------------
// Reading the settings. Every one of them per call, like the rest of this
// service — except that all but `writeDelay` are restart-only, so the per-call
// read is a consistency habit rather than something that can change under us.
// ---------------------------------------------------------------------------

/**
 * Whether a store in `storeMode` would refuse an entry at this DN key (#677):
 * see `dnKeyRefusal()` on the exports.
 *
 * @param storeMode - the store's active mode
 * @param realmId - the realm the entry would be in
 * @param dnKey - its normalised DN
 * @returns the refusal's sentence, or null
 */
function dnKeyRefusalFor(storeMode, realmId, dnKey) {
  log.debug("Entering dnKeyRefusalFor().");
  if (storeMode !== 'mariadb') {
    log.debug("Leaving dnKeyRefusalFor(). No limit here.");
    return null;
  }
  const limits = require('./schema_mariadb').LIMITS;
  const keyLength = Array.from(String(dnKey || '')).length;
  const realmLength = Array.from(String(realmId || '')).length;
  if (keyLength <= limits.dnKey && realmLength <= limits.realm) {
    log.debug("Leaving dnKeyRefusalFor(). Within the limits.");
    return null;
  }
  log.debug("Leaving dnKeyRefusalFor(). Too long.");
  return 'the store is MariaDB, whose directory keys hold at most ' +
    limits.dnKey + ' characters of DN (this one is ' + keyLength + ')' +
    (realmLength > limits.realm ? ' and ' + limits.realm + ' of realm' : '');
}

/**
 * Returns the configured persistence mode (`persistence.mode`).
 * @returns 'memory', 'ldif', 'postgres' or 'mariadb'
 */
function mode() {
  log.debug("Entering mode().");
  log.debug("Leaving mode().");
  return config.value('persistence.mode');
}

/**
 * Returns the ldif store's data directory, resolved against the package root
 * when the setting is relative.
 * @returns the absolute path
 */
function dataDir() {
  log.debug("Entering dataDir().");
  // Resolved against the PACKAGE ROOT rather than the working directory, for
  // config_file.js's reason: a relative path resolves against the directory of
  // whoever is doing the resolving, and this module is two levels from where
  // `./data` means what somebody typing it meant. An absolute path is left
  // alone, which is what a container's volume mount always is.
  const configured = String(config.value('persistence.dataDir') || './data');
  if (path.isAbsolute(configured)) {
    log.debug("Leaving dataDir().");
    return configured;
  }
  log.debug("Leaving dataDir().");
  return path.resolve(path.join(__dirname, '..'), configured);
}

function databaseUrl() {
  log.debug("Entering databaseUrl().");
  log.debug("Leaving databaseUrl().");
  return String(config.value('persistence.databaseUrl') || '');
}

function writeDelay() {
  log.debug("Entering writeDelay().");
  log.debug("Leaving writeDelay().");
  // Postgres does not use it: a transaction per request is the point, so the
  // delay there is 0 whatever this says. See the header.
  return config.value('persistence.writeDelay');
}

function persistsAppconfig() {
  log.debug("Entering persistsAppconfig().");
  log.debug("Leaving persistsAppconfig().");
  return config.value('persistence.appconfig');
}

function persistsRealms() {
  log.debug("Entering persistsRealms().");
  log.debug("Leaving persistsRealms().");
  return config.value('persistence.realms');
}

// Is anything being written down at all? Every caller in this file asks this
// rather than comparing the mode to 'memory', so that a mode added later is one
// edit here instead of a search for string comparisons.
/**
 * Tells whether anything is being written down at all.
 * @returns true when a store other than memory is open and not stopped
 */
function enabled() {
  log.debug("Entering enabled().");
  log.debug("Leaving enabled().");
  return activeMode !== 'memory' && driver !== null && !stopped;
}

// ---------------------------------------------------------------------------
// THE THREE "SOMETHING CHANGED" DOORS.
//
// Each marks its own bit and schedules. They are separate functions rather than
// one with an argument because the three call sites are in three different
// modules and each should say what it is reporting at the call site — a reader
// in ldap_server.js seeing `persistence.directoryChanged()` does not have to go
// and look up what a string argument meant.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// A JOURNAL OF WHAT MOVED, SO A FLUSH NEED NOT WALK THE WHOLE DIRECTORY
// (2026-09-07).
//
// `diff()` compares every entry in every realm against the shadow. That is
// affordable DEBOUNCED — a burst of writes coalesces into one walk — and it
// became the dominant cost the moment a flush started happening per request,
// which is what read-your-write across request workers needs: the worker
// announces its commit after each response, and a reader waits for it.
//
// Measured with the whole-directory diff on that path: a 5,000-user SCIM load
// took 18.2 MINUTES in the dispatch mode against 17 seconds in one process,
// 219ms per create and rising, because every create walked a directory that
// every create made longer.
//
// So a writer that knows where it wrote says so, and only those entries are
// compared. **A writer that says nothing still gets the full walk**, which is
// the old behaviour and is correct — `dirtyEverything` is the safe default and
// the realm-removal path, which cannot name one DN, deliberately takes it.
// ---------------------------------------------------------------------------
let dirtyDns = new Set();
let dirtyEverything = false;
// Counter-only application sightings (#878). Not a generation: the barrier
// does not wait, and when the batch is nothing else the flush writes them on
// the tally pool. A DN already in `dirtyDns`, or a change that names no DN,
// stays on the durable write. A crash of postgres can lose the last fraction
// of a second of those counts, the same trade as the rate-limit windows.
let observationDns = new Set();

// ---------------------------------------------------------------------------
// WRITE GENERATIONS FOR THE DIRECTORY, THE REALMS AND THE SETTINGS
// (2026-09-14, #46) — the same three numbers `persistence_minted.js` keeps for
// its journal, and for the same caller. `dirGeneration` goes up whenever a
// dirty bit is set; a flush records the generation its take covered; and
// `dirCommittedAt` is the highest such generation whose write succeeded. So the
// cluster barrier can hold a response for the writes made while IT was being
// handled — `commitThrough()` below — instead of for any flush the process
// happens to have pending, which held every request behind the previous
// request's audit row.
// ---------------------------------------------------------------------------
let dirGeneration = 0;
let dirCommittedAt = 0;
let flushingTakenAt = 0;
// The highest generation a FAILED flush had taken (#351). While it is above
// `dirCommittedAt` the store is behind this process's memory by a write that
// was tried and refused — `commitBacklog()` below.
let dirFailedAt = 0;

// ---------------------------------------------------------------------------
// A FAILED WRITE IS RETRIED ON ITS OWN, NOT BY "THE NEXT CHANGE" (2026-09-29,
// #351).
//
// A failed flush put its dirty bits back and said "the next change will try
// again", and nothing else did. That was harmless while every response went
// out before its write anyway; once a response waits for its commit
// (`cluster/cluster_barrier.js`, rule 2) and is answered 503 when it fails,
// the client's retry is the natural next change — and a retry that finds its
// change already made in memory (a DELETE answering 404, a create answering
// 409) writes nothing, so nothing would ever write the change the first
// attempt left in memory. On testidp that was ~600 people deleted, answered,
// and back from the database after the worker exited (#351).
//
// So a failure arms ONE retry of the whole flush — directory, realms,
// settings, minted rows, and the keystore rows whose write failed — after
// RETRY_FIRST_MS, doubling on each consecutive failure to RETRY_MAX_MS, and
// the first success disarms it. It is the retry of one failed write, not
// periodic work: it exists only while a write is failing, which is the
// "retry delay inside one operation" the scheduler directive leaves out
// (root CLAUDE.md, *Anything periodic is a scheduler job*).
//
// ASKED AGAIN IN #2220 (the ASVS 5.0.0 L3 dependency review), and it stays a
// timer: what it writes is THIS process's dirty state, which a cluster job
// on another node cannot reach, and a per-process job would be periodic work
// that runs when nothing has failed. It is recorded as a retry delay in
// tests/no_periodic_timers.js.
// ---------------------------------------------------------------------------
const PersistenceProperties = require('./properties');
const RETRY_FIRST_MS = PersistenceProperties.RETRY_FIRST_MS;
const RETRY_MAX_MS = PersistenceProperties.RETRY_MAX_MS;
let retryTimer = null;
let retryFailures = 0;
// { gen, resolve } for each caller of directoryThrough() still waiting.
let dirWaiters = [];

function settleDirWaiters(error) {
  log.debug("Entering settleDirWaiters().");
  const still = [];
  dirWaiters.forEach(function (one) {
    if (dirCommittedAt >= one.gen) {
      one.resolve({ written: true });
    } else if (error) {
      one.resolve({ written: false, error: error });
    } else {
      still.push(one);
    }
  });
  dirWaiters = still;
  log.debug("Leaving settleDirWaiters().");
}

/**
 * Runs `fn` outside any console request's directory budget (#359): the
 * timers this module arms run background work, which must never inherit
 * the AsyncLocalStorage slot of the request whose change armed them.
 * `common/sync_query` is required here, lazily, as `persistence.start()`
 * already does — never at load, which would move it ahead of this module.
 *
 * @param fn - arms the timer
 * @returns what `fn` returns
 */
function outsideBudget(fn) {
  log.debug("Entering outsideBudget().");
  const handle = require('../common/sync_query').outsideBudget(fn);
  log.debug("Leaving outsideBudget().");
  return handle;
}

/**
 * Arms the one retry of a failed write, if none is armed; see RETRY_FIRST_MS.
 * @param why - what failed, for the debug line
 */
function retryAfterFailure(why) {
  log.debug("Entering retryAfterFailure(). " + why);
  if (retryTimer || stopped || !enabled()) {
    log.debug("Leaving retryAfterFailure(). Armed already, or stopped.");
    return;
  }
  const delay = Math.min(RETRY_MAX_MS,
                         RETRY_FIRST_MS * Math.pow(2, Math.min(retryFailures,
                                                               5)));
  retryFailures += 1;
  // Outside any request's directory budget AND its write record, as
  // `schedule()`'s timer: a flush that ran as the request that armed it
  // would note that request's keys for work the flush itself did (#1590).
  retryTimer = writeScope.exit(function () {
    return outsideBudget(function () {
      return setTimeout(function () {
        retryTimer = null;
        // A keystore row whose write failed has no generation and no
        // journal: it is queued again here, whole, with what it held when
        // it failed.
        if (typeof keystore.retryFailed === 'function') {
          keystore.retryFailed();
        }
        flush().catch(function (err) {
          log.error(errorCodes.tag('STS-STORE-0001') +
                    'persistence: a retried flush failed: ' + err.message);
        });
      }, delay);
    });
  });
  if (retryTimer.unref) {
    retryTimer.unref();
  }
  log.debug("Leaving retryAfterFailure(). In " + delay + " ms.");
}

// The first success after a failure: the backoff starts again from the top.
function retrySucceeded() {
  log.debug("Entering retrySucceeded().");
  retryFailures = 0;
  log.debug("Leaving retrySucceeded().");
}

/**
 * Tells whether a response that wrote waits for its commit: a postgres
 * store, open and not restoring. See the exports' note.
 * @returns true in postgres mode once started
 */
function answersAfterCommit() {
  log.debug("Entering answersAfterCommit().");
  log.debug("Leaving answersAfterCommit().");
  return enabled() && storeModes.isDatabase(activeMode) && !restoring &&
    !stopped && !!driver;
}

/**
 * Tells whether a failed write is still waiting for its retry to land. See
 * the exports' note.
 * @returns true while the store is behind memory by a refused write
 */
function commitBacklog() {
  log.debug("Entering commitBacklog().");
  log.debug("Leaving commitBacklog().");
  return enabled() && !restoring &&
    (dirFailedAt > dirCommittedAt ||
     (typeof minted.failing === 'function' && minted.failing()) ||
     (typeof keystore.failing === 'function' && keystore.failing()));
}

// Resolves once everything dirtied up to generation `target` has committed,
// or with `error` when the flush that took it failed.
function directoryThrough(target) {
  log.debug("Entering directoryThrough().");
  if (dirCommittedAt >= target || !enabled()) {
    log.debug("Leaving directoryThrough(). Already committed.");
    return Promise.resolve({ written: false });
  }
  const waiting = new Promise(function (resolve) {
    dirWaiters.push({ gen: target, resolve: resolve });
  });
  if (!(flushing && flushingTakenAt >= target)) {
    // A flush that takes the dirty bits AFTER the target: the queued one when
    // a flush is running, which serves every caller that arrived before it
    // starts. Its answer is the waiter's to report.
    flush().then(function (result) {
      if (result && result.error) {
        settleDirWaiters(result.error);
      } else {
        settleDirWaiters(null);
      }
    });
  }
  log.debug("Leaving directoryThrough().");
  return waiting;
}

// ---------------------------------------------------------------------------
// A CREATE'S CLAIMS, GIVEN BACK IN THE TRANSACTION THAT COMMITS IT (#628,
// 2026-10-14).
//
// A directory create claims its DN and username across the nodes that share
// this store (`ldap/directory_create_claims.ts`) and gives them back once its
// entry has committed. That was a flush and then a DELETE per claim, each a
// transaction of its own; now `cluster_claims.releaseAtCommit()` hands the
// claim rows here with the directory generation of the moment — every write
// the create made is at or below it — and the first directory transaction
// whose take covers that generation deletes them as one of its statements.
// So the entry and the end of its claim commit together, and a create
// waiting on the name sees the entry in the same instant the claim goes.
//
// * **A transaction that fails keeps them.** The DELETE rolls back with the
//   entry, and the claims stay held until they expire (two minutes): a
//   create of the same name in that window waits and is refused as in
//   progress (STS-LDAP-0092). rcbj accepted that cost on #628;
//   STS-CLUSTER-0164 says when it is paid.
// * **Writes already committed have no transaction to ride** — the usual
//   case where a door answers after its commit (#351), as an LDAP add does
//   — and are given back by one statement of their own, at once.
// * Claims that a running transaction did not take wait for the next flush,
//   which the call asks for.
// * **AN OPEN UNIT'S CREATE IS NOT IN THE STORE YET (#1590 P4a)**: its entry
//   is held out of every flush until the unit hands its answer over, and a
//   release made before that was covered by a flush that did not carry the
//   entry. The claim went alone and the name was free with nothing stored
//   under it, which is #628 again. So the release waits for the unit's rows
//   to be released (`writeScope.whenReleased()`), and its generation is read
//   then, when the entry has been noted again. A unit that is rolled back
//   releases too: nothing was created. THE ANSWER THEREFORE MUST NOT BE
//   AWAITED INSIDE THE UNIT, and no door does: each settles its claim and
//   answers.
//
// `{ rows, through, resolve }`, oldest first.
// ---------------------------------------------------------------------------
let claimReleases = [];

/**
 * Gives a create's claims back in the flush transaction that commits this
 * process's directory writes made so far, or at once when they have all
 * committed. A transaction that fails leaves them held until they expire.
 * Inside an open unit it waits for the unit to hand over or end, so the
 * answer must not be awaited there.
 *
 * @param rows - `[{ scope, realm, key, reservation }]`, as
 *   `cluster/cluster_claims.js` holds them
 * @returns a promise of `{ released }`, with `error` when the transaction
 *   that carried them failed; it never rejects
 */
function releaseClaimsAtCommit(rows) {
  log.debug("Entering releaseClaimsAtCommit().");
  const list = rows || [];
  if (!list.length || !enabled() || !driver ||
      typeof driver.releaseClaims !== 'function') {
    log.debug("Leaving releaseClaimsAtCommit(). No store to release in.");
    return Promise.resolve({ released: false,
                             error: list.length ? 'no claims store' : '' });
  }
  const answer = new Promise(function (resolve) {
    writeScope.whenReleased(function () {
      claimReleases.push({ rows: list, through: dirGeneration,
                           resolve: resolve });
      flush().catch(function (e) {
        log.debug("Caught in releaseClaimsAtCommit(): " +
                  ((e && e.message) || e));
      });
    });
  });
  log.debug("Leaving releaseClaimsAtCommit().");
  return answer;
}

/**
 * A flush that carries the caller's directory writes: inside an open unit it
 * runs when the unit hands over or ends (#1590 P4a), because no flush before
 * that does. For a claim given back after a flush; `releaseClaimsAtCommit()`
 * is the one that rides in it. Not to be awaited inside the unit.
 *
 * @returns a promise of `flush()`'s answer
 */
function flushWhenReleased() {
  log.debug("Entering flushWhenReleased().");
  log.debug("Leaving flushWhenReleased().");
  return new Promise(function (resolve) {
    writeScope.whenReleased(function () {
      resolve(null);
    });
  }).then(function () {
    return flush();
  });
}

// The waiting releases whose writes are covered by generation `takenAt`,
// taken off the list.
function takeClaimReleases(takenAt) {
  log.debug("Entering takeClaimReleases().");
  if (!claimReleases.length) {
    log.debug("Leaving takeClaimReleases(). None waiting.");
    return [];
  }
  const taken = [];
  const kept = [];
  claimReleases.forEach(function (one) {
    (one.through <= takenAt ? taken : kept).push(one);
  });
  claimReleases = kept;
  log.debug("Leaving takeClaimReleases(). " + taken.length + " taken.");
  return taken;
}

// Every claim row of several waiting releases, as one list.
function claimReleaseRows(list) {
  log.debug("Entering claimReleaseRows().");
  const rows = [];
  list.forEach(function (one) {
    one.rows.forEach(function (row) {
      rows.push(row);
    });
  });
  log.debug("Leaving claimReleaseRows().");
  return rows;
}

function settleClaimReleases(list, answer) {
  log.debug("Entering settleClaimReleases().");
  list.forEach(function (one) {
    one.resolve(answer);
  });
  log.debug("Leaving settleClaimReleases().");
}

// Releases whose writes have committed, given back by one statement of their
// own. Never rejects: a failure leaves the claims held until they expire.
function releaseClaimsAlone(list) {
  log.debug("Entering releaseClaimsAlone().");
  log.debug("Leaving releaseClaimsAlone().");
  return Promise.resolve().then(function () {
    return driver.releaseClaims(claimReleaseRows(list));
  }).then(function () {
    settleClaimReleases(list, { released: true });
  }, function (e) {
    log.warn(errorCodes.tag('STS-CLUSTER-0014') + 'persistence: giving ' +
             'back ' + list.length + ' create claim set(s) failed: ' +
             ((e && e.message) || e) + '. They stay held until they expire.');
    settleClaimReleases(list, { released: false,
                                error: (e && e.message) || String(e) });
  });
}

// ---------------------------------------------------------------------------
// A GUARDED DIRECTORY WRITE: THE COMPARE DECIDED BY THE STORE (#2503,
// 2026-12-08).
//
// A door that compares before it writes — a person's `seen` token
// (`ldap/person_editor.ts`, #2484), a password hash upgraded only while the
// entry still holds the hash that verified (`common/credentials.ts`), Kerberos
// keys written only while the password they came from is still stored
// (`kerberos/krb5_person_keys.ts`) — compared against THIS process's copy, in
// one synchronous turn. That is atomic in one thread and nowhere else: request
// workers and nodes share only the store, so two writers on two processes
// could each pass their own compare, and the flush's merge kept the later.
//
// **THE COMPARE IS FINISHED WHERE THE ROW IS LOCKED.** The door writes as it
// always did and then, IN THE SAME SYNCHRONOUS TURN, names the attributes it
// compared and wrote here. The flush that carries the entry hands them to the
// driver as the upsert's `guard`; the driver already reads every row it
// writes under `SELECT … FOR UPDATE` and merges against it, and
// `directory_merge.js` now asks one more question there: is each compared
// attribute in the store still what this process based its change on? If not,
// somebody outside this process wrote it after this process last saw the
// store, the compare did not hold, and the guarded attributes take the
// stored values (the rest of the entry merges as before). The answer is the
// promise this returns: `{ held: true }`, or `{ held: false, conflicts }`,
// and the door refuses (or, for an internal upgrade, drops what it was about
// to do on top). No new statement, no new column, no new lock: the row lock
// and the merge are the flush's own, one indexed read of the row it was
// already reading (constant cost).
//
// **THE CHANGE LOG CAN ARRIVE FIRST.** Another process's row may be applied
// here (`applyDirectoryChange()`) between the write and the flush; the
// applier advances the shadow to the stored row, so the flush's base would
// then match the store and the guard would hold over a value its compare never
// saw. The applier therefore asks the same question of the pending guards
// before it advances the base, and a guard that fails there is BROKEN: its
// attributes take the stored values at once and its answer is `held: false`
// whenever it settles.
//
// **WHERE NO OTHER PROCESS CAN WRITE** — memory or ldif, which have no
// request workers and no cluster — the in-process compare was the whole
// truth, and the answer is `held: true` at once.
//
// **ASKING FOR THE VERDICT HANDS THE CALLER'S UNIT OVER (#1590 P4a).** An
// open unit's rows are held out of the flush, and a guard settled by a flush
// that did not carry its row answered "held" with the store never asked;
// the row then went out later with no guard and overwrote the other writer.
// The verdict is awaited INSIDE the unit by the doors that retry on it, so
// it cannot wait for the unit's own hand-over. A guarded write therefore
// puts the unit's rows in the store before the unit has ended: should it be
// rolled back after that, what it wrote is written back over, P1's
// convergence, and not withheld. That is the price of a compare the store
// decides. **A key ANOTHER open unit has since written is still held**, so
// the guard waits with it (`takeGuards()`): that unit hands over or ends
// without waiting for this one.
//
// **A WRITE WITHOUT A GUARD IS WHAT IT WAS**: last-writer-wins through the
// merge, as in 1.1.
//
// Bounded: `GUARDS_MAX` pending at once, the oldest never evicted (an
// evicted guard would answer nobody); past it a new one is refused at once,
// `held: false`, STS-STORE-0190 — only a store that has stopped committing
// lets them pile up, and every write is answered 503 then anyway.
// ---------------------------------------------------------------------------
const GUARDS_MAX = PersistenceProperties.GUARDS_MAX;
// normalised DN key -> [{ compared, written, through, resolve, broken }]
let pendingGuards = new Map();
let pendingGuardCount = 0;

function lowerNames(list) {
  log.debug("Entering lowerNames().");
  const out = [];
  [].concat(list || []).forEach(function (name) {
    const lower = String(name || '').trim().toLowerCase();
    if (lower && out.indexOf(lower) < 0) {
      out.push(lower);
    }
  });
  log.debug("Leaving lowerNames().");
  return out;
}

/**
 * Asks the store to decide a compare this process just made: called IN THE
 * SAME SYNCHRONOUS TURN as the write of `key`, it answers once the flush
 * carrying that write has committed whether every `compared` attribute was
 * still, in the store, what this process based the write on (#2503). When it
 * was not, the `compared` and `written` attributes have taken the stored
 * values here and in the store.
 *
 * @param key - the entry's normalised DN (the store's key)
 * @param compared - the attributes the caller compared before writing
 * @param written - the attributes it wrote, if others than `compared`
 * @returns a promise of `{ held, conflicts, error }`; it never rejects
 */
function guardDirectoryWrite(key, compared, written) {
  log.debug("Entering guardDirectoryWrite().");
  const id = String(key || '');
  const names = lowerNames(compared);
  const wrote = lowerNames(written).filter(function (name) {
    return names.indexOf(name) < 0;
  });
  if (!id || !names.length || !enabled() || !driver ||
      !storeModes.isDatabase(activeMode)) {
    log.debug("Leaving guardDirectoryWrite(). Decided in this process.");
    return Promise.resolve({ held: true, conflicts: [] });
  }
  if (pendingGuardCount >= GUARDS_MAX) {
    log.warn(errorCodes.tag('STS-STORE-0190') + 'persistence: a guarded ' +
             'directory write of ' + id.slice(0, 80) + ' was refused: ' +
             GUARDS_MAX + ' are already waiting for the store to decide ' +
             'them, which only a store that has stopped committing allows.');
    log.debug("Leaving guardDirectoryWrite(). Too many waiting.");
    return Promise.resolve({ held: false, conflicts: [],
                             error: 'too many guarded writes waiting' });
  }
  // Before the generation is read: the rows are noted again at a fresh one.
  writeScope.handOver(writeScope.current());
  // WHAT THIS WRITE LEFT in each attribute it names, so a flush can tell an
  // attribute a later write of this process changed again (it keeps that
  // later value when this guard fails: `guardOf()`).
  const live = entryAt(realms.currentId(), id);
  // An entry not found here leaves no record, and a failed guard then takes
  // back everything it names: the safe reading.
  const left = live ? valuesOf(live, names.concat(wrote)) : null;
  const answer = new Promise(function (resolve) {
    const list = pendingGuards.get(id) || [];
    list.push({ compared: names, written: wrote, through: dirGeneration,
                left: left, resolve: resolve, broken: null });
    pendingGuards.set(id, list);
    pendingGuardCount += 1;
  });
  schedule();
  log.debug("Leaving guardDirectoryWrite(). " + names.length +
            " compared, decided at the commit.");
  return answer;
}

// Each named attribute's value in `entry`, as text (`same()`'s reading).
function valuesOf(entry, names) {
  log.debug("Entering valuesOf().");
  const attributes = (entry && entry.attributes) || {};
  const out = {};
  names.forEach(function (name) {
    out[name] = JSON.stringify(attributes[name] === undefined
      ? null : attributes[name]);
  });
  log.debug("Leaving valuesOf().");
  return out;
}

// The guards on one key as the driver's `guard`: one clause each, so a clause
// that fails takes back only what its own write compared and wrote — and of
// that, only what `entry` (the row being sent, or the live entry) still holds
// as the guarded write left it. An attribute a later write here changed again
// keeps the later value: that write did not ask for this guard, and a write
// that asks for none is last-writer-wins.
function guardOf(list, entry) {
  log.debug("Entering guardOf().");
  log.debug("Leaving guardOf().");
  return list.map(function (one) {
    const clause = { compared: one.compared, written: one.written };
    if (one.left) {
      const now = valuesOf(entry, Object.keys(one.left));
      clause.yields = Object.keys(one.left).filter(function (name) {
        return now[name] === one.left[name];
      });
    }
    return clause;
  });
}

// The guards whose writes are covered by generation `takenAt`, taken off the
// pending list: `takeClaimReleases()`'s rule.
function takeGuards(takenAt) {
  log.debug("Entering takeGuards().");
  const taken = new Map();
  if (!pendingGuardCount) {
    log.debug("Leaving takeGuards(). None waiting.");
    return taken;
  }
  pendingGuards.forEach(function (list, id) {
    if (writeScope.heldBack(directoryWriterOf(id)) && !heldRow(id)) {
      // Another unit holds this key and nothing says what is under its
      // write, so no flush carries the guarded one (#1590). Otherwise the
      // guarded value is sent in its place, and its guard with it.
      return;
    }
    const mine = list.filter(function (one) {
      return one.through <= takenAt;
    });
    if (!mine.length) {
      return;
    }
    taken.set(id, mine);
    const rest = list.filter(function (one) {
      return one.through > takenAt;
    });
    pendingGuardCount -= mine.length;
    if (rest.length) {
      pendingGuards.set(id, rest);
    } else {
      pendingGuards.delete(id);
    }
  });
  log.debug("Leaving takeGuards(). " + taken.size + " key(s).");
  return taken;
}

// Guards a failed flush carried go back to wait for the retry.
function returnGuards(taken) {
  log.debug("Entering returnGuards().");
  taken.forEach(function (list, id) {
    pendingGuards.set(id, list.concat(pendingGuards.get(id) || []));
    pendingGuardCount += list.length;
  });
  log.debug("Leaving returnGuards().");
}

// The upserts a flush sends, each carrying the guard of its key. A row that
// gets one is a COPY: the window's rows are the window's.
function withGuards(upserts, taken) {
  log.debug("Entering withGuards().");
  if (!taken.size) {
    log.debug("Leaving withGuards(). None.");
    return upserts;
  }
  log.debug("Leaving withGuards().");
  return upserts.map(function (row) {
    const list = taken.get(String(row.key));
    return list ? Object.assign({}, row, { guard: guardOf(list, row.entry) })
                : row;
  });
}

// Marks broken every guard of `list` that compared or wrote one of
// `conflicts`, the attributes that took the stored values.
function breakGuards(list, conflicts) {
  log.debug("Entering breakGuards().");
  (list || []).forEach(function (one) {
    const hit = one.compared.concat(one.written).filter(function (name) {
      return conflicts.indexOf(name) >= 0;
    });
    if (hit.length && !one.broken) {
      one.broken = hit;
    }
  });
  log.debug("Leaving breakGuards().");
}

// Answers the guards a flush took: from the store's outcomes for their keys,
// a broken mark, or a row that was dropped. A key no upsert carried wrote
// nothing (a later local write undid it), and holds.
function settleGuards(taken, outcomes, skipped) {
  log.debug("Entering settleGuards().");
  if (!taken || !taken.size) {
    log.debug("Leaving settleGuards(). None.");
    return;
  }
  const conflictsOf = new Map();
  (outcomes || []).forEach(function (one) {
    if (one && one.conflicts && one.conflicts.length) {
      conflictsOf.set(String(one.key),
                      (conflictsOf.get(String(one.key)) || [])
                        .concat(one.conflicts));
    }
  });
  const droppedKeys = new Set();
  (skipped || new Set()).forEach(function (id) {
    droppedKeys.add(String(id).split('\n').slice(1).join('\n'));
  });
  let refused = 0;
  taken.forEach(function (list, id) {
    const found = conflictsOf.get(id) || [];
    if (found.length) {
      breakGuards(list, found);
    }
    list.forEach(function (one) {
      if (droppedKeys.has(id)) {
        refused += 1;
        one.resolve({ held: false, conflicts: [],
                      error: 'the write was dropped by the store' });
      } else if (one.broken) {
        refused += 1;
        one.resolve({ held: false, conflicts: one.broken.slice() });
      } else {
        one.resolve({ held: true, conflicts: [] });
      }
    });
    const brokenNames = list.reduce(function (all, one) {
      return all.concat(one.broken || []);
    }, []);
    if (list.some(function (one) {
      return !!one.broken;
    })) {
      log.info(errorCodes.tag('STS-STORE-0189') + 'persistence: a guarded ' +
               'write of ' + id.slice(0, 80) + ' did not hold: another ' +
               'process changed ' + lowerNames(brokenNames).join(', ') +
               ' after this one last read it. ' +
               'The stored values stand, here too.');
    }
  });
  log.debug("Leaving settleGuards(). " + refused + " did not hold.");
}

/**
 * Reports that a directory entry changed, and schedules a flush.
 *
 * `how.observation` is a counter on an entry that already exists (#878),
 * the authentication counts on an application. It does not move the
 * directory generation, so a response is not held for it. A DN already in
 * the durable journal, or a change that names no DN, stays durable.
 * @param dn - the entry's DN; empty or undefined marks the whole directory
 * @param how - `{ observation: true }` for a counter sighting
 */
// The value a DN holds before this write, for the request's undo image.
// The previous write's snapshot when there is one, otherwise the shadow,
// which is what the store holds (#2454). The shadow's value is the JSON
// string the flush already made. A snapshot taken here is the frozen
// entry, not another string: see freezeEntry().
//
// A WINDOWED KEY (#349) is not the shadow's: what the store holds of it is
// the base the window kept. `json` undefined says the window knows nothing
// of the key, which is not the null of an entry that was absent.
function directoryBefore(key) {
  log.debug("Entering directoryBefore().");
  if (directoryAfter.has(key)) {
    log.debug("Leaving directoryBefore(). From the last write.");
    return directoryAfter.get(key);
  }
  const realmId = realms.currentId();
  const win = windowHolding(realmId, key);
  if (win) {
    log.debug("Leaving directoryBefore(). From the window.");
    return { realm: realmId, json: win.baseAt(realmId, key) };
  }
  const held = shadow.get(realmId);
  const json = held && held.has(key) ? held.get(key) : null;
  log.debug("Leaving directoryBefore().");
  return { realm: realmId, json: json };
}

// The window when it is what holds a key, or null. Hot path, beside
// directoryBefore(): no Entering/Leaving pair.
function windowHolding(realmId, key) {
  const win = directory && directory.window;
  return win && typeof win.baseAt === 'function' &&
    win.isWindowed(realmId, key) ? win : null;
}

// The live entry at a key for an undo image, the window's included: the
// directory's own `entryAt()` answers null for a windowed key, so that the
// resident diff leaves it alone, and an image taken from that said every
// windowed entry was absent (#1590). Hot path: no Entering/Leaving pair.
function liveEntryAt(realmId, key) {
  const win = windowHolding(realmId, key);
  return win ? win.peekIn(realmId, key) : directory.entryAt(realmId, key);
}

// The unit that last wrote a directory key, or 0: the stamp
// `directoryChanged()` left, or the write scope's own owner for an entry
// edited in place and reported to nobody. Hot path, once per candidate of a
// flush: no Entering/Leaving pair.
function directoryWriterOf(key) {
  return directoryWriters.get(String(key)) ||
    writeScope.owner('d', String(key)) || 0;
}

// The entry as a later undo must see it, without JSON.stringify. An LDAP
// write runs on the front process, whose event loop owns the sockets, the
// heartbeat and the origin claim, and stringify walks every byte of a
// certificate or a photo on that turn (#2454). A directory write replaces
// an attribute's array (or pushes on it: directory_window.ts names
// attributes.cn.push), so the copy is the entry's own keys and a new
// array of the same value references. The bytes stay where they are.
// Hot path, once per directory write: no Entering/Leaving pair.
function freezeEntry(entry) {
  if (!entry || typeof entry !== 'object') {
    return null;
  }
  const copy = {};
  Object.keys(entry).forEach(function (key) {
    const value = entry[key];
    if (key === 'attributes' && value && typeof value === 'object' &&
        !Array.isArray(value)) {
      const attrs = {};
      Object.keys(value).forEach(function (name) {
        const held = value[name];
        attrs[name] = Array.isArray(held) ? held.slice() : held;
      });
      copy.attributes = attrs;
      return;
    }
    copy[key] = Array.isArray(value) ? value.slice() : value;
  });
  return copy;
}

// What the DN holds now, kept for the next request's before-image. A
// freeze that throws leaves the previous snapshot: claiming the DN was
// absent would make the next undo delete a live entry.
function noteDirectoryAfter(key) {
  log.debug("Entering noteDirectoryAfter().");
  if (!directory || typeof directory.entryAt !== 'function') {
    log.debug("Leaving noteDirectoryAfter(). No directory.");
    return;
  }
  try {
    const realmId = realms.currentId();
    const entry = liveEntryAt(realmId, key);
    directoryAfter.set(key, {
      realm: realmId,
      json: entry ? freezeEntry(entry) : null
    });
  } catch (e) {
    // The entry is already changed. Keeping the previous snapshot is the
    // safer undo image for the next request.
    log.debug("Caught in noteDirectoryAfter(): " +
              ((e && e.message) || e));
  }
  log.debug("Leaving noteDirectoryAfter().");
}

// A COUNTER IS NO REQUEST'S CHANGE (#1590, 2026-12-16). Every sign-in at one
// application counts on that application's one entry, so inside the unit each
// waited for the others in flight and one that failed rolled them all back.
// `writeScope.touch()` writes it apart, unless an open operation has written
// the entry itself.
function directoryChanged(dn, how) {
  log.debug("Entering directoryChanged().");
  if (!enabled() || restoring) {
    log.debug("Leaving directoryChanged().");
    return;
  }
  if (how && how.observation && dn && writeScope.current()) {
    writeScope.touch('d', String(dn), function () {
      noteDirectoryChange(dn, how);
    });
  } else {
    noteDirectoryChange(dn, how);
  }
  log.debug("Leaving directoryChanged().");
}

function noteDirectoryChange(dn, how) {
  log.debug("Entering noteDirectoryChange().");
  const named = !(dn === undefined || dn === null || dn === '');
  const key = named ? String(dn) : '';
  // The image is taken BEFORE wrote(), and it is the value this write
  // replaced. The first write of the DN in the record is the one kept
  // (#2454). A counter is still a write of that DN (#1590).
  if (named && writeScope.active()) {
    writeScope.remember('d', key, directoryBefore(key));
  }
  if (named) {
    if (undoDeletes.size) {
      undoDeletes.delete(realms.currentId() + '\n' + key);
    }
    writeScope.wrote('d', key);
    // A stamp only for a request; no entry is the absence of one (#2483).
    const writer = writeScope.currentId();
    if (writer) {
      directoryWriters.set(key, writer);
    } else {
      directoryWriters.delete(key);
    }
  }
  // A counter on a DN this flush does not already owe a durable write. An
  // empty DN is the whole directory and is never a counter.
  if (how && how.observation && named && !dirtyEverything &&
      !dirtyDns.has(key)) {
    observationDns.add(key);
    noteDirectoryAfter(key);
    schedule();
    log.debug("Leaving noteDirectoryChange(). A counter, not a " +
              "generation.");
    return;
  }
  directoryDirty = true;
  dirGeneration += 1;
  // A full walk is already pending, or this call asked for one. The
  // journal is not narrowed. The after-image is still taken for a named
  // DN: the shadow stays behind until that walk commits, and the next
  // request's undo is the value this write left (#2454).
  if (!named || dirtyEverything) {
    dirtyEverything = true;
    observationDns.clear();
  } else {
    dirtyDns.add(key);
    observationDns.delete(key);
  }
  if (named) {
    noteDirectoryAfter(key);
  }
  schedule();
  log.debug("Leaving noteDirectoryChange().");
}

// Puts one DN back to the value the failed operation replaced. The image
// is `{ realm, json }`. json is a frozen entry (the snapshot taken on the
// write, without serialising it), the shadow's JSON string, or null when
// the DN was absent. Not `directoryChanged()`: that would remember a new
// image and stamp the record that is being undone.
//
// The snapshot kept for the next request becomes this restored value.
// Leaving the failed write's snapshot there would make the next request
// put that failed write back. A previous request that still owns the DN
// is journalled again; a restore to what the store holds is not (#2454).
//
// `journal` (#1590 P1): a unit's abort, which may undo a write an earlier
// save already committed, so the restored entry is owed to the store
// again, as no request's write.
// An undo image's entry as JSON: kept as the shadow's string, or as the
// frozen copy `noteDirectoryAfter()` takes.
function imageJson(image) {
  log.debug("Entering imageJson().");
  log.debug("Leaving imageJson().");
  return image.json === null || typeof image.json === 'string' ? image.json
    : JSON.stringify(image.json);
}

// ---------------------------------------------------------------------------
// A ROLLBACK NEVER TAKES BACK WHAT ANOTHER NODE COMMITTED (the #2767 review).
//
// An open unit's rows can be in the store before it ends: its answer was
// handed over, or one of its writes was guarded. Another node can then
// change the same entry, and a rollback put the entry back as it was before
// BOTH: the other node's values were overwritten, in attributes the unit
// never wrote as well. With `userPassword` that is a password an
// administrator had just reset, undone by the failure of a sign-in that was
// only upgrading the old password's hash.
//
// Two halves, because the other node's commit may be known here or not:
//
//   * KNOWN: it goes into every undo image of the entry as it goes into the
//     live one (`rebaseDirectoryImages()`), by the same three-way merge with
//     the sides exchanged, so that where both changed a value THE COMMITTED
//     ONE STANDS. `base` is what this process last knew the store to hold.
//   * NOT KNOWN YET: the undo's own write carries a GUARD for each value it
//     puts back (`guardUndo()`, #2503's), so the store decides: a value that
//     is no longer what the unit left there is kept.
//
// A list (`member`) needs no guard: it is merged by value, and the undo
// takes out only what the unit put in.
//
// A WINDOWED ENTRY IS LET GO ONCE IT IS STORED, so nothing here would say
// later what the unit had left in the store. Its image carries that as
// `left` (`noteStoredImages()`), and the undo merges the image with the
// entry as the store has it by then.
// ---------------------------------------------------------------------------
function rebasedImage(image, realmId, known, theirs) {
  log.debug("Entering rebasedImage().");
  const base = image && image.left !== undefined ? image.left : known;
  if (!image || image.realm !== realmId || image.json === undefined ||
      base === undefined) {
    log.debug("Leaving rebasedImage(). As it is.");
    return image;
  }
  const stored = theirs ? directoryMerge.canonicalJson(theirs) : null;
  const before = imageJson(image);
  const out = { realm: realmId, json: before };
  if (image.left !== undefined) {
    out.left = stored;
  }
  if (before === base) {
    out.json = stored;
  } else if (before !== null) {
    const entry = directoryMerge.mergeEntry(base ? JSON.parse(base) : null,
                                            theirs || null,
                                            JSON.parse(before), null).entry;
    out.json = entry ? JSON.stringify(entry) : null;
  }
  // Otherwise the unit created the entry: rolled back, there is none, and a
  // delete made here wins over a change made there. Over a change: ANOTHER
  // ENTRY at that DN, made there once this one was deleted, is not the
  // unit's to remove, and stays.
  if (before === null && base !== null && theirs &&
      directoryMerge.uuidOf(JSON.parse(base)) !==
        directoryMerge.uuidOf(theirs)) {
    out.json = stored;
  }
  log.debug("Leaving rebasedImage().");
  return out;
}

// What a flush stored of a windowed entry, on every undo image of it.
function noteStoredImages(row) {
  log.debug("Entering noteStoredImages().");
  writeScope.rebase('d', String(row.key), function (image) {
    return image && image.realm === row.realm
      ? { realm: image.realm, json: image.json, left: row.json || null }
      : image;
  });
  log.debug("Leaving noteStoredImages().");
}

// The image an undo puts back: for a windowed entry its unit had stored,
// merged with the entry as the store has it now.
function currentImage(image, key) {
  log.debug("Entering currentImage().");
  const win = image.left === undefined ? null
    : windowHolding(image.realm, key);
  const now = win && typeof win.storedAt === 'function'
    ? win.storedAt(image.realm, key) : undefined;
  log.debug("Leaving currentImage().");
  return now === undefined || now === image.left ? image
    : rebasedImage(image, image.realm, image.left,
                   now === null ? null : JSON.parse(now));
}

function rebaseDirectoryImages(realmId, key, base, theirs) {
  log.debug("Entering rebaseDirectoryImages().");
  const moved = function (image) {
    return rebasedImage(image, realmId, base, theirs);
  };
  writeScope.rebase('d', String(key), moved);
  if (directoryAfter.has(String(key))) {
    directoryAfter.set(String(key), moved(directoryAfter.get(String(key))));
  }
  log.debug("Leaving rebaseDirectoryImages().");
}

// The same for a WINDOWED key: what the store was last known to hold is the
// base the window kept, asked before the window lets the entry go.
function rebaseWindowedImages(realmId, key, theirs) {
  log.debug("Entering rebaseWindowedImages().");
  const win = windowHolding(realmId, key);
  if (win) {
    rebaseDirectoryImages(realmId, key, win.baseAt(realmId, key), theirs);
  }
  log.debug("Leaving rebaseWindowedImages().");
}

// The entry an undo's delete is for, by `realm\nkey`: its entryUUID. The
// store's row may by then be another node's entry at the same DN, and the
// driver deletes it only when it is this one. Until the delete commits, or
// this process writes the DN again.
const undoDeletes = new Map();

function noteUndoDelete(image, key, left) {
  log.debug("Entering noteUndoDelete().");
  const stored = typeof image.left === 'string' ? JSON.parse(image.left)
    : null;
  const uuid = directoryMerge.uuidOf(stored || left);
  if (uuid) {
    undoDeletes.set(image.realm + '\n' + key, uuid);
  }
  log.debug("Leaving noteUndoDelete().");
}

// The deletes of a flush, each undo's naming its entry.
function nameUndoDeletes(rows) {
  log.debug("Entering nameUndoDeletes().");
  if (undoDeletes.size) {
    rows.forEach(function (row) {
      const uuid = undoDeletes.get(row.realm + '\n' + row.key);
      if (uuid) {
        row.onlyUuid = uuid;
      }
    });
  }
  log.debug("Leaving nameUndoDeletes().");
}

// One guard for each value an undo put back, decided by the flush that
// writes it. `was` is the entry as the unit left it and `now` as restored.
// Nobody waits for the verdict: a value that did not hold is the stored one,
// here too. Separate guards, so one value replaced elsewhere does not keep
// the others from being put back.
function guardUndo(key, was, now) {
  log.debug("Entering guardUndo().");
  if (!was || !now || !storeModes.isDatabase(activeMode)) {
    log.debug("Leaving guardUndo(). Nothing to guard.");
    return;
  }
  const b = was.attributes || {};
  const m = now.attributes || {};
  const list = pendingGuards.get(String(key)) || [];
  Object.keys(Object.assign({}, b, m)).forEach(function (name) {
    if (JSON.stringify(b[name]) === JSON.stringify(m[name]) ||
        directoryMerge.byValue(name, b[name], m[name], undefined)) {
      return;
    }
    list.push({ compared: [name], written: [], through: dirGeneration,
                left: valuesOf(now, [name]), broken: null,
                resolve: function () {
                  // No Entering/Leaving pair: nobody waits for it.
                } });
    pendingGuardCount += 1;
  });
  if (list.length) {
    pendingGuards.set(String(key), list);
  }
  log.debug("Leaving guardUndo(). " + list.length);
}

// **AND WHAT A ROLLBACK PUT BACK WHILE A SAVE WAS OUT** (the #2766 review).
// The save's answer is merged with the live entry, and a live entry that
// moved since is read as a newer change made here. A rollback's is not one:
// where the store refused the unit's value because another node had replaced
// it, the value from before BOTH was taken for this process's and written
// over the winner's. So each entry put back since the last save was sent is
// kept, as JSON, and brought up to the store's answer as an open unit's
// image is, before that merge. `realm NL key` -> JSON.
const undoneSinceSent = new Map();

function rebaseUndone(one, sentAs) {
  log.debug("Entering rebaseUndone().");
  const id = one.realm + '\n' + one.key;
  const put = undoneSinceSent.get(id);
  const live = put === undefined ? null : liveEntryAt(one.realm, one.key);
  if (!live) {
    log.debug("Leaving rebaseUndone(). Not put back.");
    return;
  }
  undoneSinceSent.delete(id);
  const image = rebasedImage({ realm: one.realm, json: put }, one.realm,
                             sentAs, one.entry || null);
  if (image.json === null || image.json === put) {
    log.debug("Leaving rebaseUndone(). Nothing of another node's.");
    return;
  }
  // A change made here since the rollback is kept, on top.
  const entry = JSON.stringify(live) === put ? null
    : directoryMerge.mergeEntry(JSON.parse(put), live,
                                JSON.parse(image.json), null).entry;
  const was = restoring;
  restoring = true;
  try {
    directory.restoreLocal(one.realm, one.key,
                           entry ? JSON.stringify(entry) : image.json, null);
  } finally {
    restoring = was;
  }
  log.debug("Leaving rebaseUndone().");
}

function applyDirectoryUndo(key, taken, nextOwner, journal) {
  log.debug("Entering applyDirectoryUndo().");
  if (!taken || !directory ||
      typeof directory.restoreLocal !== 'function') {
    log.debug("Leaving applyDirectoryUndo(). Nothing to restore.");
    return;
  }
  // The journal is held off, as for a replicated row: restoreLocal()
  // calls touchDirectory() so the derived indexes follow (#2483), and the
  // undo is not a new write of this process.
  let image = taken;
  try {
    image = currentImage(taken, key);
  } catch (e) {
    // The store could not be asked: the image as it was taken, and the
    // guards below decide each value of it.
    log.debug("Caught in applyDirectoryUndo(): " +
              ((e && e.message) || e));
  }
  const left = journal ? freezeEntry(liveEntryAt(image.realm, key)) : null;
  const was = restoring;
  restoring = true;
  // What a failure count on the entry keeps (#1590 P2): those attributes
  // stay as they are now, and the entry restored is then not the image, so
  // it is owed to the store again whatever else holds.
  let kept = false;
  try {
    kept = directory.restoreLocal(image.realm, key, image.json,
      writeScope.independentAttributes()) === true;
  } catch (e) {
    // Memory may be half-restored. The flush has already decided the
    // store did not keep the row; saying so is the rest of the job.
    log.debug("Caught in applyDirectoryUndo(): " +
              ((e && e.message) || e));
  } finally {
    restoring = was;
  }
  if (kept && typeof directory.entryAt === 'function') {
    // The entry as restored, in the image's realm (not the ambient one).
    const now = liveEntryAt(image.realm, key);
    directoryAfter.set(key, {
      realm: image.realm, json: now ? freezeEntry(now) : null
    });
  } else if (image.json === undefined) {
    // A windowed key nothing was known of: forgotten, so the next write
    // asks the window again.
    directoryAfter.delete(String(key));
  } else {
    directoryAfter.set(key, {
      realm: image.realm, json: image.json
    });
  }
  if (nextOwner) {
    directoryWriters.set(key, nextOwner);
  } else {
    directoryWriters.delete(String(key));
  }
  if (nextOwner || ((journal || kept) && enabled())) {
    dirtyDns.add(key);
    directoryDirty = true;
    if (journal || kept) {
      // A restore the store does not hold yet: a commit through now waits
      // for it.
      dirGeneration += 1;
    }
    if (journal && enabled()) {
      const back = liveEntryAt(image.realm, key);
      guardUndo(key, left, back);
      if (back) {
        undoneSinceSent.set(image.realm + '\n' + key, JSON.stringify(back));
      }
      if (image.json === null) {
        noteUndoDelete(image, String(key), left);
      }
    }
    schedule();
  }
  log.debug("Leaving applyDirectoryUndo().");
}

writeScope.setApplier('d', applyDirectoryUndo);

// ---------------------------------------------------------------------------
// AN OPEN OPERATION'S ENTRIES ARE HELD OUT OF THE STORE (#1590 P4a). A row
// whose writer is a unit that has not handed its answer over is taken out
// of the flush and its DN put back on the journal, where it waits — not
// dirty, so it starts no flush — until the unit's hand-over notes it again
// (`renoteDirectory()`), or until its abort puts the entry back. So a
// rolled-back operation's entry never reaches the store, and never needs
// writing back over. The shadow is not advanced for it.
// ---------------------------------------------------------------------------
//
// **WHAT A COMMITTED OPERATION LEFT UNDER A HELD ENTRY IS SENT IN ITS PLACE**
// (the #2767 review). Its answer waits for this flush, which counted as
// covering its write while the row went nowhere: a 200, and a crash would
// have lost it. `heldRow()` has the value, the undo image of the first unit
// that is held. `changes.held` names each held entry and that value, for the
// ldif driver, which writes a realm whole.
function withoutHeldRows(changes, wanted) {
  log.debug("Entering withoutHeldRows().");
  if (!changes) {
    log.debug("Leaving withoutHeldRows(). Nothing.");
    return changes;
  }
  const held = new Set();
  const keep = function (row) {
    if (row.writer && writeScope.heldBack(row.writer)) {
      held.add(String(row.key));
      return false;
    }
    return true;
  };
  changes.upserts = changes.upserts.filter(keep);
  changes.deletes = changes.deletes.filter(keep);
  // A held entry whose live value is the store's made no row above, and may
  // still stand on one that is not.
  (wanted || []).forEach(function (key) {
    const writer = directoryWriters.get(String(key));
    if (writer && writeScope.heldBack(writer)) {
      held.add(String(key));
    }
  });
  changes.held = [];
  held.forEach(function (key) {
    dirtyDns.add(key);
    const row = heldRow(key);
    if (!row || windowHolding(row.realm, key)) {
      return;
    }
    changes.held.push(row);
    const was = shadow.get(row.realm);
    const base = was && was.has(key) ? was.get(key) : null;
    if (row.json === base) {
      return;
    }
    if (row.json === null) {
      changes.deletes.push({ realm: row.realm, key: key, writer: row.writer,
                             takenAt: row.takenAt });
    } else {
      changes.upserts.push(Object.assign({ base: base }, row));
    }
    if (changes.touched.indexOf(row.realm) < 0) {
      changes.touched.push(row.realm);
    }
  });
  log.debug("Leaving withoutHeldRows(). " + held.size + " held.");
  return changes;
}

// The flushes sent as one transaction, those a permanent data error sent
// back to the steps (#1590 P4a), and those that carried the minted batch
// too (part 2 (b)), for the status and the tests.
const togetherCounts = { committed: 0, fellBack: 0, mintedJoined: 0 };

/**
 * How many flushes went as one transaction, how many fell back, and how
 * many carried the minted batch.
 * @returns {{ committed: number, fellBack: number, mintedJoined: number }}
 */
function togetherStats() {
  log.debug('Entering togetherStats().');
  log.debug('Leaving togetherStats().');
  return Object.assign({}, togetherCounts);
}

// The entry at a held key as the operations under the hold left it, as a
// row of a flush; null when nothing says. `json` null is an absent entry.
function heldRow(key) {
  log.debug("Entering heldRow().");
  const under = writeScope.underHeld('d', String(key));
  const image = under ? under.image : null;
  if (!image || image.json === undefined) {
    log.debug("Leaving heldRow(). Nothing says.");
    return null;
  }
  const json = imageJson(image);
  log.debug("Leaving heldRow().");
  return { realm: image.realm, key: String(key), json: json,
           entry: json === null ? null : JSON.parse(json),
           writer: under.writer, takenAt: under.at };
}

// A held DN, noted again once its unit hands its answer over: dirty at a
// fresh generation, its writer stamp kept, and a flush asked for.
function renoteDirectory(key) {
  log.debug("Entering renoteDirectory().");
  if (!enabled() || restoring) {
    log.debug("Leaving renoteDirectory(). Not persisting.");
    return;
  }
  directoryDirty = true;
  dirGeneration += 1;
  if (!dirtyEverything) {
    dirtyDns.add(String(key));
  }
  schedule();
  log.debug("Leaving renoteDirectory().");
}

writeScope.setRenoter('d', renoteDirectory);
writeScope.setBusy('d', function directoryBusy() {
  log.debug("Entering directoryBusy().");
  log.debug("Leaving directoryBusy().");
  return function (key, image) {
    return !!flushing && !!image &&
      sentDirectory.has(String(image.realm || '') + '\n' + String(key));
  };
});

// A directory key a save committed (#2483). The frames that save read go;
// one a later write took stays. So do the writer stamp and the after-image
// while the DN is dirty again: they belong to that later write, and the
// after-image is the before-image of the next. Otherwise both go, and the
// next write reads the shadow, which now holds what was committed. Without
// this the after-image of every DN ever written stayed in memory, the
// attribute values of every person with it.
function releaseDirectoryKey(key, takenAt) {
  log.debug("Entering releaseDirectoryKey().");
  const text = String(key);
  writeScope.releaseKey('d', text, takenAt);
  if (!dirtyDns.has(text) && !dirtyEverything &&
      !observationDns.has(text)) {
    directoryWriters.delete(text);
    directoryAfter.delete(text);
  }
  log.debug("Leaving releaseDirectoryKey().");
}

// ---------------------------------------------------------------------------
// A FOURTH DOOR, AND IT IS NOT A FOURTH DIRTY BIT.
//
// `persistence_minted.js` keeps its own journal — it has to, because what it
// records is a KEY and the three bits above record only that something in a
// category moved. What it needs from here is the SCHEDULE, so that a minted
// write and a directory write made while handling one request cost one wake
// between them. So this is the one "something changed" door that marks nothing
// and only schedules.
// ---------------------------------------------------------------------------
//
// **AND UNTIL 2026-09-14 NOTHING CALLED IT**, so a minted write was flushed
// only when something else was — a sign-out's tombstone sat in the journal
// and the ended session stayed live in the store. `persistence_minted.js`'s
// `note()` calls it now, once per flush, through `setScheduler()` below; that
// file's block above `scheduler` has the measurement. It answers whether it
// scheduled, so a write made while this answers no asks again.
/**
 * Schedules a flush for a minted write, marking nothing itself.
 *
 * `persistence_minted.js` keeps its own journal and calls this through
 * `setScheduler()`.
 * @returns true when a flush was scheduled, false when persistence is off or
 * restoring
 */
function mintedChanged() {
  log.debug("Entering mintedChanged().");
  if (!enabled() || restoring) {
    log.debug("Leaving mintedChanged().");
    return false;
  }
  schedule();
  log.debug("Leaving mintedChanged().");
  return true;
}

// ---------------------------------------------------------------------------
// THE POST-MORTEM AUDIT ROW FOR A DROPPED POISON BATCH (#1347).
//
// persistence_minted.js drops a minted batch whose commit failed with a
// permanent data error rather than re-journal it for ever, and hands the
// descriptor here (it cannot write the row itself: audit.js requires
// persistence_replication.js, which requires persistence_minted.js, so a
// require there closes a cycle). rcbj's decision: "retain enough audit
// information to reliably do post-mortem analysis with the audit log. Beyond
// that, I don't believe we need to keep anything." So one `error` row per
// affected realm, naming the error's SQLSTATE/errno, its message (which names
// the offending VALUE, not a secret), and the stores and row counts — never a
// journal key, which for several stores IS the credential.
//
// audit.js is required LAZILY, at call time, for the same cycle reason, the way
// audit.js reaches this module. A require that fails, or an audit that throws,
// is swallowed: the batch is already dropped and logged, and the audit row is
// the only thing missed.
// ---------------------------------------------------------------------------
function auditPoisonDrop(drop) {
  log.debug("Entering auditPoisonDrop().");
  if (!drop || !Array.isArray(drop.stores)) {
    log.debug("Leaving auditPoisonDrop(). Nothing to audit.");
    return;
  }
  let audit;
  try {
    audit = require('../common/audit');
  } catch (e) {
    log.debug("Caught in auditPoisonDrop(): " + ((e && e.message) || e));
    log.debug("Leaving auditPoisonDrop(). No audit module.");
    return;
  }
  const byRealm = {};
  drop.stores.forEach(function (one) {
    const realmId = String((one && one.realm) || '');
    if (!byRealm[realmId]) {
      byRealm[realmId] = [];
    }
    byRealm[realmId].push(String((one && one.handle) || '') + ' (' +
                          Number((one && one.rows) || 0) + ')');
  });
  Object.keys(byRealm).forEach(function (realmId) {
    const stores = byRealm[realmId].join(', ');
    try {
      realms.run(realms.get(realmId), function () {
        audit.record({
          action: 'persistence.minted-drop',
          category: 'service',
          outcome: 'error',
          errorCode: 'STS-STORE-0092',
          protocol: 'persistence',
          channel: 'internal',
          target: stores,
          detail: 'A minted batch was dropped because the commit failed with ' +
            'a permanent data error (' + drop.code + ') that can never ' +
            'commit: ' + drop.message + '. Stores dropped in this realm: ' +
            stores + '. The realm kept flushing. #1347.'
        });
      });
    } catch (e) {
      log.debug("Caught in auditPoisonDrop(): " + ((e && e.message) || e));
    }
  });
  log.debug("Leaving auditPoisonDrop().");
}

// ---------------------------------------------------------------------------
// A FIFTH DOOR, FOR THE DIRECTORY WINDOW (#349): an entry was HANDED OUT, so
// the next flush must look at it — an entry edited in place is found by
// comparing it with what it was, and the window holds what it handed out
// only until a flush has looked. It marks nothing and moves no generation (a
// read is not a write, and the barrier must not wait on one); the flush
// decides whether anything changed.
// ---------------------------------------------------------------------------
/**
 * Schedules a flush because a windowed worker handed out directory entries,
 * marking nothing.
 * @returns true when a flush was scheduled, false before the store is open
 */
function directoryTouched() {
  log.debug("Entering directoryTouched().");
  if (!enabled() || restoring) {
    log.debug("Leaving directoryTouched(). Not yet.");
    return false;
  }
  schedule();
  log.debug("Leaving directoryTouched().");
  return true;
}

/**
 * Reports that the realm registry changed, and schedules a flush.
 */
function realmsChanged() {
  log.debug("Entering realmsChanged().");
  if (!enabled() || restoring || !persistsRealms()) {
    log.debug("Leaving realmsChanged().");
    return;
  }
  realmsDirty = true;
  dirGeneration += 1;
  settingsGen += 1;
  schedule();
  log.debug("Leaving realmsChanged().");
}

// `realmId` is the realm the override landed in, or null for a process-wide
// one. config.js's setOverride() already decides which, so this function is
// told rather than asked: a realm's overrides live on the realm row and a
// process-wide one lives in the appconfig store, and those are two different
// files and two different tables.
/**
 * Reports that a runtime appconfig override changed, and schedules a flush.
 * @param realmId - the realm the override landed in (written on the realm's
 * row), or null for a process-wide one
 * @param keys - the settings that changed; a drop is per setting, so the
 *   record is too (#1590). Empty notes the whole row, which matches only a
 *   drop that named no field.
 */
function configChanged(realmId, keys) {
  log.debug("Entering configChanged().");
  const named = Array.isArray(keys) ? keys.filter(function (key) {
    return key !== undefined && key !== null && String(key) !== '';
  }) : [];
  // Named keys are noted even when persistence is off. A direct
  // saveOverridesIsolated after setOverride still has to know which
  // request wrote the key (#2454). The dirty flags stay below.
  if (realmId && named.length) {
    named.forEach(function (key) {
      writeScope.wrote('r', String(realmId) + '\0' + String(key));
    });
  }
  if (!realmId && named.length) {
    named.forEach(function (key) {
      writeScope.wrote('s', String(key));
    });
  }
  if (!enabled() || restoring) {
    log.debug("Leaving configChanged().");
    return;
  }
  if (realmId) {
    if (!named.length) {
      writeScope.wrote('r', String(realmId));
    }
    realmsChanged();
    log.debug("Leaving configChanged().");
    return;
  }
  if (!persistsAppconfig()) {
    // No save will carry it, so none can fail and nothing is put back: the
    // image config.js took and the owner go now (#2483).
    named.forEach(function (key) {
      writeScope.releaseKey('s', String(key));
    });
    log.debug("Leaving configChanged().");
    return;
  }
  configDirty = true;
  if (!named.length) {
    writeScope.wrote('s', '*');
  }
  dirGeneration += 1;
  settingsGen += 1;
  schedule();
  log.debug("Leaving configChanged().");
}

// A request worker's realm or settings save has committed: the front process
// is told, so its pull runs now rather than at its next nudge or poll (see
// THE SETTINGS GENERATION, above). Outside a worker thread the channel's
// send() is a no-op, so the front process and a single process send nothing.
function announceSettingsCommitted() {
  log.debug("Entering announceSettingsCommitted().");
  try {
    require('../common/worker_channel').send({ settingsCommitted: true });
  } catch (e) {
    // The channel has gone: this worker is ending, and the front's own pull
    // still brings the change.
    log.debug("Caught in announceSettingsCommitted(): " +
              ((e && e.message) || e));
  }
  log.debug("Leaving announceSettingsCommitted().");
}

function schedule() {
  log.debug("Entering schedule().");
  if (timer || stopped) {
    log.debug("Leaving schedule().");
    return;
  }
  // 0 for a database, `writeDelay` for a file. The header argues both.
  const delay = storeModes.isDatabase(activeMode) ? 0 : writeDelay();
  // ARMED OUTSIDE ANY REQUEST'S DIRECTORY BUDGET (#359) AND ITS WRITE
  // RECORD (#1590): the change that schedules a flush is often a console
  // request's, and the flush is background work that must not inherit that
  // request's slot or be recorded as that request's write.
  timer = writeScope.exit(function () {
    return outsideBudget(function () {
      return setTimeout(function () {
        timer = null;
        flush().catch(function (err) {
          // flush() records its own failure; this catch exists so that an
          // unhandled rejection from a timer cannot take the process down.
          // A mock that exits because a database blinked would be worse
          // than one that stopped persisting.
          log.error(errorCodes.tag('STS-STORE-0001') +
                    'persistence: a scheduled flush failed: ' + err.message);
        });
      }, delay);
    });
  });
  // The timer must not hold the process open on its own — a service with
  // nothing else to do should still be able to exit.
  if (timer.unref) {
    timer.unref();
  }
  log.debug("Leaving schedule().");
}

// ---------------------------------------------------------------------------
// THE DIFF.
//
// What the live stores hold, keyed the way the shadow is, so the two can be
// compared. `directory.realmEntries()` is ldap_server.js's — it hands back
// `[{key, entry}]` for one realm, with `key` the normalised DN, because
// normalising a DN is that module's job and doing it here would be a second
// implementation of the one function whose disagreement would be invisible.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// ONE ENTRY OUT OF A REALM, WITHOUT WALKING IT (2026-09-08).
//
// `directory.entryAt()` is `ldap_server.js`'s keyed read. It is OPTIONAL — the
// slot's `needed` list above is unchanged, so a filler written before this
// exists (the in-process `appconfig_persistence.js` stub is one) still
// installs — and the fallback is the walk this replaced, which is correct and
// merely slow.
//
// It matters because both callers ran per WRITE rather than per burst once the
// request-worker pool arrived: the flush below diffed against a snapshot of
// everything, and `applyDirectoryChange()` searched a whole realm to record one
// applied row. Each was O(entries) per create, on the writing side and on every
// receiving side, which is quadratic over a bulk load and showed up exactly
// like that — 65ms per SCIM create at 500 entries, 109ms at 4,000.
// ---------------------------------------------------------------------------
function entryAt(realmId, key) {
  log.debug("Entering entryAt().");
  if (typeof directory.entryAt === 'function') {
    log.debug("Leaving entryAt().");
    return directory.entryAt(realmId, key);
  }
  const found = (directory.realmEntries(realmId) || []).find(function (one) {
    return one.key === key;
  });
  log.debug("Leaving entryAt().");
  return found ? found.entry : null;
}

function liveDirectory() {
  log.debug('Entering liveDirectory().');
  const live = new Map();
  realms.list().forEach(function (realm) {
    const rows = new Map();
    directory.realmEntries(realm.id).forEach(function (row) {
      rows.set(row.key, row.entry);
    });
    live.set(realm.id, rows);
  });
  log.debug('Leaving liveDirectory(). ' + live.size + ' realm(s).');
  return live;
}

// The upserts and deletes that would take the shadow to `live`. Also reports
// which realms were touched at all, which is what a snapshot driver needs (it
// rewrites a file per realm and must not rewrite the ones nothing happened in)
// and which realms disappeared entirely.
function diff(live, wanted, removals) {
  log.debug('Entering diff().');
  const upserts = [];
  const deletes = [];
  const touched = {};
  const removedRealms = [];
  // The request that wrote the DN, or 0. A realm-removal delete below stays
  // 0: that delete is the realm going away, not the request's own row.
  const writerOf = function (key) {
    return directoryWriters.get(String(key)) || 0;
  };

  // ONLY WHAT THE JOURNAL NAMES, WHERE THERE IS ONE. `wanted` is null for a
  // full walk — a writer that did not say where, a restore, the first flush —
  // and a Set of normalised keys otherwise. The DELETE half still walks the
  // shadow for a journaled realm, because a key that is GONE from `rows` is
  // exactly the one the journal cannot name by looking at the live store.
  // THE REALMS TO CONSIDER, and where their rows come from. With a journal
  // there is no snapshot: each realm is visited and each journalled key looked
  // up directly, which is the same comparison the snapshot path makes and none
  // of the work of building one.
  const walk = live || new Map(realms.list().map(function (realm) {
    return [realm.id, null];
  }));
  walk.forEach(function (rows, realmId) {
    const at = function (key) {
      log.debug("Entering at().");
      log.debug("Leaving at().");
      return rows ? rows.get(key) : entryAt(realmId, key);
    };
    const was = shadow.get(realmId) || new Map();
    if (wanted) {
      wanted.forEach(function (key) {
        const entry = at(key);
        if (!entry) {
          // GONE FROM THE LIVE STORE. Reported as a delete only if the shadow
          // says this process had written it — a key journalled in one realm
          // is looked for in every realm, and "absent here and never written
          // here" is the ordinary case rather than a deletion.
          if (was.has(key)) {
            deletes.push({ realm: realmId, key: key,
                           writer: writerOf(key) });
            touched[realmId] = true;
          }
          return;
        }
        const json = JSON.stringify(entry);
        if (was.get(key) === json) {
          shadowCount.hit();
        } else {
          shadowCount.miss();
          // `base` IS WHAT THIS PROCESS BASED THE WRITE ON — the shadow's
          // copy, or null when it believed the DN held nothing. The postgres
          // driver merges the live entry with the row as it is now against
          // it, so an attribute another node changed since is kept rather
          // than overwritten. See `persistence/directory_merge.js`.
          upserts.push({ realm: realmId, key: key, entry: entry, json: json,
                         base: was.has(key) ? was.get(key) : null,
                         writer: writerOf(key) });
          touched[realmId] = true;
        }
      });
      return;
    }
    rows.forEach(function (entry, key) {
      const json = JSON.stringify(entry);
      if (was.get(key) === json) {
        shadowCount.hit();
      } else {
        shadowCount.miss();
        upserts.push({ realm: realmId, key: key, entry: entry, json: json,
                       base: was.has(key) ? was.get(key) : null,
                       writer: writerOf(key) });
        touched[realmId] = true;
      }
    });
    was.forEach(function (json, key) {
      if (!rows.has(key)) {
        deletes.push({ realm: realmId, key: key, writer: writerOf(key) });
        touched[realmId] = true;
      }
    });
  });

  // A REALM THAT IS GONE. `realms.map()` drops the realm's whole Map when the
  // realm is removed, so there is nothing left to walk and the loop above never
  // sees it — the shadow is the only remaining record that its rows were ever
  // written, which is exactly what makes it the right place to look.
  shadow.forEach(function (was, realmId) {
    // ONLY A FULL WALK CAN SEE A REALM THAT IS GONE. Without a snapshot there
    // is nothing to compare the shadow against — so `realms.onChange()` below
    // marks the whole directory dirty, which forces the very next flush to
    // build one. The removal is reported by that walk rather than missed
    // here.
    if (!live || live.has(realmId)) {
      return;
    }
    // **ONLY A REALM THIS PROCESS REMOVED (2026-09-14, #46).** A realm in the
    // shadow and not in the registry was, until this, always one this process
    // had removed. With several nodes it is also a realm ANOTHER node created,
    // whose entries replicated here before its registry row did — and the
    // deletes below then removed that realm's directory, its registry row and
    // everything it had minted from the store, on every node. `removedHere` is
    // filled by `realms.onChange()` below for a removal made here and nowhere
    // else; a realm that is merely not here yet is left alone.
    if (!removals || removals.indexOf(realmId) < 0) {
      return;
    }
    was.forEach(function (json, key) {
      deletes.push({ realm: realmId, key: key, writer: 0 });
    });
    removedRealms.push(realmId);
  });

  log.debug('Leaving diff(). ' + upserts.length + ' upsert(s), ' +
            deletes.length + ' delete(s), ' + removedRealms.length +
            ' realm(s) gone.');
  return { upserts: upserts, deletes: deletes, touched: Object.keys(touched),
           removedRealms: removedRealms };
}

// The shadow advanced to what was just written. Called ONLY after a successful
// write, which is what makes a failed flush retry the same work rather than
// lose it.
// ---------------------------------------------------------------------------
// THE SHADOW RECORDS WHAT WAS WRITTEN, NOT WHAT IS LIVE NOW (2026-09-07).
//
// This used to re-read `live` and stringify it — and `live` holds REFERENCES to
// the stored entries, which the service mutates in place. The database write
// between `diff()` and this call is asynchronous, so anything written during it
// was already visible here: the shadow recorded the NEWER value as persisted
// while only the older one had actually been sent. The next diff then found no
// difference and never wrote it. Lost, silently, with nothing failing.
//
// **IT WAS ALWAYS A RACE AND PER-REQUEST FLUSHING MADE IT ROUTINE.** Measured:
// `POST /oauth2/register` saves twice — once for the record, once with the
// registration document attached — and in a dispatched run some client rows
// reached `sts_ldap_entries` with no `appregistrationjson` at all. Reading such
// a registration back gave `userinfo_signed_response_alg: undefined` on two
// workers of three and the right answer on the one holding it in memory, which
// is what `sts_userinfo_protected` measured as a signed response arriving as
// `application/json`.
//
// So the shadow is advanced from the CHANGES — the exact `json` that was
// diffed and sent — and from nothing else. A key not in this batch keeps
// whatever the shadow already said about it, which is the truth: nothing was
// written for it. That makes the full and partial paths identical here, so
// `wanted` is no longer needed.
// ---------------------------------------------------------------------------
function advanceShadow(changes, removedRealms, skipped) {
  log.debug('Entering advanceShadow().');
  removedRealms.forEach(function (realmId) { shadow.delete(realmId); });
  // A dropped row stays OUT of the shadow (#1590, SF8): the live entry and
  // the shadow then still differ, so an identical retry is sent again and
  // refused again. A row no request owns is left in memory. A request's
  // dropped rows are restored, and every DN of that request is in
  // `skipped`, or the sibling's uncommitted json would be recorded as
  // persisted (#2454).
  changes.upserts.forEach(function (row) {
    if (skipped && skipped.has(row.realm + '\n' + row.key)) {
      return;
    }
    let held = shadow.get(row.realm);
    if (!held) {
      held = new Map();
      shadow.set(row.realm, held);
    }
    held.set(row.key, row.json);
  });
  changes.deletes.forEach(function (row) {
    if (skipped && skipped.has(row.realm + '\n' + row.key)) {
      return;
    }
    const held = shadow.get(row.realm);
    if (held) {
      held.delete(row.key);
    }
  });
  log.debug('Leaving advanceShadow(). ' + changes.upserts.length +
            ' upsert(s), ' + changes.deletes.length + ' delete(s).');
}


// ---------------------------------------------------------------------------
// The realm rows and the appconfig overrides, as they are written down.
//
// A realm row is NOT the object realms.js holds: `builtin` is never written
// (the default realm is a constant in that module and is not a row anywhere),
// and `createdAt` is carried so that a restored realm reports when it was
// really defined rather than when the process last started.
// ---------------------------------------------------------------------------
function realmRows() {
  log.debug("Entering realmRows().");
  log.debug("Leaving realmRows().");
  return realms.list().filter(function (realm) {
    return !realm.builtin;
  }).map(liveRealmRow);
}

// One live realm as the row it would be written as — realmRows()'s, and what
// restoreRealms() compares a stored row against.
function liveRealmRow(realm) {
  log.debug("Entering liveRealmRow().");
  log.debug("Leaving liveRealmRow().");
  return {
    id: realm.id,
    name: realm.name,
    description: realm.description,
    // Fixed at creation, so it is written with the row and never compared
    // as a change (realmChangeOf() has nothing to say about it).
    domain: realm.domain,
    createdAt: realm.createdAt,
    overrides: realm.overrides || {},
    // THE RETIRING MARK (#262): set by `realms.retire()` before it ends
    // anything, and carried to every other process with the row. Null
    // for a realm nobody is removing.
    retiringSince: Number(realm.retiringSince) > 0
      ? Number(realm.retiringSince) : null
  };
}

// ---------------------------------------------------------------------------
// THE REALM REGISTRY AND THE SETTINGS AS DELTAS AGAINST THEIR SHADOWS
// (2026-09-14, #46). See `realmShadow` above for why. Computed SYNCHRONOUSLY
// when a flush takes its dirty bits, and the shadows advanced from exactly
// what was computed once the write succeeded — `advanceShadow()`'s rule for
// the directory: record what was SENT, never what is live by then.
// ---------------------------------------------------------------------------
function sameValue(a, b) {
  log.debug("Entering sameValue().");
  log.debug("Leaving sameValue().");
  return JSON.stringify(a === undefined ? null : a) ===
         JSON.stringify(b === undefined ? null : b);
}

// What one realm row changed against what the store is known to hold, or null
// for nothing. `was` is the parsed shadow, or null for a realm never stored.
// `kept`: the stored overrides this process refused (#3127), which are
// neither set nor cleared. A comparison of two rows passes none.
function realmChangeOf(row, was, kept) {
  log.debug("Entering realmChangeOf().");
  const refused = kept || [];
  const overrides = row.overrides || {};
  if (!was) {
    log.debug("Leaving realmChangeOf(). A realm the store does not hold.");
    return { row: row, name: true, description: true,
             set: Object.assign({}, overrides), cleared: [] };
  }
  const held = was.overrides || {};
  const set = {};
  const cleared = [];
  Object.keys(overrides).forEach(function (key) {
    if (!Object.prototype.hasOwnProperty.call(held, key) ||
        !sameValue(held[key], overrides[key])) {
      set[key] = overrides[key];
    }
  });
  Object.keys(held).forEach(function (key) {
    if (!Object.prototype.hasOwnProperty.call(overrides, key) &&
        refused.indexOf(key) < 0) {
      cleared.push(key);
    }
  });
  const name = row.name !== was.name;
  const description = row.description !== was.description;
  // ONE-WAY (#262): a mark the shadow lacks is a change; nothing unmarks.
  const retiring = Number(row.retiringSince) > 0 &&
    !(Number(was.retiringSince) > 0);
  if (!name && !description && !retiring && !cleared.length &&
      !Object.keys(set).length) {
    log.debug("Leaving realmChangeOf(). Unchanged.");
    return null;
  }
  log.debug("Leaving realmChangeOf().");
  return { row: row, name: name, description: description, set: set,
           cleared: cleared, retiring: retiring };
}

function realmsDelta(removals) {
  log.debug("Entering realmsDelta().");
  const upserts = [];
  const liveIds = new Set();
  // realm id -> the stored overrides it refused, for the driver that writes
  // the whole file (#3127).
  const kept = {};
  realmRows().forEach(function (row) {
    liveIds.add(row.id);
    const was = realmShadow.has(row.id)
      ? JSON.parse(realmShadow.get(row.id)) : null;
    const refused = config.refusedStoredKeys(row.id);
    if (refused.length) {
      kept[row.id] = refused;
    }
    const change = realmChangeOf(row, was, refused);
    if (change) {
      shadowCount.miss();
      upserts.push(change);
    } else {
      shadowCount.hit();
    }
  });
  const removed = (removals || []).filter(function (id) {
    return !liveIds.has(id);
  });
  log.debug("Leaving realmsDelta(). " + upserts.length + " changed, " +
            removed.length + " removed.");
  return { upserts: upserts, removed: removed, kept: kept };
}

function advanceRealmShadow(delta) {
  log.debug("Entering advanceRealmShadow().");
  // A realm list read now in flight predates this (`applyRealmsRead()`).
  if (delta && ((delta.removed && delta.removed.length) ||
                (delta.upserts && delta.upserts.length))) {
    realmShadowMoves += 1;
  }
  delta.removed.forEach(function (id) {
    realmShadow.delete(id);
  });
  delta.upserts.forEach(function (change) {
    const was = realmShadow.has(change.row.id)
      ? JSON.parse(realmShadow.get(change.row.id))
      : { name: change.row.name, description: change.row.description,
          overrides: {} };
    if (change.name) {
      was.name = change.row.name;
    }
    if (change.description) {
      was.description = change.row.description;
    }
    if (change.retiring) {
      was.retiringSince = change.row.retiringSince;
    }
    was.overrides = was.overrides || {};
    change.cleared.forEach(function (key) {
      delete was.overrides[key];
    });
    Object.keys(change.set).forEach(function (key) {
      was.overrides[key] = change.set[key];
    });
    realmShadow.set(change.row.id, JSON.stringify(was));
  });
  log.debug("Leaving advanceRealmShadow().");
}

// ---------------------------------------------------------------------------
// A REALM OR SETTINGS VALUE THE COLUMN CAN NEVER HOLD (#1463).
//
// This save runs ahead of the directory and the minted rows, and a permanent
// data error here used to be re-sent by every flush, so nothing else ever
// committed. `isolateDirectory()` and `isolatePermanent()` already deal with
// that error for their rows; these two are the same answer for these rows.
// `checkOverride()` and `realmTextErrors()` refuse the known values at the
// door, so this is a backstop for what reaches a save some other way.
//
// Each part is a transaction of its own and a non-permanent error is thrown
// to the flush's catch, which retries the whole delta: every statement here
// is an upsert or a delete, so a part already committed may be written again.
// ---------------------------------------------------------------------------
function storableRealmChange(change) {
  log.debug("Entering storableRealmChange().");
  const dropped = [];
  const keepStorable = function (from) {
    const kept = {};
    Object.keys(from || {}).forEach(function (key) {
      if (config.unstorableText(from[key])) {
        if (dropped.indexOf(key) < 0) {
          dropped.push(key);
        }
      } else {
        kept[key] = from[key];
      }
    });
    return kept;
  };
  const row = Object.assign({}, change.row,
                            { overrides: keepStorable(change.row.overrides) });
  const clean = Object.assign({}, change,
                              { row: row, set: keepStorable(change.set) });
  if (config.unstorableText(row.name)) {
    row.name = row.id;
    clean.name = false;
    dropped.push('name');
  }
  if (config.unstorableText(row.description)) {
    row.description = '';
    clean.description = false;
    dropped.push('description');
  }
  log.debug("Leaving storableRealmChange(). " + dropped.length);
  return { change: clean, dropped: dropped };
}

function reportDropped(what, err, owned) {
  log.debug("Entering reportDropped().");
  // A request's save wrote none of its values. A value no request owns is
  // still the one row left out of a flush that commits the rest (#1463).
  const rest = owned
    ? 'None of this save was written. A request\'s values are put ' +
      'back; a value no request owns stays in memory. #2454.'
    : 'Everything else in this flush is still written. #1463.';
  log.error(errorCodes.tag('STS-STORE-0169') + 'persistence: ' + what +
            ' was DROPPED because the store can never hold it (' +
            err.code + ': ' + err.message + '). ' + rest);
  log.debug("Leaving reportDropped().");
}

// The fields one realm change names, each a key `wrote('r', id + NUL +
// field)` used. A whole-change drop notes every one of them, not the bare
// realm id: another administrator's field of the same realm is not this
// change (#1590).
function realmChangeFields(change) {
  log.debug("Entering realmChangeFields().");
  const fields = [];
  if (change.name) {
    fields.push('name');
  }
  if (change.description) {
    fields.push('description');
  }
  if (change.retiring) {
    fields.push('retiring');
  }
  Object.keys(change.set || {}).forEach(function (key) {
    fields.push(key);
  });
  (change.cleared || []).forEach(function (key) {
    fields.push(key);
  });
  log.debug("Leaving realmChangeFields(). " + fields.length);
  return fields;
}

function noteRealmDrop(id, field, what, takenAt, lost) {
  log.debug("Entering noteRealmDrop().");
  writeScope.dropped('r', String(id) + '\0' + String(field), what, takenAt);
  if (lost && lost.indexOf(what) < 0) {
    lost.push(what);
  }
  log.debug("Leaving noteRealmDrop().");
}

// True when a request owns a field of this delta. An unowned delta keeps
// the writer-0 body below, including the object it hands the driver.
function realmDeltaOwned(delta) {
  log.debug("Entering realmDeltaOwned().");
  const upserts = (delta && delta.upserts) || [];
  for (let i = 0; i < upserts.length; i += 1) {
    const change = upserts[i];
    const id = String(change.row && change.row.id);
    if (writeScope.owner('r', id)) {
      log.debug("Leaving realmDeltaOwned(). The realm row.");
      return true;
    }
    const fields = realmChangeFields(change);
    for (let j = 0; j < fields.length; j += 1) {
      if (writeScope.owner('r', id + '\0' + fields[j])) {
        log.debug("Leaving realmDeltaOwned(). A field.");
        return true;
      }
    }
  }
  log.debug("Leaving realmDeltaOwned(). No request.");
  return false;
}

function realmFieldOwner(id, field) {
  log.debug("Entering realmFieldOwner().");
  const owner = writeScope.owner('r', String(id) + '\0' + String(field)) ||
    0;
  log.debug("Leaving realmFieldOwner(). " + owner);
  return owner;
}

// A copy whose withheld fields are not part of the change. The row object
// is shared: a mixed change is not what the tests drive, and the flags are
// what the shadow advances by.
function realmChangeWithout(change, withhold) {
  log.debug("Entering realmChangeWithout().");
  const set = {};
  Object.keys(change.set || {}).forEach(function (key) {
    if (withhold.indexOf(key) < 0) {
      set[key] = change.set[key];
    }
  });
  const cleared = (change.cleared || []).filter(function (key) {
    return withhold.indexOf(key) < 0;
  });
  log.debug("Leaving realmChangeWithout().");
  return Object.assign({}, change, {
    name: !!(change.name && withhold.indexOf('name') < 0),
    description: !!(change.description &&
      withhold.indexOf('description') < 0),
    retiring: !!(change.retiring && withhold.indexOf('retiring') < 0),
    set: set,
    cleared: cleared
  });
}

// One save per request. A permanent failure of it writes none of that
// request's fields and puts memory back. A field no request owns is still
// stripped or dropped on its own, and a request already restored is not
// saved again (#2454).
function saveRealmsGrouped(delta, save, cause, lost, takenAt) {
  log.debug("Entering saveRealmsGrouped().");
  const saved = [];
  const failedWriters = new Set();
  const rolledBack = new Set();
  // Owners as the delta was taken. A rollback in an earlier change clears
  // the live owner, and the next change of the same request would then be
  // saved as if nobody owned it (#2454).
  const fieldOwners = new Map();
  delta.upserts.forEach(function (change) {
    const ownedId = String(change.row && change.row.id);
    realmChangeFields(change).forEach(function (field) {
      fieldOwners.set(ownedId + '\0' + field,
                      realmFieldOwner(ownedId, field));
    });
  });
  let chain = delta.removed.length
    ? save({ upserts: [], removed: delta.removed }) : Promise.resolve();
  const failWriter = function (writer, id, fields, what) {
    log.debug("Entering failWriter().");
    fields.forEach(function (field) {
      noteRealmDrop(id, field, what, takenAt, lost);
    });
    if (!writer || rolledBack.has(writer)) {
      log.debug("Leaving failWriter(). Already restored.");
      return;
    }
    failedWriters.add(writer);
    rolledBack.add(writer);
    const own = new Set();
    fieldOwners.forEach(function (owner, field) {
      if (owner === writer) {
        own.add('r\u0000' + field);
      }
    });
    own.add('r\u0000' + String(id));
    writeScope.rollback(writer, { kind: 'r', own: own });
    log.debug("Leaving failWriter().");
  };
  delta.upserts.forEach(function (change) {
    chain = chain.then(function () {
      const id = String(change.row.id);
      const fields = realmChangeFields(change);
      const owners = {};
      fields.forEach(function (field) {
        owners[field] = fieldOwners.get(id + '\0' + field) || 0;
      });
      const nonzero = [];
      fields.forEach(function (field) {
        const writer = owners[field];
        if (writer && nonzero.indexOf(writer) < 0) {
          nonzero.push(writer);
        }
      });
      const writer0Left = fields.some(function (field) {
        return !owners[field];
      });
      if (nonzero.length && nonzero.every(function (writer) {
        return failedWriters.has(writer);
      }) && !writer0Left) {
        return null;
      }
      const part = storableRealmChange(change);
      const withhold = [];
      part.dropped.forEach(function (field) {
        const writer = owners[field] || 0;
        const what = '"' + field + '" of the realm "' + id + '"';
        if (!writer) {
          reportDropped(what, cause);
          noteRealmDrop(id, field, what, takenAt, lost);
          return;
        }
        if (withhold.indexOf(field) < 0) {
          withhold.push(field);
        }
        if (!rolledBack.has(writer)) {
          reportDropped('the change to the realm "' + id + '"', cause,
                        true);
        }
        failWriter(writer, id, fields.filter(function (one) {
          return owners[one] === writer;
        }), 'the change to the realm "' + id + '"');
      });
      fields.forEach(function (field) {
        const writer = owners[field] || 0;
        if (writer && failedWriters.has(writer) &&
            withhold.indexOf(field) < 0) {
          withhold.push(field);
        }
      });
      const keep = fields.filter(function (field) {
        return withhold.indexOf(field) < 0 &&
          part.dropped.indexOf(field) < 0;
      });
      if (!keep.length) {
        if (!fields.length && !writeScope.owner('r', String(id))) {
          const what = 'the change to the realm "' + id + '"';
          writeScope.dropped('r', String(id), what, takenAt);
          if (lost && lost.indexOf(what) < 0) {
            lost.push(what);
          }
        }
        return null;
      }
      const sent = withhold.length
        ? realmChangeWithout(part.change, withhold) : part.change;
      return save({ upserts: [sent], removed: [] }).then(function () {
        saved.push(sent);
        keep.forEach(function (field) {
          writeScope.releaseKey('r', String(id) + '\0' + String(field));
        });
      }, function (err) {
        if (!sqlDialect.isPermanentDataError(err)) {
          throw err;
        }
        const what = 'the change to the realm "' + id + '"';
        const ownedSave = keep.some(function (field) {
          return owners[field];
        });
        reportDropped(what, err, ownedSave);
        const byWriter = {};
        keep.forEach(function (field) {
          const writer = String(owners[field] || 0);
          if (!byWriter[writer]) {
            byWriter[writer] = [];
          }
          byWriter[writer].push(field);
        });
        Object.keys(byWriter).forEach(function (writerKey) {
          const writer = Number(writerKey);
          if (!writer) {
            byWriter[writerKey].forEach(function (field) {
              noteRealmDrop(id, field, what, takenAt, lost);
            });
            return;
          }
          failWriter(writer, id, byWriter[writerKey], what);
        });
        if (!keep.length && !writeScope.owner('r', String(id))) {
          writeScope.dropped('r', String(id), what, takenAt);
          if (lost && lost.indexOf(what) < 0) {
            lost.push(what);
          }
        }
      });
    });
  });
  log.debug("Leaving saveRealmsGrouped().");
  return chain.then(function () {
    return { upserts: saved, removed: delta.removed };
  });
}

function saveRealmsIsolated(delta, save, cause, lost, takenAt) {
  log.debug("Entering saveRealmsIsolated().");
  if (realmDeltaOwned(delta)) {
    log.debug("Leaving saveRealmsIsolated(). A request owns a field.");
    return saveRealmsGrouped(delta, save, cause, lost, takenAt);
  }
  // Only what committed. A dropped field's clean change is included (its
  // poison is already stripped, and `clean.name` is false so the shadow
  // does not record the sanitised name as if it were the live poison). A
  // change whose own save fails permanently is left out, so the shadow
  // does not move past it and the next flush sends it again (#1590).
  const saved = [];
  let chain = delta.removed.length
    ? save({ upserts: [], removed: delta.removed }) : Promise.resolve();
  delta.upserts.forEach(function (change) {
    chain = chain.then(function () {
      const part = storableRealmChange(change);
      part.dropped.forEach(function (field) {
        const what = '"' + field + '" of the realm "' + change.row.id + '"';
        reportDropped(what, cause);
        noteRealmDrop(change.row.id, field, what, takenAt, lost);
      });
      return save({ upserts: [part.change], removed: [] }).then(function () {
        saved.push(part.change);
      }, function (err) {
        if (!sqlDialect.isPermanentDataError(err)) {
          throw err;
        }
        const what = 'the change to the realm "' + change.row.id + '"';
        reportDropped(what, err);
        const fields = realmChangeFields(change);
        fields.forEach(function (field) {
          noteRealmDrop(change.row.id, field, what, takenAt, lost);
        });
        if (!fields.length) {
          writeScope.dropped('r', String(change.row.id), what, takenAt);
          if (lost && lost.indexOf(what) < 0) {
            lost.push(what);
          }
        }
      });
    });
  });
  log.debug("Leaving saveRealmsIsolated().");
  return chain.then(function () {
    return { upserts: saved, removed: delta.removed };
  });
}

function settingsDeltaOwned(delta) {
  log.debug("Entering settingsDeltaOwned().");
  const set = (delta && delta.set) || {};
  const setKeys = Object.keys(set);
  for (let i = 0; i < setKeys.length; i += 1) {
    if (writeScope.owner('s', setKeys[i])) {
      log.debug("Leaving settingsDeltaOwned(). A setting.");
      return true;
    }
  }
  const cleared = (delta && delta.cleared) || [];
  for (let i = 0; i < cleared.length; i += 1) {
    if (writeScope.owner('s', cleared[i])) {
      log.debug("Leaving settingsDeltaOwned(). A cleared setting.");
      return true;
    }
  }
  log.debug("Leaving settingsDeltaOwned(). No request.");
  return false;
}

function settingOwner(key) {
  log.debug("Entering settingOwner().");
  const owner = writeScope.owner('s', String(key)) || 0;
  log.debug("Leaving settingOwner(). " + owner);
  return owner;
}

// One save of every key one request set or cleared. Writer 0 stays one
// key at a time, and its clears stay the opening save, which is what a
// backstop that names no request already asserts (#1463, #2454).
function saveOverridesGrouped(delta, save, cause, lost, takenAt) {
  log.debug("Entering saveOverridesGrouped().");
  const kept = {};
  const failedWriters = new Set();
  const rolledBack = new Set();
  const started = new Set();
  const setKeys = Object.keys(delta.set || {});
  const cleared = delta.cleared || [];
  // Owners as the delta was taken. Rolling one key back clears its live
  // owner, and the next key of the same request was then saved alone
  // (#2454).
  const setOwner = {};
  setKeys.forEach(function (key) {
    setOwner[key] = settingOwner(key);
  });
  const clearOwner = {};
  cleared.forEach(function (key) {
    clearOwner[key] = settingOwner(key);
  });
  const noteKeys = function (keys, what) {
    log.debug("Entering noteKeys().");
    keys.forEach(function (key) {
      const oneWhat = 'the setting "' + key + '"';
      writeScope.dropped('s', String(key), oneWhat, takenAt);
      if (lost && lost.indexOf(oneWhat) < 0) {
        lost.push(oneWhat);
      }
    });
    log.debug("Leaving noteKeys(). " + what);
  };
  const failWriter = function (writer, keys, what) {
    log.debug("Entering failWriter().");
    noteKeys(keys, what);
    if (!writer || rolledBack.has(writer)) {
      log.debug("Leaving failWriter(). Already restored.");
      return;
    }
    failedWriters.add(writer);
    rolledBack.add(writer);
    const own = new Set(['s\u0000*']);
    Object.keys(setOwner).concat(Object.keys(clearOwner))
      .forEach(function (key) {
        if (setOwner[key] === writer || clearOwner[key] === writer) {
          own.add('s\u0000' + key);
        }
      });
    writeScope.rollback(writer, { kind: 's', own: own });
    log.debug("Leaving failWriter().");
  };
  const cleared0 = cleared.filter(function (key) {
    return !clearOwner[key];
  });
  let chain = cleared0.length
    ? save({ set: {}, cleared: cleared0, live: delta.live })
    : Promise.resolve();
  setKeys.forEach(function (key) {
    chain = chain.then(function () {
      const writer = setOwner[key];
      if (!writer) {
        const one = {};
        one[key] = delta.set[key];
        return save({ set: one, cleared: [], live: delta.live })
          .then(function () {
            kept[key] = delta.set[key];
            writeScope.releaseKey('s', String(key));
          }, function (err) {
            if (!sqlDialect.isPermanentDataError(err)) {
              throw err;
            }
            const what = 'the setting "' + key + '"';
            reportDropped(what, err);
            writeScope.dropped('s', String(key), what, takenAt);
            if (lost) {
              lost.push(what);
            }
          });
      }
      if (started.has(writer) || failedWriters.has(writer)) {
        return null;
      }
      started.add(writer);
      const mine = setKeys.filter(function (other) {
        return setOwner[other] === writer;
      });
      const mineCleared = cleared.filter(function (other) {
        return clearOwner[other] === writer;
      });
      const one = {};
      mine.forEach(function (other) {
        one[other] = delta.set[other];
      });
      return save({
        set: one, cleared: mineCleared, live: delta.live
      }).then(function () {
        mine.forEach(function (other) {
          kept[other] = delta.set[other];
          writeScope.releaseKey('s', String(other));
        });
        mineCleared.forEach(function (other) {
          writeScope.releaseKey('s', String(other));
        });
      }, function (err) {
        if (!sqlDialect.isPermanentDataError(err)) {
          throw err;
        }
        const what = 'the setting "' + key + '"';
        reportDropped(what, err, true);
        failWriter(writer, mine.concat(mineCleared), what);
      });
    });
  });
  const clearWriters = [];
  cleared.forEach(function (key) {
    const writer = clearOwner[key];
    if (writer && clearWriters.indexOf(writer) < 0) {
      clearWriters.push(writer);
    }
  });
  clearWriters.forEach(function (writer) {
    chain = chain.then(function () {
      if (started.has(writer) || failedWriters.has(writer)) {
        return null;
      }
      started.add(writer);
      const mineCleared = cleared.filter(function (key) {
        return clearOwner[key] === writer;
      });
      return save({ set: {}, cleared: mineCleared, live: delta.live })
        .then(function () {
          mineCleared.forEach(function (key) {
            writeScope.releaseKey('s', String(key));
          });
        }, function (err) {
          if (!sqlDialect.isPermanentDataError(err)) {
            throw err;
          }
          const what = 'the setting "' + mineCleared[0] + '"';
          reportDropped(what, err, true);
          failWriter(writer, mineCleared, what);
        });
    });
  });
  log.debug("Leaving saveOverridesGrouped().");
  return chain.then(function () {
    const clearedOut = failedWriters.size ? cleared.filter(function (key) {
      return !failedWriters.has(clearOwner[key]);
    }) : delta.cleared;
    return { set: kept, cleared: clearedOut, live: delta.live };
  });
}

function saveOverridesIsolated(delta, save, cause, lost, takenAt) {
  log.debug("Entering saveOverridesIsolated(). " + cause.code);
  if (settingsDeltaOwned(delta)) {
    log.debug("Leaving saveOverridesIsolated(). A request owns a key.");
    return saveOverridesGrouped(delta, save, cause, lost, takenAt);
  }
  // Keys whose save committed. A dropped setting is absent, so the shadow
  // does not record it and an identical retry is sent again (#1590).
  const kept = {};
  let chain = delta.cleared.length
    ? save({ set: {}, cleared: delta.cleared, live: delta.live })
    : Promise.resolve();
  Object.keys(delta.set).forEach(function (key) {
    chain = chain.then(function () {
      const one = {};
      one[key] = delta.set[key];
      return save({ set: one, cleared: [], live: delta.live })
        .then(function () {
          kept[key] = delta.set[key];
        }, function (err) {
          if (!sqlDialect.isPermanentDataError(err)) {
            throw err;
          }
          const what = 'the setting "' + key + '"';
          reportDropped(what, err);
          writeScope.dropped('s', String(key), what, takenAt);
          if (lost) {
            lost.push(what);
          }
        });
    });
  });
  log.debug("Leaving saveOverridesIsolated().");
  return chain.then(function () {
    return { set: kept, cleared: delta.cleared, live: delta.live };
  });
}

function appconfigDelta() {
  log.debug("Entering appconfigDelta().");
  const live = config.persistableOverrides();
  const held = appconfigShadow || {};
  const set = {};
  const cleared = [];
  // A STORED VALUE THIS PROCESS REFUSED IS NOT ONE IT CLEARED (#3127): it is
  // held and not live, and was deleted with the next unrelated change. It is
  // neither written nor deleted until somebody sets or clears it.
  const refused = new Set(config.refusedStoredKeys(null));
  Object.keys(live).forEach(function (key) {
    if (refused.has(key)) {
      return;
    }
    if (!Object.prototype.hasOwnProperty.call(held, key) ||
        !sameValue(held[key], live[key])) {
      set[key] = live[key];
    }
  });
  Object.keys(held).forEach(function (key) {
    if (!Object.prototype.hasOwnProperty.call(live, key) &&
        !refused.has(key)) {
      cleared.push(key);
    }
  });
  log.debug("Leaving appconfigDelta(). " + Object.keys(set).length +
            " set, " + cleared.length + " cleared.");
  // `kept` is for the driver that writes the whole file.
  return { set: set, cleared: cleared, live: live,
           kept: Array.from(refused) };
}

function advanceAppconfigShadow(delta) {
  log.debug("Entering advanceAppconfigShadow().");
  // A settings read now in flight predates this (`applyAppconfigRead()`).
  if (delta && ((delta.cleared && delta.cleared.length) ||
                (delta.set && Object.keys(delta.set).length))) {
    appconfigShadowMoves += 1;
  }
  const next = Object.assign({}, appconfigShadow || {});
  delta.cleared.forEach(function (key) {
    delete next[key];
  });
  Object.keys(delta.set).forEach(function (key) {
    next[key] = delta.set[key];
  });
  appconfigShadow = next;
  log.debug("Leaving advanceAppconfigShadow().");
}

// Whether two copies of an entry, each an entry or its JSON, are of one entry:
// they carry one entryUUID. No copy, or one with no value, is no evidence that
// they differ.
function sameEntryUuid(one, other) {
  log.debug("Entering sameEntryUuid().");
  const of = function (copy) {
    log.debug("Entering of().");
    log.debug("Leaving of().");
    return directoryMerge.uuidOf(typeof copy === 'string' && copy
      ? JSON.parse(copy) : copy || null);
  };
  const a = of(one);
  const b = of(other);
  log.debug("Leaving sameEntryUuid().");
  return !a || !b || a === b;
}

// A key whose live entry differs from the store's: the next flush takes it.
function oweDirectoryKey(key) {
  log.debug("Entering oweDirectoryKey().");
  directoryDirty = true;
  dirGeneration += 1;
  dirtyDns.add(key);
  schedule();
  log.debug("Leaving oweDirectoryKey().");
}

// ---------------------------------------------------------------------------
// A CHANGE OF AN ENTRY THAT IS NO LONGER THERE IS NOT ANSWERED AS DONE (#3327).
//
// Another process deleted the entry this one changed, or deleted it and made
// another at the same DN. The change is not stored — it was of an entry that
// no longer exists — and the request that made it was answered 200. It is
// noted against the key now, so the request hears it (`commitThrough()`) and
// is answered 503: sent again, it meets the entry that is there, or none.
//
// Not a creation that lost to another process's: the first committed is the
// entry, and what the other holds besides is added to it, as before.
//
// Asked BEFORE anything is applied, because what was changed here since the
// send decides how far the note reaches: a later change of the same entry is
// lost with the one that was sent, and an entry deleted or made again since
// is not.
// ---------------------------------------------------------------------------
function noteReplacedChanges(rows, outcomes, takenAt) {
  log.debug("Entering noteReplacedChanges().");
  const sent = new Map();
  (outcomes && outcomes.length ? rows : []).forEach(function (row) {
    sent.set(row.realm + '\n' + row.key, row);
  });
  (outcomes || []).forEach(function (one) {
    const row = sent.get(one.realm + '\n' + one.key);
    if (!row || !row.base || !row.json ||
        (one.outcome !== 'theirs' && one.outcome !== 'deleted') ||
        !sameEntryUuid(row.base, row.json)) {
      return;
    }
    const live = liveEntryAt(one.realm, one.key);
    noteReplacedChange(one.realm, one.key,
      live && sameEntryUuid(row.json, live) ? undefined
        : row.takenAt || takenAt);
  });
  log.debug("Leaving noteReplacedChanges().");
}

function noteReplacedChange(realmId, key, takenAt) {
  log.debug("Entering noteReplacedChange().");
  writeScope.replaced('d', String(key), 'a change of a directory entry of ' +
                      'the realm "' + realmId + '" that another process ' +
                      'had deleted', takenAt);
  log.debug("Leaving noteReplacedChange().");
}

// ---------------------------------------------------------------------------
// WHAT THE STORE DECIDED, APPLIED HERE (2026-09-14, #46 section 3).
//
// The postgres driver answers a directory flush with the rows another node's
// write decided: `merged` (both kept, and the stored entry is not this
// process's copy), `theirs` (a different entry at that DN committed first) and
// `deleted` (another node deleted it). Each is put into the live directory
// with the journal suppressed, and the shadow is set to what the STORE holds —
// so the next diff compares against the truth.
//
// **A WRITE MADE WHILE THE FLUSH WAS OUT IS NOT OVERWRITTEN.** The live entry
// is compared with the JSON that was sent; if it moved, it is merged once more
// — base: what was sent, mine: live, theirs: what was stored — and the key is
// journalled again, so the newer local change is written by the next flush
// against the right base. A DELETE made meanwhile is kept the same way
// (#3327): the entry was put back and the delete forgotten.
//
// **A CREATION MADE HERE MEANWHILE IS NOT A CHANGE OF WHAT WAS SENT (#3327)**
// — the entry deleted here and made again while its old copy was being
// written. It stands where the store holds nothing, and races another
// process's creation where the store holds one.
// ---------------------------------------------------------------------------
function applyDirectoryOutcomes(changes, outcomes, windowRows) {
  log.debug("Entering applyDirectoryOutcomes().");
  if (!outcomes || !outcomes.length || !directory ||
      typeof directory.applyEntry !== 'function') {
    log.debug("Leaving applyDirectoryOutcomes(). Nothing to apply.");
    return;
  }
  const sentJson = new Map();
  const bases = new Map();
  changes.upserts.concat(windowRows || []).forEach(function (row) {
    sentJson.set(row.realm + '\n' + row.key, row.json);
    bases.set(row.realm + '\n' + row.key, row.base);
  });
  outcomes.forEach(function (one) {
    const sentAs = sentJson.get(one.realm + '\n' + one.key);
    if (sentAs !== undefined) {
      rebaseDirectoryImages(one.realm, one.key, sentAs, one.entry || null);
      rebaseUndone(one, sentAs);
    }
    // A GUARD THAT DID NOT HOLD (#2503) breaks every later guard of this
    // process on the same attributes, not yet sent: each compared against
    // the value that was just refused, which the store never held.
    if (one.conflicts && one.conflicts.length) {
      breakGuards(pendingGuards.get(String(one.key)), one.conflicts);
    }
    // A windowed key's outcome is the window's (#349): `committed()` took it.
    if (directory.window && directory.window.isWindowed(one.realm, one.key)) {
      return;
    }
    const sent = sentJson.get(one.realm + '\n' + one.key);
    const live = entryAt(one.realm, one.key);
    const moved = !!live && JSON.stringify(live) !== sent;
    const madeAgain = moved &&
      (sent === undefined || !sameEntryUuid(sent, live));
    const known = bases.get(one.realm + '\n' + one.key);
    // Whether what was sent was a change of the entry the store held, and
    // not a creation.
    const changed = !!known && sameEntryUuid(known, sent);
    let owed = moved && one.outcome === 'merged';
    const rows = shadow.get(one.realm) || new Map();
    shadow.set(one.realm, rows);
    const was = restoring;
    restoring = true;
    try {
      if (one.outcome === 'deleted') {
        log.warn(errorCodes.tag('STS-STORE-0053') + 'persistence: ' +
                 one.key + ' in the "' + one.realm + '" realm was changed ' +
                 'here after another node deleted it; the delete wins, and ' +
                 'it has been removed here too.');
        rows.delete(one.key);
        if (madeAgain) {
          oweDirectoryKey(one.key);
        } else {
          directory.removeEntry(one.realm, one.key);
        }
        return;
      }
      if (one.outcome === 'theirs' && sent === undefined) {
        log.info('persistence: the creation of ' + one.key + ' in the "' +
                 one.realm + '" realm was rolled back here, and another ' +
                 'node had made another entry there since, which is kept.');
      } else if (one.outcome === 'theirs' && changed) {
        log.warn(errorCodes.tag('STS-STORE-0052') + 'persistence: ' +
                 one.key + ' in the "' + one.realm + '" realm was changed ' +
                 'here after another node deleted it and made a new entry ' +
                 'there. The new entry is kept, and the change of the old ' +
                 'one is not stored.');
      } else if (one.outcome === 'theirs') {
        log.warn(errorCodes.tag('STS-STORE-0052') + 'persistence: ' +
                 one.key + ' in the "' + one.realm + '" realm was added ' +
                 'here while another node added a different entry at the ' +
                 'same DN, which committed first. That entry is kept and ' +
                 'replaces this process\'s copy.');
      }
      rows.set(one.key, directoryMerge.canonicalJson(one.entry));
      if (!live && sent !== undefined && one.outcome === 'merged') {
        // Deleted here while the flush was out: the delete goes out next.
        oweDirectoryKey(one.key);
        return;
      }
      let applied = one.entry;
      if (madeAgain && one.outcome === 'theirs') {
        // Two creations: the first committed, plus what mine alone holds.
        const both = directoryMerge.mergeEntry(null, live, one.entry);
        applied = both.entry;
        owed = both.outcome === 'merged';
      } else if (moved && !madeAgain && !changed) {
        // The creation lost, and was changed here since it was sent.
        applied = directoryMerge.mergeIntoWinner(JSON.parse(sent), live,
                                                 one.entry);
        owed = true;
      } else if (moved && one.outcome === 'merged') {
        applied = directoryMerge.mergeEntry(sent ? JSON.parse(sent) : null,
                                            live, one.entry).entry ||
                  one.entry;
      }
      directory.applyEntry(one.realm, one.key, applied,
                           { racing: madeAgain || !changed });
    } finally {
      restoring = was;
    }
    if (owed) {
      // The newer local change goes out with the next flush.
      oweDirectoryKey(one.key);
    }
  });
  log.debug("Leaving applyDirectoryOutcomes(). " + outcomes.length +
            " row(s).");
}

// ---------------------------------------------------------------------------
// COUNTER SIGHTINGS, ON THE TALLY POOL WHEN THEY ARE THE WHOLE BATCH (#878).
//
// The directory generation did not move for these DNs, so the barrier has
// already answered. This write still has to land, and another node still has
// to see it: `saveDirectory(..., { tally: true })` is the driver's tally
// transaction, `synchronous_commit = off` on postgres. A failure is retried
// from here. It must not set `dirFailedAt` — that 503s the next writing
// response for a count the last one was not held for.
// ---------------------------------------------------------------------------
function writeObservations(dns) {
  log.debug("Entering writeObservations().");
  const requeue = function (err) {
    log.debug("Entering requeue().");
    dns.forEach(function (dn) {
      if (!dirtyEverything && !dirtyDns.has(dn)) {
        observationDns.add(dn);
      }
    });
    schedule();
    log.error(errorCodes.tag('STS-STORE-0002') +
              'persistence: a counter sighting could not be written to ' +
              'the ' + activeMode + ' store: ' +
              ((err && err.message) || err) + '. It is retried, and the ' +
              'response is not held for it and is not answered 503. A ' +
              'crash of postgres can lose the last fraction of a second ' +
              'of these counts (#878).' +
              (err && err instanceof TypeError ? ' ' + err.stack : ''));
    log.debug("Leaving requeue().");
  };
  if (!dns || !dns.size || !driver ||
      typeof driver.saveDirectory !== 'function') {
    log.debug("Leaving writeObservations(). Nothing to write.");
    return null;
  }
  log.debug("Leaving writeObservations().");
  return Promise.resolve().then(function () {
    // A durable write of one of these DNs arrived while this flush was
    // already out. That write owns the DN: sending the live entry here
    // would put a structural change on the tally pool, ahead of the
    // transaction the response is waiting for.
    if (dirtyEverything) {
      return null;
    }
    const still = new Set();
    dns.forEach(function (dn) {
      if (!dirtyDns.has(dn)) {
        still.add(dn);
      }
    });
    if (!still.size) {
      return null;
    }
    const changes = diff(null, still, []);
    // When the counters were read, for the release below (#2483).
    const countersTaken = writeScope.takePosition();
    if (!changes.upserts.length && !changes.deletes.length &&
        !changes.removedRealms.length) {
      return null;
    }
    let live = null;
    if (driver.name === 'ldif') {
      live = new Map();
      changes.touched.forEach(function (realmId) {
        const rows = new Map();
        (directory.realmEntries(realmId) || []).forEach(function (row) {
          rows.set(row.key, row.entry);
        });
        live.set(realmId, rows);
      });
    }
    changes.upserts.forEach(function (row) {
      inFlightDirectory.set(row.realm + '\n' + row.key, row.json);
    });
    changes.upserts.concat(changes.deletes).forEach(function (row) {
      sentDirectory.add(String(row.realm || '') + '\n' + String(row.key));
    });
    return driver.saveDirectory({
      upserts: changes.upserts,
      deletes: changes.deletes,
      touched: changes.touched,
      removedRealms: changes.removedRealms,
      releaseClaims: [],
      all: live
    }, { tally: true }).then(function (result) {
      // A counter a request wrote (an application's sighting) remembered a
      // before-image like any other write. Committed here, its frames go,
      // or every sign-in added one to the application's stack (#2483).
      changes.upserts.concat(changes.deletes).forEach(function (row) {
        releaseDirectoryKey(row.key, countersTaken);
      });
      noteReplacedChanges(changes.upserts, result && result.outcomes,
                          countersTaken);
      advanceShadow(changes, changes.removedRealms);
      applyDirectoryOutcomes(changes, result && result.outcomes);
      return { written: true };
    });
  }).catch(function (err) {
    requeue(err);
    return null;
  });
}

// ---------------------------------------------------------------------------
// THE FLUSH. One at a time, and a second caller waits for the first rather than
// starting a competing write — two transactions computing their diff against
// the same shadow would each think they had to write everything.
// ---------------------------------------------------------------------------
/**
 * Writes the realm and appconfig changes, then the directory, then the
 * minted rows.
 *
 * One flush at a time; a second caller shares the one queued behind the
 * running flush. A failure is logged and the changes stay dirty for the next
 * flush; the service keeps answering from memory.
 * @returns a promise of `{ written }`, with `error` when the write failed
 */
function flush() {
  log.debug('Entering flush().');
  if (!enabled()) {
    log.debug('Leaving flush(). Nothing is being persisted.');
    return Promise.resolve({ written: false });
  }
  if (flushing) {
    // -----------------------------------------------------------------------
    // ONE FLUSH QUEUED BEHIND THE RUNNING ONE, SHARED BY EVERY CALLER
    // (2026-09-13).
    //
    // This was `return flushing.then(flush)` per caller, and in postgres mode
    // there is a caller per WRITE: `schedule()` arms a zero-delay timer, the
    // timer calls this, and a write that lands while a transaction is open
    // arms the next one. So every write made during a flush added a waiter;
    // when it settled ALL of them ran, one started the next flush, and every
    // other one chained itself again. The waiters therefore never drained
    // while the writes went on — fifty thousand LDAP adds were fifty thousand
    // waiters re-chained on every commit, a promise, a closure and two debug
    // calls each.
    //
    // **MEASURED, AND IT IS WHAT FAILED THE 50k JOB IN `postgres` MODE.** A
    // sampling heap profile of a single-process postgres service during that
    // load put over 3 GB of 6.6 GB allocated in fifteen seconds in this one
    // line and the promise machinery under it. RSS went from 1 GB to 4.2 GB,
    // GC stalls of 2.6s and 5.3s stopped the process — the one group create
    // after the load took 3.3s — and at the END of a whole suite, on a heap
    // already carrying every job before it, the same stalls outlast undici's
    // ten-second connect timeout: `fetch failed` on the read-back, 41s after
    // the last add.
    //
    // A caller that arrives while a flush is running needs a flush that starts
    // AFTER it, and one such flush serves every caller that arrived before it
    // starts — it takes the whole journal at that moment. So there is one
    // queued flush, created by the first caller to need it and returned to the
    // rest.
    // -----------------------------------------------------------------------
    if (!flushQueued) {
      const queued = flushing.then(function () {
        if (flushQueued === queued) {
          flushQueued = null;
        }
        return flush();
      });
      flushQueued = queued;
    }
    log.debug('Leaving flush(). One is already running; waiting for it.');
    return flushQueued;
  }
  // ---------------------------------------------------------------------
  // THE WINDOW'S OWN CHANGES (#349), asked for before anything else decides
  // whether there is work: an entry edited in place is found only by
  // comparing it with what it was, and `collect()` is that comparison. It
  // also lets go of every entry handed out and left unchanged, which is why
  // it runs on a flush scheduled by a read alone.
  // ---------------------------------------------------------------------
  const win = directory && directory.window ? directory.window : null;
  const windowed = win && activeMode === 'postgres'
    ? win.collect(dirtyEverything ? null : dirtyDns, function (key) {
      return writeScope.heldBack(directoryWriterOf(key))
        ? heldRow(key) || true : false;
    }) : null;
  if (windowed) {
    nameUndoDeletes(windowed.deletes);
  }
  if (windowed && directoryAfter.size) {
    // An entry written and found equal to the store's is in no transaction,
    // so nothing else would drop the image kept of it.
    windowed.unchanged.forEach(function (key) {
      directoryAfter.delete(key);
    });
  }
  const windowWrites = !!windowed &&
    (windowed.upserts.length > 0 || windowed.deletes.length > 0);
  if (windowWrites && !directoryDirty) {
    // An edit no writer reported: a write all the same.
    directoryDirty = true;
    dirGeneration += 1;
  }
  if (!directoryDirty && !realmsDirty && !configDirty && !minted.dirty() &&
      observationDns.size === 0) {
    // Nothing in flight and nothing dirty: every generation has committed, or
    // its failure put a dirty bit back.
    dirCommittedAt = dirGeneration;
    settleDirWaiters(null);
    // A GUARDED WRITE (#2503) whose write committed already, or never
    // reached the store: what its compare met here is all there was.
    settleGuards(takeGuards(dirGeneration), null, null);
    // A CREATE'S CLAIMS (#628) whose writes have all committed already —
    // the ordinary case for a door that answers after its commit — have no
    // transaction to ride, and are given back on their own.
    const committedReleases = takeClaimReleases(dirGeneration);
    if (committedReleases.length) {
      log.debug('Leaving flush(). Nothing is dirty; releasing ' +
                committedReleases.length + ' claim set(s).');
      return releaseClaimsAlone(committedReleases).then(function () {
        return { written: false };
      });
    }
    log.debug('Leaving flush(). Nothing is dirty.');
    return Promise.resolve({ written: false });
  }

  const wantDirectory = directoryDirty;
  const wantRealms = realmsDirty;
  const wantConfig = configDirty;
  const takenAt = dirGeneration;
  // COUNTER SIGHTINGS (#878), taken now for the journal's reason: one that
  // lands while this flush is out starts the next flush. A batch that also
  // has a durable directory write carries them in that write — one
  // transaction, which the barrier is already waiting on. A batch that is
  // only these counts is written below, on the tally pool, and does not move
  // `takenAt`. A full walk already covers them.
  const observedNow = observationDns;
  observationDns = new Set();
  if (dirtyEverything) {
    observedNow.clear();
  } else if (wantDirectory) {
    observedNow.forEach(function (dn) {
      dirtyDns.add(dn);
    });
    observedNow.clear();
  }
  // Cleared BEFORE the write rather than after it, so that a change made while
  // the write is in flight sets the bit again and gets its own flush. Clearing
  // afterwards would drop it.
  directoryDirty = false;
  realmsDirty = false;
  configDirty = false;

  // THE JOURNAL, TAKEN AND CLEARED BEFORE THE WRITE for the same reason the
  // dirty bits above are: a change made while this flush is in flight has to
  // start a new journal and get its own flush, not be swallowed by this one.
  // In a windowed worker a journal that names only windowed keys is still a
  // journal: the resident half has nothing to walk (#349).
  const wanted = (wantDirectory && !dirtyEverything && dirtyDns.size)
    ? dirtyDns
    : (wantDirectory && !dirtyEverything && windowWrites ? new Set() : null);
  if (wantDirectory) {
    dirtyDns = new Set();
    dirtyEverything = false;
  }
  if (windowed) {
    // THE WINDOW'S HELD KEYS STAY ON THE JOURNAL, not dirty, as
    // `withoutHeldRows()` leaves a resident one (#1590 P4a).
    windowed.held.forEach(function (key) {
      dirtyDns.add(key);
    });
  }
  // THE SNAPSHOT IS ONLY BUILT WHEN THERE IS NOTHING BETTER, and `wanted` is
  // that better thing: a journal naming exactly the keys that moved. Walking
  // every entry in every realm to find them is what made a create cost more
  // the more entries there already were — see entryAt() above. A full walk is
  // still right for a writer that did not say where (`dirtyEverything`), for
  // the first flush, and for a restore.
  let live = (wantDirectory && !wanted) ? liveDirectory() : null;
  // THE REMOVALS MADE HERE, taken now and forgotten only once written — see
  // `removedHere` above.
  const removals = Array.from(removedHere);
  const changes = wantDirectory
    ? withoutHeldRows(diff(live, wanted, removals), wanted) : null;
  if (changes) {
    nameUndoDeletes(changes.deletes);
  }
  // THE REGISTRY AND THE SETTINGS AS DELTAS, computed now for `changes`'
  // reason: what is sent is what the shadows are advanced by.
  const realmChanges = wantRealms ? realmsDelta(removals) : null;
  const configChanges = wantConfig ? appconfigDelta() : null;
  // WHEN THESE VALUES WERE READ (#1590). A drop carries this, not the clock
  // at which the refusal is recorded later: a good write of the same key
  // made after the read committed, and must not be refused for the poison
  // this flush took. Not `takenAt` below, which is the directory generation.
  const writeTaken = writeScope.takePosition();

  // The claims this flush's directory transaction gives back (#628): taken
  // when the transaction is sent, and answered when it settles.
  let carriedReleases = [];
  // The guarded writes (#2503) this flush's directory transaction decides:
  // taken with the claims, answered when it settles, returned on a failure.
  let carriedGuards = new Map();
  // When it began, for the `FLUSH directory` timer (#820).
  const flushStartedAt = Date.now();

  // THE DATA KEYS EXIST FIRST, THEN THEIR ROWS LAND (2026-10-27). The settle
  // below waits for the queued key rows so the change log carries a key
  // ahead of what is sealed under it — but a realm's `directory` key was
  // made lazily, by the first seal INSIDE `saveDirectory()`, after this
  // wait: its row went out behind the entries, and every other process's
  // reader met those entries sealed under a key it did not hold yet and
  // dropped them for good (STS-STORE-0042/0072: a new realm's role groups,
  // in hundreds of realms of the full run on 086c421b). So every realm about
  // to be written has its key made now, and the wait below commits it first.
  // AND ENOUGH ENCRYPTIONS RESERVED UNDER EACH (ASVS 5.0.0 11.3.4): the
  // number of entries a realm is about to seal, asked for in the key's row,
  // which the same wait lands.
  const sealedRealms = new Map();
  if (changes) {
    changes.upserts.forEach(function (row) {
      sealedRealms.set(row.realm, (sealedRealms.get(row.realm) || 0) + 1);
    });
  }
  if (windowWrites) {
    windowed.upserts.forEach(function (row) {
      sealedRealms.set(row.realm, (sealedRealms.get(row.realm) || 0) + 1);
    });
  }
  if (sealedRealms.size && typeof driver.entryCodec === 'function') {
    try {
      const codec = driver.entryCodec();
      if (codec && typeof codec.prepareKeys === 'function') {
        const counts = new Map();
        sealedRealms.forEach(function (n, realmId) {
          counts.set(String(realmId), n);
        });
        codec.prepareKeys(Array.from(sealedRealms.keys()), counts);
      }
    } catch (e) {
      // The seal inside the write asks again and reports there.
      log.debug('Caught preparing the directory keys: ' +
                ((e && e.message) || e));
    }
  }

  // THE DATA-KEY ROWS LAND FIRST (#391): a directory entry carrying a value
  // sealed under a data encryption key made since the last flush must not
  // reach another process before the key does.
  // THE REALM AND SETTINGS ROWS COMMIT BEFORE THE DIRECTORY (2026-10-27).
  // They were written after it, so a new realm's entries reached the change
  // log ahead of the realm's own row, and every other process applied them
  // before it knew the realm — a windowed process as RESIDENT entries, which
  // it forgot once the realm defined its windowed containers and then
  // DELETED from the store at its next flush as rows its shadow held and its
  // memory lacked (the console bootstrap job's administrator, in every
  // product mode; persistence_replication.js holds a row of an unknown realm
  // back as well). The restore's order, for the restore's reason: a realm
  // has to exist before its directory can be loaded into it.
  // ---------------------------------------------------------------------
  // WHAT THE DIRECTORY STEP SENDS, built once (#1590 P4a): by the step, or
  // first by `sendTogether()`, which sends it in one transaction with the
  // realm and settings rows. Taking the guards and the claim releases is
  // what makes it once-only.
  // ---------------------------------------------------------------------
  const directoryWork = !!changes && (changes.upserts.length > 0 ||
    changes.deletes.length > 0 || changes.removedRealms.length > 0 ||
    windowWrites);
  let unguarded = null;
  let sentUpserts = null;
  let sentDeletes = null;
  let sentTouched = null;
  let directoryPayload = null;
  const prepareDirectory = function () {
    log.debug('Entering prepareDirectory().');
    if (directoryPayload) {
      log.debug('Leaving prepareDirectory(). Built already.');
      return;
    }
    // ---------------------------------------------------------------------
    // A SNAPSHOT DRIVER STILL GETS ITS SNAPSHOT (2026-09-12).
    //
    // The journalled flush above skips `liveDirectory()` and hands the driver
    // `all: null`, which is right for `postgres` — it writes the rows that
    // moved and nothing else. The `ldif` driver writes a WHOLE FILE per
    // touched realm and reads `change.all.get(realmId)` to do it, so from the
    // day the journal arrived every ldif flush that named its DNs failed with
    // "Cannot read properties of null (reading 'get')" — logged, retried on
    // the next change, and failing again, so the file on disk stopped moving
    // while the service answered correctly out of memory. Nothing showed it:
    // `tests/appconfig_persistence.js` fills the directory slot with a stub
    // that never names a DN, so every flush it drove took the full-walk path.
    // `tests/truststore_persistence.js` found it, writing a real entry through
    // the real directory and reading it back from a second process.
    //
    // Only the TOUCHED realms are walked, which is what that driver writes:
    // the journal's saving is kept for every realm nothing happened in.
    // ---------------------------------------------------------------------
    if (!live && driver.name === 'ldif') {
      live = new Map();
      changes.touched.forEach(function (realmId) {
        const rows = new Map();
        directory.realmEntries(realmId).forEach(function (row) {
          rows.set(row.key, row.entry);
        });
        live.set(realmId, rows);
      });
    }
    if (live) {
      // A DRIVER THAT WRITES A REALM WHOLE is given the held entries as they
      // were before the operation holding them (the #2767 review).
      changes.held.forEach(function (row) {
        const rows = live.get(row.realm);
        if (rows && row.entry) {
          rows.set(row.key, row.entry);
        } else if (rows) {
          rows.delete(row.key);
        }
      });
    }
    changes.upserts.forEach(function (row) {
      inFlightDirectory.set(row.realm + '\n' + row.key, row.json);
    });
    changes.upserts.concat(changes.deletes).forEach(function (row) {
      sentDirectory.add(String(row.realm || '') + '\n' + String(row.key));
    });
    // THE WINDOW'S ROWS GO IN THE SAME TRANSACTION (#349), each with the base
    // the window kept — the store merges against it exactly as against the
    // shadow's — and the shadow is never advanced by them.
    // AND EACH ROW A GUARDED WRITE TOUCHED CARRIES ITS GUARD (#2503): the
    // driver decides the compare against the row it locks.
    carriedGuards = takeGuards(takenAt);
    undoneSinceSent.clear();
    unguarded = windowWrites
      ? changes.upserts.concat(windowed.upserts) : changes.upserts;
    sentUpserts = withGuards(unguarded, carriedGuards);
    sentDeletes = windowWrites
      ? changes.deletes.concat(windowed.deletes.map(function (row) {
        return row.onlyUuid || row.takenAt
          ? { realm: row.realm, key: row.key, onlyUuid: row.onlyUuid,
              takenAt: row.takenAt }
          : { realm: row.realm, key: row.key };
      })) : changes.deletes;
    sentTouched = windowWrites
      ? Array.from(new Set(changes.touched.concat(
        windowed.upserts.concat(windowed.deletes).map(function (row) {
          return row.realm;
        })))) : changes.touched;
    // THE CLAIMS OF THE CREATES THIS TRANSACTION COMMITS (#628), every one
    // whose writes were made at or before `takenAt` — so in this
    // transaction or an earlier one — given back by a statement of it.
    carriedReleases = typeof driver.releaseClaims === 'function'
      ? takeClaimReleases(takenAt) : [];
    // ONE ROW THE COLUMN CAN NEVER HOLD used to fail this whole transaction
    // and the retry put the same batch back, poison included (#1391). The
    // minted flush already bisects that case (`isolatePermanent()`, #1347).
    // The directory flush did not, so one NUL from `POST /admin-api/groups/
    // create` stopped every later store write. A permanent data error is
    // split into its own transactions down to the single row that cannot
    // commit, for a row no request owns. That row is dropped and kept OUT
    // of the shadow, so an identical retry is sent again and refused again
    // (#1590), and it stays in memory. A request's rows are one save: a
    // permanent failure writes none of them and restores every one (#2454).
    // Every other request's rows commit.
    // A deadlock or any other non-permanent error during the split throws,
    // and the catch below re-journals the batch; rows a slice already
    // committed are written again, which an upsert allows.
    directoryPayload = {
      upserts: sentUpserts,
      deletes: sentDeletes,
      touched: sentTouched,
      removedRealms: changes.removedRealms,
      releaseClaims: claimReleaseRows(carriedReleases),
      all: live
    };
    log.debug('Leaving prepareDirectory().');
  };
  // What a committed realm save settles: every realm write read by this
  // take is stored or was put back (#2483), so the frames and owners of the
  // writes it read go. What committed, not the poison: a dropped field stays
  // out of the shadow, so an identical retry is sent again and refused
  // again (#1590). A field no request owns is left in memory. A request's
  // fields are restored by the isolator (#2454).
  const realmsSaved = function (saved) {
    log.debug('Entering realmsSaved().');
    writeScope.releaseKind('r', writeTaken);
    advanceRealmShadow(saved || realmChanges);
    announceSettingsCommitted();
    log.debug('Leaving realmsSaved().');
  };
  const overridesSaved = function (saved) {
    log.debug('Entering overridesSaved().');
    writeScope.releaseKind('s', writeTaken);
    advanceAppconfigShadow(saved || configChanges);
    announceSettingsCommitted();
    log.debug('Leaving overridesSaved().');
  };
  // ---------------------------------------------------------------------
  // ONE TRANSACTION FOR THE REALMS, THE SETTINGS AND THE DIRECTORY (ASVS
  // 5.0.0 2.3.3, #1590 P4a, rcbj's choice (a) of 2026-12-14). A unit whose
  // writes span them reached the store in up to three transactions, so a
  // failure between two left half of it committed and the rest for a retry
  // that might never come. A driver that offers `saveTogether()` gets all
  // three in one; the steps below then only SETTLE, in their own order,
  // after the one commit. Only when two or more have rows: one alone is
  // already one transaction, and goes as it always went.
  //
  // A PERMANENT DATA ERROR FALLS BACK TO THE STEPS. One poison row would
  // otherwise fail the whole transaction and every retry of it, and the
  // steps are what isolate it to the one row (#1391) or the one request's
  // rows (#2454). Nothing committed, so the steps send everything again.
  // So does a DN too long for MariaDB (STS-STORE-0140, #1590 P4b), which the
  // driver refuses on every try before it is sent: the steps commit the
  // realms and the settings, which it would otherwise hold back for good.
  // Any other error is the flush's failure, as before, and every part of
  // it is retried.
  // ---------------------------------------------------------------------
  let together = null;
  // ---------------------------------------------------------------------
  // AND THE KEY ROWS AND THE MINTED ROWS (#1590 P4a part 2 (b), measured
  // against P0 first, as rcbj asked on 2026-12-14). The key rows waiting in
  // the driver's queue (`pendingKeyRows()`) ride the same transaction,
  // after the settings, and so does the minted batch, after the directory,
  // when the minted module can hand its take straight over
  // (`minted.joinable()`, `minted.flush({ via })`): nothing else of it is
  // in flight, so it neither waits for a slot nor joins an open batch. A
  // batch that cannot join goes on its own, at the end, as it always did.
  //
  // The minted take is made BEFORE the parts are counted, because whether
  // there are two is what decides. A take that then has nothing to join is
  // sent alone at once (`joined.alone()`); one that joined is answered
  // with the transaction's answer, or its failure, which the minted module
  // handles as the driver's own: a permanent data error isolates its poison
  // rows in transactions of their own, anything else re-journals the batch.
  // ---------------------------------------------------------------------
  let mintedEarly = null;
  const takeMintedForTogether = function () {
    log.debug('Entering takeMintedForTogether().');
    if (typeof minted.joinable !== 'function' || !minted.joinable()) {
      log.debug('Leaving takeMintedForTogether(). Not joinable.');
      return Promise.resolve(null);
    }
    let called = null;
    const handed = new Promise(function (resolve) {
      called = resolve;
    });
    const answer = {};
    const answered = new Promise(function (resolve, reject) {
      answer.resolve = resolve;
      answer.reject = reject;
    });
    const flushed = minted.flush({ via: function (ups, dels) {
      called({ upserts: ups, deletes: dels });
      return answered;
    } });
    log.debug('Leaving takeMintedForTogether().');
    return Promise.race([handed, Promise.resolve(flushed).then(function () {
      return null;
    })]).then(function (rows) {
      mintedEarly = flushed;
      if (!rows) {
        return null;
      }
      return {
        upserts: rows.upserts, deletes: rows.deletes,
        done: function (value) {
          answer.resolve(value || { refused: [], merged: [] });
        },
        fail: function (err) {
          answer.reject(err);
        },
        alone: function () {
          answer.resolve(driver.saveMinted(rows.upserts, rows.deletes));
        }
      };
    });
  };
  const sendTogether = function () {
    log.debug('Entering sendTogether().');
    const keysWaiting = typeof driver.pendingKeyRows === 'function' &&
      driver.pendingKeyRows() > 0;
    const parts = (wantRealms ? 1 : 0) + (wantConfig ? 1 : 0) +
                  (directoryWork ? 1 : 0) + (keysWaiting ? 1 : 0);
    // `persistence.atomicUnits` off is the way back to the separate steps,
    // this path included (#1590 P4a review).
    if (typeof driver.saveTogether !== 'function' || parts < 1 ||
        !writeScope.atomicUnits()) {
      log.debug('Leaving sendTogether(). Step by step.');
      return null;
    }
    // Built before the minted take's wait, at the point it always was.
    if (directoryWork) {
      prepareDirectory();
    }
    log.debug('Leaving sendTogether().');
    return takeMintedForTogether().then(function (joined) {
      if (parts + (joined ? 1 : 0) < 2) {
        if (joined) {
          joined.alone();
        }
        return null;
      }
      realmSaveOut = wantRealms;
      settingsSaveOut = wantConfig;
      // A THROW WHILE THE PLAN IS BUILT IS A REJECTION (the #2928 review):
      // thrown synchronously, it skipped the `finally` below, leaving the
      // realm and settings saves marked as out, and never answered the
      // joined minted batch.
      return Promise.resolve().then(function () {
        return driver.saveTogether({
          realms: wantRealms ? { rows: realmRows(), delta: realmChanges }
            : null,
          overrides: wantConfig
            ? { map: configChanges.live, delta: configChanges } : null,
          directory: directoryWork ? directoryPayload : null,
          minted: joined
            ? { upserts: joined.upserts, deletes: joined.deletes } : null
        });
      }).then(function (result) {
        together = result || { outcomes: [] };
        togetherCounts.committed += 1;
        if (joined) {
          togetherCounts.mintedJoined += 1;
          joined.done(together.minted);
        }
      }, function (err) {
        if (joined) {
          joined.fail(err);
        }
        if (!sqlDialect.isPermanentDataError(err) &&
            errorCodes.codeOf(err) !== 'STS-STORE-0140') {
          throw err;
        }
        togetherCounts.fellBack += 1;
        log.warn(errorCodes.tag('STS-STORE-0205') + 'persistence: a ' +
                 'flush of the realms, the settings, the key rows, the ' +
                 'directory and the minted rows in one transaction met a ' +
                 'permanent data error (' + err.message + '); it is ' +
                 'written again step by step, which drops only what can ' +
                 'never commit. A rewrite of what had committed writes the ' +
                 'same rows again.');
        together = null;
      }).finally(function () {
        realmSaveOut = false;
        settingsSaveOut = false;
      });
    });
  };
  flushingSince = Date.now();
  // WHAT THIS FLUSH ASKS OF THE STORE, counted (#1590 P0): every step below
  // that sends a statement runs inside it, and it is counted when the flush
  // has settled, written or not (`store_metrics.js`).
  const flushWork = storeMetrics.begin('flush');
  flushing = Promise.resolve(typeof keystore.settleDeks === 'function'
    ? keystore.settleDeks() : null).then(flushWork.within(sendTogether))
    .then(flushWork.within(function () {
    if (!wantRealms) {
      return null;
    }
    if (together) {
      realmsSaved(realmChanges);
      return null;
    }
    // The whole list AND the delta: a snapshot driver writes the first, a
    // database the second. See `realmShadow` above.
    realmSaveOut = true;
    return driver.saveRealms(realmRows(), realmChanges).then(function () {
      return realmChanges;
    }, function (err) {
      if (!sqlDialect.isPermanentDataError(err)) {
        throw err;
      }
      return saveRealmsIsolated(realmChanges, function (part) {
        return driver.saveRealms(realmRows(), part);
      }, err, null, writeTaken);
    }).finally(function () {
      realmSaveOut = false;
    }).then(realmsSaved);
  })).then(flushWork.within(function () {
    if (!wantConfig) {
      return null;
    }
    if (together) {
      overridesSaved(configChanges);
      return null;
    }
    settingsSaveOut = true;
    return driver.saveOverrides(configChanges.live, configChanges)
      .then(function () {
        return configChanges;
      }, function (err) {
        if (!sqlDialect.isPermanentDataError(err)) {
          throw err;
        }
        return saveOverridesIsolated(configChanges, function (part) {
          return driver.saveOverrides(configChanges.live, part);
        }, err, null, writeTaken);
      })
      .finally(function () {
        settingsSaveOut = false;
      })
      .then(overridesSaved);
  })).then(flushWork.within(function () {
    if (!directoryWork) {
      return null;
    }
    prepareDirectory();
    const commitDirectory = function (payload) {
      log.debug('Entering commitDirectory().');
      log.debug('Leaving commitDirectory().');
      return driver.saveDirectory(payload);
    };
    const isolateDirectory = function (err) {
      log.debug('Entering isolateDirectory().');
      // One array. `concat` of `{ up }` onto `{ del }` is a type error
      // under `// @ts-check`: the two element shapes are not the same.
      // The rows are the untyped directory diff, so the element is `any`.
      /** @type {Array<{up?: any, del?: any}>} */
      const tagged = [];
      sentUpserts.forEach(function (row) {
        tagged.push({ up: row });
      });
      sentDeletes.forEach(function (row) {
        tagged.push({ del: row });
      });
      const dropped = [];
      // WHAT THE STORE DECIDED IN EACH SLICE (#2503): a guarded write's
      // answer is one of them, so they are kept and applied as the whole
      // flush's would have been.
      const decided = [];
      const saveSlice = function (slice) {
        log.debug('Entering saveSlice(). ' + slice.length);
        const ups = [];
        const dels = [];
        slice.forEach(function (row) {
          if (row.up) {
            ups.push(row.up);
          } else {
            dels.push(row.del);
          }
        });
        log.debug('Leaving saveSlice().');
        return commitDirectory({
          upserts: ups, deletes: dels, touched: sentTouched,
          removedRealms: [], releaseClaims: [], all: null
        }).then(function (result) {
          ((result && result.outcomes) || []).forEach(function (one) {
            decided.push(one);
          });
          return result;
        });
      };
      const isolateSlice = function (slice) {
        log.debug('Entering isolateSlice(). ' + slice.length);
        if (slice.length <= 1) {
          const row = slice.length ? (slice[0].up || slice[0].del) : null;
          dropped.push(row);
          // The failure of the request that wrote it (#1590's smaller
          // option; persistence/write_scope.js).
          if (row) {
            writeScope.dropped('d', String(row.key),
                               'a directory entry of the realm "' +
                               String(row.realm || '') + '"',
                               row.takenAt || writeTaken);
          }
          const where = row
            ? (row.realm + ' ' + String(row.key)
              .replace(/\u0000/g, '\\0').slice(0, 80))
            : '(empty)';
          log.error(errorCodes.tag('STS-STORE-0168') +
                    'persistence: one directory row was DROPPED because ' +
                    'the commit failed with a permanent data error that ' +
                    'can never commit: ' + err.message + '. The realm ' +
                    'keeps flushing and every other row committed (' +
                    where + '). #1391.');
          log.debug('Leaving isolateSlice(). Dropped the poison row.');
          return Promise.resolve({ done: true });
        }
        const mid = Math.floor(slice.length / 2);
        // A half that COMMITS is saved whole. Bisecting it would walk a
        // clean half down to single rows and drop them (#1391). Only a
        // half whose own commit fails permanently is split again.
        const commitOrSplit = function (half) {
          log.debug('Entering commitOrSplit(). ' + half.length);
          return saveSlice(half).then(function () {
            log.debug('Leaving commitOrSplit(). Committed.');
            return { done: true };
          }, function (halfErr) {
            if (!sqlDialect.isPermanentDataError(halfErr)) {
              log.debug('Leaving commitOrSplit(). Non-permanent.');
              return { done: false, err: halfErr };
            }
            log.debug('Leaving commitOrSplit(). Splitting.');
            return isolateSlice(half);
          });
        };
        return saveSlice(slice.slice(0, mid)).then(function () {
          log.debug('Leaving isolateSlice(). The left half committed.');
          return commitOrSplit(slice.slice(mid));
        }, function (leftErr) {
          if (!sqlDialect.isPermanentDataError(leftErr)) {
            log.debug('Leaving isolateSlice(). Non-permanent in the ' +
                      'left half.');
            return { done: false, err: leftErr };
          }
          return isolateSlice(slice.slice(0, mid)).then(function (left) {
            if (!left.done) {
              log.debug('Leaving isolateSlice(). The left half stopped.');
              return left;
            }
            log.debug('Leaving isolateSlice(). The left half was split.');
            return commitOrSplit(slice.slice(mid));
          });
        });
      };
      const tail = function () {
        log.debug('Entering tail().');
        if (!changes.removedRealms.length && !carriedReleases.length) {
          log.debug('Leaving tail(). Nothing beside the rows.');
          return Promise.resolve(null);
        }
        log.debug('Leaving tail().');
        return commitDirectory({
          upserts: [], deletes: [], touched: changes.touched,
          removedRealms: changes.removedRealms,
          releaseClaims: claimReleaseRows(carriedReleases),
          all: live
        });
      };
      // Writer 0 is one bisect, in the order the rows were tagged. Each
      // request is one save. A permanent failure of that save drops every
      // DN of it, so the shadow skips the siblings too (#2454).
      const groups = [];
      const groupOf = new Map();
      tagged.forEach(function (row) {
        const plain = row.up || row.del;
        const writer = (plain && plain.writer) || 0;
        let group = groupOf.get(writer);
        if (!group) {
          group = { writer: writer, rows: [] };
          groupOf.set(writer, group);
          groups.push(group);
        }
        group.rows.push(row);
      });
      const commitOwned = function (group) {
        log.debug('Entering commitOwned(). ' + group.rows.length);
        return saveSlice(group.rows).then(function () {
          group.rows.forEach(function (row) {
            const plain = row.up || row.del;
            if (!plain) {
              return;
            }
            releaseDirectoryKey(plain.key, plain.takenAt || writeTaken);
          });
          log.debug('Leaving commitOwned(). Committed.');
          return { done: true };
        }, function (err) {
          if (!sqlDialect.isPermanentDataError(err)) {
            log.debug('Leaving commitOwned(). Non-permanent.');
            return { done: false, err: err };
          }
          group.rows.forEach(function (row) {
            const plain = row.up || row.del;
            if (!plain) {
              return;
            }
            dropped.push(plain);
            writeScope.dropped('d', String(plain.key),
                               'a directory entry of the realm "' +
                               String(plain.realm || '') + '"',
                               plain.takenAt || writeTaken);
          });
          const own = new Set();
          group.rows.forEach(function (row) {
            const plain = row.up || row.del;
            if (plain) {
              own.add('d\u0000' + String(plain.key));
            }
          });
          writeScope.rollback(group.writer, { kind: 'd', own: own });
          log.error(errorCodes.tag('STS-STORE-0168') +
                    'persistence: a business operation\'s directory rows ' +
                    'were DROPPED because one of them can never commit: ' +
                    err.message + '. None of that operation was written; ' +
                    'its memory is restored. #2454.');
          log.debug('Leaving commitOwned(). The operation was restored.');
          return { done: true };
        });
      };
      const stepGroups = function (index) {
        if (index >= groups.length) {
          return Promise.resolve({ done: true });
        }
        const group = groups[index];
        const run = group.writer ? commitOwned(group)
          : isolateSlice(group.rows);
        return run.then(function (outcome) {
          if (!outcome.done) {
            return outcome;
          }
          return stepGroups(index + 1);
        });
      };
      log.debug('Leaving isolateDirectory().');
      return stepGroups(0).then(function (outcome) {
        if (!outcome.done) {
          return outcome;
        }
        return tail().then(function () {
          return { done: true, dropped: dropped, outcomes: decided };
        }, function (tailErr) {
          return { done: false, err: tailErr };
        });
      });
    };
    const directoryWritten = function (result, skipped) {
      log.debug('Entering directoryWritten().');
      settleClaimReleases(carriedReleases, { released: true });
      carriedReleases = [];
      // A committed DN's undo image is obsolete. A skipped DN was restored
      // and must keep the frame underneath it (#2454).
      changes.upserts.concat(changes.deletes).forEach(function (row) {
        const id = String(row.realm || '') + '\n' + String(row.key);
        if (skipped && skipped.has(id)) {
          return;
        }
        releaseDirectoryKey(row.key, row.takenAt || writeTaken);
      });
      changes.deletes.concat(windowWrites ? windowed.deletes : [])
        .forEach(function (row) {
          if (row.onlyUuid) {
            undoDeletes.delete(row.realm + '\n' + row.key);
          }
        });
      if (windowWrites) {
        // And a windowed DN's, for the same reason (#1590): kept, its image
        // outlived the write, and a later rollback put back a value another
        // process had since replaced.
        windowed.upserts.concat(windowed.deletes).forEach(function (row) {
          if (!(skipped && skipped.has(String(row.realm || '') + '\n' +
                                       String(row.key)))) {
            releaseDirectoryKey(row.key, row.takenAt || writeTaken);
            noteStoredImages(row);
          }
        });
      }
      noteReplacedChanges(windowWrites
        ? changes.upserts.concat(windowed.upserts) : changes.upserts,
      result && result.outcomes, writeTaken);
      advanceShadow(changes, changes.removedRealms, skipped || null);
      if (windowWrites) {
        win.committed(windowed, result && result.outcomes, skipped || null);
      }
      applyDirectoryOutcomes(changes, result && result.outcomes,
                             windowWrites ? windowed.upserts : []);
      // After the outcomes, so a door that hears "did not hold" finds the
      // stored values in memory already.
      settleGuards(carriedGuards, result && result.outcomes, skipped || null);
      carriedGuards = new Map();
      log.debug('Leaving directoryWritten().');
    };
    if (together) {
      directoryWritten(together, null);
      return null;
    }
    return commitDirectory(directoryPayload).then(function (result) {
      directoryWritten(result, null);
    }, function (err) {
      if (!sqlDialect.isPermanentDataError(err)) {
        throw err;
      }
      return isolateDirectory(err).then(function (outcome) {
        if (!outcome.done) {
          throw outcome.err;
        }
        const skipped = new Set();
        (outcome.dropped || []).forEach(function (row) {
          if (row && row.key !== undefined && row.key !== null) {
            skipped.add(String(row.realm || '') + '\n' + String(row.key));
          }
        });
        directoryWritten({ outcomes: outcome.outcomes || [] }, skipped);
      });
    });
  })).then(flushWork.within(function () {
    // THE CLAIMS WHOSE WRITES HAVE COMMITTED AND WHICH NO DIRECTORY
    // TRANSACTION CARRIED (#628): this flush wrote no entry, or they were
    // handed over while its transaction ran. Given back on their own, and a
    // failure to do so is not this flush's failure.
    const alone = takeClaimReleases(takenAt);
    // GUARDED WRITES NO ROW OF THIS FLUSH CARRIED (#2503): their entry came
    // out equal to the store's, so nothing was written to refuse.
    settleGuards(takeGuards(takenAt), null, null);
    return alone.length ? releaseClaimsAlone(alone) : null;
  })).then(flushWork.within(function () {
    // THE DIRECTORY, THE REALMS AND THE SETTINGS HAVE COMMITTED; the minted
    // write below is a separate transaction with generations of its own.
    dirCommittedAt = Math.max(dirCommittedAt, takenAt);
    settleDirWaiters(null);
    removals.forEach(function (id) {
      if (!realms.get(id)) {
        removedHere.delete(id);
      }
    });
    // The counts, after the generation this flush took has been published.
    // A failure here is swallowed: it must not look like this flush failed.
    return observedNow.size ? writeObservations(observedNow) : null;
  })).then(flushWork.within(function () {
    // ---------------------------------------------------------------------
    // THE MINTED ROWS RIDE THE SAME SCHEDULE, AND SINCE #1590 P4a PART 2 (b)
    // THE SAME TRANSACTION WHEN THEY CAN (`sendTogether()` above). What
    // follows is the argument for the separate write, which is still the
    // write of a batch that could not join (another minted save in flight)
    // and of a flush with nothing else to send; the units of work (#1590)
    // answered its two objections for the joined case: a unit's rows are
    // one operation, so they commit together, and the audit log has its
    // own store (#1616) and is in neither transaction.
    //
    // The same schedule because there is no reason for two timers: a request
    // that changed a directory entry and minted a token should cost one wake
    // rather than two, and `schedule()`'s delay is already right for both (0
    // for a database).
    //
    // NOT the same transaction, and that is the part worth arguing. The
    // directory write is all-or-nothing over a diff computed against a
    // shadow; a minted write is a batch of independent rows read from live
    // stores. Joining them would mean a failed session write rolling back a
    // directory change that succeeded — and it would put the audit log,
    // which is written on every request, inside the transaction that holds
    // the directory. They fail independently, they are reported separately,
    // and neither can lose the other's work.
    // ---------------------------------------------------------------------
    // A batch that joined the transaction above (or was sent alone from
    // there) is waited for here, and anything journalled since goes after
    // it, as before.
    if (mintedEarly) {
      return mintedEarly.then(function (early) {
        if (early && early.error) {
          return early;
        }
        return minted.dirty() ? minted.flush() : early;
      });
    }
    if (!minted.dirty()) {
      return null;
    }
    return minted.flush();
  })).then(function (mintedAnswer) {
    // The minted write reports its own failure and keeps its journal; what
    // it cannot do is retry, so a failure here arms the retry (#351).
    if (mintedAnswer && mintedAnswer.error) {
      retryAfterFailure('the minted write failed');
    } else {
      retrySucceeded();
    }
    writes++;
    lastWriteAt = new Date().toISOString();
    lastError = '';
    log.debug('Leaving flush(). Wrote ' +
              (changes ? changes.upserts.length + ' upsert(s), ' +
                         changes.deletes.length + ' delete(s)' : 'no entries') +
              (wantRealms ? ', the realm registry' : '') +
              (wantConfig ? ', the appconfig overrides' : '') + '.');
    return { written: true };
  }).catch(function (err) {
    // NOT rethrown, and the header argues why at length: the service keeps
    // answering out of memory. The dirty bits go back on so the next flush
    // retries, and the shadow was not advanced, so the same diff is recomputed
    // and nothing is lost. Logged below as STS-STORE-0002.
    failures++;
    lastError = err.message;
    // THE CLAIMS THE FAILED TRANSACTION CARRIED (#628) were rolled back with
    // it, so they are still held, and they stay held until they expire: the
    // accepted cost of releasing in the commit (STS-CLUSTER-0164).
    if (carriedReleases.length) {
      log.warn(errorCodes.tag('STS-CLUSTER-0164') + 'persistence: the ' +
               'flush that was to give back ' + carriedReleases.length +
               ' create claim set(s) failed, so they stay held until they ' +
               'expire; a create of one of those names before then waits ' +
               'and is refused as in progress (STS-LDAP-0092).');
      settleClaimReleases(carriedReleases,
                          { released: false, error: err.message });
      carriedReleases = [];
    }
    if (windowWrites) {
      // The window's keys are still changed; the next flush takes them.
      win.failed(windowed);
    }
    // THE GUARDED WRITES IT CARRIED (#2503) ride the retry, as the journal
    // does: rolled back, nothing was decided.
    returnGuards(carriedGuards);
    carriedGuards = new Map();
    directoryDirty = directoryDirty || wantDirectory;
    realmsDirty = realmsDirty || wantRealms;
    configDirty = configDirty || wantConfig;
    // ---------------------------------------------------------------------
    // AND THE JOURNAL GOES BACK TOO (2026-09-29, #351). The dirty bit alone
    // was put back, and the DNs this flush had taken were not: the next
    // flush compared only the DNs dirtied AFTER this one, found the failed
    // ones equal to nothing it was asked about, advanced `dirCommittedAt`
    // past them, and they reached the store only if a full walk ever ran —
    // "the shadow is only advanced on success" was true, and the journal
    // made it irrelevant. So the taken DNs rejoin the journal, and a flush
    // that had walked everything marks everything again.
    // ---------------------------------------------------------------------
    if (wantDirectory) {
      if (wanted && !dirtyEverything) {
        wanted.forEach(function (dn) {
          dirtyDns.add(dn);
        });
      } else if (!wanted) {
        dirtyEverything = true;
      }
    }
    dirFailedAt = Math.max(dirFailedAt, takenAt);
    settleDirWaiters(err.message);
    retryAfterFailure('the directory write failed');
    log.error(errorCodes.tag('STS-STORE-0002') +
              'persistence: could not write to the ' + activeMode +
              ' store: ' + err.message + '. It is retried shortly; a ' +
              'request whose change was in it is answered 503 in postgres ' +
              'mode (#351), and the change stays in memory until it lands.' +
              // A driver's message names its own cause. A bug here does not:
              // "Cannot convert undefined or null to object" names nothing.
              (err && err instanceof TypeError ? ' ' + err.stack : ''));
    log.debug('Leaving flush(). It failed.');
    return { written: false, error: err.message };
  }).then(function (result) {
    flushWork.end();
    inFlightDirectory.clear();
    sentDirectory.clear();
    flushing = null;
    flushingSince = 0;
    // WHERE A RESPONSE'S COMMIT WAIT GOES (2026-10-22, #820): the minted
    // flush had a timer and this one did not, so a commit wait three times
    // the minted flush's could not be placed. Only a flush that wrote.
    if (result && result.written !== false && changes) {
      requestPhases.record('FLUSH directory', {
        rows: changes.upserts.length + changes.deletes.length,
        total: Date.now() - flushStartedAt });
    }
    return result;
  });

  flushingTakenAt = takenAt;
  log.debug("Leaving flush().");
  return flushing;
}

// ---------------------------------------------------------------------------
// STARTING, WHICH IS ALSO RESTORING.
//
// **IT IS CALLED FROM server.js BEFORE THE HTTP LISTENER BINDS, AND THAT IS THE
// WHOLE OF ITS POSITION ARGUMENT.** Every other module in this service does its
// work at require time; this one cannot, for one reason that is not
// negotiable: opening a Postgres pool is asynchronous, and a `require` cannot
// wait. So this joins the four modules that start something from `listen()`
// rather than from `require` — and it goes FIRST among them, because what it
// restores is what they are about to serve.
//
// The order inside is the dependency order and each step is argued:
//
//   1. THE APPCONFIG OVERRIDES, first, because everything below reads
//      settings. It is safe to apply them this late — after every module has
//      been required — because only a `runtime: true` setting can be
//      overridden at all (`checkOverride()` refuses the rest by name), and a
//      runtime setting is BY DEFINITION one that is read per call rather than
//      cached at require time. A restart-only setting can therefore never be
//      in this file, so `global.https`, `ldap.port` and the rest are exactly
//      what the environment and the appconfig file said.
//   2. THE REALM ROWS, because a realm has to EXIST before its directory can
//      be loaded into it. They are restored through `realms.create()`, the
//      same function `/admin/realms` calls, so that every builder registered
//      by every module fires exactly as it would for a realm somebody typed —
//      including ldap_server.js's, which seeds the realm's subtree. Anything
//      else would be a second way to make a realm, and the second way is the
//      one that is missing a step.
//   3. THE DIRECTORY, last, replacing what was seeded. A realm with rows in
//      the store gets exactly those rows; a realm with none keeps its seed,
//      which is what a first run looks like.
// ---------------------------------------------------------------------------
// ===========================================================================
// THE CONNECTION STRING, WITH THE PASSWORD PUT BACK INTO IT (2026-09-12).
//
// `persistence.databaseUrl` carries a password in plain text, which is right
// for a throwaway database of mock identities and is not a deployment. When
// `persistence.databasePasswordProvider` names a secret store, the password is
// read from there — the SAME five providers and the same mechanism the
// key-encryption key uses, by default out of the SAME file or secret — and
// injected here.
//
// **IT IS INJECTED INTO THE STRING RATHER THAN PASSED BESIDE IT, AND THAT IS
// `pg`'s DOING RATHER THAN A PREFERENCE.** `ConnectionParameters` does
// `Object.assign({}, config, parse(config.connectionString))`, so everything
// parsed out of the string WINS over an explicit field — and `parse()` returns
// `password: ''` as an own property even for a string that carries none, so a
// `password` passed beside a `connectionString` is silently overwritten with
// the empty one. There is no arrangement of those two options that works.
//
// **`encodeURIComponent` AND NOT THE RAW VALUE**, which is the part that looks
// like fussiness and is not. `URL.password = value` percent-encodes the
// userinfo set and leaves `%`, `&` and `+` alone, and `pg` then runs
// `decodeURIComponent()` over what it finds — so a password containing a `%`
// arrives mangled, or throws `URI malformed` inside the driver. Encoding first
// and letting the setter pass the escapes through round-trips every byte:
// `tests/database_password.js` asserts it through `pg`'s own parser for a
// password made of every character that has ever caused this.
//
// **A PASSWORD ALREADY IN THE STRING IS REPLACED**, and the log says so
// without saying what with. Two passwords for one connection is a question
// with no good answer, and the configured provider is the one somebody chose
// deliberately — a leftover in the URL is what they are moving away from.
//
// A string that is not a URL (libpq's keyword/value form, which `pg` also
// accepts) cannot be edited safely, so it is REFUSED rather than dialled
// without the password somebody configured — the same direction every other
// refusal in this file takes.
// ===========================================================================
/**
 * Returns the database connection string with the configured provider's
 * password put into it.
 *
 * Returns `persistence.databaseUrl` as it is when no password provider is
 * configured. A password already in the string is replaced.
 * @returns a promise of the connection string
 * @throws a rejected promise (STS-STORE-0005) when the string is not a URL
 * that can be edited, or the provider's error when the secret cannot be read
 */
function resolveDatabaseUrl() {
  log.debug('Entering resolveDatabaseUrl().');
  const raw = databaseUrl();
  if (!secrets.configuredFor(secrets.DATABASE_PASSWORD)) {
    log.debug('Leaving resolveDatabaseUrl(). No provider is configured.');
    return Promise.resolve().then(function () {
      refuseLocalDatabasePassword(raw, 'persistence.databaseUrl',
                                  'persistence.databasePasswordProvider');
      return refuseDefaultDatabasePassword(raw);
    });
  }
  log.debug("Leaving resolveDatabaseUrl().");
  return Promise.resolve().then(function () {
    // Before the read: a `file` provider is refused without being opened.
    refuseLocalDatabasePassword('', 'persistence.databaseUrl',
                                'persistence.databasePasswordProvider');
    return secrets.readDatabasePassword();
  }).then(function (password) {
    if (!password) {
      log.debug('Leaving resolveDatabaseUrl(). Nothing was read.');
      refuseLocalDatabasePassword(raw, 'persistence.databaseUrl',
                                  'persistence.databasePasswordProvider');
      return refuseDefaultDatabasePassword(raw);
    }
    let parsed = null;
    try {
      parsed = new URL(raw);
    } catch (e) {
      log.debug("Caught in a callback in resolveDatabaseUrl(): " +
                ((e && e.message) || e));
      throw new Error(errorCodes.tag('STS-STORE-0005') +
                      'persistence.databasePasswordProvider is set, so the ' +
                      'password has to be put into persistence.databaseUrl — ' +
                      'and that value is not a URL this service can edit (it ' +
                      'looks like libpq\'s keyword/value form). Write it as ' +
                      'postgres://user@host:5432/database and leave the ' +
                      'password out; the store is what supplies it.');
    }
    const had = !!parsed.password;
    // See the header: encode FIRST, because the setter does not encode the
    // three characters `pg`'s own decode will then choke on.
    parsed.password = encodeURIComponent(password);
    log.info('persistence: the database password was read from ' +
             secrets.describeDatabasePassword().label + ' and put into the ' +
             'connection string' +
             (had ? ', replacing the one persistence.databaseUrl carried.'
                  : '. The connection string carries none, which is the ' +
                    'arrangement to want.'));
    log.debug('Leaving resolveDatabaseUrl(). Injected.');
    return refuseDefaultDatabasePassword(parsed.toString());
  });
}

// ---------------------------------------------------------------------------
// THE DATABASE PASSWORD, READ AGAIN WHILE THE SERVICE RUNS (#2220).
//
// It was read once, at start, so a password rotated in the secret store took
// a restart of every node to reach the pool — and until then, every new
// connection the pool made logged in with a password the database no longer
// accepted. Now it is read again in two cases, and a changed one is handed
// to the driver, which dials every connection made AFTER it with the new
// password (`useConnectionString()`); open connections keep their sessions.
//
//   * ON A SCHEDULE: the per-process job `persistence.database-password-
//     refresh`, every `persistence.databasePasswordRefreshS` (0 turns it
//     off). Per process, because each process has its own pools.
//   * WHEN THE DATABASE REFUSES A LOGIN (SQLSTATE 28P01 or 28000, MariaDB's
//     1045): the password may just have been rotated, so it is read again at
//     once — at most every PASSWORD_REREAD_MIN_MS, so a database refusing
//     every login is not answered with a secret-store read per attempt. A
//     debounce inside one failure, not a timer.
//
// ROTATING THE PASSWORD AT THE DATABASE WAS NOT THIS SERVICE'S JOB UNTIL
// #2412 (ASVS 5.0.0 13.3.4): the operator did it, or the secret store did.
// Since then the service can rotate its own login as a service account
// (`common/database_login.ts`, below *THE SERVICE ROTATES ITS OWN DATABASE
// LOGIN*): it pushes the new password to the store FIRST and changes the
// role after, so a process that has not read it yet is refused on its next
// new connection, reads it again and dials once more — the window an
// operator's or a store's rotation leaves is closed for that one too. A
// rotation made elsewhere is picked up exactly as before. Only the password
// of this process's own database is read again; the global tier's
// (`persistence.globalDatabasePassword*`) is still read at start.
// ---------------------------------------------------------------------------
const PASSWORD_JOB = 'persistence.database-password-refresh';
const PASSWORD_REREAD_MIN_MS = PersistenceProperties.PASSWORD_REREAD_MIN_MS;
let passwordDriver = null;
let lastDatabaseUrl = '';
let passwordRefreshing = null;
let lastFailureReread = 0;
// THE CLIENT CERTIFICATE, READ AGAIN ON THE SAME SCHEDULE (#2254). A
// renewed certificate is written over the old files by whatever issues it
// (an agent, cert-manager, a CSI driver), and the job above reads them again
// beside the password: every driver that presents it (this process's own
// database and, in a cell, the global tier's) dials every new connection
// with the new pair, and open connections keep theirs. `lastClientPem` is
// what was handed to the drivers last, so an unchanged pair costs a read of
// two files and nothing else. One interval for one credential:
// `persistence.databasePasswordRefreshS` decides both, and a refused login
// reads both again.
let certificateDrivers = [];
let lastClientPem = '';
let certificateRefreshing = null;

// Whether a client certificate is configured for the database connection.
function databaseCertificateConfigured() {
  log.debug("Entering databaseCertificateConfigured().");
  log.debug("Leaving databaseCertificateConfigured().");
  return !!(String(config.value('persistence.databaseTlsClientCertFile') ||
                   '').trim() ||
            String(config.value('persistence.databaseTlsClientKeyFile') ||
                   '').trim());
}

// Whether a connection error is the database refusing the login.
function isLoginRefusal(err) {
  log.debug("Entering isLoginRefusal().");
  log.debug("Leaving isLoginRefusal().");
  // ONE ANSWER (#2412): the connection layer's, which the retry asks too.
  return require('./knex_store').isLoginRefusal(err);
}

// A pooled connection could not be made: a refused login reads the password
// again, at most every PASSWORD_REREAD_MIN_MS.
function onDatabaseConnectFailure(err) {
  log.debug("Entering onDatabaseConnectFailure().");
  const password = secrets.configuredFor(secrets.DATABASE_PASSWORD);
  const certificate = databaseCertificateConfigured();
  if (!isLoginRefusal(err) || (!password && !certificate) ||
      Date.now() - lastFailureReread < PASSWORD_REREAD_MIN_MS) {
    log.debug("Leaving onDatabaseConnectFailure(). Not read again.");
    return;
  }
  lastFailureReread = Date.now();
  if (password) {
    refreshDatabasePassword('the database refused a login')
      .catch(function (e) {
        log.debug("Caught in onDatabaseConnectFailure(): " +
                  ((e && e.message) || e));
      });
  }
  // A certificate the database no longer accepts is refused as a login
  // too (28000, MariaDB's 1045), and may just have been renewed (#2254).
  if (certificate) {
    refreshDatabaseCertificate('the database refused a login')
      .catch(function (e) {
        log.debug("Caught in onDatabaseConnectFailure(): " +
                  ((e && e.message) || e));
      });
  }
  log.debug("Leaving onDatabaseConnectFailure().");
}

// The audit row a changed password, or a failed read, is recorded on.
function auditPasswordRefresh(row) {
  log.debug("Entering auditPasswordRefresh().");
  try {
    require('../common/audit').audit(Object.assign({
      actor: 'scheduler', protocol: 'console', channel: 'internal',
      target: 'persistence.databasePasswordProvider'
    }, row));
  } catch (e) {
    log.debug("Caught in auditPasswordRefresh(): " + ((e && e.message) || e));
  }
  log.debug("Leaving auditPasswordRefresh().");
}

// ---------------------------------------------------------------------------
// WHICH PASSWORD TO DIAL WITH, ASKED OF THE DATABASE (#2412, the crash
// window). The database login's rotation pushes the new password to the
// store BEFORE it changes the role, with the one it replaces beside it as
// `<field>Previous`. A process that died between the two (or a change the
// database refused, and a push back that failed too) leaves the store
// holding a password the database does not accept. So a changed password is
// adopted only once a login with it succeeds; when it fails — or when the
// database refuses the one already held — the previous value is tried, and
// adopted if the database takes it; otherwise the held one is kept
// (STS-STORE-0186). A restart therefore comes up on the previous password,
// every other node keeps working, and the next rotation (the account's
// rotatedAt was never recorded) repairs the store. A driver that cannot make
// a login of its own (a test's double) adopts as before.
// ---------------------------------------------------------------------------
// The store's password last said to be refused, so a periodic read that
// finds the same one says it once rather than every time.
let refusedSaid = '';

/**
 * Decides which connection string new connections dial with (#2412, the
 * crash window), from what the store holds, what is held, and what the
 * database accepts. Exported for its test; `chooseDatabaseUrl()` is its one
 * caller here.
 *
 * @param o - `url` (the store's, read now), `held` (dialled now),
 *   `refused` (the held one was just refused), `tryLogin(url)` (a promise of
 *   `{ ok }`, or absent: no check can be made), `readPrevious()` (a promise
 *   of the previous password, or ''), `withPassword(password)` (a URL)
 * @returns a promise of `{ url, previous?, kept?, refusedStore? }`
 */
function pickDatabaseUrl(o) {
  log.debug("Entering pickDatabaseUrl().");
  const url = o.url;
  const held = o.held;
  const accepted = function (candidate) {
    log.debug("Entering pickDatabaseUrl()'s accepted().");
    log.debug("Leaving pickDatabaseUrl()'s accepted().");
    return Promise.resolve(o.tryLogin(candidate))
      .then(function (answer) {
        return !!(answer && answer.ok);
      }, function (e) {
        log.debug("Caught in pickDatabaseUrl(): " + ((e && e.message) || e));
        return false;
      });
  };
  const changed = !!url && url !== held;
  if (typeof o.tryLogin !== 'function' || (!changed && !o.refused)) {
    log.debug("Leaving pickDatabaseUrl(). " +
              (changed ? 'Taken unchecked.' : 'Unchanged.'));
    return Promise.resolve({ url: url, previous: false, kept: false,
                            refusedStore: false });
  }
  log.debug("Leaving pickDatabaseUrl(). Asking the database.");
  return (changed ? accepted(url) : Promise.resolve(false))
    .then(function (ok) {
      if (ok) {
        return { url: url, previous: false, kept: false,
                 refusedStore: false };
      }
      return Promise.resolve(o.readPrevious()).then(function (prev) {
        const previousUrl = prev ? o.withPassword(prev) : '';
        if (!previousUrl || previousUrl === held) {
          return false;
        }
        return accepted(previousUrl).then(function (taken) {
          return taken ? previousUrl : false;
        });
      }, function (e) {
        log.debug("Caught in pickDatabaseUrl(): " + ((e && e.message) || e));
        return false;
      }).then(function (previousUrl) {
        if (previousUrl) {
          return { url: previousUrl, previous: true, kept: false,
                   refusedStore: false };
        }
        return { url: held, previous: false, kept: true,
                 refusedStore: changed };
      });
    });
}

function chooseDatabaseUrl(url, refused) {
  log.debug("Entering chooseDatabaseUrl().");
  const canCheck = !!(passwordDriver &&
                      typeof passwordDriver.tryLogin === 'function');
  log.debug("Leaving chooseDatabaseUrl().");
  return pickDatabaseUrl({
    url: url, held: lastDatabaseUrl, refused: refused,
    tryLogin: canCheck ? function (candidate) {
      return passwordDriver.tryLogin(candidate);
    } : null,
    readPrevious: function () {
      return secrets.readDatabasePasswordPrevious();
    },
    withPassword: databaseUrlWithPassword
  }).then(function (chosen) {
    if (chosen.previous) {
      refusedSaid = url;
      log.warn(errorCodes.tag('STS-STORE-0186') + 'persistence: the ' +
               'database refuses the password ' +
               secrets.describeDatabasePassword().label + ' holds and ' +
               'accepts the previous one beside it, so new connections ' +
               'use that: a rotation was interrupted between its push ' +
               'and the change at the database. The next rotation ' +
               'repairs the store.');
    } else if (chosen.refusedStore && refusedSaid !== url) {
      refusedSaid = url;
      log.warn(errorCodes.tag('STS-STORE-0186') + 'persistence: the ' +
               'database refuses the password ' +
               secrets.describeDatabasePassword().label + ' now holds, ' +
               'and no previous value it accepts is beside it, so new ' +
               'connections go on with the one held.');
    }
    return chosen;
  });
}

/**
 * Reads the database password again from its provider and, when it changed
 * and the database accepts it, dials every new connection with it (#2412:
 * else the previous value beside it, else the one held).
 *
 * @param reason - why it is read again, for the log and the audit row
 * @param opts - `refused`: the database has just refused the held password,
 *   so the previous value is tried even when the store's is unchanged
 * @returns a promise of `{ read, changed }`; it rejects when the read fails
 */
function refreshDatabasePassword(reason, opts) {
  log.debug("Entering refreshDatabasePassword().");
  if (!passwordDriver || typeof passwordDriver.useConnectionString !==
      'function' || !secrets.configuredFor(secrets.DATABASE_PASSWORD)) {
    log.debug("Leaving refreshDatabasePassword(). Nothing to read.");
    return Promise.resolve({ read: false, changed: false });
  }
  if (passwordRefreshing) {
    log.debug("Leaving refreshDatabasePassword(). Already reading.");
    return passwordRefreshing;
  }
  passwordRefreshing = resolveDatabaseUrl().then(function (read) {
    return chooseDatabaseUrl(read, !!(opts && opts.refused));
  }).then(function (chosen) {
    const url = chosen.url;
    if (!url || url === lastDatabaseUrl) {
      return { read: true, changed: false, kept: !!chosen.kept };
    }
    const used = passwordDriver.useConnectionString(url);
    if (!used || !used.ok) {
      throw new Error('the connection string would not be dialled: ' +
                      String((used && used.refused) || 'refused'));
    }
    lastDatabaseUrl = url;
    // THE BRIDGES' THREADS DIAL WITH IT TOO (#2412): each holds a connection
    // of its own, which keeps its session; the one it would dial after a
    // drop is made with the new password.
    try {
      require('../common/sync_query').connectionsChanged();
    } catch (e) {
      log.debug("Caught in refreshDatabasePassword(): " +
                ((e && e.message) || e));
    }
    log.info('persistence: the database password read from ' +
             secrets.describeDatabasePassword().label + ' has changed (' +
             String(reason) + '); new connections log in with it.');
    auditPasswordRefresh({
      action: 'persistence.database-password-changed',
      summary: 'The database password changed in its secret store and new ' +
               'connections now use it (' + String(reason) + ')',
      detail: { reason: String(reason), previous: !!chosen.previous } });
    return { read: true, changed: true, previous: !!chosen.previous };
  }).catch(function (e) {
    log.error(errorCodes.tag('STS-STORE-0179') + 'persistence: the ' +
              'database password could not be read again (' + String(reason) +
              '), so new connections go on using the one held: ' +
              ((e && e.message) || e));
    auditPasswordRefresh({
      action: 'persistence.database-password-changed', outcome: 'failure',
      errorCode: 'STS-STORE-0179',
      summary: 'The database password could not be read again from its ' +
               'secret store', detail: { reason: String(reason) } });
    throw e;
  }).finally(function () {
    passwordRefreshing = null;
  });
  log.debug("Leaving refreshDatabasePassword().");
  return passwordRefreshing;
}

// ---------------------------------------------------------------------------
// THE SERVICE ROTATES ITS OWN DATABASE LOGIN (#2412, ASVS 5.0.0 13.3.4).
//
// rcbj, 2026-12-01: "use the service account password rotation mechanism for
// the database password". `common/database_login.ts` is the rotation; what
// it needs from this file is the database itself, because this file is the
// only one that holds the connection string (with the password in it) and
// the driver:
//
//   * `changeDatabasePassword(password)` — the role changes its own password,
//     handed the VERIFIER `common/crypto.js` makes for this engine, so the
//     password is in no statement (`changeOwnPassword()` in the driver);
//   * `tryDatabasePassword(password)` — one login with it, on a connection
//     of its own: after a change whose answer was lost, which password the
//     role has now;
//   * `heldDatabasePassword()` — the password new connections are made with
//     now, which is the one the database accepted last: what the rotation
//     pushes back to the secret store when the change did not happen, so
//     the store again holds what the database accepts;
//   * `readDatabasePasswordAgain()` — `refreshDatabasePassword()`, after a
//     change, so this process dials with the new one at once.
//
// AND A REFUSED LOGIN IS READ AGAIN AND TRIED ONCE MORE, in every process
// (`recoverRefusedLogin()`, installed on the driver beside
// `onDatabaseConnectFailure()`): the password is pushed to the store BEFORE
// the role is changed, so a process that has not read it yet is refused on
// its next new connection and finds the new one there. That read is bounded
// by PASSWORD_RECOVERY_MIN_MS, and joins one in flight, so a database that
// refuses every login is not answered with a secret-store read per dial.
// ---------------------------------------------------------------------------
const PASSWORD_RECOVERY_MIN_MS = PersistenceProperties.PASSWORD_RECOVERY_MIN_MS;
let lastRecoveryRead = 0;

// A refused login: the password read again (at most every
// PASSWORD_RECOVERY_MIN_MS, or the read in flight joined), so the pool's one
// retry dials with a changed one.
function recoverRefusedLogin(err) {
  log.debug("Entering recoverRefusedLogin().");
  if (!secrets.configuredFor(secrets.DATABASE_PASSWORD)) {
    log.debug("Leaving recoverRefusedLogin(). No provider.");
    return Promise.resolve({ read: false, changed: false });
  }
  if (!passwordRefreshing &&
      Date.now() - lastRecoveryRead < PASSWORD_RECOVERY_MIN_MS) {
    log.debug("Leaving recoverRefusedLogin(). Read a moment ago.");
    return Promise.resolve({ read: false, changed: false });
  }
  lastRecoveryRead = Date.now();
  log.debug("Leaving recoverRefusedLogin(). Reading. " +
            String((err && err.code) || ''));
  return refreshDatabasePassword('the database refused a login',
                                 { refused: true });
}

// The connection string this process dials with, its password replaced.
function databaseUrlWithPassword(password) {
  log.debug("Entering databaseUrlWithPassword().");
  let parsed = null;
  try {
    parsed = new URL(lastDatabaseUrl);
  } catch (e) {
    log.debug("Caught in databaseUrlWithPassword(): " +
              ((e && e.message) || e));
    parsed = null;
  }
  if (!parsed) {
    log.debug("Leaving databaseUrlWithPassword(). No URL.");
    return '';
  }
  // Encoded first, for resolveDatabaseUrl()'s reason.
  parsed.password = encodeURIComponent(String(password));
  log.debug("Leaving databaseUrlWithPassword().");
  return parsed.toString();
}

/**
 * Says what this process can do about its own database login: whether it
 * has a database, which engine, whether its password is read from a secret
 * store, and whether the driver can change it.
 *
 * @returns `{ database, engine, provider, canChange }`
 */
function databaseLoginFacts() {
  log.debug("Entering databaseLoginFacts().");
  const driver = passwordDriver;
  const out = {
    database: !!driver,
    engine: driver && typeof driver.engineName === 'function'
      ? String(driver.engineName()) : '',
    provider: secrets.configuredFor(secrets.DATABASE_PASSWORD)
      ? String(config.value('persistence.databasePasswordProvider') || '')
      : 'none',
    canChange: !!(driver && typeof driver.changeOwnPassword === 'function' &&
                  typeof driver.tryLogin === 'function' && lastDatabaseUrl)
  };
  log.debug("Leaving databaseLoginFacts().");
  return out;
}

/**
 * Changes this service's database role's password to `password`, handing
 * the database the verifier made for its engine and never the password.
 *
 * @param password - the new password, printable ASCII
 * @returns a promise of `{ ok }`, or `{ ok: false, code, error }`
 */
function changeDatabasePassword(password) {
  log.debug("Entering changeDatabasePassword().");
  const facts = databaseLoginFacts();
  if (!facts.canChange) {
    log.debug("Leaving changeDatabasePassword(). Cannot.");
    return Promise.resolve({ ok: false, code: 'STS-STORE-0184',
      error: 'this process has no database whose password it can change' });
  }
  let verifiers = null;
  try {
    const stsCrypto = require('../common/crypto');
    verifiers = facts.engine === 'mariadb'
      ? { mariadb: stsCrypto.mysqlNativePasswordHash(password) }
      : { postgres: stsCrypto.scramSha256Verifier(password) };
  } catch (e) {
    log.debug("Caught in changeDatabasePassword(): " +
              ((e && e.message) || e));
    log.debug("Leaving changeDatabasePassword(). No verifier.");
    return Promise.resolve({ ok: false, code: 'STS-STORE-0184',
                             error: String((e && e.message) || e) });
  }
  log.debug("Leaving changeDatabasePassword(). Sent.");
  return Promise.resolve(passwordDriver.changeOwnPassword(verifiers));
}

/**
 * Makes one login with `password`, on a connection of its own, and ends it.
 *
 * @param password - the password to try
 * @returns a promise of `{ ok }`, or `{ ok: false, error, code }`
 */
function tryDatabasePassword(password) {
  log.debug("Entering tryDatabasePassword().");
  const url = databaseLoginFacts().canChange
    ? databaseUrlWithPassword(password) : '';
  if (!url) {
    log.debug("Leaving tryDatabasePassword(). Nothing to dial.");
    return Promise.resolve({ ok: false, error: 'no database to dial' });
  }
  log.debug("Leaving tryDatabasePassword(). Dialling.");
  return Promise.resolve(passwordDriver.tryLogin(url));
}

/**
 * Says how this service's own database account logs in (#2412): MariaDB's
 * plugin, which the rotation must leave as it is. Never throws.
 *
 * @returns a promise of `{ ok, native, plugin }`
 */
function databaseLoginPlugin() {
  log.debug("Entering databaseLoginPlugin().");
  if (!passwordDriver || typeof passwordDriver.ownLoginPlugin !== 'function') {
    log.debug("Leaving databaseLoginPlugin(). No driver.");
    return Promise.resolve({ ok: false, native: false, plugin: '',
                             error: 'no database' });
  }
  log.debug("Leaving databaseLoginPlugin().");
  return Promise.resolve(passwordDriver.ownLoginPlugin());
}

/**
 * The password new connections are made with now — the one the database
 * accepted last — or '' where the connection string carries none.
 *
 * @returns the password
 */
function heldDatabasePassword() {
  log.debug("Entering heldDatabasePassword().");
  let out = '';
  try {
    out = decodeURIComponent(new URL(lastDatabaseUrl).password || '');
  } catch (e) {
    log.debug("Caught in heldDatabasePassword(): " + ((e && e.message) || e));
    out = '';
  }
  log.debug("Leaving heldDatabasePassword().");
  return out;
}

/**
 * Reads the database password again from its provider now, and dials new
 * connections with it when it changed — after a rotation.
 *
 * @param reason - why, for the log and the audit row
 * @returns a promise of `{ read, changed }`; it rejects when the read fails
 */
function readDatabasePasswordAgain(reason) {
  log.debug("Entering readDatabasePasswordAgain().");
  lastRecoveryRead = Date.now();
  log.debug("Leaving readDatabasePasswordAgain().");
  return refreshDatabasePassword(String(reason || 'asked'));
}

/**
 * Reads the database client certificate and key again and, when they
 * changed, dials every new connection of every driver that presents them
 * with the new pair (#2254). A pair that cannot be read or does not hold
 * together changes nothing: the one held goes on being presented.
 *
 * @param reason - why it is read again, for the log and the audit row
 * @returns a promise of `{ read, changed }`; it rejects when the read fails
 */
function refreshDatabaseCertificate(reason) {
  log.debug("Entering refreshDatabaseCertificate().");
  const drivers = certificateDrivers.filter(function (one) {
    return one && typeof one.useClientCertificate === 'function';
  });
  if (!drivers.length || !databaseCertificateConfigured()) {
    log.debug("Leaving refreshDatabaseCertificate(). Nothing to read.");
    return Promise.resolve({ read: false, changed: false });
  }
  if (certificateRefreshing) {
    log.debug("Leaving refreshDatabaseCertificate(). Already reading.");
    return certificateRefreshing;
  }
  certificateRefreshing = Promise.resolve().then(function () {
    const read = databaseTlsClient();
    const pem = read ? read.cert + read.key : '';
    if (!read || pem === lastClientPem) {
      return { read: true, changed: false };
    }
    drivers.forEach(function (one) {
      const used = one.useClientCertificate({ cert: read.cert,
                                              key: read.key });
      if (!used || !used.ok) {
        throw new Error('the new pair would not be dialled: ' +
                        String((used && used.refused) || 'refused'));
      }
    });
    lastClientPem = pem;
    log.info('persistence: the database client certificate in ' +
             read.certFile + ' has changed (' + String(reason) + '); new ' +
             'connections present it' +
             (read.notAfter ? ', valid until ' +
               new Date(read.notAfter).toISOString() : '') + '.');
    auditPasswordRefresh({
      action: 'persistence.database-certificate-changed',
      target: 'persistence.databaseTlsClientCertFile',
      summary: 'The database client certificate changed on disk and new ' +
               'connections now present it (' + String(reason) + ')',
      detail: { reason: String(reason), subject: read.subject,
                notAfter: read.notAfter } });
    return { read: true, changed: true };
  }).catch(function (e) {
    log.error(errorCodes.tag('STS-STORE-0181') + 'persistence: the ' +
              'database client certificate could not be read again (' +
              String(reason) + '), so new connections go on presenting the ' +
              'one held: ' + ((e && e.message) || e));
    auditPasswordRefresh({
      action: 'persistence.database-certificate-changed',
      outcome: 'failure', errorCode: 'STS-STORE-0181',
      target: 'persistence.databaseTlsClientCertFile',
      summary: 'The database client certificate could not be read again',
      detail: { reason: String(reason) } });
    throw e;
  }).finally(function () {
    certificateRefreshing = null;
  });
  log.debug("Leaving refreshDatabaseCertificate().");
  return certificateRefreshing;
}

/**
 * Reads the database's credentials again — the password from its provider
 * and the client certificate from its files, each where it is configured —
 * for the scheduled job (#2220, #2254). Rejects when either read fails,
 * after both were tried.
 *
 * @param reason - why they are read again
 * @returns a promise of `{ password, certificate }`, each `{ read, changed }`
 */
function refreshDatabaseCredentials(reason) {
  log.debug("Entering refreshDatabaseCredentials().");
  const settle = function (promise) {
    log.debug("Entering settle().");
    log.debug("Leaving settle().");
    return promise.then(function (value) {
      return { ok: true, value: value };
    }, function (err) {
      return { ok: false, err: err };
    });
  };
  log.debug("Leaving refreshDatabaseCredentials().");
  return Promise.all([settle(refreshDatabasePassword(reason)),
                      settle(refreshDatabaseCertificate(reason))])
    .then(function (both) {
      const failed = both.filter(function (one) {
        return !one.ok;
      });
      if (failed.length) {
        throw failed[0].err;
      }
      return { password: both[0].value, certificate: both[1].value };
    });
}

/**
 * Registers the per-process job that reads the database password again
 * (#2220). Idempotent.
 *
 * @param schedulerInstance - the scheduler; required lazily when omitted
 */
function ensurePasswordJob(schedulerInstance) {
  log.debug("Entering ensurePasswordJob().");
  const scheduler = schedulerInstance || require('../cluster/scheduler');
  if (!scheduler || typeof scheduler.register !== 'function' ||
      scheduler.job(PASSWORD_JOB)) {
    log.debug("Leaving ensurePasswordJob(). Nothing to register.");
    return;
  }
  scheduler.register({
    id: PASSWORD_JOB,
    title: 'Database password refresh',
    describe: 'Reads the database password again from the secret store ' +
              'persistence.databasePasswordProvider names, every ' +
              'persistence.databasePasswordRefreshS, and dials every new ' +
              'connection of this process with it when it has changed. ' +
              'Rotating the password at the database is the secret ' +
              'store\'s or the operator\'s job.',
    // The client certificate is read again by the same job (#2254), so the
    // job is on where either is configured. `describe` and `title` stay as
    // they were: they are translated, and the certificate's settings say
    // the schedule they follow.
    owner: 'persistence/persistence.js',
    kind: 'per-process', quiet: true,
    everySetting: 'persistence.databasePasswordRefreshS',
    everySettingUnit: 's',
    off: function () {
      if (!secrets.configuredFor(secrets.DATABASE_PASSWORD) &&
          !databaseCertificateConfigured()) {
        return 'persistence.databasePasswordProvider is none';
      }
      return passwordDriver ? '' : 'this process has no database';
    },
    run: function () {
      return refreshDatabaseCredentials('the scheduled refresh');
    }
  });
  log.debug("Leaving ensurePasswordJob().");
}

// ---------------------------------------------------------------------------
// A DATABASE PASSWORD COMES FROM A SECRET STORE IN PRODUCT (ASVS 5.0.0 13.3.1),
// unless secrets.allowLocalSecrets is on. One written into the connection
// string is in the service's configuration for anyone who can read that, and
// the `file` provider is a file on the host; both are refused. A connection
// string with no password, which a database authenticating some other way is
// dialled with, is not asked about.
// ---------------------------------------------------------------------------
/**
 * Refuses, in product mode, a database password from the connection string
 * or from the `file` provider.
 *
 * @param url - the connection string as configured, or '' when a provider
 *   supplies the password
 * @param urlSetting - the setting that holds the connection string
 * @param providerSetting - the setting that names the password's provider
 */
function refuseLocalDatabasePassword(url, urlSetting, providerSetting) {
  log.debug("Entering refuseLocalDatabasePassword(). " + urlSetting);
  if (!require('../common/mode').requiresSecretStore()) {
    log.debug("Leaving refuseLocalDatabasePassword(). Not asked.");
    return;
  }
  let inline = false;
  try {
    inline = !!(url && new URL(url).password);
  } catch (e) {
    log.debug("Caught in refuseLocalDatabasePassword(): " +
              ((e && e.message) || e));
    // libpq's keyword/value form: a `password=` in it is the same thing.
    inline = /(^|\s)password\s*=/i.test(String(url || ''));
  }
  if (inline || String(config.value(providerSetting) || '') === 'file') {
    log.debug("Leaving refuseLocalDatabasePassword(). Refused.");
    throw new Error(errorCodes.tag('STS-STORE-0171') +
                    (inline ? urlSetting + ' carries the database password'
                            : providerSetting + ' is "file"') +
                    ', and product mode takes a database password from a ' +
                    'secret store (vault, aws, gcp or azure). Set ' +
                    providerSetting + ' and leave the password out of the ' +
                    'connection string, or turn on ' +
                    'secrets.allowLocalSecrets to accept it.');
  }
  log.debug("Leaving refuseLocalDatabasePassword().");
}

// The passwords a shipped example or a habit produces (ASVS 5.0.0 13.2.3).
const DEFAULT_DATABASE_PASSWORDS = ['sts', 'sts_app', 'postgres', 'mysql',
  'mariadb', 'root', 'admin', 'password', 'changeme', 'secret'];

/**
 * Stops the service, in product mode, on a connection string whose password is
 * a well-known one or the user's own name.
 *
 * @param url - the connection string
 * @returns the connection string
 */
function refuseDefaultDatabasePassword(url) {
  log.debug("Entering refuseDefaultDatabasePassword().");
  let parsed = null;
  try {
    parsed = new URL(url);
  } catch (e) {
    log.debug("Caught in refuseDefaultDatabasePassword(): " +
              ((e && e.message) || e));
  }
  const password = parsed ? decodeURIComponent(parsed.password) : '';
  if (password && require('../common/mode').refusesDefaultDatabasePassword() &&
      (DEFAULT_DATABASE_PASSWORDS.indexOf(password.toLowerCase()) >= 0 ||
       password === decodeURIComponent(parsed.username))) {
    throw new Error(errorCodes.tag('STS-STORE-0170') +
                    'the database password is a default one, which product ' +
                    'mode refuses. Set STS_DB_APP_PASSWORD to a password of ' +
                    'your own, or turn on ' +
                    'persistence.allowDefaultDatabasePassword.');
  }
  log.debug("Leaving refuseDefaultDatabasePassword().");
  return url;
}

// ---------------------------------------------------------------------------
// WHETHER THE DATABASE SERVER'S CERTIFICATE IS VERIFIED — one reading of
// `persistence.databaseTlsRejectUnauthorized`, shared by the pool this
// process opens, `status()`'s report of it, and `databaseConnection()` below.
// ---------------------------------------------------------------------------
/**
 * Tells whether the database server's certificate is verified
 * (`persistence.databaseTlsRejectUnauthorized`).
 * @returns true when it is verified
 */
function verifiesDatabaseTls() {
  log.debug("Entering verifiesDatabaseTls().");
  log.debug("Leaving verifiesDatabaseTls().");
  // In force (#1360): this is a skip like every other, development's alone, so
  // a product deployment with `false` still stored verifies and says so.
  return !!require('../common/mode')
    .valueInForce('persistence.databaseTlsRejectUnauthorized');
}

// ---------------------------------------------------------------------------
// THE DATABASE'S OWN TRUST ANCHORS (2026-10-12): the setting
// `persistence.databaseTlsCaFile` read, checked and handed to every dialler
// as PEM text — the pools and the LISTEN client this process opens, the
// global tier's, the directory bridge's thread (text crosses to a thread
// where a file handle would not), and the two processes that are not the
// service (`databaseConnection()`, `globalDatabaseConnection()`).
// `persistence_postgres.dialOptions()` puts it on the `ssl` option as `ca`,
// which REPLACES node's default trust store for that connection and for no
// other.
//
// **A FILE NAMED AND UNUSABLE STOPS THE START** (STS-STORE-0079), rather
// than falling back to the default store: the operator said what to trust,
// and dialling with something else — which, for the compose stack's
// self-signed certificate, would then fail with "self-signed certificate"
// and point at the wrong thing — is the answer to a question nobody asked.
// "Holds no certificate" is checked by parsing every PEM block, so a key
// file or a truncated copy named by mistake is refused here and not at the
// handshake.
//
// **IT MAY NAME A DIRECTORY**, and then every `.crt` and `.pem` file in it
// (not hidden, not below it, in name order) is read: the cells stack's
// three databases each share their certificate in one directory as
// `<CN>.crt` (`postgres/generate-tls.sh`), and a cell dials two of them
// with the one setting. A directory with no such file is refused like a
// file with no certificate.
//
// Read on every call: it is called at start, by a status report and by a
// tool, never on a request path, and a cached copy would be one more thing
// that could disagree with the file.
// ---------------------------------------------------------------------------
/**
 * Returns the PEM text of `persistence.databaseTlsCaFile`'s certificates —
 * the file's, or every `.crt` and `.pem` file's in the directory it names —
 * or '' when the setting is empty.
 *
 * @returns the certificates, PEM
 * @throws {Error} tagged STS-STORE-0079 when the file cannot be read or
 * holds no certificate
 */
function databaseTlsCa() {
  log.debug("Entering databaseTlsCa().");
  const file = String(config.value('persistence.databaseTlsCaFile') || '')
    .trim();
  if (!file) {
    log.debug("Leaving databaseTlsCa(). None named.");
    return '';
  }
  const fs = require('fs');
  let text = '';
  try {
    if (fs.statSync(file).isDirectory()) {
      text = fs.readdirSync(file).filter(function (name) {
        return /^[^.].*\.(crt|pem)$/i.test(name) &&
          fs.statSync(require('path').join(file, name)).isFile();
      }).sort().map(function (name) {
        return fs.readFileSync(require('path').join(file, name), 'utf8');
      }).join('\n');
    } else {
      text = fs.readFileSync(file, 'utf8');
    }
  } catch (e) {
    log.debug("Caught in databaseTlsCa(): " + ((e && e.message) || e));
    log.debug("Leaving databaseTlsCa(). Unreadable.");
    throw new Error(errorCodes.tag('STS-STORE-0079') +
                    'persistence: persistence.databaseTlsCaFile names ' +
                    file + ', which cannot be read (' +
                    ((e && e.code) || (e && e.message) || e) + '), so the ' +
                    'database connection has no trust anchor anybody ' +
                    'chose. Fix the path, or empty the setting to use the ' +
                    'default trust store.');
  }
  const blocks = text.match(
    /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  // Parsed through common/crypto.js, the one place this service reads a
  // certificate (rule 3r); lazily, because persistence.js is required before
  // anything else that configures and crypto.js need not be loaded yet.
  const stsCrypto = require('../common/crypto');
  const good = blocks.filter(function (pem) {
    try {
      return !!stsCrypto.parseCertificate(pem);
    } catch (e) {
      // A block that does not parse is not a trust anchor; it is left out
      // here, and a file with none left is refused below.
      log.debug("Caught in databaseTlsCa(): " + ((e && e.message) || e));
      return false;
    }
  });
  if (!good.length) {
    log.debug("Leaving databaseTlsCa(). No certificate.");
    throw new Error(errorCodes.tag('STS-STORE-0079') +
                    'persistence: persistence.databaseTlsCaFile names ' +
                    file + ', which holds no PEM certificate (' +
                    blocks.length + ' block(s) found, none parsed), so the ' +
                    'database connection has no trust anchor anybody ' +
                    'chose.');
  }
  log.debug("Leaving databaseTlsCa().");
  return good.join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// THE CLIENT CERTIFICATE THE DATABASE CONNECTION PRESENTS (#2254, ASVS 5.0.0
// 12.3.5). Until this the connection authenticated with a password only,
// while cells, the remote PEPs, SPIRE and OpenBao already used mutual TLS.
// `persistence.databaseTlsClientCertFile` and `…KeyFile` name a PEM
// certificate (the leaf first, then any intermediates) and its unencrypted
// private key, and every dialler presents them: both tiers' pools, their
// LISTEN, liveness and online-index connections (the pools' own), the read
// pool, the directory bridge's thread, and the out-of-process tools through
// `databaseConnection()`. The certificate may be used ALONE — pg_hba's
// `cert` method, MariaDB's `REQUIRE X509`, with no password in the string
// and no provider — or BESIDE the password (`clientcert=verify-full`); the
// database decides which, and nothing here requires a password once a
// certificate is given.
//
// **FILES, AND NOT A SECRET-STORE REFERENCE, AND THAT IS ARGUED.** The
// database's other TLS material is a file (`persistence.databaseTlsCaFile`)
// and so is the client identity this service presents to its secret store
// (`keys.vaultClientCert`, `keys.vaultClientKey`). A client certificate is
// ISSUED rather than stored — by Vault's or OpenBao's PKI engine through an
// agent, by cert-manager, by a CSI secret-store driver — and every one of
// those delivers it as files it renews in place, which is what the re-read
// below picks up. The password provider's mechanism reads one string out of
// one secret; a pair that must be renewed together and checked against each
// other is not that shape. Each file is read through
// `OutboundTls.readNamedFile()`, so in product it must lie in a directory
// `security.fileRoots` lists (#2247).
//
// **OFF BY DEFAULT.** Both empty is today's connection, password only. One
// without the other, a file that cannot be read, no certificate, an
// encrypted or unparseable key, or a key that is not the certificate's is
// FATAL at start (STS-STORE-0180), like the CA file beside it: a process
// told to present a certificate and dialling without one would be refused
// by the database with a sentence about the database.
//
// Read on every call: at start, by the status report, by a tool and by the
// re-read job, never on a request path.
// ---------------------------------------------------------------------------
/**
 * Returns the client certificate and key the database connection presents,
 * read from `persistence.databaseTlsClientCertFile` and `…KeyFile`, or null
 * when both are empty.
 *
 * @returns `{ cert, key, certFile, keyFile, notAfter, subject }` or null
 * @throws {Error} tagged STS-STORE-0180 when only one is set, a file cannot
 * be read, or the two are not a pair
 */
function databaseTlsClient() {
  log.debug("Entering databaseTlsClient().");
  const certFile = String(config.value('persistence.databaseTlsClientCertFile')
                          || '').trim();
  const keyFile = String(config.value('persistence.databaseTlsClientKeyFile')
                         || '').trim();
  if (!certFile && !keyFile) {
    log.debug("Leaving databaseTlsClient(). None named.");
    return null;
  }
  const refuse = function (why) {
    log.debug("Entering refuse().");
    log.debug("Leaving refuse().");
    log.debug("Leaving databaseTlsClient(). Refused.");
    return new Error(errorCodes.tag('STS-STORE-0180') +
                     'persistence: the database client certificate cannot ' +
                     'be presented: ' + why + '. Fix the files, or empty ' +
                     'both persistence.databaseTlsClientCertFile and ' +
                     'persistence.databaseTlsClientKeyFile to dial with the ' +
                     'password alone.');
  };
  if (!certFile || !keyFile) {
    throw refuse((certFile ? 'persistence.databaseTlsClientCertFile'
                           : 'persistence.databaseTlsClientKeyFile') +
                 ' is set and ' +
                 (certFile ? 'persistence.databaseTlsClientKeyFile'
                           : 'persistence.databaseTlsClientCertFile') +
                 ' is not; a certificate is presented with its key');
  }
  const read = function (setting, file) {
    log.debug("Entering read().");
    try {
      const text = require('../common/outbound_tls').readNamedFile(file);
      log.debug("Leaving read().");
      return text;
    } catch (e) {
      log.debug("Caught in read(): " + ((e && e.message) || e));
      log.debug("Leaving read(). Unreadable.");
      throw refuse(setting + ' names ' + file + ', which cannot be read (' +
                   ((e && e.namedFileRefused && e.message) ||
                    (e && e.code) || (e && e.message) || e) + ')');
    }
  };
  const cert = read('persistence.databaseTlsClientCertFile', certFile);
  const key = read('persistence.databaseTlsClientKeyFile', keyFile);
  // Checked through common/crypto.js, the one place this service reads a
  // certificate or a key (rule 3r); lazily, for databaseTlsCa()'s reason.
  const checked = require('../common/crypto')
    .tlsClientKeyPairProblem(cert, key);
  if (!checked.ok) {
    throw refuse(checked.problem === 'mismatch'
      ? 'the key in ' + keyFile + ' is not the private half of the ' +
        'certificate in ' + certFile
      : (checked.problem === 'key' ? keyFile : certFile) + ': ' +
        checked.why);
  }
  if (checked.notAfter && checked.notAfter <= Date.now()) {
    // Not refused: the database decides whether it accepts it, and a
    // renewal may already be on its way to the file. Said, because the
    // database's refusal will not say why.
    log.warn('persistence: the database client certificate in ' + certFile +
             ' expired at ' + new Date(checked.notAfter).toISOString() +
             '; the database will refuse it until it is renewed.');
  }
  log.debug("Leaving databaseTlsClient().");
  return { cert: checked.certificatePem, key: key, certFile: certFile,
           keyFile: keyFile, notAfter: checked.notAfter,
           subject: checked.subject };
}

/**
 * The client certificate and key as a dialler is given them (`{ cert, key }`),
 * or null — `databaseTlsClient()` without the facts about it.
 *
 * @returns `{ cert, key }` or null
 * @throws as `databaseTlsClient()` does
 */
function databaseTlsClientPair() {
  log.debug("Entering databaseTlsClientPair().");
  const read = databaseTlsClient();
  log.debug("Leaving databaseTlsClientPair().");
  return read ? { cert: read.cert, key: read.key } : null;
}

// ---------------------------------------------------------------------------
// EVERYTHING `persistence_postgres.create()` IS GIVEN TO DIAL THE DATABASE
// THE WAY THIS SERVICE DOES (#213, 2026-09-26): the connection string with
// the configured provider's password put back into it (`resolveDatabaseUrl()`
// above), and whether the server's certificate is verified.
//
// **IT EXISTS FOR A PROCESS THAT IS NOT THE SERVICE.** The install-time
// risk dataset loader (`risk/risk_install.ts`) dialled `STS_DATABASE_URL` as
// written and nothing else — so against every stack this repository ships,
// whose URL carries no password because the password is in OpenBao or AWS
// Secrets Manager, it could not sign in, and it never verified the server's
// certificate even where the service did. A second copy of the injection
// would have been the fix that drifts; the loader calls this instead, so the
// two processes cannot disagree about how a connection is made. The service
// itself still reaches the same two functions through `start()` and
// `openStore()`.
//
// Rejects exactly as `resolveDatabaseUrl()` does — with the provider's own
// tagged error when a configured secret cannot be read, and STS-STORE-0005
// for a string it cannot edit.
// ---------------------------------------------------------------------------
/**
 * Returns what a process needs to dial the database the way this service
 * does.
 *
 * For an out-of-process tool such as the risk dataset loader, so the two
 * cannot disagree about how a connection is made.
 * @returns a promise of `{ url, verifyTls, tlsCa, tlsClient }`; rejects as
 * `resolveDatabaseUrl()` does, with STS-STORE-0079 for an unusable
 * `persistence.databaseTlsCaFile`, and with STS-STORE-0180 for an unusable
 * client certificate (#2254)
 */
function databaseConnection() {
  log.debug("Entering databaseConnection().");
  log.debug("Leaving databaseConnection().");
  return resolveDatabaseUrl().then(function (url) {
    return { url: url, verifyTls: verifiesDatabaseTls(),
             tlsCa: databaseTlsCa(), tlsClient: databaseTlsClientPair() };
  });
}

// How many request workers this node runs, protocol and surface: what the
// postgres pool is sized from (`persistence_postgres.js`, poolMax()).
function workerCount() {
  log.debug("Entering workerCount().");
  // The #364 rule for the request pool; see common/process_memory.ts.
  const n = require('../common/process_memory').requestWorkers() +
            Math.max(0, Number(config.value('workers.surfaceCount')) || 0);
  log.debug("Leaving workerCount().");
  return n;
}

// THE POOL'S WAITS (#2220): the connect timeout, the wait for a free
// connection, and how long an idle one is kept — settings since #2220, with
// the 5 s, 5 s and 30 s the driver always had as their defaults. Read once,
// when the store is opened.
function poolWaits() {
  log.debug("Entering poolWaits().");
  log.debug("Leaving poolWaits().");
  return {
    connectTimeoutMs: Number(config.value('persistence.connectTimeoutMs')),
    poolWaitMs: Number(config.value('persistence.poolWaitMs')),
    idleTimeoutMs: Number(config.value('persistence.idleTimeoutMs'))
  };
}

// THE STATEMENT BOUND (#2220), set once every restore is done — `coordinate()`
// is the last step of the start, after the directory, the realms, the
// settings and the minted rows were read — so that the start's own heavy
// reads, and the schema's migrations before them, are never under it
// (`knex_store.js`, `boundStatements()`, lists what else is outside it).
// `persistence.statementTimeoutMs`, 0 for none.
function boundStatements() {
  log.debug("Entering boundStatements().");
  if (!driver || typeof driver.boundStatements !== 'function') {
    log.debug("Leaving boundStatements(). Not a database store.");
    return;
  }
  const ms = Math.max(0, Number(config.value(
    'persistence.statementTimeoutMs')) || 0);
  driver.boundStatements(ms);
  log.info('persistence: ordinary statements run under a ' +
           (ms ? ms + ' ms' : 'no') + ' statement timeout ' +
           '(persistence.statementTimeoutMs).');
  log.debug("Leaving boundStatements().");
}

/**
 * Opens the configured store and restores the directory, realms and
 * overrides from it.
 *
 * Called before any listener binds. Memory mode opens nothing. A store that
 * cannot be opened or read is fatal: the promise rejects.
 * @returns a promise of `{ mode, restored }`
 * @throws a rejected promise when no directory is installed or the store
 * cannot be opened or read
 */
// Explicit authn.sessionWindow=on cannot start unless a miss can be read
// back. auto is logged and does not refuse. The window module is required
// here, not at load: this file is step 4a and authn is step 8.
function refuseSessionWindow() {
  log.debug("Entering refuseSessionWindow().");
  try {
    require('../authn/session_window').assertConfigured();
  } catch (e) {
    log.debug("Caught in refuseSessionWindow(): " +
              ((e && e.message) || e));
    log.debug("Leaving refuseSessionWindow().");
    return Promise.reject(e);
  }
  log.debug("Leaving refuseSessionWindow().");
  return null;
}

function start() {
  log.debug('Entering start().');
  // In every mode, a store or none: a blocked loop is worth measuring in a
  // process with nothing to renew, and costs a histogram (#351).
  startLagMonitor();
  // THE PASSWORD'S REFRESH (#2220), registered in every process that starts
  // a store, before any store is open; its `off` says why it has nothing to
  // do where no provider or no database is configured.
  ensurePasswordJob();
  const chosen = mode();
  if (MODES.indexOf(chosen) < 0) {
    // Unreachable through config.value(), whose enum type refuses anything
    // else. Checked anyway because the two lists — MODES here and enumValues
    // in config.js — are two copies of one fact, and this is the line that
    // notices they have drifted.
    log.error(errorCodes.tag('STS-STORE-0003') +
              'persistence: "' + chosen + '" is not a mode this module knows ' +
              '(' + MODES.join(', ') + '). Nothing will be persisted.');
    activeMode = 'memory';
    const refused = refuseSessionWindow();
    if (refused) {
      log.debug('Leaving start(). The session window was refused.');
      return refused;
    }
    log.debug('Leaving start(). The mode was not recognised.');
    return Promise.resolve({ mode: 'memory' });
  }
  // THE DIRECTORY WINDOW NEEDS A POSTGRES STORE AND ONE CELL (#349). Refused
  // in every process, the front included, so a misconfigured deployment
  // fails at once and not only when a worker starts.
  if (String(config.value('ldap.workerDirectory')) === 'postgres-lru' &&
      (chosen !== 'postgres' || cells.isMulti())) {
    activeMode = 'memory';
    lastError = 'ldap.workerDirectory=postgres-lru cannot work here';
    log.debug('Leaving start(). The directory window was refused.');
    return Promise.reject(new Error(errorCodes.tag('STS-LDAP-0133') +
      'ldap.workerDirectory is "postgres-lru" and ' +
      (chosen !== 'postgres'
        ? 'persistence.mode is "' + chosen + '": a request worker\'s window ' +
          'onto the directory reads the rest from PostgreSQL, and there is ' +
          'none. Set persistence.mode=postgres, or ldap.workerDirectory=memory.'
        : 'this service is deployed as cells: a person\'s entry may be in ' +
          'another cell\'s database, which a window cannot read. Set ' +
          'ldap.workerDirectory=memory.')));
  }
  if (chosen === 'memory') {
    activeMode = 'memory';
    log.info('persistence: off (persistence.mode=memory). Everything this ' +
             'service holds is in memory and goes when the process does, ' +
             'which is what it did before persistence existed.');
    const refused = refuseSessionWindow();
    if (refused) {
      log.debug('Leaving start(). The session window was refused.');
      return refused;
    }
    log.debug('Leaving start(). Memory mode.');
    return Promise.resolve({ mode: 'memory' });
  }
  if (!directory) {
    // ldap_server.js was never required, which happens in a test that loads
    // this module alone. Reported rather than thrown for that reason.
    activeMode = 'memory';
    lastError = 'no directory is installed';
    log.debug('Leaving start(). No directory.');
    return Promise.reject(new Error(errorCodes.tag('STS-STORE-0004') +
      'persistence.mode is "' + chosen + '" and no directory is installed: ' +
      'ldap/ldap_server.js has not been required, so there is nothing to ' +
      'persist. This is a module-assembly problem rather than a store ' +
      'problem — server.js requires that module long before this runs — and ' +
      'it is fatal for the same reason an unreachable store is: a process ' +
      'configured to persist and persisting nothing is the state this ' +
      'refusal exists to prevent.'));
  }

  log.debug("Leaving start().");
  // -------------------------------------------------------------------------
  // THE PASSWORD COMES BEFORE THE POOL (2026-09-12), AND THAT IS WHY THIS
  // FUNCTION SPLITS HERE.
  //
  // `persistence.databasePasswordProvider` can put the database password in
  // the same secret store as the key-encryption key, and reading one is a
  // network call to somebody else's service. The pool is built SYNCHRONOUSLY
  // out of a connection string, so the string has to be finished first —
  // which is the same ordering `keystore.start()` has with its own secret,
  // and the same reason: a `require` and a constructor cannot await.
  //
  // **THE SPLIT IS A FUNCTION AND NOT AN `await` IN THIS ONE** so that the
  // driver-load `try` below keeps answering with the driver's own message. A
  // rejection raised inside the chain would be caught at the foot of this
  // file and wrapped in *the store could not be read*, which for a missing
  // `pg` package is the sentence twice — the exact thing the comment on that
  // catch says not to do.
  //
  // Only postgres has a password to resolve; ldif has a directory.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // A CELL KEEPS ITS STORE IN TWO DATABASES (#98), and every way that cannot
  // work is refused here, before anything is dialled: see checkCells().
  // -------------------------------------------------------------------------
  if (cells.isMulti()) {
    try {
      checkCells(chosen);
    } catch (err) {
      activeMode = 'memory';
      lastError = err.message;
      log.debug('Leaving start(). The cell settings were refused.');
      return Promise.reject(err);
    }
  }
  return storeModes.isDatabase(chosen)
    ? resolveDatabaseUrl().then(function (url) {
      if (!cells.isMulti()) {
        return openStore(chosen, url, null);
      }
      return resolveGlobalUrls().then(function (globalUrls) {
        return openStore(chosen, url, globalUrls);
      });
    })
    : openStore(chosen, '', null);
}

// ---------------------------------------------------------------------------
// WHAT A CELL NEEDS BEFORE IT OPENS ANYTHING (#98). Four refusals, each for
// a deployment that would run and be wrong:
//
//   * inconsistent cell settings (`cells.validate()`, STS-CELL-0001);
//   * a store that is not postgres, or no global database (STS-CELL-0002) —
//     a cell that kept its global rows in its own database would be a second
//     service with the same name;
//   * keys that are not persisted, or no operator key-encryption key
//     (STS-CELL-0004) — every cell must sign with the SAME realm keys (#98
//     D8) and open the same global rows, which a key generated per start or
//     per process cannot do; active-active refuses the same thing for the
//     same reason (STS-CLUSTER-0008);
//   * no cell key where `mode.requiresCellKek()` says one is required
//     (STS-CELL-0003) — product mode, where a copy of one cell's rows must
//     open in no other.
// ---------------------------------------------------------------------------
function checkCells(chosen) {
  log.debug("Entering checkCells().");
  cells.validate();
  if (chosen !== 'postgres') {
    throw new Error(errorCodes.tag('STS-CELL-0002') + 'cells.id is "' +
                    cells.id() + '" and persistence.mode is "' + chosen +
                    '". A cell keeps its store in two postgres databases — ' +
                    'its own and the global tier\'s — and no other store ' +
                    'can.');
  }
  if (!String(config.value('persistence.globalDatabaseUrl') || '').trim()) {
    throw new Error(errorCodes.tag('STS-CELL-0002') + 'cells.id is "' +
                    cells.id() + '" and persistence.globalDatabaseUrl is ' +
                    'empty. Every cell reads and writes the global tier ' +
                    '(realms, settings, applications, keys, the routing ' +
                    'index) in one shared database; set it, and ' +
                    'persistence.globalDatabaseReadUrl to this cell\'s ' +
                    'replica.');
  }
  // EVERY ADDRESS THE SERVICE PUBLISHES IS THE SERVICE'S (STS-CELL-0005):
  // a relayed request reaches the owning cell under the peer's private name,
  // so an address built from the request would name a cell — which nothing
  // here may ever publish.
  if (!String(config.value('global.publicBaseUrl') || '').trim()) {
    throw new Error(errorCodes.tag('STS-CELL-0005') + 'cells.id is "' +
                    cells.id() + '" and global.publicBaseUrl is empty. Every ' +
                    'issuer and address a cell publishes must be the ' +
                    'service\'s public name, whichever cell built it.');
  }
  if (!keystore.persists() || !secrets.configuredFor(secrets.KEK)) {
    throw new Error(errorCodes.tag('STS-CELL-0004') + 'cells.id is "' +
                    cells.id() + '" and ' + (!keystore.persists()
                      ? 'the signing keys are not persisted (keys.source)'
                      : 'no operator key-encryption key is configured ' +
                        '(keys.kekProvider)') + '. Every cell signs with ' +
                    'the same realm keys and opens the same global rows, ' +
                    'which a key made per start or per process cannot do.');
  }
  if (require('../common/mode').requiresCellKek() &&
      !secrets.configuredFor(secrets.CELL_KEK)) {
    throw new Error(errorCodes.tag('STS-CELL-0003') + 'cells.id is "' +
                    cells.id() + '" and keys.cellKekProvider is "none". ' +
                    'What a cell stores of its own is sealed under a key ' +
                    'that lives only in the cell, so a copy of its rows ' +
                    'opens in no other; without one it would open in every ' +
                    'cell. Configure keys.cellKekProvider and ' +
                    'keys.cellKekRef.');
  }
  log.debug("Leaving checkCells().");
}

// ---------------------------------------------------------------------------
// THE GLOBAL TIER'S TWO CONNECTION STRINGS (#98), with the global password
// put into both the way `resolveDatabaseUrl()` puts the cell's into its one.
// The read URL defaults to the writer's.
// ---------------------------------------------------------------------------
function resolveGlobalUrls() {
  log.debug("Entering resolveGlobalUrls().");
  const writer = String(config.value('persistence.globalDatabaseUrl') || '')
    .trim();
  const reader = String(config.value('persistence.globalDatabaseReadUrl') ||
                        '').trim() || writer;
  log.debug("Leaving resolveGlobalUrls().");
  return secrets.readGlobalDatabasePassword().then(function (password) {
    const inject = function (raw) {
      refuseLocalDatabasePassword(password ? '' : raw,
                                  'persistence.globalDatabaseUrl',
                                  'persistence.globalDatabasePasswordProvider');
      if (!password) {
        return raw;
      }
      let parsed = null;
      try {
        parsed = new URL(raw);
      } catch (e) {
        log.debug("Caught in resolveGlobalUrls(): " + ((e && e.message) || e));
        throw new Error(errorCodes.tag('STS-STORE-0005') +
                        'persistence.globalDatabasePasswordProvider is set, ' +
                        'so the password has to be put into the global ' +
                        'database URLs, and one of them is not a URL this ' +
                        'service can edit. Write them as ' +
                        'postgres://user@host:5432/database.');
      }
      parsed.password = encodeURIComponent(password);
      return parsed.toString();
    };
    return { url: inject(writer), readUrl: inject(reader) };
  });
}

// ---------------------------------------------------------------------------
// THE GLOBAL TIER, DIALLED THE WAY A CELL DIALS IT (#98), for a process that
// is not the service: `databaseConnection()`'s arrangement for the global
// database. `persistence/cell_convert.js`, the one-time conversion of a
// single-cell store into a cell, writes the global tier through the writer
// URL this answers, so the two cannot disagree about how the connection is
// made. Rejects as `resolveGlobalUrls()` does.
// ---------------------------------------------------------------------------
/**
 * Returns what a process needs to dial the global tier's database the way a
 * cell does.
 *
 * @returns a promise of `{ url, readUrl, verifyTls, tlsCa, tlsClient }`
 */
function globalDatabaseConnection() {
  log.debug("Entering globalDatabaseConnection().");
  log.debug("Leaving globalDatabaseConnection().");
  return resolveGlobalUrls().then(function (urls) {
    return { url: urls.url, readUrl: urls.readUrl,
             verifyTls: verifiesDatabaseTls(), tlsCa: databaseTlsCa(),
             tlsClient: databaseTlsClientPair() };
  });
}

// ---------------------------------------------------------------------------
// THE ROUTING INDEX'S DIGEST (#98), ONE DEFINITION: the keyed digest under
// the service key that `persistence_tiered.js` claims a person's name and
// entryUUID with at the flush, and that `persistence/cell_convert.js`
// backfills the index with for a converted store — so a backfilled row is
// the row the flush would have written. `common/cell_routing.ts`' own
// `digest()` makes the same value for a lookup (it lower-cases and trims
// the value, which the flush's callers have already done). Null without a
// key-encryption key.
// ---------------------------------------------------------------------------
/**
 * The keyed digest a routing index row is keyed by.
 *
 * @param realmId - the realm
 * @param kind - 'name' or 'uuid'
 * @param value - the login name or entryUUID, already lower-cased
 * @returns the digest, or null without a key-encryption key
 */
function routingDigest(realmId, kind, value) {
  log.debug("Entering routingDigest().");
  log.debug("Leaving routingDigest().");
  return keystore.keyedDigest('cell-routing', String(realmId) + '\n' +
                              String(kind) + '\n' + String(value));
}

// THE CHANGE LOG'S HEAD AS A STARTING FLOOR (#619). A finite seq, or null
// when this driver has no log or the read failed. Null is the old start:
// the head when coordination begins, after the restore. A failure here is
// not fatal — the process still starts, and a failed coordination says so.
function readChangeFloor(one) {
  log.debug("Entering readChangeFloor().");
  if (!one || typeof one.latestChangeSeq !== 'function') {
    log.debug("Leaving readChangeFloor(). No change log.");
    return Promise.resolve(null);
  }
  let pending = null;
  try {
    pending = one.latestChangeSeq();
  } catch (e) {
    log.debug("Caught in readChangeFloor(): " + ((e && e.message) || e));
    // A floor that cannot be read is the old start: the head when
    // coordination begins. The process still starts.
    log.debug("Leaving readChangeFloor(). The head could not be read.");
    return Promise.resolve(null);
  }
  log.debug("Leaving readChangeFloor().");
  return Promise.resolve(pending).then(function (seq) {
    const n = Number(seq);
    return Number.isFinite(n) ? n : null;
  }).then(function (floor) {
    // AND WHAT IS MISSING BELOW IT (#3459): the numbers of a transaction open
    // now, which the restore will not see and no later page would bring.
    if (floor === null || typeof one.changeGapsBelow !== 'function') {
      return floor;
    }
    return Promise.resolve(one.changeGapsBelow(floor)).then(function (gaps) {
      floorGaps.set(one, gaps);
      return floor;
    });
  }).catch(function (e) {
    log.debug("Caught in readChangeFloor(): " + ((e && e.message) || e));
    // Coordination then starts at the head, as it did before the floor.
    return null;
  });
}

// The half of `start()` that runs once the connection string is final. Split
// out above; `resolvedUrl` is what postgres dials and is ignored by ldif.
// ---------------------------------------------------------------------------
// A RESTARTED PROCESS IS THE SAME ORIGIN AS BEFORE (2026-09-18).
//
// The origin names what a process wrote, and a `merge: 'own'` store — the
// audit ring, the counters, the users register — keeps each origin's rows
// apart. It was random per start, so a container restarted under the same
// node name became a new origin and everything its previous life wrote turned
// into somebody else's contribution: invisible to any reader that does not
// fan in, and, until the same change made retention per store, deleted a week
// later. Now the origin is the node's stable name and the process's slot —
// `front`, or a request worker's pool and position — adopted through a claim
// so that two live processes can never share one (the driver argues it).
//
// The claim lives ORIGIN_TTL_MS and is renewed every ORIGIN_RENEW_MS. A
// predecessor that stopped cleanly released it, so a restart takes it at
// once; one that crashed is waited out for up to ORIGIN_WAIT_MS, which is
// longer than the claim can outlive it. A process that loses the claim while
// running stops: every transaction checks the claim, so one that stayed up
// would refuse every write from then on.
// ---------------------------------------------------------------------------
const ORIGIN_TTL_MS = PersistenceProperties.ORIGIN_TTL_MS;
const ORIGIN_RENEW_MS = PersistenceProperties.ORIGIN_RENEW_MS;
const ORIGIN_WAIT_MS = ORIGIN_TTL_MS + 5 * 1000;
let originTimer = null;
let originAdoption = null;
// When the last renewal STARTED, on the monotonic clock, for the lateness
// check below; 0 before the first.
let originRenewStartedAt = 0;
// When the last renewal that the store CONFIRMED started (or the adoption
// did), on the monotonic clock; 0 before the claim is held. The claim's
// expiry is at least this plus ORIGIN_TTL_MS, by the store's clock, so
// `originFresh()` can say "my claim has not lapsed" without asking (#884's
// review, 2026-11-13).
let originConfirmedAt = 0;

// ---------------------------------------------------------------------------
// HOW LONG THE EVENT LOOP WAS BLOCKED, MEASURED (2026-09-29, #351).
//
// The incident that lost the origin had one worker log nothing for about a
// minute while a SCIM Bulk request deleted a hundred people in a row, and the
// renewal due every ten seconds did not run. That the loop was blocked was
// INFERRED from the cadence of the lines around the gap; nothing measured it,
// so the log said "could not be renewed" and not why. Two things now say
// why:
//
//   * `perf_hooks.monitorEventLoopDelay()` — node's own sampler, a histogram
//     of how late the loop ran, kept by libuv rather than by a timer of this
//     module's — read and reset by the PER-PROCESS scheduler job
//     `persistence.event-loop-lag` every LAG_REPORT_MS. A maximum above
//     LAG_WARN_MS is a coded warning naming it (STS-STORE-0068); every
//     sample is in `status().eventLoop` for `/admin/persistence` and the API.
//     Per process, because each process has its own loop: a worker's stall
//     is invisible from the front process.
//   * THE ORIGIN RENEWAL CHECKS ITS OWN TIMING: a renewal that started more
//     than half the claim's lifetime later than its interval said, or took
//     more than half of it to answer, logs STS-STORE-0069 with the lateness
//     and the loop's worst delay since the last report — so the next lost
//     origin says whether the loop, the pool or the database was the cause.
//
// LAG_WARN_MS is five seconds and a constant, not a setting: it is a
// diagnostic threshold on a log line, far below every lease and claim
// lifetime here (the smallest is the origin's 30 s), and nothing decides on
// it.
//
// AND IT SAYS WHICH THREAD, AND WHAT THAT THREAD WAS RUNNING (#2614,
// 2026-12-10). Every thread logged as pid 1, `sts-persistence`, so a CI
// run's 35 reports could not say whether the front or which request worker
// was blocked. STS-STORE-0068 now names the node and the thread
// (`common/thread_activity.ts`'s `label()`), and a block longer than
// `persistence.blockReportMs` (5 s) is followed by STS-STORE-0192: the
// requests and job bodies that thread had in flight, and the longest that
// finished in the window — after the fact, because a blocked loop runs
// nothing (the module's header argues it). Every window resets the
// register's longest, so they line up with the histogram's window. Since
// the second part of #2614 the line also gives the window's synchronous
// store reads on that thread, by question and store, which says whether a
// block was the database or computation.
// ---------------------------------------------------------------------------
const LAG_JOB = 'persistence.event-loop-lag';
const LAG_REPORT_MS = PersistenceProperties.LAG_REPORT_MS;
const LAG_WARN_MS = PersistenceProperties.LAG_WARN_MS;
let lagHistogram = null;
let lagReport = null;

// The histogram, read in milliseconds; `reset` starts the next window.
function lagSample(reset) {
  log.debug("Entering lagSample().");
  if (!lagHistogram) {
    log.debug("Leaving lagSample(). Not measuring.");
    return null;
  }
  const h = lagHistogram;
  const toMs = function (ns) {
    return Math.round((Number(ns) || 0) / 1e6);
  };
  const sample = { maxMs: toMs(h.max), p99Ms: toMs(h.percentile(99)),
                   meanMs: toMs(h.mean), at: new Date().toISOString() };
  if (reset) {
    h.reset();
  }
  log.debug("Leaving lagSample().");
  return sample;
}

/**
 * Starts measuring the event loop's delay and registers the per-process job
 * that reports it. Idempotent.
 */
function startLagMonitor() {
  log.debug("Entering startLagMonitor().");
  if (lagHistogram) {
    log.debug("Leaving startLagMonitor(). Already measuring.");
    return;
  }
  lagHistogram = perfHooks.monitorEventLoopDelay({ resolution: 20 });
  lagHistogram.enable();
  const scheduler = require('../cluster/scheduler');
  if (!scheduler.job(LAG_JOB)) {
    scheduler.register({
      id: LAG_JOB,
      title: 'Event-loop delay report',
      describe: 'Reads, in this process, how late its event loop ran since ' +
                'the last report, and warns when it was blocked for more ' +
                'than ' + (LAG_WARN_MS / 1000) + ' s — the cause a late ' +
                'lease or claim renewal otherwise leaves unsaid.',
      owner: 'persistence/persistence.js',
      kind: 'per-process', quiet: true,
      everyMs: function () {
        return LAG_REPORT_MS;
      },
      off: function () {
        return lagHistogram ? '' : 'this process is not measuring its ' +
          'event loop';
      },
      run: function () {
        return reportLag();
      }
    });
  }
  log.debug("Leaving startLagMonitor().");
}

// One run of the job: the window's sample, kept for status(), and the
// warning when the loop was blocked past LAG_WARN_MS.
function reportLag() {
  log.debug("Entering reportLag().");
  const sample = lagSample(true);
  if (!sample) {
    log.debug("Leaving reportLag(). Not measuring.");
    return { measuring: false };
  }
  lagReport = sample;
  // A REQUEST WORKER TELLS THE FRONT PROCESS (#408): the scheduler's leader
  // holds a patient cluster run while even the least-loaded worker's loop is
  // running late, and a worker's loop is measurable only in the worker. One
  // message per window, on the channel the worker already has. Required
  // lazily and only in a worker, so a process that is not one loads nothing.
  if (process.env.STS_REQUEST_WORKER) {
    try {
      require('../common/worker_channel').send({ loopLag: sample });
    } catch (e) {
      // The channel is gone: this worker is being ended, and the front
      // forgets its figures with it.
      log.debug("Caught in reportLag(): " + ((e && e.message) || e));
    }
  }
  // The window's activities, read and reset every run so the longest that
  // finished belong to the same 10 s the histogram does. The job's own run
  // is left out: it is always in flight here.
  const activity = threadActivity.report(LAG_JOB, true);
  // Read where used (#2614); 0 is legal and turns the report off.
  const blockReportMs = Number(config.value('persistence.blockReportMs'));
  const where = activity.thread + ' on node ' +
    String(cluster.nodeName() || '?');
  if (sample.maxMs > LAG_WARN_MS) {
    log.warn(errorCodes.tag('STS-STORE-0068') + 'persistence: this ' +
             'process\'s event loop (' + where + ') was blocked for up to ' +
             sample.maxMs + ' ms in the last ' + (LAG_REPORT_MS / 1000) +
             ' s (p99 ' + sample.p99Ms + ' ms). Timers — the origin-claim ' +
             'renewal, the cluster heartbeat — ran that late too.');
  }
  if (blockReportMs > 0 && sample.maxMs > blockReportMs) {
    log.warn(errorCodes.tag('STS-STORE-0192') + 'persistence: while the ' +
             'event loop of ' + where + ' was blocked for up to ' +
             sample.maxMs + ' ms, it had ' +
             threadActivity.describe(activity) +
             ' A time counts waiting as well as blocking. An activity that ' +
             'held the loop is at least ' + sample.maxMs + ' ms long; if ' +
             'none is, the block was outside every request and job body (a ' +
             'listener, a timer, a replicated change applied, garbage ' +
             'collection). A synchronous store read holds the loop for its ' +
             'whole wait: reads that add up to the block were the database, ' +
             'and reads that do not leave computation.');
  }
  log.debug("Leaving reportLag().");
  return sample;
}

function stopLagMonitor() {
  log.debug("Entering stopLagMonitor().");
  if (lagHistogram) {
    lagHistogram.disable();
    lagHistogram = null;
  }
  log.debug("Leaving stopLagMonitor().");
}

// A renewal's timing, checked: late to start or slow to answer by more than
// half the claim's lifetime is STS-STORE-0069, naming the loop's delay.
/**
 * Warns when an origin-claim renewal started or answered late.
 * @param previous - when the renewal before it started, or 0
 * @param startedAt - when this one started
 * @param answeredAt - when it answered
 * @returns true when it warned
 */
function checkRenewalTiming(previous, startedAt, answeredAt) {
  log.debug("Entering checkRenewalTiming().");
  const half = ORIGIN_TTL_MS / 2;
  const late = previous ? Math.round(startedAt - previous -
                                     ORIGIN_RENEW_MS) : 0;
  const slow = Math.round(answeredAt - startedAt);
  if (late > half || slow > half) {
    const lag = lagSample(false);
    log.warn(errorCodes.tag('STS-STORE-0069') + 'persistence: the renewal ' +
             'of this process\'s origin claim started ' + Math.max(0, late) +
             ' ms late and took ' + slow + ' ms to answer, against a ' +
             ORIGIN_TTL_MS + ' ms claim. The event loop\'s worst delay ' +
             'since the last report was ' + (lag ? lag.maxMs + ' ms' :
             'not measured') + (lag && lag.maxMs > half ? ' — the loop ' +
             'was blocked' : ' — the loop was not the cause; the ' +
             'renewal waited on its connection or the database') + '.');
    log.debug("Leaving checkRenewalTiming(). Late.");
    return true;
  }
  log.debug("Leaving checkRenewalTiming().");
  return false;
}

function originSlot() {
  log.debug("Entering originSlot().");
  if (process.env.STS_REQUEST_WORKER) {
    log.debug("Leaving originSlot(). A worker.");
    return String(process.env.STS_REQUEST_WORKER_SLOT || '');
  }
  log.debug("Leaving originSlot(). The front process.");
  return 'front';
}

function originLost(err) {
  log.debug("Entering originLost().");
  log.error(errorCodes.tag('STS-STORE-0061') + 'persistence: this process ' +
            'lost its origin (' + ((err && err.message) || err) + '). ' +
            'Another process now holds it and writes under it, so this one ' +
            'stops rather than go on refusing every write.');
  log.debug("Leaving originLost().");
  process.exit(1);
}

function adoptStableOrigin() {
  log.debug("Entering adoptStableOrigin().");
  if (!driver || typeof driver.adoptOrigin !== 'function') {
    log.debug("Leaving adoptStableOrigin(). The store has no origins.");
    return Promise.resolve();
  }
  const slot = originSlot();
  const name = slot ? String(cluster.nodeName() || '') + ':' + slot : '';
  if (typeof driver.setOriginLost === 'function') {
    driver.setOriginLost(originLost);
  }
  // WHICH MEMBERSHIP THIS PROCESS IS PART OF (#617): the id its front
  // process joins the cluster under — chosen here, before the join, for a
  // front, and inherited by a worker — so a claim its predecessor's
  // membership took, and that membership has since left, is taken over at
  // once rather than waited out (the driver's `adoptOrigin()` argues it).
  // '' with clustering off, where nothing is taken over.
  const nodeId = slot && cluster.mode() !== 'off' ? cluster.plannedNodeId()
                                                    : '';
  log.debug("Leaving adoptStableOrigin().");
  const adoptionStartedAt = performance.now();
  return driver.adoptOrigin({ name: name, ttlMs: ORIGIN_TTL_MS,
                              waitMs: ORIGIN_WAIT_MS,
                              nodeId: nodeId }).then(function (a) {
    originAdoption = a;
    if (!a.adopted) {
      log.warn(errorCodes.tag('STS-STORE-0060') + 'persistence: this ' +
               'process did not take the stable origin for "' + name +
               '" (' + a.why + ') and writes under ' + a.origin + '. What ' +
               'it writes to the per-process stores (audit, counters) is ' +
               'kept, and read by the other processes as a contribution.');
      return;
    }
    log.info('persistence: this process writes as origin ' + a.origin +
             (a.tookOverFrom ? ', taken over from ' + a.tookOverFrom +
              ', whose node membership has left or expired' : '') +
             (a.waitedMs > 1000 ? ', after waiting ' +
              Math.round(a.waitedMs / 1000) + ' s for the previous ' +
              'holder\'s claim to lapse' : '') + '; what that origin wrote ' +
             'before a restart is restored as this process\'s own.');
    originRenewStartedAt = 0;
    originConfirmedAt = adoptionStartedAt;
    originTimer = setInterval(function () {
      const startedAt = performance.now();
      const previous = originRenewStartedAt;
      originRenewStartedAt = startedAt;
      driver.renewOrigin(ORIGIN_TTL_MS).then(function (still) {
        checkRenewalTiming(previous, startedAt, performance.now());
        if (still) {
          originConfirmedAt = Math.max(originConfirmedAt, startedAt);
        }
        if (!still) {
          originLost(new Error('the claim on ' + a.origin + ' could not ' +
                               'be renewed'));
        }
      }, function (err) {
        checkRenewalTiming(previous, startedAt, performance.now());
        // The store being unreachable is not losing the origin: the claim
        // outlives a short outage, and every write checks it anyway.
        log.warn(errorCodes.tag('STS-STORE-0062') + 'persistence: the ' +
                 'claim on origin ' + a.origin + ' could not be renewed ' +
                 'just now: ' + ((err && err.message) || err));
      });
    }, ORIGIN_RENEW_MS);
    if (originTimer.unref) {
      originTimer.unref();
    }
  });
}

// What `status()` reports about this process's origin.
function originStatus() {
  log.debug("Entering originStatus().");
  log.debug("Leaving originStatus().");
  return originAdoption
    ? { origin: originAdoption.origin, adopted: !!originAdoption.adopted,
        why: originAdoption.why || '' }
    : null;
}

// WHETHER THIS PROCESS'S ORIGIN CLAIM IS CERTAINLY STILL LIVE (#884's
// review, 2026-11-13): a renewal the store confirmed started less than one
// claim lifetime ago. Read without a round trip on every access token a
// leased status block hands out, so it is a clock comparison and nothing
// else; false means "not known", never "lost". A process that holds no
// renewing claim (no stable origin, or a store without origins) has no
// claim that can lapse, and answers true.
// Hot path (every access token): no Entering/Leaving pair.
/**
 * Whether this process's origin claim was confirmed within its lifetime.
 *
 * @returns true when it was, or when this process renews no origin claim
 */
function originFresh() {
  if (!originTimer || !originAdoption || !originAdoption.adopted) {
    return true;
  }
  return originConfirmedAt > 0 &&
    performance.now() - originConfirmedAt < ORIGIN_TTL_MS;
}

// THIS PROCESS'S ORIGIN AS A STRING (#465), for the audit log and the
// delegation register to stamp on the rows they record: the stable origin it
// adopted in the store, or '' where the store has no origins.
/**
 * Returns this process's origin in the store, or ''.
 *
 * @returns the origin
 */
function originId() {
  log.debug("Entering originId().");
  log.debug("Leaving originId().");
  return originAdoption && originAdoption.origin
    ? String(originAdoption.origin) : '';
}

function openStore(chosen, resolvedUrl, globalUrls) {
  log.debug('Entering openStore(). mode=' + chosen);
  try {
    // The database's own trust anchors, read once for both tiers; inside
    // this `try`, so an unusable file is the fatal refusal its message is
    // written for (STS-STORE-0079) rather than an exception from nowhere.
    const tlsCa = storeModes.isDatabase(chosen) ? databaseTlsCa() : '';
    // The client certificate (#2254), read once for both tiers and inside
    // this `try` for the CA's reason: an unusable pair is STS-STORE-0180's
    // fatal refusal.
    const tlsClient = storeModes.isDatabase(chosen)
      ? databaseTlsClientPair() : null;
    lastClientPem = tlsClient ? tlsClient.cert + tlsClient.key : '';
    certificateDrivers = [];
    driver = storeModes.isDatabase(chosen)
      // `verifyTls` is READ HERE AND PASSED IN, rather than read in the
      // driver: that module takes its url and its logger as options and
      // reaches for nothing, which is what lets a test construct one against
      // any database without this file's settings existing at all.
      ? require('./persistence_postgres').create({
          // The engine is the MODE (#677): one driver, two engines.
          engine: chosen,
          url: resolvedUrl, log: log, verifyTls: verifiesDatabaseTls(),
          tlsCa: tlsCa, tlsClient: tlsClient,
          poolMax: require('./persistence_postgres').poolMax(workerCount(),
            config.value('persistence.poolSize')),
          // The pool's waits (#2220), read here for `verifyTls`'s reason.
          ...poolWaits(),
          // Which coordination statements it sends (#677): read here, for
          // the reason `verifyTls` is.
          sqlDialect: String(config.value('persistence.sqlDialect') ||
                             'native'),
          // The block-claim fence (#884). This driver is the writer when
          // the process has one database. A cell's own database is not:
          // the status row is global, and a lock checked here would be
          // reported lost after that row had already been written.
          claimFences: claimFences,
          claimFenceOwner: !globalUrls
        })
      : require('./persistence_ldif').create({ dir: dataDir(), log: log });
    // THE DRIVER THE PASSWORD IS FOR (#2220): this process's own database —
    // a cell's own when the store is tiered below — dialled with the
    // password `persistence.databasePasswordProvider` names.
    passwordDriver = storeModes.isDatabase(chosen) ? driver : null;
    if (passwordDriver) {
      certificateDrivers.push(passwordDriver);
    }
    lastDatabaseUrl = String(resolvedUrl || '');
    if (passwordDriver && typeof passwordDriver.onConnectFailure ===
        'function') {
      passwordDriver.onConnectFailure(onDatabaseConnectFailure);
    }
    // A refused login read again and tried once more (#2412).
    if (passwordDriver && typeof passwordDriver.onLoginRefused ===
        'function') {
      passwordDriver.onLoginRefused(recoverRefusedLogin);
      // AND THE BRIDGES' THREADS (#2412, the review): a process that never
      // rotates (a request worker, another node) holds a bridge thread whose
      // connection may be refused after a rotation elsewhere; its refusal
      // reads the password again, as the pools' does.
      try {
        require('../common/sync_query').onLoginRefused(function () {
          return recoverRefusedLogin();
        });
      } catch (e) {
        log.debug("Caught in openStore(): " + ((e && e.message) || e));
      }
    }
    // A CELL'S STORE IS TWO DATABASES (#98): the one just made is the cell's
    // own, and the global tier's is made beside it — its writer, and this
    // cell's replica for every read — and the two are one driver from here
    // on. The routing index's digest is made under the service key, which
    // every cell holds, so every cell computes the same one.
    if (globalUrls) {
      const globalDriver = require('./persistence_postgres').create({
        url: globalUrls.url, readUrl: globalUrls.readUrl, log: log,
        // The global tier's entries (everything but people) are sealed under
        // the service's data keys, a cell's people under its own (#391
        // phase 6).
        entryTier: 'service',
        verifyTls: verifiesDatabaseTls(),
        tlsCa: tlsCa, tlsClient: tlsClient,
        poolMax: require('./persistence_postgres').poolMax(workerCount(),
          config.value('persistence.poolSize')),
        ...poolWaits(),
        sqlDialect: String(config.value('persistence.sqlDialect') ||
                           'native'),
        // The status row's database, so the fence lock lives here (#884).
        claimFences: claimFences,
        claimFenceOwner: true
      });
      // The global tier presents the same certificate, and takes a renewed
      // one with the cell's (#2254).
      certificateDrivers.push(globalDriver);
      driver = tiered.create({
        global: globalDriver, cell: driver, cellId: cells.id(),
        digest: routingDigest
      });
      // WHAT A CELL'S SESSIONS MODULE IS TOLD (#98 D4): reached lazily at
      // each call, because `common/cell_sessions.ts` is built with the
      // protocol stack, long after this store is opened.
      driver.setCellHooks({
        projectionWrite: function (realmId, key, entry, base) {
          log.debug("Entering projectionWrite().");
          require('../common/cell_sessions').onProjectionWrite(realmId, key,
                                                               entry, base);
          log.debug("Leaving projectionWrite().");
        },
        projectionGuardedWrite: function (realmId, key, entry, base,
                                          guard) {
          log.debug("Entering projectionGuardedWrite().");
          log.debug("Leaving projectionGuardedWrite().");
          return require('../common/cell_sessions')
            .onProjectionGuardedWrite(realmId, key, entry, base, guard);
        },
        personWritten: function (realmId, key, entry) {
          log.debug("Entering personWritten().");
          require('../common/cell_sessions').onPersonWritten(realmId, key,
                                                             entry);
          log.debug("Leaving personWritten().");
        }
      });
      log.info('persistence: this is cell "' + cells.id() + '" (' +
               cells.jurisdiction() + '). Its store is two databases: its ' +
               'own, for the people homed here and what it mints, and the ' +
               'global tier\'s, read from ' +
               (globalUrls.readUrl !== globalUrls.url ? 'this cell\'s replica'
                                                      : 'the writer') + '.');
    }
    // A SECRET SETTING IS SEALED WHERE IT IS WRITTEN DOWN (#222): the four
    // settings methods of the driver this process uses, wrapped — the tiered
    // one where there is one, whose settings go to the global tier.
    require('./sealed_settings').wrap(driver);
  } catch (err) {
    // The postgres driver's door loading Knex and Knex loading `pg`
    // (`knex_store.js`, #326) is the realistic way to get here — an image
    // built without the dependency. Named, because "cannot find module pg"
    // arriving from inside a mock identity service is a sentence nobody
    // expects.
    driver = null;
    activeMode = 'memory';
    lastError = err.message;
    log.debug('Leaving openStore(). The driver would not load.');
    // The driver's own message already names the mode and says what to do —
    // it is written for exactly this moment — so it is passed through rather
    // than wrapped. A wrapper here produced "persistence.mode is postgres and
    // its driver could not be loaded: persistence.mode is postgres but the pg
    // package is not installed", which is the sentence twice.
    return Promise.reject(err);
  }

  activeMode = chosen;
  restoring = true;
  log.debug("Leaving openStore().");
  return driver.open().then(function () {
    // THIS PROCESS'S ORIGIN, BEFORE ANYTHING READS IT (2026-09-18) — see
    // adoptStableOrigin() below.
    return adoptStableOrigin();
  }).then(function () {
    // ---------------------------------------------------------------------
    // THE CLUSTER GATE, BEFORE ANYTHING IS ARMED OR RESTORED (2026-09-14, #46).
    //
    // A node joins here, and in active-passive mode a standby WAITS here for
    // the service lease — before the keystore has a store, before the minted
    // journal is armed, before a single row is read back. `restoring` is
    // already true, so every "something changed" door above is closed for the
    // whole wait and a standby writes nothing to a store another node owns.
    // A refusal (a mode the store cannot hold, a node configured differently,
    // active-active with capabilities missing) rejects into the fatal catch
    // below, which is where every other startup refusal of this module goes.
    // ---------------------------------------------------------------------
    return cluster.gate(driver);
  }).then(function () {
    // THE FLOOR, ONCE THIS NODE HAS JOINED AND BEFORE ANYTHING IS READ BACK
    // (2026-10-21, #619). Coordination used to start at the log's head as
    // it was when coordination began — after the whole restore — so a
    // change another process committed in between, after this one had read
    // that table, was below the mark and never applied. On 8081 a worker's
    // restore runs while the front process writes, and since the workers
    // start beside the front's own restore (`server.js`) it writes more of
    // it then. Changes from here on are applied again; an applier re-reads
    // the row, so one already restored is applied as it is.
    //
    // A CELL HAS TWO LOGS, AND THE NUMBERS ARE NOT ONE NUMBER (#98). The
    // tiered driver's latestChangeSeq() is the CELL's. The global follower
    // used to read its head when coordination began, after this process had
    // read the global tables — realms, settings, keys, the global minted
    // stores — so the same window was open on that log. Its head is taken
    // here, from the global driver. A cell seq is never a global floor.
    restoreFloorSeq = null;
    globalRestoreFloorSeq = null;
    const global = driver.tiered &&
      typeof driver.globalDriver === 'function' ? driver.globalDriver()
                                                : null;
    // Both heads before any restore read. A cell seq is not a global one.
    const cellFloor = readChangeFloor(driver);
    const globalFloorRead = global ? readChangeFloor(global)
                                   : Promise.resolve(null);
    return cellFloor.then(function (cellSeq) {
      restoreFloorSeq = cellSeq;
      return globalFloorRead;
    }).then(function (globalSeq) {
      globalRestoreFloorSeq = globalSeq;
    });
  }).then(function () {
    // ---------------------------------------------------------------------
    // HAND THE KEYSTORE ITS STORE, THE MOMENT THERE IS ONE (2026-09-06).
    //
    // It is installed HERE rather than at require time because `driver` does
    // not exist until this function chooses one — and it is installed BEFORE
    // anything else is loaded so that `keystore.start()`, which `server.js`
    // calls next, has somewhere to read from.
    //
    // A driver from an older build without the three key functions is
    // reported rather than fatal: `keystore.setStore()` refuses the whole
    // object and says what is lost, and a development-mode service does not
    // care because it persists no keys.
    // ---------------------------------------------------------------------
    keystore.setStore({
      loadKeys: function () {
        log.debug("Entering loadKeys().");
        log.debug("Leaving loadKeys().");
        return driver.loadKeys();
      },
      // THE DATA-KEY ROWS ALONE (2026-11-11), offered only by a driver that
      // can select them; `keystore.refreshDekRows()` reads them before every
      // key-row write, and otherwise falls back to `loadKeys()`.
      loadDekRows: typeof driver.loadDekRows === 'function'
        ? function () {
          log.debug("Entering loadDekRows().");
          log.debug("Leaving loadDekRows().");
          return driver.loadDekRows();
        }
        : undefined,
      saveKeys: function (realmId, ciphertext) {
        log.debug("Entering saveKeys().");
        log.debug("Leaving saveKeys().");
        return driver.saveKeys(realmId, ciphertext);
      },
      // THE REALMS THE STORE HOLDS (2026-11-18), for the keystore's start:
      // a key row of a realm that is not among them was written after the
      // realm's removal and names a destroyed data key, and is skipped and
      // deleted rather than stopping the start (keystore.js, STS-KEYS-0199).
      // Offered only where realms are written down; read before
      // `restoreRealms()`, which runs after the keystore has started.
      storedRealmIds: persistsRealms() &&
                      typeof driver.loadRealms === 'function'
        ? function () {
          log.debug("Entering storedRealmIds().");
          log.debug("Leaving storedRealmIds().");
          return driver.loadRealms().then(function (rows) {
            return (rows || []).map(function (row) {
              return String(row.id);
            });
          });
        }
        : undefined,
      deleteKeys: function (realmId) {
        log.debug("Entering deleteKeys().");
        log.debug("Leaving deleteKeys().");
        return driver.deleteKeys(realmId);
      },
      // THE TWO THAT MAKE THE STORE THE ARBITER BETWEEN NODES (2026-09-14,
      // #46), offered only by a driver that has them — postgres. A store
      // without them is one process's (`ldif`), where the upsert above was
      // always right; `keystore.arbitrates()` reads their absence.
      loadKey: typeof driver.loadKey === 'function'
        ? function (realmId) {
          log.debug("Entering loadKey().");
          log.debug("Leaving loadKey().");
          return driver.loadKey(realmId);
        }
        : undefined,
      mergeKeys: typeof driver.mergeKeys === 'function'
        ? function (realmId, ciphertext, merge) {
          log.debug("Entering mergeKeys().");
          log.debug("Leaving mergeKeys().");
          return driver.mergeKeys(realmId, ciphertext, merge);
        }
        : undefined,
      // A CERTIFICATE AUTHORITY ANOTHER PROCESS WROTE HAS BEEN ADOPTED, AND
      // THE LISTENER THIS PROCESS HOLDS MAY NO LONGER CHAIN TO IT. The same
      // `reconcileTheListener()` the in-container PKI broadcast triggers —
      // the socket is not a row, so replicating the row does not move it
      // (`tls/CLAUDE.md`). Reached through `request_pool.js` lazily, which is
      // rule 1 rather than taste: this runs long after the protocol stack is
      // loaded, and a require at the top of this file would drag `/tls`'s
      // routes ahead of every protocol module. A request worker holds no
      // listener and does nothing.
      hierarchyAdopted: function (scopeId) {
        log.debug("Entering hierarchyAdopted().");
        if (process.env.STS_REQUEST_WORKER) {
          log.debug("Leaving hierarchyAdopted(). A worker holds no listener.");
          return;
        }
        try {
          require('../common/request_pool').hierarchyArrived(scopeId);
        } catch (e) {
          log.warn(errorCodes.tag('STS-STORE-0051') + 'persistence: the "' +
                   scopeId + '" certificate authority another node wrote ' +
                   'was adopted and the listener could not be reconciled ' +
                   'with it: ' + ((e && e.message) || e));
        }
        log.debug("Leaving hierarchyAdopted().");
      },
      // WHAT IS SEALED UNDER A DATA ENCRYPTION KEY (#391 P2): counted and
      // re-sealed for the re-encryption job, by a driver that can (postgres).
      // A re-sealed minted row of an `own` store is logged as `minted-own`,
      // which only this side can say: the handle's declaration is here.
      countSealed: typeof driver.countSealed === 'function'
        ? function (dekIds) {
          log.debug("Entering countSealed().");
          log.debug("Leaving countSealed().");
          return driver.countSealed(dekIds);
        }
        : undefined,
      countAllSealed: typeof driver.countAllSealed === 'function'
        ? function () {
          log.debug("Entering countAllSealed().");
          log.debug("Leaving countAllSealed().");
          return driver.countAllSealed();
        }
        : undefined,
      // The directory's data-key index caught up for the entries written
      // before it existed (#623), `{ indexed, remaining }`.
      indexSealed: typeof driver.indexSealed === 'function'
        ? function (options) {
          log.debug("Entering indexSealed().");
          log.debug("Leaving indexSealed().");
          return driver.indexSealed(options);
        }
        : undefined,
      resealSealed: typeof driver.resealSealed === 'function'
        ? function (dekIds, reseal, options) {
          log.debug("Entering resealSealed().");
          log.debug("Leaving resealSealed().");
          return driver.resealSealed(dekIds, reseal, Object.assign({
            ownHandle: function (handle) {
              const row = realms.handleFor(handle);
              return !!(row && row.merge === 'own');
            }
          }, options || {})).then(function (tally) {
            // THIS PROCESS'S OWN COPY OF EVERY RE-SEALED ENTRY, applied as
            // another process's change would be: the change log's applier
            // skips this process's own rows, and the copy held here still
            // names the old DEK. Left alone, the next flush of the entry
            // would write that back — after the DEK may have been destroyed.
            const changed = (tally && tally.changed) || [];
            return changed.reduce(function (chain, one) {
              return chain.then(function () {
                return applyDirectoryChange({ kind: 'directory',
                                              realm: one.realm,
                                              key: one.key });
              });
            }, Promise.resolve()).then(function () {
              return tally;
            });
          });
        }
        : undefined
    });
    // ---------------------------------------------------------------------
    // AND THE MINTED STORE ITS DRIVER, AT THE SAME MOMENT AND FOR THE SAME
    // REASON (2026-09-06). Installing it is also what ARMS every declared
    // store: `realms.setPersistObserver()` is filled from in there, so from
    // this line on a `sessions.set()` journals its key. Before it, and in
    // every mode and build that does not reach this line, the observer is
    // null and every store behaves exactly as it always has.
    //
    // It is installed even when the mode makes it inert, because the module
    // has to be able to SAY why — `/admin/persistence` reports "the ldif
    // store cannot hold minted state" rather than reporting nothing, and a
    // driver that was never handed over could not tell that from "no store
    // is open".
    // ---------------------------------------------------------------------
    minted.setDriver(driver, activeMode);
    // And the schedule: a minted write alone is a reason to flush. See
    // mintedChanged().
    minted.setScheduler(mintedChanged);
    // And the post-mortem auditor for a dropped poison batch (#1347). This runs
    // in every process setDriver() runs in — the front and every request worker
    // — so a drop is audited wherever the flush happened. See auditPoisonDrop().
    minted.setPoisonAuditor(auditPoisonDrop);
    // AND A WINDOWED WORKER'S DIRECTORY ITS BRIDGE (#349), before anything is
    // restored: from here a key the window does not hold is asked of this
    // store, through a thread with a connection of its own.
    if (directory && directory.window && chosen === 'postgres' &&
        typeof driver.bridgeConnection === 'function') {
      const SyncQuery = require('../common/sync_query');
      bridge = new SyncQuery({
        connection: driver.bridgeConnection(),
        // A rotated password (#2412) reaches the thread the next time it
        // starts: `SyncQuery.connectionsChanged()`, below.
        connectionOf: function () {
          return driver.bridgeConnection();
        },
        timeoutMs: function () {
          return Number(config.value('ldap.workerDirectoryTimeoutMs'));
        }
      });
      // THE BRIDGE'S THREAD HOLDS NO KEY (#391 phase 6): a value it looks up
      // is keyed here before the question goes, and the entries it answers
      // are opened here when they come back.
      const codecModule = require('./directory_codec');
      const codec = typeof driver.entryCodec === 'function'
        ? driver.entryCodec() : codecModule.create('cell');
      const asked = bridge;
      /** @type {{ query: (name: string, args: unknown[]) => unknown,
       *    queryAsync?: (name: string, args: unknown[]) => Promise<unknown> }}
       */
      const answering = {
        query: function (name, args) {
          log.debug("Entering the keyed bridge query(). " + name);
          log.debug("Leaving the keyed bridge query().");
          return codecModule.openAnswer(codec, name,
            asked.query(name, codecModule.keyArgs(name, args)));
        }
      };
      // AND THE SAME QUESTION ASKED ASYNCHRONOUSLY (#615), for a caller that
      // can wait — a scheduler job reading the holders of an attribute
      // (`DirectoryWindow.holdersAsync()`). The driver's `directoryQuery()`
      // builds the same statement from `directory_queries.js`, keys the
      // values and opens the answer with the same codec, on the read pool,
      // so the event loop runs while the store answers. Absent from a driver
      // without it, and the window then asks synchronously.
      if (typeof driver.directoryQuery === 'function') {
        answering.queryAsync = function (name, args) {
          log.debug("Entering the asynchronous directory query(). " + name);
          log.debug("Leaving the asynchronous directory query().");
          return driver.directoryQuery(name, args);
        };
      }
      directory.window.attach(answering);
      log.info('persistence: this worker reads the people and devices it ' +
               'does not hold from the store, through the directory bridge ' +
               '(ldap.workerDirectory=postgres-lru).');
    }
    // The session window's bridge is a second thread, offered whenever a
    // driver is open. It starts on the first miss, not here, so a service
    // whose window is off never dials it.
    require('../authn/session_window').offerConnection(function () {
      return typeof driver.bridgeConnection === 'function'
        ? driver.bridgeConnection() : null;
    });
    // And the index's questions asked asynchronously, on the driver's read
    // pool, for a caller that can wait (2026-10-21, `/admin/users`).
    require('../authn/session_window').offerAsyncQuery(
      typeof driver.sessionIndexQuery === 'function'
        ? function (name, args) {
          log.debug("Entering the asynchronous session query(). " + name);
          log.debug("Leaving the asynchronous session query().");
          return driver.sessionIndexQuery(name, args);
        } : null);
    // -------------------------------------------------------------------
    // AND THE USED-ASSERTION HISTORY ITS STORE, BEFORE ANYTHING IS SERVED.
    // A file store is READ here: a token request answered from an empty copy
    // of a history that exists on disk would accept every assertion spent
    // before the restart, which is the replay this history exists to close.
    // Unlike the minted journal it is NOT gated by the mode — the keys that
    // verify an assertion are the client's, on its directory entry, and they
    // persist in every store.
    // -------------------------------------------------------------------
    return usedAssertions.setStore(driver, activeMode);
  }).then(function () {
    // AND RISK SCORING ITS TABLES (#62 P1): the external datasets by version
    // and the failure history, in `sts_risk_*` on a store whose driver has
    // them, and in the process otherwise — `risk/risk_store.ts` decides by
    // the driver's method names. Required LAZILY: this file is loaded long
    // before the composition root builds the risk modules, and a require at
    // load would build their instance first.
    require('../risk/risk_store').setDriver(driver, activeMode);
  }).then(function () {
    // Report artifact bytes (#956). Definitions and job rows stay in the
    // realm maps. Required lazily: this file loads before the composition
    // root, and report/stores must not load the scheduler from here.
    require('../report/stores').setDriver(driver, activeMode);
    // THE APPEND-ONLY AUDIT LOG (#1616): `sts_audit` through the driver's
    // `audit*` methods, where the driver has them; inactive otherwise.
    require('./audit_store').setDriver(driver);
  }).then(function () {
    // ---------------------------------------------------------------------
    // THE KEYSTORE STARTS HERE, BEFORE ANYTHING SEALED IS READ BACK (#222).
    //
    // `service_state` started it after this whole chain, and this chain
    // restores the saved settings, the realms' overrides and the directory —
    // which hold sealed values since #222 (a secret setting, an entry's
    // attributes). Read before the key-encryption key, they could not be
    // opened. The store is open and handed to the keystore above, which is
    // all `keystore.start()` needs; `service_state`'s own call is answered
    // with this one's promise.
    // ---------------------------------------------------------------------
    return keystore.start();
  }).then(function () {
    // Bodies can be opened now. A throw is fatal, and a page that already
    // committed is not a finished index (#350). Since #695 a body that
    // will not open is skipped (STS-STORE-0161), not thrown.
    return minted.backfillSessionIndex();
  }).then(function () {
    return persistsAppconfig() ? driver.loadOverrides() : null;
  }).then(function (saved) {
    // WHAT THE SETTINGS TABLE HOLDS, which is what a flush diffs against. The
    // whole table, a refused key included, so a reset-all in one process
    // still clears every stored setting exactly as the wholesale write did.
    appconfigShadow = Object.assign({}, saved || {});
    if (saved && Object.keys(saved).length) {
      const applied = config.applyPersistedOverrides(saved);
      restoredCounts.overrides = applied.length;
      log.info('persistence: restored ' + applied.length +
               ' runtime appconfig override(s) from the ' + activeMode +
               ' store: ' + applied.join(', ') + '.');
    }
    return persistsRealms() ? driver.loadRealms() : null;
  }).then(function (rows) {
    realmShadow.clear();
    if (rows && rows.length) {
      restoredCounts.realms = restoreRealms(rows);
      // THE REALMS THE STORE HOLDS AND THIS PROCESS RESTORED. A stored row
      // that could not be restored (STS-STORE-0007) is left out, so it is
      // neither written over nor deleted by a process that cannot read it;
      // the wholesale write used to delete it at the first flush.
      rows.forEach(function (row) {
        if (realms.get(row.id)) {
          realmShadow.set(row.id, heldShadowRowOf(row, null));
        }
      });
    }
    return loadDirectoryRows();
  }).then(function (byRealm) {
    let loaded = [];
    if (byRealm) {
      const restored = restoreDirectory(byRealm);
      restoredCounts.entries = restored.total;
      loaded = restored.loaded;
    }
    // Primed ONLY for the realms whose entries came out of the store — see
    // primeShadow(), which carries the argument and the bug it fixes. A first
    // run primes nothing, so the seeded directory is written exactly once.
    primeShadow(loaded);
    restoring = false;
    restoredAt = new Date().toISOString();
    log.info('persistence: ' + activeMode + ' store open; restored ' +
             restoredCounts.entries + ' directory entry/entries across ' +
             (restoredCounts.realms + 1) + ' realm(s), ' +
             restoredCounts.realms + ' defined realm(s) and ' +
             restoredCounts.overrides + ' appconfig override(s). ' +
             (minted.enabled()
               ? 'What this process MINTS is restored separately, once the ' +
                 'keystore is open — see the line that follows this one.'
               : 'What is NOT restored: sessions, tokens, codes, artifacts, ' +
                 'tickets and the signing key, all of which are minted ' +
                 'rather than typed. That is unconditional in DEVELOPMENT ' +
                 'mode, where the signing key is regenerated on every start ' +
                 'and a restored token would verify against nothing; product ' +
                 'mode on a postgres store restores all of it.'));
    // A first run has an empty store and a seeded directory, so everything is
    // new and has to be written. A restored run's diff is empty and this
    // costs one no-op flush.
    //
    // **AND IT IS A WHOLE WALK, SAID IN SO MANY WORDS (#631, 2026-10-14).**
    // The seed ran at require time, before the store was enabled, so
    // `directoryChanged()` journalled none of it — and this used to set
    // `directoryDirty` alone and leave the first flush to infer "walk
    // everything" from an EMPTY journal. Two things defeat that inference.
    // In a windowed process (#320's default on postgres) the window's pinned
    // seed — the people — makes `windowWrites` true, and an empty journal
    // beside window writes is read as "nothing RESIDENT to walk" (`wanted`
    // becomes an empty Set): the people were written and the base DN, every
    // container, the groups and the applications were not — 6 rows of 42
    // for a bare directory, 24 of 59 on the whole stack. And in any process
    // a write journalled between this line and that flush would narrow the
    // first flush to the journal, with the same loss. `dirtyEverything` says
    // it outright: the first flush diffs every realm against the shadow
    // `primeShadow()` just built — empty for a seeded realm, equal for a
    // restored one — and asks the window for everything it holds
    // (`collect(null)`). It walks what the empty journal made it walk
    // before wherever nothing narrowed it, so a start costs no more.
    directoryDirty = true;
    dirtyEverything = true;
    dirGeneration += 1;
    realmsDirty = persistsRealms();
    configDirty = false;
    schedule();
    const refused = refuseSessionWindow();
    if (refused) {
      log.debug('Leaving openStore(). The session window was refused.');
      return refused;
    }
    log.debug('Leaving openStore(). Restored.');
    return { mode: activeMode, restored: restoredCounts };
  }).catch(function (err) {
    restoring = false;
    activeMode = 'memory';
    lastError = err.message;
    // A CLUSTER REFUSAL IS NOT A STORE THAT COULD NOT BE READ. The store was
    // opened and read perfectly well; what refused was the membership, and
    // wrapping its sentence in "the store could not be read" would send an
    // operator to look at the database. Passed through with its own code.
    if (/STS-CLUSTER-\d{4}/.test(String(err && err.message))) {
      log.debug('Leaving openStore(). The cluster gate refused.');
      throw err;
    }
    if (/STS-AUTHN-0339/.test(String(err && err.message))) {
      log.debug('Leaving openStore(). The session window was refused.');
      throw err;
    }
    // ---------------------------------------------------------------------
    // FATAL SINCE 2026-08-28, AND THIS REVERSES WHAT THIS BLOCK USED TO DO.
    //
    // It caught, logged, fell back to memory and RESOLVED, on the argument
    // that a database outage must not take down sixteen protocol families and
    // that the whole point of this service is that a client has something to
    // talk to. That argument is still true of a store that breaks WHILE
    // RUNNING — see flush(), which still records a failure and carries on —
    // and it is the wrong answer at STARTUP, for a reason the old behaviour
    // made worse rather than better:
    //
    //   **A PROCESS THAT WAS TOLD TO PERSIST AND IS NOT PERSISTING LOOKS
    //   EXACTLY LIKE ONE THAT IS.** Every endpoint answers. The console draws.
    //   A person creates realms, registers applications and configures a
    //   federation partner, and all of it is thrown away on the next restart —
    //   which is the restart they will do precisely because they expected the
    //   work to survive it. The fallback was reported on /admin/persistence
    //   and in the log, and neither is where somebody is looking while the
    //   service appears to be working.
    //
    // So a store that was CONFIGURED and cannot be opened or read now stops
    // the process. `persistence.mode=memory` — the default — reaches none of
    // this and is unaffected, so a service nobody asked to persist behaves
    // exactly as it always has.
    //
    // The message is built rather than thrown bare because it is the last
    // thing the operator will see, and "connect ECONNREFUSED" on its own does
    // not say which of the six settings to look at.
    // ---------------------------------------------------------------------
    // A session-index page that committed is not "nothing changed": the
    // next start must resume the walk, not treat the part as finished.
    const partly = !!(err && err.sessionIndexCommitted);
    const explanation = errorCodes.tag('STS-STORE-0006') +
              'persistence.mode is "' + chosen + '" and the store ' +
              'could not be read: ' + err.message +
              (partly
                ? '. The session index was partly written. The next start ' +
                  'resumes it; it does not treat that part as finished.'
                : '. Nothing in the store was changed.') +
              // -------------------------------------------------------------
              // AND IF THE CONNECTION STRING IS THE BUILT-IN ONE, SAY SO.
              //
              // `persistence.databaseUrl` had no default until 2026-08-27, so
              // "postgres mode, nothing configured" used to be refused by name
              // before any connection was attempted. It has one now — the
              // local development string — which means that run reaches a
              // socket instead and reports whatever the socket says. "connect
              // ECONNREFUSED 127.0.0.1:5432" is a true answer and a poor one
              // for somebody who never chose localhost, so the guidance the
              // old refusal carried is put back HERE, on the only path that
              // lost it, and only when the value really did come from the
              // defaults layer. `sourceOf()` is what makes that a fact rather
              // than a guess about what the operator typed.
              // -------------------------------------------------------------
              (storeModes.isDatabase(chosen) &&
               config.sourceOf('persistence.databaseUrl') === 'defaults'
                ? ' NOTE that persistence.databaseUrl was not configured, so ' +
                  'this was the built-in local development default (' +
                  describeDefaultTarget() + '). Set STS_DATABASE_URL, or ' +
                  'persistence.databaseUrl in your appconfig file, to point ' +
                  'at the database you meant.'
                : '');
    log.debug('Leaving openStore(). The store could not be read.');
    throw new Error(explanation);
  });
}

// WHICH REALM OF AN ID A STORED ROW IS, AGAINST THE ONE HELD HERE (#2403's
// follow-up). `createdAt` is the registry's name for the instance: a realm
// removed and defined again under the same id is a different realm with a
// later `createdAt`, and `audit.js`'s `instanceSince()` reads it to show
// a realm's administrators none of the predecessor's rows. Answers `same`,
// `recreated` (both set and different: another node removed the realm and
// defined it again before this process saw the id missing), or `adopt` (one
// side has none — a row or a realm from before createdAt was carried — and
// the stored value, when it has one, is taken).
//
// TWO CLOCKS: `createdAt` is the creating node's `Date.now()`, so the two
// sides are compared for EQUALITY only, never for order. The audit filter
// compares it with each row's `at`, which is the recording node's clock, so
// nodes whose clocks disagree by a few seconds may show or hide the rows
// recorded within that skew of the moment the realm was defined. The store
// does not move `createdAt` (`created_at` is written once), so every node
// agrees on the value itself.
function realmInstance(row, held) {
  log.debug("Entering realmInstance().");
  const stored = Number((row || {}).createdAt) || 0;
  const live = Number((held || {}).createdAt) || 0;
  if (stored > 0 && live > 0 && stored !== live) {
    log.debug("Leaving realmInstance(). Recreated.");
    return 'recreated';
  }
  if (stored > 0 && stored !== live) {
    log.debug("Leaving realmInstance(). Adopt the stored value.");
    return 'adopt';
  }
  log.debug("Leaving realmInstance(). Same.");
  return 'same';
}

// The realm rows, put back through the door an operator uses. See start()'s
// step 2 — this is the reason `realms.create()` is called rather than the
// registry being written into directly.
// `replicated` SEPARATES TWO CALLERS THAT WANT OPPOSITE THINGS FROM AN EXISTING
// REALM (2026-09-07). At STARTUP a realm already present was defined before
// the restore ran (a test or a tool that creates realms before `start()`;
// appconfig files define none since realms moved to the store), and the
// stored row does not overwrite it — so it is left alone. Applying a change
// ANOTHER PROCESS just made is the reverse: the
// realm exists here precisely because it replicated, and skipping it threw away
// the only thing that changed.
//
// **WHAT THAT COST IS EVERY REALM-SCOPED SETTING.** A realm's runtime overrides
// live on its row, so `POST /realm/<id>/admin-api/config/set` on one worker was
// written, replicated, and then discarded by every other worker because the
// realm was already there. A dispatched run measured it as
// `xacml.enforceAccess` turned off and still refusing, `oauth2.consentRequired`
// set and the consent screen still drawn — settings that reported success and
// did nothing anywhere but the process that took the call.
function restoreRealms(rows, replicated, refused) {
  log.debug('Entering restoreRealms(). ' + rows.length + ' row(s).');
  let made = 0;
  let unchanged = 0;
  rows.forEach(function (row) {
    let existing = realms.get(row.id);
    if (existing && !replicated) {
      // Already defined before the restore ran. The stored row does not
      // overwrite it: a realm this run defined before the store was read
      // beats a row this module wrote down during the last one.
      log.warn('persistence: the realm "' + row.id + '" is already defined; ' +
               'the stored row was left alone.');
      return;
    }
    const instance = existing && replicated
      ? realmInstance(row, existing) : 'same';
    if (instance === 'recreated') {
      // REMOVED AND DEFINED AGAIN ELSEWHERE, AND THIS PROCESS NEVER SAW THE
      // ID MISSING (#2403's follow-up). An update would keep this process's
      // `createdAt`, and with it every store it holds for the predecessor:
      // its sessions, its tokens, its audit ring, and the audit filter
      // reading the predecessor's last thirty days as the new realm's. So it
      // is what the two steps would have been here — the predecessor
      // removed, `replicated` so nothing is deleted from the store (the rows
      // under this id are the new realm's), and the new one created from
      // the stored row.
      log.info('persistence: the "' + row.id + '" realm was removed and ' +
               'defined again by another node; the realm held here is ' +
               'replaced.');
      realms.remove(row.id, { replicated: true });
      if (typeof replication.forgetDeferred === 'function') {
        replication.forgetDeferred(row.id);
      }
      // Its directory rows in the store are the new realm's; what the
      // shadow remembers is the predecessor's. See applyRealmsRead()'s
      // `gone` for the same step.
      shadow.delete(row.id);
      existing = null;
    }
    if (existing && replicated && instance === 'same' &&
        !realmChangeOf(row, liveRealmRow(existing))) {
      // AN UNCHANGED ROW IS NOT AN UPDATE (2026-11-18). applyRealmsChange()
      // hands EVERY stored realm here whenever ANY realm row changes, so
      // each change cost every process one `realms.update()` per realm —
      // one `realms.onChange()` round (SPIFFE's and the listeners'
      // reconciles, the TLS policy, Kerberos, persistence) and one info
      // line each. The cluster mode of GitHub Actions run #468 logged
      // 554,190 "updated" lines on node A for 252 realms, about 2,200 per
      // realm, and that walk's CPU and garbage grew with the square of the
      // realm count. A row equal to what this process holds changes
      // nothing, so nobody is told.
      unchanged++;
      return;
    }
    if (existing) {
      // The realm is here because it replicated. Take what another process
      // changed — its overrides above all, which is what a realm-scoped
      // setting IS.
      // `replicated`, so the realm registry does not re-judge a change the
      // process that made it already judged (realms.js,
      // kerberosOverrideProblem()).
      // `retiringSince` too (#262): another process's `retire()` marked
      // the realm, and this one must refuse new sign-ins in it as well.
      const updated = realms.update(row.id, {
        name: row.name, description: row.description,
        overrides: row.overrides || {},
        retiringSince: row.retiringSince || null,
        replicated: true });
      // A REFUSED UPDATE WAS DROPPED WITH NOTHING SAID until GitHub Actions
      // run #300 (2026-11-15), and this process went on holding the realm
      // as it was. Said now, and handed back so the caller keeps this
      // realm's shadow where it was: see applyRealmsChange().
      if (updated && updated.ok === false) {
        log.error(errorCodes.tag('STS-STORE-0174') + 'persistence: the "' +
                  row.id + '" realm another process changed could not be ' +
                  'applied here: ' + (updated.errors || []).join(' ') +
                  ' This process keeps the realm as it was and does not ' +
                  'write it back.');
        if (refused) {
          refused.add(row.id);
        }
        return;
      }
      // `update()` never changes `createdAt`, so a stored one this process
      // lacks is copied here, as the create path below does.
      if (instance === 'adopt') {
        existing.createdAt = Number(row.createdAt);
      }
      return;
    }
    const result = realms.create({
      id: row.id,
      name: row.name,
      description: row.description,
      // A row written before realms had a domain has none, and create() then
      // gives it `<id>.<global.domain>` — the tree it always had.
      domain: row.domain,
      overrides: row.overrides || {},
      // Told so, for the watchers that must not treat a realm another process
      // made — or the last run made — as one made here. `pki.js` is why.
      restored: true,
      // And told it REPLICATED, for the directory's builder: a realm another
      // process made has its subtree on the way in the same change log, and
      // seeding it here raced those rows (2026-10-27).
      replicated: !!replicated
    });
    if (!result.ok) {
      // Reported and skipped rather than fatal: one unrestorable realm must
      // not cost the others. The realistic cause is an id that was valid when
      // it was written and is not now — a reserved word added since.
      log.error(errorCodes.tag('STS-STORE-0007') +
                'persistence: the stored realm "' + row.id + '" could not be ' +
                'restored: ' + result.errors.join(' '));
      return;
    }
    // create() stamps `createdAt` with now, which for a restore is a lie: the
    // realm was defined whenever somebody defined it. Put it back.
    if (row.createdAt) {
      result.realm.createdAt = row.createdAt;
    }
    // A realm stored RETIRING (#262) — its removal was begun and not
    // finished, by a process that stopped — stays retiring until an
    // administrator removes it again.
    if (Number(row.retiringSince) > 0) {
      result.realm.retiringSince = Number(row.retiringSince);
      // Said at the start (#294), where an operator reads first: a realm
      // whose removal outlived its bound was interrupted, and refuses every
      // sign-in in it until somebody removes it again.
      const state = realms.retiringState(result.realm);
      if (state && state.interrupted) {
        log.warn(errorCodes.tag('STS-CORE-0123') + 'persistence: the ' +
                 'realm "' + row.id + '" was restored half removed: ' +
                 state.why + ' ' + state.finish);
      }
    }
    made++;
  });
  log.debug('Leaving restoreRealms(). ' + made + ' restored, ' + unchanged +
            ' unchanged.');
  return made;
}

// ---------------------------------------------------------------------------
// THE SHADOW OF A ROW THIS PROCESS HAS JUST TAKEN, LESS WHAT IT LEFT OUT
// (2026-11-15, GitHub Actions run #300).
//
// The shadow is what a flush diffs the live realm against, so a stored
// override the live realm does not hold reads as one CLEARED HERE, and the
// next flush deletes it from the store for every process. A value
// restorableOverrides() left out (STS-CORE-0008, "left in the store") was
// deleted that way; so was every override of a replicated update the realm
// registry refused, the moment this process flushed anything in that realm
// — run #300 measured `oauth2.accessTokenSigningAlg` gone from the writer
// too, and a reset of it refused STS-CORE-0007. So the shadow keeps a stored
// override only where the realm holds it, where this process cleared it and
// has not written that yet (`cleared`), or where it was refused: realmsDelta()
// leaves that one alone until it is cleared, and a reset can then delete it
// (#3127).
// ---------------------------------------------------------------------------
function heldShadowRowOf(row, cleared) {
  log.debug("Entering heldShadowRowOf().");
  const live = realms.get(row.id);
  const held = (live && live.overrides) || {};
  const overrides = {};
  Object.keys(row.overrides || {}).forEach(function (key) {
    if (Object.prototype.hasOwnProperty.call(held, key) ||
        config.isRefusedStored(row.id, key) ||
        (cleared && cleared.indexOf(key) >= 0)) {
      overrides[key] = row.overrides[key];
    }
  });
  log.debug("Leaving heldShadowRowOf().");
  return shadowRowOf(Object.assign({}, row, { overrides: overrides }));
}

// One stored realm row as the realm shadow holds it.
function shadowRowOf(row) {
  log.debug("Entering shadowRowOf().");
  log.debug("Leaving shadowRowOf().");
  return JSON.stringify({ name: row.name, description: row.description,
                          overrides: row.overrides || {},
                          retiringSince: Number(row.retiringSince) > 0
                            ? Number(row.retiringSince) : null });
}

// ---------------------------------------------------------------------------
// WHAT A WINDOWED WORKER READS BACK AT START (#349 phase 6): the RESIDENT
// entries only. The people and devices are read when first asked for, which
// is the whole point — a worker used to read, parse and hold every one of
// them before it could serve (#333 measured the directory at a fifth of a
// sixty-eight-second start). Every other process reads the whole table as it
// always did.
//
// And the question reads only those rows (#638): `residentOnly` walks the
// table's distinct parents through the parent index and never tests a row
// it does not answer — it read all of them, minutes at 50M entries. The
// rows, their order and their shape are the old statement's
// (`persistence/directory_queries.js`, `persistence/CLAUDE.md`). Since #639
// each kept parent's rows are a walk of that index, one descent a row, so
// the plan is the same whatever ANALYZE's sample saw, and the driver runs it
// without JIT.
// ---------------------------------------------------------------------------
function loadDirectoryRows() {
  log.debug("Entering loadDirectoryRows().");
  if (!directory || !directory.window ||
      typeof directory.windowedContainers !== 'function' ||
      typeof driver.directoryQuery !== 'function') {
    log.debug("Leaving loadDirectoryRows(). The whole directory.");
    return driver.loadDirectory();
  }
  const windowed = [];
  realms.list().forEach(function (realm) {
    directory.windowedContainers(realm.id).forEach(function (baseKey) {
      windowed.push({ realm: realm.id, baseKey: baseKey });
    });
  });
  log.debug("Leaving loadDirectoryRows(). The resident entries.");
  return driver.directoryQuery('residentOnly', [windowed])
    .then(function (rows) {
      if (!rows.length) {
        return null;
      }
      const byRealm = {};
      rows.forEach(function (row) {
        (byRealm[row.realm] = byRealm[row.realm] || []).push(row.entry);
      });
      log.info('persistence: this worker read ' + rows.length + ' resident ' +
               'directory entry/entries; the people and devices are read ' +
               'from the store when first asked for ' +
               '(ldap.workerDirectory=postgres-lru).');
      return byRealm;
    });
}

// The entries, per realm, replacing what was seeded. A realm the store has
// nothing for keeps its seed — that is a realm created since the last write,
// or a first run.
function restoreDirectory(byRealm) {
  log.debug('Entering restoreDirectory().');
  let total = 0;
  const loaded = [];
  Object.keys(byRealm).forEach(function (realmId) {
    const list = byRealm[realmId] || [];
    if (!list.length) {
      return;
    }
    if (realmId !== realms.DEFAULT_ID && !realms.get(realmId)) {
      // Rows for a realm nobody defined. It happens when persistence.realms is
      // off while the directory is on, and it is reported rather than silently
      // dropped because the entries are still IN the store and will be deleted
      // by the first flush's diff — which is a real data loss and somebody
      // should get to see it coming.
      log.warn(errorCodes.tag('STS-STORE-0009') +
               'persistence: the store holds ' + list.length + ' entry/ies ' +
               'for the realm "' + realmId + '", which is not defined. They ' +
               'are not loaded, and the next write will remove them. Turn ' +
               'persistence.realms on to restore realm definitions too.');
      return;
    }
    directory.replaceRealm(realmId, list);
    loaded.push(realmId);
    total += list.length;
  });
  log.debug('Leaving restoreDirectory(). ' + total + ' entry/entries into ' +
            loaded.length + ' realm(s).');
  return { total: total, loaded: loaded };
}

// ---------------------------------------------------------------------------
// THE SHADOW AT STARTUP, AND THIS FUNCTION HAD THE ONE BUG THIS FEATURE HAS HAD
// SO FAR. IT IS WORTH THE PARAGRAPH.
//
// The shadow is "what the store already holds", and the first flush writes the
// difference between it and the live directory. The obvious way to prime it is
// from the live directory — and that is exactly wrong, because it declares that
// the store already holds everything. On a FIRST RUN, where the store is empty
// and the live directory is the seeded tree, the first diff then comes out
// empty and the seed is never written down. The service reports a healthy
// store, `lastError` is null, and the tables have nothing in them.
//
// It hid for as long as it did because the two drivers make it look different.
// The ldif driver rewrites a WHOLE FILE for any realm the diff touched at all,
// so the handful of entries that do change just after startup dragged all
// nineteen into the file and the result looked correct. Postgres writes exactly
// the rows in the diff, so the same run put three rows in the table and it was
// obvious.
//
// So the shadow is primed ONLY for the realms whose contents actually CAME OUT
// of the store. A realm that was seeded rather than loaded gets an empty
// shadow, which means every one of its entries is new and is written.
//
// The primed realms are read back from `liveDirectory()` rather than from the
// rows the driver returned, and that is deliberate too: `replaceRealm()` just
// built those live objects out of those rows, so the two are equal by
// construction, and going through the live store is what guarantees the strings
// here are byte-identical to the ones the next diff will compute. Serialising
// the driver's rows separately would compare a JSON of one object shape against
// a JSON of another, and every entry would look changed on every start.
// ---------------------------------------------------------------------------
function primeShadow(loadedRealmIds) {
  log.debug('Entering primeShadow().');
  shadow.clear();
  const fromStore = loadedRealmIds || [];
  const live = liveDirectory();
  live.forEach(function (rows, realmId) {
    if (fromStore.indexOf(realmId) < 0) {
      // Seeded, not loaded. An empty shadow, so every entry is an upsert on
      // the first flush and the seed reaches the store.
      shadow.set(realmId, new Map());
      return;
    }
    const next = new Map();
    rows.forEach(function (entry, key) {
      next.set(key, JSON.stringify(entry));
    });
    shadow.set(realmId, next);
  });
  log.debug('Leaving primeShadow(). ' + shadow.size + ' realm(s), ' +
            fromStore.length + ' of them read back from the store.');
}

// ---------------------------------------------------------------------------
// A REQUEST WORKER'S ORIGIN, GIVEN BACK AS IT EXITS (#617, 2026-10-14).
//
// `stop()` below gives the origin back at a clean stop, and only the front
// process ever called it: a request worker drained its server and exited,
// holding its claim, so the worker that replaced it after a container
// restart found the claim live and waited for it to lapse (2 s on 8081, up to
// the claim's 30 s). `common/request_worker.ts` calls this once its server
// has closed: what this process still owes is written first — the directory's
// and the minted journal, which commit-before-answer has normally already
// written — and then the claim is released, so nothing is written under the
// origin after it is given back. The worker exits straight afterwards.
// Never rejects; a failure leaves the claim to lapse, as before.
// ---------------------------------------------------------------------------
/**
 * Writes what this process owes and releases its origin claim, for a request
 * worker about to exit.
 *
 * @returns a promise of true when a claim was released
 */
function releaseOrigin() {
  log.debug("Entering releaseOrigin().");
  if (originTimer) {
    clearInterval(originTimer);
    originTimer = null;
  }
  if (!enabled() || !driver || typeof driver.releaseOrigin !== 'function') {
    log.debug("Leaving releaseOrigin(). The store has no origins.");
    return Promise.resolve(false);
  }
  log.debug("Leaving releaseOrigin().");
  return Promise.resolve().then(function () {
    return flush();
  }).then(function () {
    return minted.flush();
  }).then(function () {
    return driver.releaseOrigin();
  }).then(function (released) {
    log.debug('persistence: this process gave back origin ' + originId() +
              (released ? '' : ' (it held no claim)') + '.');
    return !!released;
  }).catch(function (err) {
    log.debug("Caught in releaseOrigin(): " + ((err && err.message) || err));
    return false;
  });
}

// ---------------------------------------------------------------------------
// STOPPING. One last flush, then close. Called from the SIGTERM and SIGINT
// handlers in server.js — the two signals a container stop and a Ctrl-C send —
// and from nowhere else. `kill -9` cannot be trapped and is what `writeDelay`
// is measured against in ldif mode.
// ---------------------------------------------------------------------------
function clearDirectoryUndo() {
  log.debug("Entering clearDirectoryUndo().");
  directoryWriters.clear();
  directoryAfter.clear();
  log.debug("Leaving clearDirectoryUndo().");
}

/**
 * Stops coordination, writes what is pending (the minted rows included) and
 * closes the store, for a clean shutdown.
 * @returns a promise that resolves when the store is closed
 */
function stop() {
  log.debug('Entering stop().');
  if (!enabled()) {
    stopped = true;
    clearDirectoryUndo();
    log.debug('Leaving stop(). Nothing was open.');
    return Promise.resolve();
  }
  if (timer) {
    clearTimeout(timer);
    timer = null;
  }
  // The retry of a failed write is not wanted either: the flush below is the
  // last attempt, and its failure is STS-STORE-0008's to report.
  if (retryTimer) {
    clearTimeout(retryTimer);
    retryTimer = null;
  }
  stopLagMonitor();
  log.debug("Leaving stop().");
  return replication.stop().then(function () {
    return globalReplication ? globalReplication.stop() : null;
  }).then(function () {
    return flush();
  }).then(function () {
    // AFTER the flush above rather than inside it, because that one returns
    // early when nothing of ITS three kinds is dirty — and a shutdown whose
    // only unwritten work is a session must still write the session.
    return minted.stop();
  }).then(function () {
    // Writes whatever confirmation a file store still owes, and puts the
    // history back in this process's memory before the driver it was using
    // is closed underneath it.
    return usedAssertions.clearStore();
  }).then(function () {
    // The risk store goes back to this process's own maps before the driver
    // is closed underneath it.
    require('../risk/risk_store').clearDriver();
  }).then(function () {
    // LEAVING THE CLUSTER LAST, after every write this process owed has been
    // made under its membership — and before the pool closes, since leaving
    // is a statement. A standby that never held the lease leaves the same way.
    return cluster.leave();
  }).then(function () {
    // THE ORIGIN GIVEN BACK, after the last write made under it, so the
    // process that replaces this one takes it at once rather than waiting
    // for the claim to lapse.
    if (originTimer) {
      clearInterval(originTimer);
      originTimer = null;
    }
    return typeof driver.releaseOrigin === 'function'
      ? driver.releaseOrigin().catch(function (err) {
        log.debug("Caught in stop(): " + ((err && err.message) || err));
        return false;
      })
      : false;
  }).then(function () {
    // The directory bridge's thread (#349), after the last flush that could
    // have read through it.
    return bridge ? bridge.stop() : null;
  }).then(function () {
    clearDirectoryUndo();
    stopped = true;
    return driver.close();
  }).then(function () {
    log.info('persistence: the ' + activeMode +
             ' store was flushed and closed.');
    log.debug('Leaving stop().');
  }).catch(function (err) {
    clearDirectoryUndo();
    stopped = true;
    log.error(errorCodes.tag('STS-STORE-0008') +
              'persistence: the final flush or close failed: ' + err.message +
              '. Anything changed since the last successful write is lost.');
    log.debug('Leaving stop(). It failed.');
  });
}

// ---------------------------------------------------------------------------
// THE WAIT ON THIS PROCESS'S OWN FLUSH, BOUNDED (#1934).
//
// `applyDirectoryChange()` waits for the running flush when the entry it is
// about to apply is in it (the 2026-09-23 blocks inside it say why), and
// until #1934 that wait was `flushing.then(...)` with no bound and no line.
// In run #551 a flush that never settled — a removed realm's empty journal
// map, fixed by #1933 — held a request worker's change-log pull for 44
// minutes: every read-your-write request on it was refused (STS-WORKER-0053)
// and the barrier's STS-STORE-0039 line named the row being applied and not
// that the applier was waiting on its own process. Any other cause of a flush
// that never settles would do the same, so the wait itself is now bounded
// and said out loud:
//
//   * **WHILE IT WAITS, IT IS VISIBLE.** Each wait is in `ownFlushWaits`, and
//     the directory applier carries `ownFlushWait()` beside itself (the
//     `prepare` arrangement), which `persistence_replication.js`'s
//     STS-STORE-0039 line reads: the key, how long it has waited, and the
//     bound.
//   * **THE BOUND IS `workers.readBarrierTimeoutMs`**, read at each wait. No
//     save has a timeout of its own to borrow — the driver bounds a
//     connection and a pool slot (`connectionTimeoutMillis`), never a
//     transaction — so the bound is the point past which the wait has
//     already cost this process every read-your-write request it was asked:
//     each one waited that long for a pull that could not finish and was
//     refused. A flush still out then is no longer a slow save worth waiting
//     for; it is the wedge.
//   * **PAST IT THE ROW IS NOT DROPPED.** The wait rejects with
//     STS-STORE-0176, and `persistence_replication.js` fails the PAGE on that
//     code rather than the row (every other applier failure is the row's,
//     STS-STORE-0042, and is never applied again): the high-water mark is
//     not advanced, so the next pull reads the same rows, and if the flush
//     has settled meanwhile they apply.
//   * **AND A REQUEST WORKER WHOSE FLUSH IS STUCK ASKS TO BE REPLACED**,
//     once, over the channel it already has (`reportLag()`'s arrangement):
//     the front process retires it through the drain a stop uses and forks
//     a replacement into its slot (`request_pool.js`,
//     `receiveReplaceWorker()`). SLOW IS NOT STUCK, and the difference is
//     what the flush holds: this worker's own unflushed writes, a
//     revocation among them, which a kill would lose. So the ask waits
//     until the flush has been out OWN_FLUSH_STUCK_FACTOR bounds in all
//     (2 minutes by default) — past one bound the pulls are already failing
//     and re-reading, which costs this worker its read-your-write requests
//     and nothing else — and the ask carries the flush's start and the
//     instant it is given up on, OWN_FLUSH_HARD_FACTOR bounds after it
//     began (5 minutes). The worker's drain waits for that flush to settle
//     before it exits (`settleOwnFlush()`, `request_worker.ts`'s
//     `releaseThenExit()`), and the front process does not end it before
//     that instant: a statement that is only slow lands and its writes
//     with it. Only a flush with no answer from the driver for that long is
//     abandoned, and that is said where the worker goes (STS-WORKER-0057).
//     The
//     replacement restores from the store and follows the change log from
//     the head it read when it opened the store, so every row this worker
//     could not apply reaches it — they are committed rows, and the store is
//     where they are. The front process has nobody to replace it: there the
//     line says so and the pulls go on failing, a bound at a time, until the
//     flush settles or the process restarts.
//
// ONE LINE A FLUSH: a wedged flush meets one pull after another, each
// waiting out the bound, and a line for each would be a line every
// `readBarrierTimeoutMs` for as long as it lasts. The first wait to run out
// on a given flush reports at error; the rest at debug.
// ---------------------------------------------------------------------------
const ownFlushWaits = new Set();
// The `flushing` promise whose wedge has been reported, and whether this
// worker has asked to be replaced (once in its life: it is being retired).
let reportedWedgeOf = null;
let replacementAsked = false;
// The latest wait that ran out, with the flush it waited for, so that a
// barrier giving up between two pulls still says what holds them.
let lastRanOut = null;
const OWN_FLUSH_RAN_OUT = { ranOut: true };
// SLOW AND STUCK, in bounds of `workers.readBarrierTimeoutMs` since the flush
// began. Four, because the first bound is what makes the wait visible and a
// statement waiting on a lock another session holds for a minute or two (a
// long index build, a vacuum, a failover) is slow rather than gone; ten,
// for the drain, because a flush that has had no answer from the driver for
// that long (5 minutes by default) is not coming back, and a worker that
// cannot exit until it does would hold its slot for ever. Both are factors
// of the bound rather than settings of their own, so a stack that shortens
// the bound (the tests, at its minimum of 1000 ms) shortens them with it.
const OWN_FLUSH_STUCK_FACTOR = PersistenceProperties.OWN_FLUSH_STUCK_FACTOR;
const OWN_FLUSH_HARD_FACTOR = PersistenceProperties.OWN_FLUSH_HARD_FACTOR;

/**
 * How long this process's own flush may be out before it counts as stuck,
 * and a request worker asks to be replaced.
 * @returns milliseconds
 */
function ownFlushStuckMs() {
  log.debug("Entering ownFlushStuckMs().");
  log.debug("Leaving ownFlushStuckMs().");
  return OWN_FLUSH_STUCK_FACTOR * ownFlushWaitLimitMs();
}

/**
 * How long this process's own flush may be out before a drain gives up on
 * it.
 * @returns milliseconds
 */
function ownFlushHardMs() {
  log.debug("Entering ownFlushHardMs().");
  log.debug("Leaving ownFlushHardMs().");
  return OWN_FLUSH_HARD_FACTOR * ownFlushWaitLimitMs();
}

/**
 * The flush this process has out, if any.
 * @returns `{ since, outMs, giveUpAt }` (epoch milliseconds), or null
 */
function ownFlushInFlight() {
  log.debug("Entering ownFlushInFlight().");
  if (!flushing) {
    log.debug("Leaving ownFlushInFlight(). None.");
    return null;
  }
  const since = flushingSince || Date.now();
  log.debug("Leaving ownFlushInFlight(). Out.");
  return { since: since, outMs: Date.now() - since,
           giveUpAt: since + ownFlushHardMs() };
}

/**
 * Waits for this process's own flush to settle, resolved or rejected — and
 * for any flush queued behind it — until `ownFlushHardMs()` after the one
 * out began. A drain calls it before it exits, so that a flush that is only
 * slow is not abandoned with the writes in it.
 * @returns a promise of true when nothing is out, false when it gave up
 */
function settleOwnFlush() {
  log.debug("Entering settleOwnFlush().");
  const out = ownFlushInFlight();
  if (!out) {
    log.debug("Leaving settleOwnFlush(). Nothing is out.");
    return Promise.resolve(true);
  }
  const leftMs = Math.max(0, out.giveUpAt - Date.now());
  // A ONE-SHOT BOUND inside one drain, cleared when the flushes settle.
  let timer = null;
  const gaveUp = new Promise(function (resolve) {
    timer = setTimeout(function () {
      resolve(OWN_FLUSH_RAN_OUT);
    }, leftMs);
    if (timer && typeof timer.unref === 'function') {
      timer.unref();
    }
  });
  log.debug("Leaving settleOwnFlush(). Waiting " + leftMs + " ms at most.");
  return Promise.race([flushesSettled(flushing), gaveUp])
    .then(function (result) {
      clearTimeout(timer);
      return result !== OWN_FLUSH_RAN_OUT;
    });
}

/**
 * Settles once `held` has, resolved or rejected, and then any flush that
 * started behind it — a queued one starts as the one before it settles.
 * No timer: `settleOwnFlush()` bounds the whole wait with its one.
 * @param held - the `flushing` promise out now
 * @returns a promise of null
 */
function flushesSettled(held) {
  log.debug("Entering flushesSettled().");
  log.debug("Leaving flushesSettled().");
  return held.then(function () {
    return null;
  }, function (e) {
    // A flush that failed has settled: its writes are back in memory, and
    // the drain's own last flush tries them again.
    log.debug("Caught in flushesSettled(): " + ((e && e.message) || e));
    return null;
  }).then(function () {
    return flushing && flushing !== held ? flushesSettled(flushing) : null;
  });
}

/**
 * The longest a change-log apply waits on this process's own flush.
 * @returns milliseconds, `workers.readBarrierTimeoutMs`
 */
function ownFlushWaitLimitMs() {
  log.debug("Entering ownFlushWaitLimitMs().");
  // Read directly: the row's `min` (1000) bounds it, and 0 is not legal.
  // The row's own default stands in only for a configuration that answers
  // nothing at all (a test's stub), where NaN would make the bound 1 ms.
  const ms = Number(config.value('workers.readBarrierTimeoutMs'));
  log.debug("Leaving ownFlushWaitLimitMs().");
  return ms > 0 ? ms : 30000;
}

/**
 * The longest-running wait on this process's own flush, for the read
 * barrier's STS-STORE-0039 line — or, between two pulls, the latest wait
 * that ran out while the flush it waited for is still out.
 * @returns `{ active, realm, key, waitedMs, limitMs, count }` (`active`
 *   false for a wait that ran out, `waitedMs` then since it began), or null
 *   when the change-log apply is waiting on nothing here
 */
function ownFlushWait() {
  log.debug("Entering ownFlushWait().");
  let oldest = null;
  ownFlushWaits.forEach(function (one) {
    if (!oldest || one.since < oldest.since) {
      oldest = one;
    }
  });
  if (oldest) {
    log.debug("Leaving ownFlushWait(). Waiting.");
    return { active: true, realm: oldest.realm, key: oldest.key,
             waitedMs: Date.now() - oldest.since, limitMs: oldest.limitMs,
             count: ownFlushWaits.size };
  }
  if (lastRanOut && flushing && lastRanOut.held === flushing) {
    log.debug("Leaving ownFlushWait(). Ran out; the flush is still out.");
    return { active: false, realm: lastRanOut.wait.realm,
             key: lastRanOut.wait.key,
             waitedMs: Date.now() - lastRanOut.wait.since,
             limitMs: lastRanOut.wait.limitMs, count: 0 };
  }
  log.debug("Leaving ownFlushWait(). None.");
  return null;
}

/**
 * Waits for this process's running flush, then applies the change again —
 * or, past `ownFlushWaitLimitMs()`, rejects with STS-STORE-0176 so that the
 * page is read again, and a request worker asks to be replaced. See the
 * block above.
 * @param change - the change row being applied
 * @param key - the key found in the flush
 * @returns a promise of `applyDirectoryChange(change)`'s answer
 */
function waitForOwnFlush(change, key) {
  log.debug("Entering waitForOwnFlush().");
  const held = flushing;
  const limitMs = ownFlushWaitLimitMs();
  const wait = { realm: String(change.realm || ''), key: String(key),
                 since: Date.now(), limitMs: limitMs };
  ownFlushWaits.add(wait);
  // A ONE-SHOT BOUND inside one apply, cleared when the flush wins the race:
  // nothing repeats it but the next pull, which is the change log's own
  // schedule. Unreferenced, so a process that is ending is not held for it.
  let timer = null;
  const ranOut = new Promise(function (resolve) {
    timer = setTimeout(function () {
      resolve(OWN_FLUSH_RAN_OUT);
    }, limitMs);
    if (timer && typeof timer.unref === 'function') {
      timer.unref();
    }
  });
  // A flush that REJECTED has settled as surely as one that resolved, and
  // the change is applied against what it left; it used to fail the row.
  const settled = held.then(function () {
    return null;
  }, function (e) {
    log.debug("Caught in waitForOwnFlush(): " + ((e && e.message) || e));
    return null;
  });
  log.debug("Leaving waitForOwnFlush().");
  return Promise.race([settled, ranOut]).then(function (out) {
    clearTimeout(timer);
    ownFlushWaits.delete(wait);
    if (out !== OWN_FLUSH_RAN_OUT) {
      return applyDirectoryChange(change);
    }
    throw ownFlushWedged(wait, held);
  });
}

/**
 * Reports a wait on this process's own flush that ran out, asks the front
 * process to replace this worker, and answers the error the apply rejects
 * with.
 * @param wait - `{ realm, key, since, limitMs }`
 * @param held - the `flushing` promise that did not settle
 * @returns the Error, marked STS-STORE-0176
 */
function ownFlushWedged(wait, held) {
  log.debug("Entering ownFlushWedged().");
  const inWorker = !!process.env.STS_REQUEST_WORKER;
  const what = 'a change-log apply of directory entry "' + wait.key +
    '" in realm "' + (wait.realm || 'default') + '" waited ' +
    (Date.now() - wait.since) + ' ms for this process\'s own flush of that ' +
    'entry, past workers.readBarrierTimeoutMs (' + wait.limitMs + ' ms), ' +
    'and the flush has not settled';
  lastRanOut = { wait: wait, held: held };
  const err = errorCodes.mark(new Error(errorCodes.tag('STS-STORE-0176') +
    what + '. The page is read again by the next pull; no row is dropped.'),
  'STS-STORE-0176');
  const stuckMs = ownFlushStuckMs();
  if (reportedWedgeOf === held) {
    log.debug('persistence: ' + what + ' (already reported).');
  } else {
    reportedWedgeOf = held;
    log.error(errorCodes.tag('STS-STORE-0176') + 'persistence: ' + what +
              '. The change is not applied and not dropped: the next pull ' +
              'reads it again. ' + (inWorker
      ? 'A flush that is only slow is waited for: this request worker asks ' +
        'the front process to replace it only if the flush is still out ' +
        stuckMs + ' ms after it began (STS-STORE-0177).'
      : 'This is the front process, which nothing replaces: its pulls fail ' +
        'a bound at a time until the flush settles or the process ' +
        'restarts.'));
  }
  // STUCK, NOT SLOW: asked of the flush that is out now, at each wait that
  // runs out, since the first one usually runs out long before this.
  const out = held === flushing ? ownFlushInFlight() : null;
  if (inWorker && !replacementAsked && out && out.outMs >= stuckMs) {
    replacementAsked = true;
    log.error(errorCodes.tag('STS-STORE-0177') + 'persistence: this ' +
              'request worker\'s own flush has been out ' + out.outMs +
              ' ms, past ' + stuckMs + ' ms (' + OWN_FLUSH_STUCK_FACTOR +
              ' x workers.readBarrierTimeoutMs), so it asks the front ' +
              'process to replace it. Its drain waits for that flush to ' +
              'settle until ' + new Date(out.giveUpAt).toISOString() +
              ', and the writes in it are kept if it does; the ' +
              'replacement restores from the store and follows the change ' +
              'log from there.');
    try {
      // Lazily, as reportLag() does: a process that is not a worker loads
      // nothing, and outside a worker thread send() is a no-op.
      require('../common/worker_channel').send({ replaceWorker: {
        code: 'STS-STORE-0177', reason: what,
        flushing: { since: out.since, giveUpAt: out.giveUpAt } } });
    } catch (e) {
      // The channel has gone: this worker is ending already, and the front
      // replaces it from its exit.
      log.debug("Caught in ownFlushWedged(): " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving ownFlushWedged().");
  return err;
}

// ---------------------------------------------------------------------------
// THE APPLIERS: HOW ANOTHER PROCESS'S WRITE BECOMES THIS PROCESS'S MEMORY.
//
// One per kind of change. Each is handed a POINTER — a kind, a realm and a
// key — reads the row it names out of the store, and puts it where a local
// write would have put it. Nothing is sent in the notification, which is what
// lets the notification be lossy.
//
// **EVERY ONE OF THEM SUPPRESSES THE JOURNAL AROUND ITS WRITE**, and that is
// not tidiness: without it, applying another process's write would make this
// process report the write as its own and flush it straight back, which wakes
// the other process, which applies it and writes it back. Two processes would
// exchange one row for ever. `restoring` is the same flag the startup restore
// uses and it is set for the same reason.
// ---------------------------------------------------------------------------
function applyDirectoryChange(change) {
  log.debug("Entering applyDirectoryChange().");
  if (!directory || typeof directory.applyEntry !== 'function' ||
      typeof driver.readEntry !== 'function') {
    log.debug("Leaving applyDirectoryChange().");
    return Promise.resolve(false);
  }
  // -------------------------------------------------------------------------
  // A WINDOWED KEY (#349). Nothing is merged here: a key this process has
  // changed, is writing or handed out since the last flush is left alone —
  // its own flush writes it against the base it kept, and the store merges
  // (`saveDirectory()`), after which the window lets it go — and any other
  // is forgotten and read again when next asked for.
  // -------------------------------------------------------------------------
  if (directory.window && directory.window.isWindowed(change.realm,
                                                      change.key)) {
    // The row is READ, as a whole directory's applier reads it: nothing of
    // it is kept, but a person another process made is noted in this
    // worker's identity register from it (`forgetEntry()`), which is what
    // `applyEntry()` does in a process holding the whole directory.
    log.debug("Leaving applyDirectoryChange(). A windowed key.");
    return driver.readEntry(change.realm, change.key).then(function (row) {
      const busy = directory.window.busy(change.realm, change.key);
      rebaseWindowedImages(change.realm, change.key, row ? row.entry : null);
      if (busy) {
        // Dropped once this process's own flush has let it go.
        directory.window.markStale(change.realm, change.key);
      }
      if (typeof directory.forgetEntry === 'function') {
        const was = restoring;
        restoring = true;
        try {
          directory.forgetEntry(change.realm, change.key,
                                row ? row.entry : null, busy);
        } finally {
          restoring = was;
        }
      }
      return true;
    });
  }
  log.debug("Leaving applyDirectoryChange().");
  // The stored key is the NORMALISED DN, which is what `sts_ldap_entries` is
  // keyed by and what `realmEntries()` hands back — so the change row carries
  // the DN as written and this has to normalise nothing itself. Normalising a
  // DN is ldap_server.js's job and a second implementation here would be one
  // whose disagreement is invisible.
  // -------------------------------------------------------------------------
  // A FLUSH OF THIS ENTRY IS OUT: WAIT FOR IT, THEN LOOK (2026-09-23).
  //
  // The row read below is what the store has COMMITTED, and while this
  // process's own write of the entry is in flight that is OLDER than what this
  // process holds. With nothing changed here since the send, live equals the
  // sent JSON, nothing reads as pending, and the committed row was applied
  // wholesale: a person enabled here (the flush in flight) and disabled a
  // moment before (committed) had the lock put back by a change notification
  // for their entry, and once the flush settled the shadow said "enabled"
  // while live said "disabled", so the next flush wrote the lock back for good
  // — `sts_second_factor_doors`, carol refused as disabled 100ms after
  // /users/enable, on the worker that enabled her. After the flush the shadow
  // is what was sent and the store holds it (or the driver's merge of it), so
  // the three-way merge below has a true base. The flush never waits on an
  // apply, so this cannot deadlock.
  // -------------------------------------------------------------------------
  if (flushing && inFlightDirectory.has(change.realm + '\n' + change.key)) {
    log.debug('applyDirectoryChange(): a flush of ' + change.key + ' is ' +
              'out; applying the change once it settles.');
    return waitForOwnFlush(change, change.key);
  }
  return driver.readEntry(change.realm, change.key).then(function (row) {
    const rows = shadow.get(change.realm) || new Map();
    // -----------------------------------------------------------------------
    // A CHANGE THIS PROCESS HAS NOT WRITTEN YET IS NOT THROWN AWAY
    // (2026-09-14, #46 section 3).
    //
    // This put the stored row over the live entry unconditionally and then
    // set the shadow to it — so a member added here a moment earlier, not yet
    // flushed, was gone from memory AND from the diff (live now equalled the
    // shadow), and was never written anywhere. The same three-way merge the
    // driver makes is made here: base is the shadow, mine is live, theirs is
    // the row. What it keeps of mine is journalled again, so the next flush
    // writes it against the row it has now seen.
    // -----------------------------------------------------------------------
    const key = row ? row.key : change.key;
    // AND ASKED AGAIN NOW THE ROW HAS BEEN READ: a flush that started during
    // the read (a queued one, taking the change this process made meanwhile)
    // has sent the entry, and the row read before it is older than what it
    // sent — applied here it would undo the send, exactly as above. Measured
    // in `tests/cluster_lww_stores.js` section D: the queued flush listed the
    // entry between the check above and the read settling.
    if (flushing && inFlightDirectory.has(change.realm + '\n' + key)) {
      log.debug('applyDirectoryChange(): a flush of ' + key + ' started ' +
                'during the read; applying the change once it settles.');
      return waitForOwnFlush(change, key);
    }
    const live = entryAt(change.realm, key);
    // THE BASE IS THE SHADOW: no flush of this key is out (both checks
    // above), so the shadow is what the store last held from this process.
    const base = rows.has(key) ? rows.get(key) : null;
    const pending = live ? JSON.stringify(live) !== base : base !== null;
    // AN ENTRY HERE THAT THE STORE NEVER HELD is a creation, and another
    // process's row at its DN is one that won. One the store DID hold was
    // deleted there, and the row is another entry: nothing of the old one is
    // carried to it (#3327).
    const racing = !!live && (!base || !sameEntryUuid(base, live));
    let keep = null;
    if (pending) {
      // A GUARDED WRITE NOT YET SENT (#2503) is decided here as the flush
      // would decide it: the shadow is about to become this row, after
      // which the flush's base would match the store and the guard hold
      // over a value its compare never saw.
      const guards = pendingGuards.get(String(key)) || null;
      const verdict = directoryMerge.mergeEntry(
        base ? JSON.parse(base) : null, live, row ? row.entry : null,
        guards ? guardOf(guards, live) : null);
      if (verdict.conflicts && verdict.conflicts.length) {
        breakGuards(guards, verdict.conflicts);
      }
      keep = verdict.outcome === 'mine' || verdict.outcome === 'merged'
        ? verdict.entry : null;
      if (live && !keep && base && sameEntryUuid(base, live)) {
        // The change goes with the entry it was of (#3327).
        noteReplacedChange(change.realm, key);
      }
      if (!live) {
        // A delete made here meets a change made there: the delete wins, and
        // is written by the next flush against the row it has now seen.
        keep = 'deleted';
      }
    }
    rebaseDirectoryImages(change.realm, key, base, row ? row.entry : null);
    const was = restoring;
    restoring = true;
    try {
      if (keep === 'deleted') {
        // Nothing to apply: the entry stays gone here.
        log.debug('applyDirectoryChange(): a delete made here wins over ' +
                  'another node\'s change to ' + key + '.');
      } else if (keep) {
        directory.applyEntry(change.realm, key, keep, { racing: racing });
      } else if (!row) {
        directory.removeEntry(change.realm, change.key);
      } else {
        directory.applyEntry(change.realm, row.key, row.entry,
                             { racing: racing });
      }
    } finally {
      restoring = was;
    }
    // AND THE SHADOW IS ADVANCED FOR THAT ROW, which is the subtle half. The
    // shadow is what the DIFF compares against; leaving it stale would make
    // the next local flush see another process's entry as one this process
    // had changed, and write it back as its own — harmlessly, but as an
    // endless stream of redundant UPSERTs between two idle processes.
    //
    // It is the STORE's row now and not the live entry, because the two
    // differ exactly when a pending change was kept above — and the shadow
    // must say what the store holds for that change to be written.
    if (!row) {
      rows.delete(change.key);
    } else if (keep) {
      rows.set(row.key, directoryMerge.canonicalJson(row.entry));
    } else {
      const stored = entryAt(change.realm, row.key);
      if (stored) {
        rows.set(row.key, JSON.stringify(stored));
      }
    }
    shadow.set(change.realm, rows);
    if (keep) {
      directoryDirty = true;
      dirGeneration += 1;
      dirtyDns.add(key);
      schedule();
    }
    return true;
  });
}

// ---------------------------------------------------------------------------
// WHAT THIS PROCESS COMMITTED, BY KIND, AND ANOTHER PROCESS'S DIRECTORY ROWS
// APPLIED BY KEY (#626).
//
// `common/request_pool.js` sends a dispatched LDAP write through the read
// barrier — a ticket wait and a change-log pull in the worker — so that
// anything answered before it is visible to it. Under a bulk add from
// several connections every add found the other workers ahead and paid a
// pull first. But what those workers wrote was, almost always, PEOPLE: rows
// of a windowed key, which a worker holding a window reads from the store
// whenever it does not hold them. The pull mattered only for a key the
// worker DID hold, a copy that may be older than the store's.
//
// So the pool is told what each announced commit was, and when everything
// a worker has not caught up on is windowed directory rows, it hands the
// write those KEYS instead of a pull, and the worker applies just them —
// `applyStaleKeys()`, the windowed branch of applyDirectoryChange() for each
// one, so the held copy is dropped (or marked stale when busy here) and the
// indexes are told exactly as the pull would have told them. Anything else
// committed — a realm, a setting, a key set, a group, a policy, a minted
// session — is "shared", and the next write takes the whole barrier.
//
// `committedChangesSince()` is the writer's half: it reads the driver's
// counts by kind (`persistence_postgres.js`, `otherWritten`) and asks the
// directory which keys are windowed. A driver without the counts (ldif,
// memory, the tiered driver) answers null, which is "shared".
// ---------------------------------------------------------------------------
/**
 * Where this process's committed change rows stand, by kind, for
 * `committedChangesSince()`.
 *
 * @returns an opaque mark, or null when the driver keeps no such counts
 */
function committedChangeMark() {
  log.debug("Entering committedChangeMark().");
  if (!driver || typeof driver.committedMark !== 'function') {
    log.debug("Leaving committedChangeMark(). Not kept.");
    return null;
  }
  log.debug("Leaving committedChangeMark().");
  return driver.committedMark();
}

/**
 * What this process committed since a mark: the windowed directory keys
 * when that is ALL it committed (bar per-process tallies), or null.
 *
 * @param mark - from `committedChangeMark()` or a previous answer
 * @param counts - optional; what answers `committedSince(mark)` in the
 *   driver's place, for a test
 * @returns `{ mark, windowedKeys }`; `windowedKeys` is an array of
 *   `{ realm, key }`, or null for "something else, or unknown"
 */
function committedChangesSince(mark, counts) {
  log.debug("Entering committedChangesSince().");
  const source = counts || driver;
  if (!mark || !source || typeof source.committedSince !== 'function') {
    log.debug("Leaving committedChangesSince(). Unknown.");
    return { mark: committedChangeMark(), windowedKeys: null };
  }
  const since = source.committedSince(mark);
  const window = directory && directory.window;
  if (since.other || !Array.isArray(since.directory) || !window) {
    log.debug("Leaving committedChangesSince(). Shared.");
    return { mark: since.mark, windowedKeys: null };
  }
  const seen = new Set();
  const keys = [];
  for (let i = 0; i < since.directory.length; i++) {
    const one = since.directory[i];
    if (!window.isWindowed(one.realm, one.key)) {
      log.debug("Leaving committedChangesSince(). A resident key.");
      return { mark: since.mark, windowedKeys: null };
    }
    const ck = one.realm + '\n' + one.key;
    if (!seen.has(ck)) {
      seen.add(ck);
      keys.push({ realm: one.realm, key: one.key });
    }
  }
  log.debug("Leaving committedChangesSince(). " + keys.length +
            " windowed key(s).");
  return { mark: since.mark, windowedKeys: keys };
}

// The rows at some keys of one realm, read from the store: one `byKeys`
// where the driver answers the directory's queries, a `readEntry()` each
// otherwise. Each row is `{ key, entry }`.
function readStaleRows(realmId, keys) {
  log.debug("Entering readStaleRows(). " + keys.length);
  if (typeof driver.directoryQuery === 'function') {
    log.debug("Leaving readStaleRows(). One byKeys.");
    return Promise.resolve(driver.directoryQuery('byKeys', [realmId, keys]));
  }
  log.debug("Leaving readStaleRows(). One readEntry() each.");
  return Promise.all(keys.map(function (key) {
    return driver.readEntry(realmId, key);
  })).then(function (rows) {
    return rows.filter(function (row) {
      return !!row;
    });
  });
}

/**
 * Applies another process's directory rows at some windowed keys, as the
 * change log's pull would: each key's row is read from the store, and the
 * held copy is forgotten — or marked stale, when this process is busy with
 * it — with the directory's indexes told (`forgetEntry()`).
 *
 * Answers false, having applied nothing, where it cannot stand in for a pull:
 * no window here, a key that is not windowed here, no driver, or a store
 * that could not be read. The caller then pulls (`syncNow()`).
 * @param keys - `[{ realm, key }]`, normalised DNs
 * @param reader - optional; `(realmId, keys)` resolving to the rows, for a
 *   test; the store otherwise
 * @returns a promise of whether they were applied
 */
function applyStaleKeys(keys, reader) {
  log.debug("Entering applyStaleKeys().");
  const list = Array.isArray(keys) ? keys : [];
  if (!list.length) {
    log.debug("Leaving applyStaleKeys(). Nothing to apply.");
    return Promise.resolve(true);
  }
  const window = directory && directory.window;
  const read = reader || (driver && (typeof driver.directoryQuery ===
    'function' || typeof driver.readEntry === 'function') ? readStaleRows
    : null);
  if (!window || typeof directory.forgetEntry !== 'function' || !read ||
      !list.every(function (one) {
        return one && window.isWindowed(String(one.realm), String(one.key));
      })) {
    log.debug("Leaving applyStaleKeys(). Not here; the caller pulls.");
    return Promise.resolve(false);
  }
  const byRealm = new Map();
  list.forEach(function (one) {
    const realmId = String(one.realm);
    const held = byRealm.get(realmId) || [];
    if (held.indexOf(String(one.key)) < 0) {
      held.push(String(one.key));
    }
    byRealm.set(realmId, held);
  });
  log.debug("Leaving applyStaleKeys(). Reading " + list.length + ".");
  return Promise.all(Array.from(byRealm.keys()).map(function (realmId) {
    const realmKeys = byRealm.get(realmId);
    return Promise.resolve(read(realmId, realmKeys)).then(function (rows) {
      const found = new Map();
      (rows || []).forEach(function (row) {
        if (row && row.key) {
          found.set(String(row.key), row);
        }
      });
      realmKeys.forEach(function (key) {
        const row = found.get(key) || null;
        // applyDirectoryChange()'s windowed branch, key for key.
        const busy = window.busy(realmId, key);
        rebaseWindowedImages(realmId, key, row ? row.entry : null);
        if (busy) {
          window.markStale(realmId, key);
        }
        const was = restoring;
        restoring = true;
        try {
          directory.forgetEntry(realmId, key, row ? row.entry : null, busy);
        } finally {
          restoring = was;
        }
      });
    });
  })).then(function () {
    return true;
  }, function (e) {
    // NOT A REFUSAL: the caller pulls instead, which is what it did before
    // #626 on every write. Some keys may have been applied; applying them
    // again in the pull is what the pull does to every row anyway.
    log.warn(errorCodes.tag('STS-STORE-0081') + 'persistence: the ' +
             'directory rows another process wrote could not be read by ' +
             'key (' + ((e && e.message) || e) + '); this process is ' +
             'catching up with the whole change log instead.');
    return false;
  });
}


// ---------------------------------------------------------------------------
// A REALM LIST READ THAT THIS PROCESS'S OWN REALM WRITE OVERTOOK IS READ AGAIN
// (GitHub run 45732176952, `sts_pseudonyms`, single-node).
//
// The list is read whole, and this process's own flush may commit a realm row
// and advance `realmShadow` while that read is out. The answer then predates
// the write it is judged against: a realm created HERE a moment earlier is in
// the shadow and not in the answer, and the removal rule below took that as
// "another node removed it". In the run worker 5 created `p644-…`, its flush
// committed while a pull it was late with (another realm's removal) had the
// list in flight, and the stale answer removed the new realm from worker 5 —
// and, through the keystore's purge, its signing keys and data keys from the
// STORE. Every later request worker 5 served for the realm was express's
// "Cannot POST", and every other process met entries sealed under data keys
// the purge had destroyed (STS-KEYS-0092). The same overtaking would put a
// realm's overrides back to the stale row's, undoing a setting this process
// had just written.
//
// So the shadow counts its moves (`realmShadowMoves`, advanced by
// `advanceRealmShadow()`), and an answer read while the count moved is not
// applied: the list is read again, now after the commit. Bounded at
// REALMS_REREADS; past it the answer is applied with removals confined to
// realms whose shadow is what it was before the read (STS-STORE-0182), so an
// overtaken read can still never remove a realm.
// ---------------------------------------------------------------------------
const REALMS_REREADS = PersistenceProperties.REALMS_REREADS;

/**
 * Applies a realm change another process wrote: reads the realm list and
 * reconciles this process's registry with it.
 *
 * @returns a promise of true once applied, false when realms are not
 *   persisted
 */
function applyRealmsChange() {
  log.debug("Entering applyRealmsChange().");
  if (!persistsRealms()) {
    log.debug("Leaving applyRealmsChange().");
    return Promise.resolve(false);
  }
  log.debug("Leaving applyRealmsChange().");
  return applyRealmsRead(0);
}

/**
 * One read of the realm list and, unless this process's own realm write
 * overtook it, its application. See the block above.
 *
 * @param attempt - the reads already made and discarded
 * @returns a promise of true once applied
 */
function applyRealmsRead(attempt) {
  log.debug("Entering applyRealmsRead(). attempt=" + attempt);
  // WHAT THIS PROCESS HOLDS FOR REALMS IT HAS NOT DEFINED, TAKEN BEFORE THE
  // READ (#1938): only what was here before the store answered is judged by
  // that answer. See `realms.forgetUnarrived()`, below.
  const heldBefore = realms.heldUnarrivedIds();
  // And the shadow as it was before the read, for the block above.
  const movesBefore = realmShadowMoves;
  const shadowBefore = new Map(realmShadow);
  log.debug("Leaving applyRealmsRead().");
  return driver.loadRealms().then(function (rows) {
    const overtaken = realmShadowMoves !== movesBefore;
    if (overtaken && attempt + 1 < REALMS_REREADS) {
      log.debug('persistence: this process wrote a realm row while the ' +
                'realm list was being read; reading it again.');
      return applyRealmsRead(attempt + 1);
    }
    if (overtaken) {
      log.warn(errorCodes.tag('STS-STORE-0182') + 'persistence: the realm ' +
               'list was read ' + REALMS_REREADS + ' times and each time ' +
               'this process wrote a realm row while it was out; the last ' +
               'answer is applied, removing no realm whose row this process ' +
               'wrote meanwhile.');
    }
    const stored = rows || [];
    // -----------------------------------------------------------------------
    // WHAT THIS PROCESS HAS CHANGED AND NOT WRITTEN YET RIDES ON TOP
    // (2026-09-14, #46). `restoreRealms(…, true)` replaces a realm's
    // overrides with the stored ones, which threw away a setting made here a
    // moment earlier and not yet flushed — and then the diff saw nothing to
    // write. So each stored row is merged with this process's delta against
    // the shadow (name and description if changed here, overrides set and
    // cleared here), and the shadow becomes the stored row.
    // -----------------------------------------------------------------------
    const pending = realmsDelta(Array.from(removedHere));
    const pendingById = new Map();
    pending.upserts.forEach(function (one) {
      pendingById.set(one.row.id, one);
    });
    const merged = stored.filter(function (row) {
      return !removedHere.has(row.id);
    }).map(function (row) {
      const mine = pendingById.get(row.id);
      // Nor onto a realm defined again elsewhere: what this process changed
      // was the predecessor's (realmInstance()).
      if (!mine || !realmShadow.has(row.id) ||
          realmInstance(row, mine.row) === 'recreated') {
        return row;
      }
      const overrides = Object.assign({}, row.overrides || {});
      mine.cleared.forEach(function (key) {
        delete overrides[key];
      });
      Object.assign(overrides, mine.set);
      return Object.assign({}, row, {
        retiringSince: row.retiringSince ||
          (mine.retiring ? mine.row.retiringSince : null),
        name: mine.name ? mine.row.name : row.name,
        description: mine.description ? mine.row.description
                                      : row.description,
        overrides: overrides
      });
    });
    // -----------------------------------------------------------------------
    // AND A REALM ANOTHER NODE REMOVED IS REMOVED HERE. It never was: this
    // applier only created and updated, and the wholesale save then wrote the
    // removed realm straight back from this process's copy. A realm leaves
    // this process only when the shadow says the store HAD it and the store
    // no longer does — a realm created here and not yet written is in
    // neither, and is left alone.
    // -----------------------------------------------------------------------
    const storedIds = new Set(stored.map(function (row) { return row.id; }));
    // Judged only where the shadow is what it was before the read: a realm
    // this process wrote while the read was out is not the answer's to
    // remove (the block above `applyRealmsChange()`).
    const gone = Array.from(realmShadow.keys()).filter(function (id) {
      return !storedIds.has(id) && !!realms.get(id) &&
        shadowBefore.has(id) &&
        shadowBefore.get(id) === realmShadow.get(id);
    });
    const was = restoring;
    // The realms whose replicated update was refused (STS-STORE-0174).
    const refused = new Set();
    restoring = true;
    try {
      // THROUGH `restoreRealms()`, the same function the startup restore uses,
      // so that every builder every module registered fires for a realm
      // another process created — including ldap_server.js's, which seeds the
      // subtree. A second way to make a realm is the one that is missing a
      // step, and this service already learnt that once.
      restoreRealms(merged, true, refused);
      gone.forEach(function (id) {
        log.info('persistence: the "' + id + '" realm was removed by another ' +
                 'node; removing it here.');
        // `replicated`: that node deleted its rows from the store.
        realms.remove(id, { replicated: true });
        if (typeof replication.forgetDeferred === 'function') {
          replication.forgetDeferred(id);
        }
        // Its directory is gone from the store with it, so its shadow goes
        // too — and without this the next full walk would find the realm's
        // rows remembered and the realm absent.
        shadow.delete(id);
      });
      // AND A HELD ROW OF A REALM THE STORE DOES NOT LIST IS DROPPED NOW
      // (2026-10-27, run #4): the realm was created and removed before this
      // process saw either row, so its directory rows — committed after the
      // realm's row, in the flush order above — will never find their realm
      // here. Waiting the ten minutes reported every one (STS-STORE-0088).
      const listed = new Set(stored.map(function (row) {
        return String(row.id);
      }));
      if (typeof replication.heldRealmIds === 'function') {
        replication.heldRealmIds().forEach(function (id) {
          if (!listed.has(id) && !realms.get(id)) {
            const dropped = replication.forgetDeferred(id);
            log.info('persistence: the "' + id + '" realm is not in the ' +
                     'store; ' + dropped + ' held row(s) that arrived ' +
                     'behind its removal are dropped.');
          }
        });
      }
      // AND WHAT THIS PROCESS ADOPTED FOR SUCH A REALM IS FORGOTTEN TOO
      // (#1938): the rows replication wrote into its partitions, and the
      // keystore's signing-key set, certificate authority and data keys. It
      // never defined the realm, so no `realms.remove()` will purge them.
      realms.forgetUnarrived(listed, heldBefore);
    } finally {
      restoring = was;
    }
    // A REFUSED REALM KEEPS ITS SHADOW (run #300): its live copy is the old
    // one, and a shadow advanced to the stored row made the next flush write
    // that old copy back over the store. Every other realm's shadow is the
    // stored row, less what this process left out (heldShadowRowOf()).
    stored.forEach(function (row) {
      if (refused.has(row.id)) {
        return;
      }
      const mine = pendingById.get(row.id);
      realmShadow.set(row.id,
                      heldShadowRowOf(row, mine ? mine.cleared : null));
    });
    gone.forEach(function (id) {
      realmShadow.delete(id);
    });
    if (pending.upserts.length) {
      realmsDirty = persistsRealms();
      dirGeneration += 1;
      schedule();
    }
    return true;
  });
}

// THE SETTINGS TABLE, READ AGAIN WHEN THIS PROCESS'S OWN SETTINGS WRITE
// OVERTOOK THE READ — `applyRealmsRead()`'s reason (GitHub run 45732176952):
// a setting committed here while the read was out is no longer in the
// pending delta, and the stale table without it would clear it here.

/**
 * Applies a settings change another process wrote: reads the table and
 * applies it under what this process has not written yet.
 *
 * @returns a promise of true once applied, false when settings are not
 *   persisted
 */
function applyAppconfigChange() {
  log.debug("Entering applyAppconfigChange().");
  if (!persistsAppconfig()) {
    log.debug("Leaving applyAppconfigChange().");
    return Promise.resolve(false);
  }
  log.debug("Leaving applyAppconfigChange().");
  return applyAppconfigRead(0);
}

/**
 * One read of the settings table and, unless this process's own settings
 * write overtook it, its application.
 *
 * @param attempt - the reads already made and discarded
 * @returns a promise of true once applied
 */
function applyAppconfigRead(attempt) {
  log.debug("Entering applyAppconfigRead(). attempt=" + attempt);
  const movesBefore = appconfigShadowMoves;
  log.debug("Leaving applyAppconfigRead().");
  return driver.loadOverrides().then(function (saved) {
    if (appconfigShadowMoves !== movesBefore) {
      if (attempt + 1 < REALMS_REREADS) {
        log.debug('persistence: this process wrote a setting while the ' +
                  'settings were being read; reading them again.');
        return applyAppconfigRead(attempt + 1);
      }
      log.warn(errorCodes.tag('STS-STORE-0182') + 'persistence: the ' +
               'settings were read ' + REALMS_REREADS + ' times and each ' +
               'time this process wrote a setting while the read was out; ' +
               'the last answer is applied.');
    }
    // ----------------------------------------------------------------------
    // AN EMPTY TABLE IS A FACT HERE, NOT AN ABSENCE (2026-09-08).
    //
    // The driver answers `null` when `sts_appconfig` holds no rows, and this
    // used to return early on it. That is the right reading at STARTUP —
    // nothing was ever stored, so keep what the appconfig file said — and the
    // exact opposite reading of a REPLICATED change: a change row only exists
    // because another process wrote one, and "the table is now empty" is
    // precisely what `POST /admin-api/config/reset-all` means.
    //
    // So clearing the LAST override never propagated. Measured on three
    // request workers: set `oid4vci.batchSize` to 7, reset it, and the issuer
    // metadata answered 7, 4, 7, 4, 7, 7 depending on which worker replied —
    // only the one that HANDLED the reset had cleared it. `admin_api` reported
    // it as "this test has changed what every later job sees", which is
    // exactly what it had done.
    // ----------------------------------------------------------------------
    // WHAT THIS PROCESS HAS SET OR CLEARED AND NOT WRITTEN YET RIDES ON TOP
    // (2026-09-14, #46), for `applyRealmsChange()`'s reason: applying the
    // table whole erased a setting made here a moment earlier.
    const pending = appconfigDelta();
    const wanted = Object.assign({}, saved || {});
    pending.cleared.forEach(function (key) {
      delete wanted[key];
    });
    Object.assign(wanted, pending.set);
    const was = restoring;
    restoring = true;
    appconfigShadow = Object.assign({}, saved || {});
    try {
      // THE SAME `applyPersistedOverrides()` the startup restore calls, so a
      // setting changed in another process's console goes through the same
      // validation — including the refusal of a restart-only setting, which
      // matters more here than at startup: another process may be a different
      // build with a different idea of which settings are runtime.
      config.applyPersistedOverrides(wanted);
    } finally {
      restoring = was;
    }
    if (pending.cleared.length || Object.keys(pending.set).length) {
      configDirty = persistsAppconfig();
      dirGeneration += 1;
      schedule();
    }
    return true;
  });
}

function applyKeysChange(change) {
  log.debug("Entering applyKeysChange().");
  // -------------------------------------------------------------------------
  // **ADOPTED, SINCE 2026-09-14 (#46 section 1), WHERE THIS DID NOTHING.**
  //
  // It logged "THEY ARE NOT ADOPTED HERE: … taking new ones would strand
  // everything it has already signed. Restart this process to pick them up."
  // That was a sound argument for ONE container, where the request pool's key
  // channel had already made every process agree before anything signed, and
  // it was the worst defect in the issue for several: a realm created on node
  // A and first used on node B got two key sets and the later upsert won the
  // row; `keystore.rotate()` reached one node; and a rebuilt Root reached one
  // node while the others served the old leaf on the main port and 636.
  //
  // What changed is that the STORE now arbitrates (`mergeKeys()`, first
  // writer wins for a key set, a merge for a certificate authority), so the
  // row another node wrote is by construction the one every node must use,
  // and "strand what this process signed" is the choice between stranding a
  // window and disagreeing for ever. `common/keystore.js`'s
  // `applyStoredChange()` carries the argument and reads the CURRENT row,
  // which is what makes a late or out-of-order change safe to apply.
  //
  // **A CERTIFICATE AUTHORITY THAT ARRIVED IS ALSO A SOCKET TO RECONCILE** —
  // `hierarchyAdopted` on the keystore's store hooks, below in `openStore()`,
  // which the keystore calls however the row arrived: from this applier, or
  // from its own write finding another node's row under the lock.
  // -------------------------------------------------------------------------
  if (typeof keystore.applyStoredChange !== 'function') {
    log.debug("Leaving applyKeysChange(). No applier.");
    return Promise.resolve(false);
  }
  log.debug("Leaving applyKeysChange().");
  return keystore.applyStoredChange(change.realm).then(function (answer) {
    return !!(answer && answer.adopted);
  });
}

// ---------------------------------------------------------------------------
// STARTING COORDINATION. `server.js` calls this LAST — after the directory,
// the realms, the settings, the keys and the minted rows are all restored —
// because the change log's high-water mark only means "I am up to date" if
// this process actually is.
// ---------------------------------------------------------------------------
/**
 * Starts following the change log that several processes share.
 *
 * Called last at startup, after every store has been restored, with the
 * appliers for each kind of change row.
 * @returns a promise of `persistence_replication.start()`'s answer, or
 * `{ coordinating: false }` when nothing is persisted
 */
function coordinate() {
  log.debug('Entering coordinate().');
  if (!enabled()) {
    log.debug('Leaving coordinate(). Nothing is being persisted.');
    return Promise.resolve({ coordinating: false });
  }
  boundStatements();
  log.debug("Leaving coordinate().");
  const appliers = {
    // WITH `ownFlushWait` BESIDE IT (#1934), the `prepare` arrangement: the
    // read barrier's STS-STORE-0039 line asks it whether the apply in
    // flight is waiting on this process's own flush, and for how long.
    directory: Object.assign(function (change) {
      return applyDirectoryChange(change);
    }, { ownFlushWait: ownFlushWait }),
    realms: applyRealmsChange,
    appconfig: applyAppconfigChange,
    keys: applyKeysChange,
    // A RISK DATASET VERSION ACTIVATED ON ANOTHER NODE (#62 P1): the row is
    // already in the table every node reads, so applying it is dropping what
    // this process cached about the old version. The key is the dataset.
    'risk-dataset': function (change) {
      log.debug("Entering the risk-dataset applier.");
      require('../risk/risk_store').noteActivated(change.realm || '',
                                                  change.key || '');
      log.debug("Leaving the risk-dataset applier.");
      return null;
    },
    // A PERSON'S RISK LEVEL MOVED IN ANOTHER PROCESS (#666): the standing
    // this process holds for them, if any, is stale, so it is dropped and
    // read again from the table. The key is the person's `sub`.
    'risk-standing': function (change) {
      log.debug("Entering the risk-standing applier.");
      const engine = require('../risk/risk_engine');
      // Not before the composition root built the engine: a facade called
      // then would build a default instance the root's install refuses
      // (`risk/CLAUDE.md`, the require-order trap), and nothing is held yet.
      if (engine.instanceOrigin() === 'none') {
        log.debug("Leaving the risk-standing applier. No engine yet.");
        return null;
      }
      engine.noteStandingMoved(change.realm || '', change.key || '');
      log.debug("Leaving the risk-standing applier.");
      return null;
    },
    // A FUNCTION WITH A `prepare` ON IT. The applier contract is a function —
    // `replication.js` checks `typeof applier === 'function'` — and `prepare`
    // is an optional property it looks for beside it, so this stays one
    // applier rather than becoming a second shape every kind has to adopt. It
    // is what turns a page of minted changes into ONE read; see
    // persistence_minted.js's prefetch().
    // BOTH KINDS THROUGH ONE APPLIER. `minted-own` differs only in whether a
    // reader waits for it (see the driver's latestBlockingChangeSeq); applying
    // it is identical, and a second applier would be a second place to keep
    // that in step.
    'minted-own': Object.assign(
      function (change) { return minted.applyChange(change); },
      { prepare: function (rows) {
        log.debug("Entering prepare().");
        log.debug("Leaving prepare().");
        return minted.prefetch(rows);
      },
        done: function () {
          log.debug("Entering done().");
          log.debug("Leaving done().");
          return minted.endPrefetch();
        } }),
    minted: Object.assign(
      function (change) { return minted.applyChange(change); },
      { prepare: function (rows) {
        log.debug("Entering prepare().");
        log.debug("Leaving prepare().");
        return minted.prefetch(rows);
      },
        done: function () {
          log.debug("Entering done().");
          log.debug("Leaving done().");
          return minted.endPrefetch();
        } })
  };
  // -------------------------------------------------------------------------
  // THE GLOBAL TIER'S LOG, FOLLOWED BY AN INSTANCE OF ITS OWN (#98), on the
  // global driver itself so its origin — the one it skips — is the one the
  // global driver stamps. The appliers are the same functions: each reads
  // the row back through the tiered driver, which asks the right database.
  //
  // THE TWO FOLLOWERS MAY PULL AT ONCE, and the one thing they share is
  // `persistence_minted.js`'s page prefetch, which each replaces. That is
  // correct only because the two logs never name the same minted row — a
  // handle is in exactly one tier (`tiers.js`) — so one page's prefetch never
  // answers for the other's rows, and a row missing from it is read alone.
  //
  // THE CELL'S LOG IS THE ONE THE BARRIER WAITS ON. A global change made in
  // another cell arrives here after the replica's lag; a read barrier on it
  // would put a cross-region round trip on every request, which is the cost
  // #98 D3 declined. /admin/cells shows the lag.
  // -------------------------------------------------------------------------
  // When a session-index walk ran, this is the seq from before its first
  // page (#350). Commits during the walk stay above it, so
  // repairSessionIndex still sees them. Null starts at the head.
  // And since 2026-10-21 never above the head as it was when the store was
  // opened (`restoreFloorSeq`): the lower of the two.
  const floors = [minted.sessionIndexChangeFloor(), restoreFloorSeq]
    .filter(function (one) {
      return one !== null && one !== undefined && Number.isFinite(Number(one));
    }).map(Number);
  const started = replication.start(driver, appliers,
                                   floors.length ? Math.min.apply(null, floors)
                                     : null, floorGaps.get(driver));
  if (!driver || !driver.tiered) {
    return started;
  }
  // THE GLOBAL LOG'S OWN FLOOR (#619), taken beside the cell's when the
  // store opened. Not the cell's seq and not the session-index floor: those
  // number the cell's log, and using one here would skip or replay the
  // wrong global rows. Null reads the head at this call, which is the gap.
  const globalFloor = globalRestoreFloorSeq !== null &&
    globalRestoreFloorSeq !== undefined &&
    Number.isFinite(Number(globalRestoreFloorSeq))
    ? Number(globalRestoreFloorSeq) : null;
  globalReplication = replication.createReplication('global');
  return started.then(function (fromCell) {
    return globalReplication.start(driver.globalDriver(), appliers,
                                   globalFloor,
                                   floorGaps.get(driver.globalDriver()))
      .then(function (fromGlobal) {
        return Object.assign({}, fromCell, { global: fromGlobal });
      });
  });
}

// ---------------------------------------------------------------------------
// WHAT `status()` SAYS IN WORDS, as a table (#543 phase 2c), so that the
// database namespace can carry it and `common/server_prose.ts` refill an
// answer to `GET /admin-api/ldap/service`, `GET /admin-api/persistence` and
// `GET /admin-api/database` (whose `target` is `describeDatabase()`) in a
// console reader's language. Each is what `status()` and `describeDatabase()`
// wrote inline until #543, byte for byte: the two notes are each the whole
// sentence the concatenation made, the shared tail about what this service
// mints included. The TLS sentences were rewritten after it (see below);
// those with a placeholder fill the connection string's own `sslmode`.
// ---------------------------------------------------------------------------
const MINTED_TAIL = 'What this service MINTS — sessions, tokens, codes, ' +
  'artifacts, Kerberos tickets, the counters and the audit log — is ' +
  'persisted in PRODUCT mode on a database store (postgres or MariaDB), ' +
  'encrypted under the same key-encryption key as the signing keys, and in ' +
  'no other configuration: ' +
  'development mode regenerates the signing key on every start, so a ' +
  'restored token would verify against nothing.';
const STATUS_PROSE = Object.freeze({
  coordinating: 'Processes against this store COORDINATE: every change is ' +
    'written to a monotonic log inside the transaction that made it, and ' +
    'each process applies what the others committed. A nudge (postgres\'s ' +
    'LISTEN/NOTIFY) or a poll (MariaDB) only makes that prompt — the log is ' +
    'the contract, so a missed nudge costs latency and never a change. ' +
    'What is NOT shared is ' +
    'sockets: the KDC, the LDAP listeners, the main port and SPIFFE\'s ' +
    'sockets are per process. A single-use value — an authorization code, ' +
    'a DPoP jti, a Kerberos authenticator — is spent once across every ' +
    'process, through one atomic claim in the store. ' + MINTED_TAIL,
  notCoordinating: 'Persistence is not coordination in this configuration. ' +
    'Two processes pointed at one store each hold their own copy in memory ' +
    'and will not see each other\'s writes until they restart. Set ' +
    'persistence.coordinate on a database store to change that. ' +
    MINTED_TAIL,
  // WHAT THE CONNECTION IS, SAID THE WAY `persistence_postgres.dialOptions()`
  // DIALS IT (#543 follow-up). Until then this table described libpq's
  // reading of `sslmode` rather than this service's: a string with no
  // `sslmode` was "NOT TLS", and `prefer` was TLS with nothing said about
  // libpq's fallback to plaintext. Since #273 the `sslmode` parameter is
  // STRIPPED and every string that is dialled at all is dialled over TLS, so
  // no sslmode, `prefer` and `require` are the same connection, and whether
  // its certificate is believed is `persistence.databaseTlsRejectUnauthorized`.
  // Each sentence says which of those it is, because "encrypted" and
  // "authenticated" are two answers.
  //
  // `verify-ca` AND `verify-full` VERIFY, WHATEVER THE SETTING SAYS (rcbj,
  // #543 round 2): libpq's meaning, the chain for both and the host name
  // for `verify-full` only. Until then they verified nothing by themselves
  // and two sentences here said so, one of them that the server was not
  // authenticated though the string asked for it; that case no longer
  // exists, and `verify-ca`'s sentence says the host name is not checked,
  // because an operator who reads only "verified" would believe it was.
  //
  // **THE UNVERIFIED SENTENCES ARE A WARNING (2026-10-12).** Verification
  // is on by default since that day, so an unverified connection is an
  // operator's choice, and the sentence says what it costs rather than
  // calling it "the honest setting" for a stack that no longer needs it.
  // `trustCaFile` is appended where the database's own trust anchors are in
  // force (`databaseTlsCa()`), and `caFileUnusable` where they would stop
  // the start.
  tlsVerified: 'TLS, sslmode={{sslmode}}; the server certificate is ' +
    'verified against this process\'s trust anchors.',
  tlsUnverified: 'WARNING — TLS, sslmode={{sslmode}}, but the server ' +
    'certificate is NOT VERIFIED (persistence.databaseTlsRejectUnauthorized ' +
    'is off), so the database ' +
    'server is UNAUTHENTICATED: anything that can answer at its ' +
    'address can impersonate it and read and write every row this ' +
    'service keeps. ' +
    'The connection is encrypted, and that is all. Turn the setting back ' +
    'on, with persistence.databaseTlsCaFile naming the server\'s CA where ' +
    'node does not already trust it.',
  tlsDefaultVerified: 'TLS — the connection string sets no sslmode, and ' +
    'this service dials every database over TLS; the server certificate ' +
    'is verified against this process\'s trust anchors.',
  tlsDefaultUnverified: 'WARNING — TLS (the connection string sets no ' +
    'sslmode, and this service dials every database over TLS), but the ' +
    'server certificate is NOT VERIFIED ' +
    '(persistence.databaseTlsRejectUnauthorized is off), so the database ' +
    'server is UNAUTHENTICATED: anything that can answer at its ' +
    'address can impersonate it and read and write every row this ' +
    'service keeps. ' +
    'The connection is encrypted, and that is all. Turn the setting back ' +
    'on, with persistence.databaseTlsCaFile naming the server\'s CA where ' +
    'node does not already trust it.',
  tlsPreferVerified: 'TLS, sslmode=prefer — dialled over TLS only: libpq ' +
    'would fall back to a connection in the clear for prefer, and this ' +
    'service never does; the server certificate is verified against this ' +
    'process\'s trust anchors.',
  tlsPreferUnverified: 'WARNING — TLS, sslmode=prefer, dialled over TLS ' +
    'only (libpq would fall back to a connection in the clear for prefer, ' +
    'and this service never does), but the server certificate is NOT ' +
    'VERIFIED (persistence.databaseTlsRejectUnauthorized is off), so the ' +
    'database server is UNAUTHENTICATED: anything that can answer at its ' +
    'address can impersonate it and read and write every row this ' +
    'service keeps. ' +
    'The connection is encrypted, and that is all. Turn the setting back ' +
    'on, with persistence.databaseTlsCaFile naming the server\'s CA where ' +
    'node does not already trust it.',
  tlsVerifyFull: 'TLS, sslmode=verify-full; the server certificate is ' +
    'verified against this process\'s trust anchors and its host name is ' +
    'checked, as the sslmode asks, whatever ' +
    'persistence.databaseTlsRejectUnauthorized says.',
  tlsVerifyCa: 'TLS, sslmode=verify-ca; the server certificate is ' +
    'verified against this process\'s trust anchors, as the sslmode asks, ' +
    'whatever persistence.databaseTlsRejectUnauthorized says — but its ' +
    'host name is NOT checked: verify-ca, as libpq reads it, trusts any ' +
    'certificate a trusted authority issued. Use verify-full to check the ' +
    'name as well.',
  trustCaFile: 'The trust anchors for this connection are the ' +
    'certificates in {{file}} (persistence.databaseTlsCaFile), in place of ' +
    'this process\'s default trust store.',
  caFileUnusable: 'NOT DIALLED — persistence.databaseTlsCaFile names ' +
    '{{file}}, which cannot be read or holds no certificate, so this ' +
    'service does not start on it.',
  // THE CLIENT CERTIFICATE (#2254): appended to the sentence above whenever
  // one is configured, so the Transport row says how this service proves
  // itself to the database as well as how the database proves itself here.
  clientCertificate: 'This service authenticates to the database with the ' +
    'client certificate in {{file}} (persistence.databaseTlsClientCertFile), ' +
    'read again every persistence.databasePasswordRefreshS.',
  clientCertificateUnusable: 'NOT DIALLED — the client certificate in ' +
    '{{file}} (persistence.databaseTlsClientCertFile) cannot be read, or ' +
    'its key is not its own, so this service does not start on it.',
  refusedClear: 'NOT DIALLED — sslmode={{sslmode}} asks for a connection ' +
    'in the clear, which this service never opens, so it does not start ' +
    'on this connection string.',
  tlsUnknown: 'NOT DIALLED — the connection string is not a postgres:// ' +
    'URL, so whether it would be dialled in the clear cannot be told, and ' +
    'this service does not start on it.',
  notAUrl: 'the connection string is not a URL; nothing about it is shown, ' +
    'because it carries a password.'
});

// ---------------------------------------------------------------------------
// WHAT THIS MODULE SAYS ABOUT ITSELF. One shape, read by GET
// /admin/ldap/service, by /admin/persistence and by GET /admin-api/persistence
// — for the reason config.js's describe() is one shape: a console and an API
// that compute the same answer twice are a console and an API that will
// disagree about it.
// ---------------------------------------------------------------------------
/**
 * Describes the persistence store for the console and the management API.
 *
 * The database is described without its password.
 * @returns the mode, health, what is persisted, and the write counters
 */
function status() {
  log.debug('Entering status().');
  const out = {
    mode: activeMode,
    configuredMode: mode(),
    enabled: enabled(),
    healthy: enabled() ? !lastError : null,
    dataDir: activeMode === 'ldif' ? dataDir() : null,
    // NEVER the URL itself: it carries a password, and this answer is rendered
    // on a console page and returned by an ungated management API.
    database: storeModes.isDatabase(activeMode) ? describeDatabase() : null,
    engine: storeModes.isDatabase(activeMode) ? activeMode : null,
    writeDelayMs: storeModes.isDatabase(activeMode) ? 0 : writeDelay(),
    persistsDirectory: activeMode !== 'memory',
    persistsRealms: activeMode !== 'memory' && persistsRealms(),
    persistsAppconfig: activeMode !== 'memory' && persistsAppconfig(),
    pending: directoryDirty || realmsDirty || configDirty,
    writes: writes,
    failures: failures,
    lastWriteAt: lastWriteAt,
    lastError: lastError || null,
    restoredAt: restoredAt,
    restored: restoredCounts,
    entriesTracked: 0,
    realmsTracked: shadow.size,
    // Said here rather than only in a CLAUDE.md, because this is what an
    // operator reads and the sentence is the difference between a correct
    // deployment and a puzzling one.
    coordinates: replication.status().coordinating,
    // ONE REPORT, from the module that does the work. The page and the API
    // both draw this, so they cannot disagree about what is being written
    // down — rule 7's shape applied to a report rather than to an action.
    minted: minted.status(),
    // The RFC 7523 / RFC 7522 used-assertion history, which is NOT minted
    // state: it persists in both modes wherever a driver can hold it, so the
    // page answering "what survives a restart" has to say so separately.
    usedAssertions: usedAssertions.summary(),
    // AND WHAT IT SHARES WITH OTHER PROCESSES. One report from the module that
    // does the work, for the same reason as the line above.
    replication: replication.status(),
    // THE CELL'S VIEW OF ITS TWO DATABASES (#98), null in single-cell mode.
    cells: driver && driver.tiered ? {
      cell: cells.id(),
      jurisdiction: cells.jurisdiction(),
      globalReplication: globalReplication ? globalReplication.status()
                                           : null,
      routing: driver.routingStatus()
    } : null,
    // This process's persistence origin, and whether it is the stable one
    // its node name and slot give it (2026-09-18, adoptStableOrigin()).
    origin: originStatus(),
    // ANSWER AFTER COMMIT AND ITS RETRY (#351): whether a writing response
    // waits for its commit here, whether a refused write is still waiting to
    // land, and the retry's backoff.
    answersAfterCommit: answersAfterCommit(),
    commitBacklog: commitBacklog(),
    retryArmed: !!retryTimer,
    // The postgres driver's liveness connection (#351): the origin renewal,
    // the heartbeat and the leases, apart from the pool the writes use.
    liveness: driver && typeof driver.livenessStatus === 'function'
      ? driver.livenessStatus() : null,
    // THE EVENT LOOP (#351): the last report of `persistence.event-loop-lag`
    // and the window since it.
    eventLoop: lagHistogram ? { lastReport: lagReport,
                                sinceReport: lagSample(false),
                                warnAboveMs: LAG_WARN_MS } : null,
    // WHAT THE WRITES COST THE STORE (#1590 P0): transactions, round trips,
    // connection-hold and pool-wait time per flush, per minted write and per
    // key row, this process's since it started, and their spread over the
    // latest of each. `store_metrics.js` says what is counted against what.
    flush: storeMetrics.snapshot(),
    note: replication.status().coordinating ? STATUS_PROSE.coordinating
                                            : STATUS_PROSE.notCoordinating
  };
  shadow.forEach(function (rows) { out.entriesTracked += rows.size; });
  log.debug('Leaving status().');
  return out;
}

// Where the DEFAULT connection string points, for the one log line that has to
// say "you did not configure this". It goes through describeDatabase() rather
// than printing the string, for that function's reason: the value carries a
// password even when nobody chose it.
function describeDefaultTarget() {
  log.debug("Entering describeDefaultTarget().");
  const target = describeDatabase();
  if (!target || !target.host) {
    log.debug("Leaving describeDefaultTarget().");
    return 'the built-in connection string';
  }
  log.debug("Leaving describeDefaultTarget().");
  return target.host + ':' + target.port + '/' + target.database;
}

// The database, named without naming the credential. A URL is parsed rather
// than regexed so that a password containing an '@' cannot fool it into
// reporting half of itself.
function describeDatabase() {
  log.debug("Entering describeDatabase().");
  const raw = databaseUrl();
  if (!raw) {
    log.debug("Leaving describeDatabase().");
    return null;
  }
  try {
    const parsed = new URL(raw);
    // THE TLS STATE, out of the two places it actually lives. `sslmode` is
    // postgres's own spelling and rides in the connection string; whether the
    // certificate is BELIEVED is the setting, unless the sslmode is a verify
    // mode, which verifies whatever the setting says (dialOptions()). Both
    // are reported, because "encrypted" and "authenticated" are two
    // different answers and a page that gave one number for them would be
    // the misleading half of a true sentence.
    const sslmode = String(parsed.searchParams.get('sslmode') || '')
      .toLowerCase();
    // WHETHER IT IS ENCRYPTED is whether the driver would DIAL it, asked of
    // the one function that decides (#273) rather than of a second list of
    // sslmodes here: everything it dials is TLS, and everything it refuses
    // is never dialled at all. Lazily, like the driver's other requires in
    // this file; dialOptions() is pure and opens nothing.
    const verify = verifiesDatabaseTls();
    // The database's own trust anchors, asked of the one reading of them;
    // a file that would stop the start is said so, never thrown from a
    // status report.
    const caFile = String(config.value('persistence.databaseTlsCaFile') ||
                          '').trim();
    let caUsable = true;
    try {
      databaseTlsCa();
    } catch (e) {
      log.debug("Caught in describeDatabase(): " + ((e && e.message) || e));
      caUsable = false;
    }
    const dial = require('./persistence_postgres').dialOptions(raw, verify,
      '', activeMode === 'mariadb' ? 'mariadb' : 'postgres');
    // The client certificate (#2254), the same way: configured or not, and
    // usable or not, asked of the one reading of it and never thrown.
    const clientFile = String(
      config.value('persistence.databaseTlsClientCertFile') || '').trim();
    let clientUsable = true;
    if (databaseCertificateConfigured()) {
      try {
        databaseTlsClient();
      } catch (e) {
        log.debug("Caught in describeDatabase(): " +
                  ((e && e.message) || e));
        clientUsable = false;
      }
    }
    const clientCertificate = databaseCertificateConfigured() &&
      clientUsable;
    const encrypted = !dial.refused && caUsable && clientUsable;
    const fill = require('../common/server_prose').fill;
    let tls;
    if (!caUsable) {
      tls = fill(STATUS_PROSE.caFileUnusable, { file: caFile });
    } else if (!clientUsable) {
      tls = fill(STATUS_PROSE.clientCertificateUnusable,
                 { file: clientFile || '(none)' });
    } else if (!encrypted) {
      tls = sslmode === 'disable' || sslmode === 'allow'
        ? fill(STATUS_PROSE.refusedClear, { sslmode: sslmode })
        : STATUS_PROSE.tlsUnknown;
    } else if (!sslmode) {
      tls = verify ? STATUS_PROSE.tlsDefaultVerified
                   : STATUS_PROSE.tlsDefaultUnverified;
    } else if (sslmode === 'prefer') {
      tls = verify ? STATUS_PROSE.tlsPreferVerified
                   : STATUS_PROSE.tlsPreferUnverified;
    } else if (sslmode === 'verify-full') {
      tls = STATUS_PROSE.tlsVerifyFull;
    } else if (sslmode === 'verify-ca') {
      tls = STATUS_PROSE.tlsVerifyCa;
    } else {
      tls = fill(verify ? STATUS_PROSE.tlsVerified
                        : STATUS_PROSE.tlsUnverified,
                 { sslmode: sslmode });
    }
    if (encrypted && dial.verifyChain && caFile) {
      tls += ' ' + fill(STATUS_PROSE.trustCaFile, { file: caFile });
    }
    if (encrypted && clientCertificate) {
      tls += ' ' + fill(STATUS_PROSE.clientCertificate, { file: clientFile });
    }
    // WHERE THE PASSWORD COMES FROM (2026-09-12) — never what it is. A
    // deployment that moved the password into a secret store has no other way
    // to see that this process agreed: the connection string on the page
    // looks the same either way, because the page never printed the password
    // in the first place.
    const password = secrets.describeDatabasePassword();
    log.debug("Leaving describeDatabase().");
    return {
      host: parsed.hostname,
      port: parsed.port || '5432',
      database: String(parsed.pathname || '').replace(/^\//, ''),
      user: parsed.username || null,
      // The phrase is `secrets.js`'s, beside the labels it holds (#543).
      passwordFrom: secrets.passwordFromText(password),
      passwordProvider: password.provider,
      passwordSecret: password.configured ? password : undefined,
      sslmode: sslmode || 'not set',
      encrypted: encrypted,
      // What the driver checks, out of the same dialOptions() it dials
      // with, so a verify-mode sslmode counts whatever the setting says.
      verifyCertificate: encrypted && dial.verifyChain,
      // The file the trust anchors come from, or null for the default
      // store (2026-10-12).
      caFile: caFile || null,
      // Whether the connection presents a client certificate (#2254), and
      // the file it is read from.
      clientCertificate: clientCertificate,
      clientCertificateFile: clientFile || null,
      tls: tls
    };
  } catch (err) {
    log.debug("Caught in describeDatabase(): " + ((err && err.message) || err));
    log.debug("Leaving describeDatabase().");
    // Not a URL this runtime can parse — a libpq keyword/value string, which
    // `pg` also accepts. There is nothing safe to show of it, because the
    // password is in there somewhere and we do not know where.
    return { host: null, port: null, database: null, user: null,
             sslmode: 'unknown', encrypted: false, verifyCertificate: false,
             tls: STATUS_PROSE.tlsUnknown,
             note: STATUS_PROSE.notAUrl };
  }
}

// ---------------------------------------------------------------------------
// HOW THIS SERVICE PROVES ITSELF TO ITS DATABASE (#2254), for `/admin/mode`:
// whether a database store is in use, whether its connection presents a
// client certificate, and whether it carries a password (from a provider or
// in the string). Facts only, no file and no secret; the database page says
// the rest.
// ---------------------------------------------------------------------------
/**
 * Says how the database connection authenticates this service.
 *
 * @returns `{ database, certificate, password }`
 */
function databaseCredential() {
  log.debug("Entering databaseCredential().");
  const database = storeModes.isDatabase(activeMode);
  let inline = false;
  try {
    inline = !!new URL(databaseUrl()).password;
  } catch (e) {
    log.debug("Caught in databaseCredential(): " + ((e && e.message) || e));
    inline = false;
  }
  log.debug("Leaving databaseCredential().");
  return {
    database: database,
    certificate: database && databaseCertificateConfigured(),
    password: database &&
      (inline || secrets.configuredFor(secrets.DATABASE_PASSWORD))
  };
}

// ---------------------------------------------------------------------------
// THE TWO WIRINGS THIS MODULE DOES TO ITSELF AT REQUIRE TIME.
//
// Both are subscriptions rather than requires-in-anger, and both are here
// rather than in the other module for the reasons the header gives.
// ---------------------------------------------------------------------------

// config.js's slot. It calls this after every successful setOverride(),
// clearOverride() and clearAllOverrides(), with the realm the write landed in
// or null. See rule 3e in the root CLAUDE.md, 3q in persistence/CLAUDE.md,
// and the header above.
config.setOverrideStore(function (realmId, keys) {
  configChanged(realmId, keys);
});

// A realm field the failed operation replaced. A bare realm id is not a
// field and is not put back. The restore does not journal; a previous
// request that still owns the field is marked dirty so the next flush
// writes what it left (#2454), and so is a unit's abort, which may undo a
// field an earlier save already wrote (#1590 P1).
function applyRealmUndo(keyId, image, nextOwner, journal) {
  log.debug("Entering applyRealmUndo().");
  const text = String(keyId || '');
  const cut = text.indexOf('\0');
  const realmId = cut < 0 ? text : text.slice(0, cut);
  const field = cut < 0 ? '' : text.slice(cut + 1);
  if (field) {
    realms.restorePersistedField(realmId, field, image);
  }
  if (nextOwner || journal) {
    realmsDirty = true;
    schedule();
  }
  log.debug("Leaving applyRealmUndo().");
}

// A process-wide setting the failed operation replaced. `*` is the
// whole-row marker and names no setting. `journal` as for a realm field.
function applySettingsUndo(key, image, nextOwner, journal) {
  log.debug("Entering applySettingsUndo().");
  if (key && key !== '*') {
    config.restorePersistedOverride(key, image);
  }
  if (nextOwner || journal) {
    configDirty = true;
    schedule();
  }
  log.debug("Leaving applySettingsUndo().");
}

writeScope.setApplier('r', applyRealmUndo);
writeScope.setApplier('s', applySettingsUndo);
// A realm field or a setting while that table's save is out (#2483). The
// delta does not say which keys it carries once sent, so the whole kind is
// busy for a rollback of ANOTHER kind; the realm and settings saves name
// their own keys, and a failure of one of them restores them.
writeScope.setBusy('r', function realmBusy(failingKind) {
  log.debug("Entering realmBusy().");
  const out = realmSaveOut && failingKind !== 'r';
  log.debug("Leaving realmBusy(). " + out);
  return function () {
    return out;
  };
});
writeScope.setBusy('s', function settingsBusy(failingKind) {
  log.debug("Entering settingsBusy().");
  const out = settingsSaveOut && failingKind !== 's';
  log.debug("Leaving settingsBusy(). " + out);
  return function () {
    return out;
  };
});

// realms.js's event. Fired by create(), update(), remove(), setOverride() and
// clearOverride() — every door through which a realm row can change.
realms.onChange(function (id, what, info) {
  // A REMOVAL MADE HERE, remembered until it is written — the only kind of
  // realm this module will ever delete from the store (#46; see `removedHere`
  // above). Not while restoring: a removal applied from another node's write
  // is that node's to record, and it already has.
  // Per FIELD (#1590): admin A's save of X is not refused because admin B's
  // Y of the same realm was dropped. A change that names no field notes the
  // bare id, which matches only a drop that named none.
  if (!restoring) {
    const fields = info && Array.isArray(info.fields) ? info.fields : [];
    if (fields.length) {
      fields.forEach(function (field) {
        writeScope.wrote('r', String(id) + '\0' + String(field));
      });
    } else {
      writeScope.wrote('r', String(id));
    }
    // A store that does not keep the realm registry saves none of this, so
    // nothing can fail and nothing is put back (#2483).
    if (enabled() && !persistsRealms()) {
      fields.forEach(function (field) {
        writeScope.releaseKey('r', String(id) + '\0' + String(field));
      });
      writeScope.releaseKey('r', String(id));
    }
  }
  if (what === 'remove' && enabled() && !restoring) {
    removedHere.add(String(id));
  } else if (what === 'create') {
    removedHere.delete(String(id));
  }
  realmsChanged();
  // ---------------------------------------------------------------------
  // AND THE DIRECTORY NEEDS A FULL WALK AFTER A REALM IS REMOVED (2026-09-08).
  //
  // `diff()` finds a removed realm's rows by comparing the shadow against a
  // SNAPSHOT of what is live — and since this same day it only builds that
  // snapshot when there is no journal to work from, because building one per
  // write is what made a create cost more the more entries there already were.
  // A removal writes no journal entry (there is nothing left to name), so
  // without this the deletes would simply never be emitted and the realm's
  // rows would outlive it in the store.
  //
  // Marked for ANY realm change rather than only a removal: `changed()` is the
  // one door every path goes through, the events are rare (a realm is created,
  // updated or removed by hand), and one full walk after one of them is a cost
  // nobody can measure. Getting this narrow would be optimising the rarest
  // event in the service at the risk of the only one that loses data.
  // ---------------------------------------------------------------------
  directoryChanged();
});

// A REALM BEING RETIRED IS WRITTEN DOWN BEFORE ANYTHING IS ENDED (#262).
// `realms.retire()` marks the realm retiring — the change event above has
// already made the registry dirty — and awaits this, within its bound,
// before its announce phase: the flush writes the row with `retiring_at` and
// its change-log row, so every other process and node refuses new sign-ins
// in the realm (applied through `restoreRealms(…, true)`) before the sessions
// are ended. With nothing persisted it resolves at once: one process holds
// the only copy of the mark.
realms.onRetire({
  name: 'persistence',
  mark: function () {
    log.debug("Entering the persistence retirement mark hook.");
    log.debug("Leaving the persistence retirement mark hook.");
    return flush();
  }
});

/**
 * The one place this service writes anything down: the directory, the realm
 * registry and the runtime appconfig overrides, and — through
 * `persistence_minted.js` — what it minted.
 *
 * Selects the memory, ldif or postgres driver, flushes changes to it, and
 * coordinates several processes through its change log.
 * @namespace
 */
// ---------------------------------------------------------------------------
// A PROJECTED ENTRY (#98 D4, D9): a credential-free copy of a person homed in
// another cell, held here for as long as a session of theirs is, and put into
// the in-memory directory WITHOUT becoming something this store writes. It
// goes in as a replicated entry does — `restoring` set, so no journal entry —
// and the shadow is set to it, so no flush diffs it into a row. A later
// LOCAL write to it (a consent recorded, say) does diff, and the tiered
// driver sends that home instead of writing it here (`projectionWrite`).
// `common/cell_sessions.ts` is the one caller.
// ---------------------------------------------------------------------------
/**
 * Puts a projected entry into the directory without persisting it.
 *
 * @param realmId - the realm
 * @param key - the entry's normalised DN
 * @param row - `{ dn, attributes, origin }`
 * @returns true when it was applied
 */
function materializeEntry(realmId, key, row) {
  log.debug("Entering materializeEntry().");
  if (!directory || typeof directory.applyEntry !== 'function') {
    log.debug("Leaving materializeEntry(). No directory.");
    return false;
  }
  const was = restoring;
  restoring = true;
  try {
    directory.applyEntry(realmId, key, row);
  } finally {
    restoring = was;
  }
  const rows = shadow.get(realmId) || new Map();
  const stored = entryAt(realmId, key);
  if (stored) {
    rows.set(key, JSON.stringify(stored));
  }
  shadow.set(realmId, rows);
  log.debug("Leaving materializeEntry().");
  return true;
}

/**
 * Takes a projected entry out of the directory without writing a delete.
 *
 * @param realmId - the realm
 * @param key - the entry's normalised DN
 * @param isIt - told the entry held there, whether it is the one to take out
 * @returns true when it was removed
 */
function dematerializeEntry(realmId, key, isIt) {
  log.debug("Entering dematerializeEntry().");
  if (!directory || typeof directory.removeEntry !== 'function') {
    log.debug("Leaving dematerializeEntry(). No directory.");
    return false;
  }
  if (isIt && !isIt(entryAt(realmId, key))) {
    log.debug("Leaving dematerializeEntry(). Somebody else's.");
    return false;
  }
  const was = restoring;
  restoring = true;
  try {
    directory.removeEntry(realmId, key);
  } finally {
    restoring = was;
  }
  const rows = shadow.get(realmId);
  if (rows) {
    rows.delete(key);
  }
  log.debug("Leaving dematerializeEntry().");
  return true;
}

// ---------------------------------------------------------------------------
// WHY THERE IS NO DATABASE TO REPORT ON — `databaseMetrics()`'s three "no"
// answers, as a table (#543 phase 2b), so that the database namespace can
// carry them and `common/server_prose.ts` refill an answer to
// `GET /admin-api/database` in a console reader's language. Each is what
// `databaseMetrics()` wrote inline until #543, byte for byte. `notPostgres`
// is a template: its `mode` is the configured value, carried over as data.
// ---------------------------------------------------------------------------
const DATABASE_WHY = Object.freeze({
  notPostgres: 'persistence.mode is "{{mode}}", so this service has no ' +
    'database to report on. `memory` writes nothing at all and `ldif` ' +
    'writes RFC 2849 files — neither has a connection, a pool or a catalog. ' +
    'Set persistence.mode to `postgres` (it is restart-only: the store is ' +
    'opened before the listener binds).',
  noStore: 'persistence.mode is "postgres" and this process has NO OPEN ' +
    'STORE. That is a fault rather than a configuration: the store is ' +
    'opened from persistence.start() before the listener binds, and a ' +
    'failure there is fatal — so a running service in this state has had ' +
    'its store stopped underneath it. The startup log names what happened.',
  noMetrics: 'the open driver reports no metrics function, which means a ' +
    'build of persistence_postgres.js older than 2026-09-11.'
});

// The routes whose answers carry the database namespace's prose (#543): the
// database page, and since phase 2c the two that carry `status()` whole.
const PROSE_ROUTES = ['/admin-api/database', '/admin-api/ldap/service',
                      '/admin-api/persistence'];

/**
 * Extracts this module's part of the database namespace (#543 phase 2b):
 * why there is no database to report on — and since phase 2c what
 * `status()` and `describeDatabase()` say in words.
 *
 * @returns key → English
 */
function prose() {
  log.debug("Entering prose().");
  // LAZILY, like the require in `databaseMetrics()`: this module is
  // required at 4a, while config.js's neighbours may still be loading.
  const serverProse = require('../common/server_prose');
  const out = Object.assign({},
    serverProse.harvest('persistence.why', DATABASE_WHY,
                        Object.keys(DATABASE_WHY)),
    serverProse.harvest('persistence.status', STATUS_PROSE,
                        Object.keys(STATUS_PROSE)));
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

// THE STORE ITSELF, for a module that asks a question of a driver method no
// wrapper here exposes — the routing index (`common/cell_routing.ts`) and
// `/admin/cells` (#98). Null until `start()` has opened one.
function currentDriver() {
  log.debug("Entering currentDriver().");
  log.debug("Leaving currentDriver().");
  return enabled() ? driver : null;
}

// WHETHER THIS SERVICE'S DIRECTORY IS A WINDOW ONTO THE STORE (#349, #320):
// `ldap.workerDirectory` read once, with `auto` decided — the window where it
// can work (a postgres store, one cell) and the whole directory elsewhere. An
// explicit `postgres-lru` answers yes wherever it is set, so `start()` can
// refuse it where it cannot work (STS-LDAP-0133); `auto` is never refused.
/**
 * Answers whether the directory is held as a window onto the store
 * (`ldap.workerDirectory`, with `auto` decided).
 *
 * @returns true for a window
 */
function directoryWindowWanted() {
  log.debug("Entering directoryWindowWanted().");
  const chosen = String(config.value('ldap.workerDirectory'));
  let wanted;
  if (chosen === 'postgres-lru') {
    wanted = true;
  } else if (chosen === 'auto') {
    wanted = String(config.value('persistence.mode')) === 'postgres' &&
      !cells.isMulti();
  } else {
    wanted = false;
  }
  log.debug("Leaving directoryWindowWanted(). " + wanted);
  return wanted;
}

// ---------------------------------------------------------------------------
// CLAIM FENCES IN FLIGHT (#884).
//
// A block claim's lock is held across the minted flush that publishes the
// index it guards. The driver share-locks every name still registered here,
// drops the rows whose locks are already gone, and commits the rest.
// `lose()` does not mark them lost: a transaction that then rolls back must
// leave the holds in place for the retry. `commitLost()` marks them once
// that transaction has committed, and `claimFenceDropped()` is how the
// publisher learns that its own row was one of them. A missing lock is not
// an origin fence and does not stop the process.
// ---------------------------------------------------------------------------
// lock name -> (handle \n realm \n key -> row)
const claimFenceByName = new Map();
const claimFenceDroppedSet = new Set();

function claimFenceIdOf(row) {
  return String(row.handle) + '\n' + String(row.realm) + '\n' +
    String(row.key);
}

/**
 * Registers one row as published under a claim's fence lock. The minted
 * flush that writes the row share-locks the name.
 *
 * @param lockName - the lock `claim()` returned
 * @param row - `{ handle, realm, key }`, `key` the journal key
 */
function holdClaimFence(lockName, row) {
  log.debug("Entering holdClaimFence().");
  const name = String(lockName || '');
  if (!name || !row || row.key === undefined || row.key === null) {
    log.debug("Leaving holdClaimFence(). Nothing to hold.");
    return;
  }
  let rows = claimFenceByName.get(name);
  if (!rows) {
    rows = new Map();
    claimFenceByName.set(name, rows);
  }
  rows.set(claimFenceIdOf({
    handle: row.handle, realm: row.realm || '', key: row.key
  }), {
    handle: String(row.handle), realm: String(row.realm || ''),
    key: String(row.key)
  });
  log.debug("Leaving holdClaimFence().");
}

/**
 * Drops one row's hold. A second index still publishing under the same
 * lock keeps the name registered.
 *
 * @param lockName - the lock
 * @param row - `{ handle, realm, key }`
 */
function endClaimFence(lockName, row) {
  log.debug("Entering endClaimFence().");
  const rows = claimFenceByName.get(String(lockName || ''));
  if (rows && row) {
    rows.delete(claimFenceIdOf({
      handle: row.handle, realm: row.realm || '', key: row.key
    }));
    if (!rows.size) {
      claimFenceByName.delete(String(lockName || ''));
    }
  }
  log.debug("Leaving endClaimFence().");
}

/**
 * The fence locks a minted flush should share-lock, and the two ways a
 * flush reports the ones that were already gone.
 *
 * @returns `{ names, lose(missingNames), commitLost(ids) }`
 */
function claimFences() {
  log.debug("Entering claimFences().");
  const names = Array.from(claimFenceByName.keys()).sort();
  log.debug("Leaving claimFences().");
  return {
    names: names,
    lose: function lose(missingNames) {
      log.debug("Entering lose().");
      const missing = {};
      (missingNames || []).forEach(function (name) {
        missing[String(name)] = true;
      });
      const dropped = [];
      names.forEach(function (name) {
        if (!missing[name]) {
          return;
        }
        const rows = claimFenceByName.get(name);
        if (!rows) {
          return;
        }
        rows.forEach(function (_row, id) {
          dropped.push(id);
        });
      });
      log.debug("Leaving lose().");
      return dropped;
    },
    commitLost: function commitLost(ids) {
      log.debug("Entering commitLost().");
      const gone = {};
      (ids || []).forEach(function (id) {
        claimFenceDroppedSet.add(id);
        gone[id] = true;
      });
      names.forEach(function (name) {
        const rows = claimFenceByName.get(name);
        if (!rows) {
          return;
        }
        Array.from(rows.keys()).forEach(function (id) {
          if (gone[id]) {
            rows.delete(id);
          }
        });
        if (!rows.size) {
          claimFenceByName.delete(name);
        }
      });
      log.debug("Leaving commitLost().");
    }
  };
}

/**
 * Whether a published row was dropped because its fence lock was gone.
 * The answer is consumed, so a later publish of the same key starts clean.
 *
 * @param handle - the minted handle
 * @param realm - the realm
 * @param key - the journal key
 * @returns true when that row was dropped
 */
function claimFenceDropped(handle, realm, key) {
  log.debug("Entering claimFenceDropped().");
  const id = claimFenceIdOf({
    handle: handle, realm: realm || '', key: key
  });
  const dropped = claimFenceDroppedSet.delete(id);
  log.debug("Leaving claimFenceDropped().");
  return dropped;
}

module.exports = {
  togetherStats: togetherStats,
  // For tests/unstorable_text.js, which hands them a save that fails (#1463).
  saveRealmsIsolated: saveRealmsIsolated,
  saveOverridesIsolated: saveOverridesIsolated,
  directoryWindowWanted: directoryWindowWanted,
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose,
  originId: originId,
  originFresh: originFresh,
  currentDriver: currentDriver,
  materializeEntry: materializeEntry,
  dematerializeEntry: dematerializeEntry,
  entryAt: entryAt,
  // FOR `tests/database_password.js` ONLY, and it is worth saying why a
  // private function is exported at all. The claim this feature makes is that
  // a password read from a secret store REACHES THE CONNECTION STRING — and
  // the only other way to see that is to dial a real database, which an
  // in-process test has none of. What the test asserts is the string this
  // returns, put through `pg`'s own parser: two implementations meeting, which
  // is the arrangement `tests/webauthn_cross_impl.js` describes.
  resolveDatabaseUrl: resolveDatabaseUrl,
  refreshDatabasePassword: refreshDatabasePassword,
  ensurePasswordJob: ensurePasswordJob,
  // The service's own database login, rotated (#2412).
  databaseLoginFacts: databaseLoginFacts,
  changeDatabasePassword: changeDatabasePassword,
  tryDatabasePassword: tryDatabasePassword,
  databaseLoginPlugin: databaseLoginPlugin,
  pickDatabaseUrl: pickDatabaseUrl,
  heldDatabasePassword: heldDatabasePassword,
  readDatabasePasswordAgain: readDatabasePasswordAgain,
  // FOR `tests/database_client_certificate.js` ONLY (#2254): the drivers a
  // renewed client certificate is handed to are set by `openStore()`, which
  // an in-process test cannot reach without a database; the test hands
  // doubles in and asserts what each is given.
  setCertificateDriversForTest: function (drivers, lastPem) {
    log.debug("Entering setCertificateDriversForTest().");
    certificateDrivers = Array.isArray(drivers) ? drivers.slice() : [];
    lastClientPem = String(lastPem || '');
    log.debug("Leaving setCertificateDriversForTest().");
  },
  PASSWORD_JOB: PASSWORD_JOB,
  // The connection an out-of-process tool dials the database with, made the
  // way this service makes its own (#213) — see databaseConnection().
  databaseConnection: databaseConnection,
  // The same for the global tier, and the routing index's one digest (#98):
  // what `persistence/cell_convert.js` converts a single-cell store with.
  globalDatabaseConnection: globalDatabaseConnection,
  routingDigest: routingDigest,
  verifiesDatabaseTls: verifiesDatabaseTls,
  // The database's own trust anchors, PEM, or '' (STS-STORE-0079).
  databaseTlsCa: databaseTlsCa,
  // The client certificate the database connection presents (#2254), its
  // re-read, and how the connection authenticates, for `/admin/mode`.
  databaseTlsClient: databaseTlsClient,
  refreshDatabaseCertificate: refreshDatabaseCertificate,
  databaseCredential: databaseCredential,
  // What `status()` says of the database, asked without an open store, for
  // `tests/database_client_certificate.js`.
  describeDatabase: describeDatabase,
  MODES: MODES,
  mode: mode,
  /**
   * Returns the mode `start()` actually ran in.
   * @returns 'memory', 'ldif', 'postgres' or 'mariadb'
   */
  activeMode: function () {
    log.debug("Entering activeMode().");
    log.debug("Leaving activeMode().");
    return activeMode;
  },
  enabled: enabled,
  dataDir: dataDir,
  setDirectory: setDirectory,
  // A windowed worker handed out directory entries (#349): see the block
  // above directoryTouched().
  directoryTouched: directoryTouched,
  /**
   * The directory bridge's figures in a windowed worker (#349), or null.
   * @returns `SyncQuery.stats()`, or null
   */
  directoryBridgeStats: function () {
    log.debug("Entering directoryBridgeStats().");
    log.debug("Leaving directoryBridgeStats().");
    return bridge ? bridge.stats() : null;
  },
  start: start,
  stop: stop,
  releaseOrigin: releaseOrigin,
  // A drain's wait on this process's own flush (#1934's follow-up).
  ownFlushInFlight: ownFlushInFlight,
  settleOwnFlush: settleOwnFlush,
  // From inside an open unit, released first (#1590 P4a); the flush the
  // write timer starts runs outside every unit.
  flush: function () {
    log.debug("Entering the exported flush().");
    writeScope.handOver(writeScope.current());
    log.debug("Leaving the exported flush().");
    return flush();
  },
  // A create's claims, given back in the transaction that commits it (#628);
  // see the note above `releaseClaimsAtCommit()`.
  releaseClaimsAtCommit: releaseClaimsAtCommit,
  flushWhenReleased: flushWhenReleased,
  // A directory write's compare, decided by the store (#2503); see the note
  // above `guardDirectoryWrite()`.
  guardDirectoryWrite: guardDirectoryWrite,
  directoryChanged: directoryChanged,
  realmsChanged: realmsChanged,
  configChanged: configChanged,
  mintedChanged: mintedChanged,
  // The minted half, for `server.js`'s third startup step. It is re-exported
  // rather than required over there directly so that `server.js` has ONE
  // persistence module to talk to, which is what it has always had.
  /**
   * Restores the minted rows from the store, the third startup step.
   * @returns `persistence_minted.restore()`'s promise
   */
  restoreMinted: function () {
    log.debug("Entering restoreMinted().");
    log.debug("Leaving restoreMinted().");
    return minted.restore();
  },
  // THE MINTED FLUSH, for `common/request_worker.ts`'s commit-before-answer.
  // The store's flush and this one are two schedulers, and a caller that
  // awaited only the first would leave everything this service MINTS exactly
  // as racy as it was — which is most of what a browser flow writes.
  /**
   * Flushes the minted rows and waits for the keystore's queued writes.
   * @returns a promise of the minted flush's answer
   */
  flushMinted: function () {
    log.debug("Entering flushMinted().");
    // From inside an open unit: released first, as commitThrough() says.
    writeScope.handOver(writeScope.current());
    log.debug("Leaving flushMinted().");
    // AND THE KEYSTORE'S QUEUED ROWS (2026-09-14, #46). A signing key set or
    // a certificate authority written by a request is a write another node
    // must see before the response reaches it — a SCEP RA certificate issued
    // by GetCACert on A and used by PKIOperation on B is exactly that — so
    // commit-before-answer waits for them too. `minted.flush()`'s answer is
    // the one returned; the keystore reports its own failures.
    return Promise.all([
      minted.flush(),
      typeof keystore.settleAll === 'function' ? keystore.settleAll() : null
    ]).then(function (both) {
      return both[0];
    });
  },
  // THE STORE `cluster/cluster_claims.js` AND `cluster/cluster_secrets.ts`
  // WORK AGAINST (2026-09-14, #46): the open driver when it can hold an atomic
  // claim and a shared secret — postgres — and null otherwise, which those
  // modules answer from this process's memory. Handed over rather than
  // reached for, so that neither module needs to know which drivers exist.
  /**
   * Returns the open driver when it can hold atomic claims and shared secrets.
   * @returns the postgres driver, or null
   */
  clusterStore: function () {
    log.debug("Entering clusterStore().");
    if (!enabled() || !driver || typeof driver.claimOnce !== 'function') {
      log.debug("Leaving clusterStore(). None.");
      return null;
    }
    log.debug("Leaving clusterStore().");
    return driver;
  },
  // ---------------------------------------------------------------------
  // WHAT THIS PROCESS HAS WRITTEN, AS A POSITION, AND A WAIT FOR ITS COMMIT
  // (2026-09-14, #46), for cluster/cluster_barrier.js's rule 2. A request
  // reads the position when it arrives and again when it answers; if it moved,
  // `commitThrough()` resolves once the flush that covers the second reading
  // has settled — since #877 that may be a second minted flush of keys the
  // older one does not hold, so the wait is not the previous flush's SQL —
  // with an array of the answers, any of which may carry
  // `error`. The keystore's queued rows have no generation, so a request that
  // answers while any are queued waits for all of them, as it always did.
  // ---------------------------------------------------------------------
  /**
   * Returns how far this process's writes have got, as a position.
   * @returns `{ directory, minted, observed }` generation counters
   */
  writeGeneration: function () {
    log.debug("Entering writeGeneration().");
    log.debug("Leaving writeGeneration().");
    // `observed` is the part of `minted` that was a tally rather than a write
    // (`persistence_minted.js`, `observedGeneration`); the barrier subtracts
    // it.
    return { directory: dirGeneration, minted: minted.generation(),
             observed: typeof minted.observedGeneration === 'function'
               ? minted.observedGeneration() : 0 };
  },
  /**
   * Tells whether the keystore has queued writes not yet in the store.
   * @returns true when keys are pending
   */
  keysPending: function () {
    log.debug("Entering keysPending().");
    log.debug("Leaving keysPending().");
    return enabled() && typeof keystore.pendingWrites === 'function' &&
      !!keystore.pendingWrites();
  },
  /**
   * Waits until every write up to a position is committed to the store.
   * @param target - a `writeGeneration()` answer; defaults to the current one
   * @param since - optional: the `writeGeneration()` answer when the work
   *   arrived. A minted save taken at or below it holds nothing that work
   *   wrote and is not waited for; without it every older minted save still
   *   out is (#1923, `persistence_minted.flushThrough()`)
   * @param writes - optional: the work's `write_scope.record()`; what the
   *   store dropped of its keys is answered as `{ written: true, lost }`
   * @returns a promise of an array of the flush answers, any of which may carry
   * `error`
   */
  commitThrough: function (target, since, writes) {
    log.debug("Entering commitThrough().");
    // A WAIT FROM INSIDE AN OPEN UNIT HANDS IT OVER (#1590 P4a): the
    // caller wants its writes in the store, and the flush holds them until
    // it is. Its rows are noted again at a fresh generation, so a target
    // read before that is raised to cover them.
    const released = writeScope.handOver(writeScope.current());
    const wanted = target && !released ? target
      : { directory: Math.max(dirGeneration,
                              Number(target && target.directory) || 0),
          minted: Math.max(minted.generation(),
                           Number(target && target.minted) || 0) };
    // Each part's wait, for the `COMMIT through` timer (2026-10-22, #820):
    // a response's commit hold measured three times the minted flush, and
    // nothing said which of these it was waiting on.
    const began = Date.now();
    const parts = { directory: 0, minted: 0, keys: 0 };
    const timed = function (name, promise) {
      return Promise.resolve(promise).then(function (answer) {
        parts[name] = Date.now() - began;
        return answer;
      });
    };
    const waits = [
      timed('directory', directoryThrough(Number(wanted.directory) || 0)),
      // A minted flush started HERE is not inside flush(), whose tail arms
      // the retry, so its failure arms it here (#351).
      timed('minted', minted.flushThrough(Number(wanted.minted) || 0,
        since ? Number(since.minted) || 0 : 0))
        .then(function (answer) {
          if (answer && answer.error) {
            retryAfterFailure('a minted write a response waited for failed');
          }
          return answer;
        })
    ];
    // A KEY ROW WHOSE LAST WRITE FAILED is tried again now rather than at the
    // retry's backoff: a request held for the backlog (the barrier's rule for
    // a writing method) must wait for THAT write too, and the wait below only
    // sees rows that are queued.
    if (typeof keystore.failing === 'function' && keystore.failing() &&
        typeof keystore.retryFailed === 'function') {
      keystore.retryFailed();
    }
    if (typeof keystore.pendingWrites === 'function' &&
        keystore.pendingWrites() && typeof keystore.settleAll === 'function') {
      // AND A KEY ROW THAT FAILED IS A FAILURE (#351). The outcomes were
      // dropped — "the keystore reports its own failures" — so a realm whose
      // signing keys never reached the store was answered as created, and
      // generated different keys at the next restart. Now the outcome's
      // `error` is this wait's answer, like the two flushes'.
      waits.push(timed('keys', keystore.settleAll()).then(function (all) {
        const failed = (all || []).filter(function (one) {
          return one && one.ok === false && one.error;
        });
        if (!failed.length) {
          return null;
        }
        retryAfterFailure('a key row a response waited for failed');
        return { written: false, error: 'the key store could not write ' +
                 failed.length + ' row(s): ' + failed.map(function (one) {
                   return one.error;
                 }).join('; ') };
      }));
    }
    log.debug("Leaving commitThrough().");
    return Promise.all(waits).then(function (answers) {
      requestPhases.record('COMMIT through', {
        directory: parts.directory, minted: parts.minted, keys: parts.keys,
        total: Date.now() - began });
      // WHAT THE ISOLATION DROPPED OF THIS WORK'S OWN WRITES (#1590's
      // smaller option): the keys `writes` recorded, asked when every wait
      // has resolved. An answer carrying `lost` and no `error` is not
      // retried — the value can never commit.
      const lost = writeScope.lostFor(writes || null);
      if (lost.length) {
        answers.push({ written: true, lost: lost });
      }
      // And what it changed of an entry that is no longer the store's
      // (#3327): not stored, and it can be sent again.
      const replaced = writeScope.replacedFor(writes || null);
      if (replaced.length) {
        answers.push({ written: true, replaced: replaced });
      }
      return answers;
    });
  },
  // ---------------------------------------------------------------------
  // ANSWER AFTER COMMIT (2026-09-29, #351) — whether this process's store is
  // one a response waits for. A DATABASE: its transaction is the durable
  // moment, a commit is milliseconds, and a response sent before it is an
  // acknowledgement the process can lose (a SIGKILL, an OOM kill, a worker
  // that exits on a lost origin — testidp lost ~600 acknowledged deletes
  // that way). NOT `ldif`: its unit of writing is a whole file on a
  // `persistence.writeDelay` debounce, and waiting for it would put 1.5 s on
  // every write for a store that is a development convenience. NOT memory,
  // which has nothing to wait for. Nor while restoring or stopped.
  // `cluster/cluster_barrier.js` and its LDAP wrapper ask it.
  // ---------------------------------------------------------------------
  answersAfterCommit: answersAfterCommit,
  // A block claim's fence across the minted flush that publishes under it
  // (#884). See the block above holdClaimFence().
  holdClaimFence: holdClaimFence,
  endClaimFence: endClaimFence,
  claimFences: claimFences,
  claimFenceDropped: claimFenceDropped,
  // ---------------------------------------------------------------------
  // A WRITE THAT WAS TRIED AND REFUSED AND HAS NOT LANDED SINCE (#351): a
  // directory flush that failed and nothing after it committed, a minted
  // journal holding keys a failed write put back, a key row whose write
  // failed. The barrier holds a WRITING request (by method or operation)
  // for it even when that request changed nothing itself — the retry of a
  // DELETE answered 503 finds the entry gone from memory and writes nothing,
  // and answering its 404 at once would report as done a delete the store
  // does not hold yet.
  // ---------------------------------------------------------------------
  commitBacklog: commitBacklog,

  // Whether anything this process has changed is not yet committed, for the
  // cluster barrier's commit-before-respond. See cluster/cluster_barrier.js.
  /**
   * Tells whether anything this process changed is not yet committed.
   * @returns true when writes are pending
   */
  pendingWrites: function () {
    log.debug("Entering pendingWrites().");
    log.debug("Leaving pendingWrites().");
    return enabled() && !restoring &&
      (directoryDirty || realmsDirty || configDirty || !!timer ||
       !!flushing || minted.dirty() ||
       (typeof keystore.pendingWrites === 'function' &&
        keystore.pendingWrites()));
  },
  // THE SEQUENCE THIS PROCESS'S LAST COMMIT REACHED, for
  // `common/request_worker.ts`'s commit announcement. It is the STORE's answer
  // and not this process's `applied`: what a reader has to wait for is the
  // sequence the write actually landed at, which only the store knows.
  // Whether this process has written any change rows — read either side of a
  // flush to tell "I wrote" from "I had nothing to write", with no query.
  // ---------------------------------------------------------------------
  // THE DATABASE METRICS, for `/admin/database` (2026-09-11).
  //
  // **A ROUTER AND NOT A COLLECTOR.** Every statement, every catch and every
  // number is `persistence_postgres.js`'s, because that module owns the pool
  // and the console must not: a connection string is a credential and `pg` is
  // a dependency only one mode needs. What this adds is the answer for the
  // modes that have no database — which is most of them, and which has to be
  // a SENTENCE rather than an empty object.
  //
  // **THE THREE "NO" ANSWERS ARE KEPT APART ON PURPOSE.** A page that showed
  // one blank table for all of them would be useless in exactly the moment
  // somebody opens it: *this service is not configured for a database*,
  // *it is, and the driver never opened one* and *it opened one and this
  // build of the driver has no metrics* are three different things to do
  // something about, and only the second is a fault.
  // ---------------------------------------------------------------------
  /**
   * Collects the database metrics `/admin/database` draws.
   *
   * Answers with `available: false` and a reason when the mode has no
   * database, no store is open, or the driver has no metrics.
   * @param _options - unused
   * @returns a promise of the driver's metrics report, with the declared schema
   * version and objects added
   */
  databaseMetrics: function (_options) {
    log.debug('Entering databaseMetrics().');
    const configured = mode();
    if (!storeModes.isDatabase(configured)) {
      log.debug('Leaving databaseMetrics(). Not a database mode.');
      return Promise.resolve({
        ok: false, available: false, mode: configured,
        why: require('../common/server_prose').fill(DATABASE_WHY.notPostgres,
                                                     { mode: configured })
      });
    }
    if (!driver || !enabled()) {
      log.debug('Leaving databaseMetrics(). No open driver.');
      return Promise.resolve({
        ok: false, available: false, mode: configured,
        why: DATABASE_WHY.noStore
      });
    }
    if (typeof driver.metrics !== 'function') {
      log.debug('Leaving databaseMetrics(). The driver has none.');
      return Promise.resolve({
        ok: false, available: false, mode: configured,
        why: DATABASE_WHY.noMetrics
      });
    }
    log.debug("Leaving databaseMetrics().");
    return driver.metrics({
      timeoutMs: Number(config.value('persistence.metricsTimeoutMs'))
    }).then(function (report) {
      report.available = true;
      report.mode = configured;
      // The target, from the ONE function that already parses a connection
      // string without printing the password in it. A second reading here
      // would be a second chance to get that wrong.
      report.target = describeDatabase();
      // **THE SCHEMA IS NOT REPORTED HERE AND THERE IS NO SETTING FOR IT.**
      // The first version of this read `persistence.databaseSchema`, which
      // does not exist — `config.value()` THROWS for a key it does not know,
      // so that line would have failed every call on the one mode this
      // function is for. The schema is chosen by the `search_path` in the
      // connection string (or by the database's own default), which means the
      // only honest answer is the SERVER's: the `server` probe asks
      // `current_schema()`, and that is what every schema probe below it
      // actually scoped to.
      // **REQUIRED LAZILY, LIKE THE DRIVER ITSELF.** That module pulls in
      // Knex, and with it `pg`, at create() time (#326), and this file is
      // required by every process that loads the protocol stack — including
      // the ones running in `memory` mode, which must not be stopped by a
      // missing optional dependency. By the time this line runs the driver is open, so it is
      // a cache hit.
      //
      // What crosses is the DECLARED schema: the version the driver expects
      // and the objects it would create. The page reads them against what is
      // actually in the database, which is the one drift check on that page
      // that nothing else in this service makes — `tests/postgres_schema.js`
      // compares the driver against `postgres/schema.sql`, and neither of
      // them compares either against a running server.
      // MariaDB's declared schema is its own module's (#677).
      const declared = activeMode === 'mariadb'
        ? require('./schema_mariadb') : require('./persistence_postgres');
      report.schemaVersion = declared.SCHEMA_VERSION;
      report.declaredObjects = declared.SCHEMA_OBJECTS.map(function (one) {
        return one.name;
      });
      log.debug('Leaving databaseMetrics(). ok=' + report.ok);
      return report;
    });
  },

  /**
   * Whether the store would refuse an entry at this DN key, BEFORE anything
   * is created (#677). On MariaDB a DN key holds at most
   * `schema_mariadb.LIMITS.dnKey` characters and a realm id
   * `LIMITS.realm` (InnoDB's key limit); an entry over them would be refused
   * at the flush, after it was already in memory, and every later flush that
   * carried it with it. PostgreSQL has no such limit: the answer there, and
   * in memory and ldif mode, is always null.
   *
   * @param realmId - the realm the entry would be in
   * @param dnKey - its normalised DN
   * @returns the refusal's sentence, or null
   */
  dnKeyRefusal: function (realmId, dnKey) {
    log.debug("Entering dnKeyRefusal().");
    log.debug("Leaving dnKeyRefusal().");
    return dnKeyRefusalFor(activeMode, realmId, dnKey);
  },

  // The same question for a mode named, for `tests/directory_long_dn.js`.
  dnKeyRefusalFor: dnKeyRefusalFor,

  /**
   * Returns how many change-log rows this process has written.
   * @returns the count, or 0 when the driver keeps none
   */
  changeRowsWritten: function () {
    log.debug("Entering changeRowsWritten().");
    if (!driver || typeof driver.changeRowsWritten !== 'function') {
      log.debug("Leaving changeRowsWritten().");
      return 0;
    }
    log.debug("Leaving changeRowsWritten().");
    return driver.changeRowsWritten();
  },

  /**
   * Returns the change log's latest sequence number.
   * @returns a promise of the sequence, or 0 when nothing is persisted
   */
  latestChangeSeq: function () {
    log.debug("Entering latestChangeSeq().");
    if (!enabled() || !driver || typeof driver.latestChangeSeq !== 'function') {
      log.debug("Leaving latestChangeSeq().");
      return Promise.resolve(0);
    }
    log.debug("Leaving latestChangeSeq().");
    return Promise.resolve(driver.latestChangeSeq()).then(function (seq) {
      return Number(seq) || 0;
    });
  },
  /**
   * Returns `persistence_minted.status()`.
   * @returns the minted persistence report
   */
  mintedStatus: function () {
    log.debug("Entering mintedStatus().");
    log.debug("Leaving mintedStatus().");
    return minted.status();
  },
  coordinate: coordinate,
  /**
   * Says whether this process is hearing the GLOBAL tier's changes: that
   * tier's own log where there is one, and the store's one log otherwise.
   * @returns `persistence_replication.hearing()`'s answer
   */
  globalChangesHeard: function () {
    log.debug("Entering globalChangesHeard().");
    log.debug("Leaving globalChangesHeard().");
    return (globalReplication || replication).hearing();
  },
  /**
   * Returns `persistence_replication.status()`.
   * @returns the coordination report
   */
  replicationStatus: function () {
    log.debug("Entering replicationStatus().");
    log.debug("Leaving replicationStatus().");
    return replication.status();
  },
  // THE READ BARRIER, for `common/request_pool.js`. Re-exported here rather
  // than reached for directly so that a caller has ONE persistence module to
  // talk to — the same reason restoreMinted() is re-exported above.
  /**
   * Waits until everything committed before the call is applied here.
   * @returns `persistence_replication.syncNow()`'s promise
   */
  // #626: what this process committed by kind, and another's directory
  // rows applied by key. See committedChangesSince().
  committedChangeMark: committedChangeMark,
  committedChangesSince: committedChangesSince,
  applyStaleKeys: applyStaleKeys,
  syncNow: function () {
    log.debug("Entering syncNow().");
    log.debug("Leaving syncNow().");
    return replication.syncNow();
  },
  // THE SETTINGS GENERATION and the front process's two ways of catching up
  // on it. See THE SETTINGS GENERATION, above.
  /**
   * How many times a realm row or a setting has been marked changed in this
   * process: a request worker compares it across one request.
   * @returns the generation
   */
  settingsGeneration: function () {
    log.debug("Entering settingsGeneration().");
    log.debug("Leaving settingsGeneration().");
    return settingsGen;
  },
  /**
   * Waits until every realm and settings change committed before the call is
   * applied here: the cell's log, and the global tier's where the store is
   * tiered (a realm's row and its overrides are global).
   * @returns a promise of `{ caughtUp, coordinating }`, never rejected
   */
  syncSettingsNow: function () {
    log.debug("Entering syncSettingsNow().");
    const pulls = [replication.syncNow()];
    if (globalReplication) {
      pulls.push(globalReplication.syncNow());
    }
    log.debug("Leaving syncSettingsNow().");
    return Promise.all(pulls).then(function (states) {
      return {
        caughtUp: states.every(function (one) {
          return !one || one.caughtUp !== false ||
                 one.coordinating === false;
        }),
        coordinating: states.some(function (one) {
          return !!one && one.coordinating !== false;
        })
      };
    });
  },
  /**
   * Wakes this process's change-log pulls now, for a worker's committed
   * settings save. Coalesces into a pull in flight; arms no timer.
   */
  nudgeSettingsPull: function () {
    log.debug("Entering nudgeSettingsPull().");
    replication.wake();
    if (globalReplication) {
      globalReplication.wake();
    }
    log.debug("Leaving nudgeSettingsPull().");
  },
  status: status
};

// WHAT A UNIT IS COMMITTED WITH BEFORE A REMOTE CALL (#1590): the same wait
// a response makes, where the store is one a response waits for. A wait made
// with a unit reads what the store dropped of it; with none it covers
// whatever this process has pending.
writeScope.setCommitter(async function commitForRemoteCall(rec) {
  log.debug("Entering commitForRemoteCall().");
  const out = { failed: [], lost: [] };
  if (answersAfterCommit()) {
    const answers = await module.exports.commitThrough(
      module.exports.writeGeneration(), null, rec);
    (answers || []).forEach(function (one) {
      if (one && one.error) {
        out.failed.push(String(one.error));
      }
      Array.prototype.push.apply(out.lost, (one && one.lost) || []);
      Array.prototype.push.apply(out.failed, (one && one.replaced) || []);
    });
  }
  log.debug("Leaving commitForRemoteCall(). " + out.failed.length +
            " failed, " + out.lost.length + " lost.");
  return out;
});
