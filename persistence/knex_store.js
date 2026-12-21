// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence/knex_store.js
//
// ===========================================================================
// THE ONE DOOR TO POSTGRESQL (#326, 2026-10-19): Knex, and nothing else.
//
// Phase 2 of the database-layer decision made on #94 (rcbj, 2026-09-28):
// Knex is this service's one database access layer. Every connection this
// service makes to its own store — the driver's write pool and read pool,
// its liveness connection and its LISTEN connection, the directory bridge's
// thread, `bulk_import.js` and `cell_convert.js`, and the tests that open a
// database beside the service — is made HERE, by a Knex instance. `pg` is
// Knex's PostgreSQL driver and nothing else requires it (the done condition
// of #326; `tests/knex_store.js` holds it).
//
// **WHAT KNEX OWNS**: the driver (`pg`, loaded by Knex's dialect), the pool
// (tarn, through Knex's `acquireConnection()` / `releaseConnection()`), how
// a connection is made and validated and destroyed (the dialect's
// `acquireRawConnection()` / `destroyRawConnection()`), and the error
// listener every connection it makes carries.
//
// **WHAT IT DOES NOT OWN: THE STATEMENT TEXT, OR ITS BINDINGS.** Every
// statement this service sends is node-postgres `$1`…`$n` text — with
// `$n::type`, `ANY($n::text[])`, `unnest($n::jsonb[])` — and several hold a
// `?` that is PostgreSQL's, not a binding: the jsonb existence operators
// `?` and `?|` and a jsonpath filter's `?` (`directory_queries.js`'s asked
// names and holders, `classesUnder()`, the count trigger, `resealSealed()`).
// `knex.raw(sql, bindings)` counts `?` as its own placeholders: handed
// `$n` text and an array it refuses ("Expected N bindings, saw 0"), and a
// literal `?` it reads as a binding (`??` as an identifier) unless escaped
// `\?`. Rewriting 186 statements' placeholders to `?`, and escaping every
// operator correctly, is a rewrite of the SQL — which the ticket rules out
// ("no change in behaviour") and four tests pin (`EXPLAIN` of the builders'
// text, the DDL against `postgres/schema.sql`, one generated DELETE).
//
// **SO A STATEMENT GOES TO THE CONNECTION KNEX HOLDS**, as text and values,
// exactly as it did to the connection `pg-pool` held: `query(text, values)`
// here is the dialect's own connection's `query()`, called on a connection
// Knex acquired from its pool and is given back. That is the decision #326's
// plan (`persistence/326-sql.md`, deleted with this change) made and the
// review of #678 asked to be deliberate about; `persistence/CLAUDE.md`
// (*Knex is the one door*) is where it is argued for a reader. A query
// BUILDER is not used anywhere, and none is to be added by analogy: a
// builder that emits different SQL is a behaviour change, and every
// statement here is PostgreSQL's own (ON CONFLICT, RETURNING, FOR UPDATE,
// LISTEN, `pg_advisory_xact_lock`, jsonb, the `pg_stat` probes).
//
// **TRANSACTIONS STAY `BEGIN` / `COMMIT` ON ONE HELD CONNECTION**, for the
// same reason — Knex's `transaction()` runs its statements through the same
// `?` binder — and because the driver's flush is one transaction that
// records its change rows inside it and NOTIFYs only after COMMIT, which a
// held connection says outright.
//
// **NO ORM-LEVEL CACHE (rcbj on #326).** Nothing here remembers a row. Every
// cache stays in `common/cache_registry.js`, where the change log
// invalidates it across nodes; one below it would serve stale rows on other
// nodes. This module holds connections and nothing they returned.
//
// What carried over from `pg-pool`, each argued where it is:
//
//   * the LAZY REQUIRE — `knex` (and through it `pg`) is loaded by
//     `openPool()`, never by requiring this file, so `memory` and `ldif`
//     never need either package (`loadKnex()`);
//   * a CHECKED-OUT connection's errors — Knex's dialect gives every
//     connection a permanent `'error'` listener, so a database restarted
//     under a borrowed connection cannot be the process exit
//     `guardClient()` was written for (`persistence/CLAUDE.md`); the
//     driver's `guardClient()` still reports one (STS-STORE-0031);
//   * an IDLE connection's errors — reported to the pool's `'error'`
//     listeners, as `pg-pool`'s were (`watchIdle()`);
//   * a connection released WITH AN ERROR is not handed out again
//     (`giveBack()`);
//   * the bounds — a connection made within `connectionTimeoutMillis`, a
//     pool slot waited for no longer than that (`acquireTimeoutMillis`),
//     an idle connection closed after `idleTimeoutMillis`.
//
// The pool's reaper is tarn's own `setInterval`, running while the pool
// holds a connection and stopped when it is empty — a library's, in
// `node_modules`, which `tests/no_periodic_timers.js` does not read, and the
// same thing `pg-pool`'s per-client idle timers were. This module arms no
// timer: a dedicated connection that drops is opened again by the next
// statement or by the caller's own bounded retry, as before.
// ===========================================================================

const bunyan = require('bunyan');
const tls = require('tls');
const errorCodes = require('../common/error_codes');
// What each operation asks of the store, counted at this door (#1590 P0).
const storeMetrics = require('./store_metrics');

const log = bunyan.createLogger({ name: 'sts-knex-store' });

// What Knex's own logger says goes to this module's debug lines: the
// failures it reports ("Acquire connection error", "Connection Error") reach
// the caller as the rejected promise, and the caller logs those under its
// own error code — a second line at warn from the library would say the same
// thing twice, untagged.
const KNEX_LOG = {
  debug: function (message) {
    log.debug("Knex: " + String(message));
  },
  warn: function (message) {
    log.debug("Knex warned: " + String(message));
  },
  error: function (message) {
    log.debug("Knex errored: " + String(message));
  },
  deprecate: function (message) {
    log.debug("Knex deprecation: " + String(message));
  }
};

// How long a connection may take to be made, and a pool slot to be waited
// for, where a caller says nothing: `pg-pool`'s `connectionTimeoutMillis`
// as this service set it.
const PersistenceProperties = require('./properties');
const CONNECT_TIMEOUT_MS = PersistenceProperties.CONNECT_TIMEOUT_MS;
const IDLE_TIMEOUT_MS = PersistenceProperties.IDLE_TIMEOUT_MS;

// The text of Knex's own "no pool slot came free in time" error
// (`KnexTimeoutError`), which `timedOutWaiting()` recognises.
const ACQUIRE_TIMEOUT_TEXT = /Timeout acquiring a connection/i;

// A statement the server cancelled at a statement timeout: PostgreSQL's
// 57014, MariaDB's 1969 (#2220). Logged under its code where the pool's
// bound is in force, and passed on unchanged: the caller's own failure
// path (its code, a 503, a retried flush) is what decides what happens.
// No Entering/Leaving pair: once per failed statement.
function noteCancelled(pool, err) {
  if (!pool || !pool.statementMs || !err) {
    return;
  }
  if (err.code === '57014' || err.errno === 1969 ||
      err.code === 'ER_STATEMENT_TIMEOUT') {
    log.warn(errorCodes.tag('STS-STORE-0178') + 'persistence: a statement ' +
             'was cancelled at its statement timeout (' + pool.statementMs +
             ' ms, persistence.statementTimeoutMs, unless it set its own): ' +
             String(err.message || err).slice(0, 200));
  }
}

// ---------------------------------------------------------------------------
// TWO ENGINES, ONE SHAPE (#677). The store's second engine is MariaDB, dialled
// by Knex's `mysql2` client. Everything above the layer was written against
// `pg`'s answer — `{ rows, rowCount }` from a promise — so a MariaDB answer is
// made into that shape HERE and nowhere else (`runOn()`): a result set is
// `{ rows, rowCount: rows.length }`, a write's header is `{ rows: [],
// rowCount: affectedRows, affectedRows, insertId }`.
//
// A MARIADB SESSION IS SET UP TO READ LIKE POSTGRESQL'S, once per connection
// (`MARIADB_SESSION`): UTC, READ COMMITTED (InnoDB's REPEATABLE READ would
// make a long transaction's plain reads stale where PostgreSQL's are not),
// and a strict SQL mode with `PIPES_AS_CONCAT` (so `||` concatenates, as
// every hand-written statement here means). NOT `NO_BACKSLASH_ESCAPES`,
// though it would make `ESCAPE '\'` read as it does in PostgreSQL: `mysql2`
// puts a statement's values into its text ON THE CLIENT and escapes a quote
// with a backslash, so under that mode every bound string holding a quote
// arrived with the backslash in it, and a JSON value failed its CHECK (found
// by `tests/cluster_portable.js` against MariaDB 11.8). A MariaDB statement
// that needs an escape character names it itself. `FOUND_ROWS` makes an
// UPDATE's count the rows it MATCHED, as PostgreSQL's is, not the rows whose
// value changed — a heartbeat in the same millisecond would otherwise read
// as a node that is not alive. Big integers come back as strings, as `pg`
// returns `bigint`.
// ---------------------------------------------------------------------------
const MARIADB_SESSION = [
  // Binary comparison of literals too, as PostgreSQL's is: `'A' = 'a'` is
  // false there, and true under MariaDB's default collation. NO PAD, as
  // every table is (`mariadb/CLAUDE.md`): under `utf8mb4_bin` `'a' = 'a '`
  // is true, and PostgreSQL holds them as two keys.
  'SET NAMES utf8mb4 COLLATE utf8mb4_nopad_bin',
  "SET time_zone = '+00:00'",
  'SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED',
  "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_DATE," +
    "NO_ENGINE_SUBSTITUTION,PIPES_AS_CONCAT,ERROR_FOR_DIVISION_BY_ZERO'"
];

/**
 * Which engine a set of settings dials: `engine` when given, otherwise the
 * connection string's scheme.
 *
 * @param settings - `{ engine?, connectionString? }`
 * @returns 'postgres' or 'mariadb'
 */
function engineOf(settings) {
  log.debug("Entering engineOf().");
  const named = settings && settings.engine;
  if (named === 'mariadb' || named === 'postgres') {
    log.debug("Leaving engineOf(). Named.");
    return named;
  }
  const url = String((settings && settings.connectionString) || '');
  log.debug("Leaving engineOf().");
  return /^(mariadb|mysql):/i.test(url) ? 'mariadb' : 'postgres';
}

/**
 * `mysql2`'s connection options from a `mariadb://user:password@host:port/db`
 * string (`mysql://` too), with the TLS the caller decided.
 *
 * @param settings - `{ connectionString, ssl, connectionTimeoutMillis }`
 * @returns the options
 */
function mariadbConnection(settings) {
  log.debug("Entering mariadbConnection().");
  const url = new URL(String(settings.connectionString || '')
    .replace(/^(mariadb|mysql):/i, 'http:'));
  const out = {
    host: url.hostname || 'localhost',
    port: Number(url.port) || 3306,
    user: decodeURIComponent(url.username || ''),
    password: decodeURIComponent(url.password || ''),
    database: decodeURIComponent((url.pathname || '/').slice(1)),
    charset: 'utf8mb4',
    timezone: 'Z',
    supportBigNumbers: true,
    bigNumberStrings: true,
    flags: ['FOUND_ROWS'],
    connectTimeout: Number(settings.connectionTimeoutMillis) || CONNECT_TIMEOUT_MS
  };
  if (settings.ssl) {
    out.ssl = settings.ssl === true ? {} : settings.ssl;
  }
  log.debug("Leaving mariadbConnection().");
  return out;
}

/**
 * One statement on one connection, answered in `pg`'s shape whatever the
 * engine.
 *
 * @param engine - 'postgres' or 'mariadb'
 * @param connection - the dialect's raw connection
 * @param text - the statement
 * @param [values] - its parameters
 * @returns a promise of `{ rows, rowCount, ... }`
 */
function runOn(engine, connection, text, values) {
  log.debug("Entering runOn().");
  if (engine !== 'mariadb') {
    log.debug("Leaving runOn(). PostgreSQL.");
    return connection.query(text, values);
  }
  log.debug("Leaving runOn(). MariaDB.");
  return new Promise(function (resolve, reject) {
    connection.query({ sql: String(text), values: values || [] },
                     function (err, answer) {
      if (err) {
        reject(err);
        return;
      }
      if (Array.isArray(answer)) {
        resolve({ rows: answer, rowCount: answer.length });
        return;
      }
      const header = answer || {};
      resolve({ rows: [], rowCount: Number(header.affectedRows) || 0,
                affectedRows: Number(header.affectedRows) || 0,
                insertId: header.insertId });
    });
  });
}

/**
 * Loads Knex, lazily: see the header. The message names both packages,
 * because "Cannot find module 'knex'" arriving out of an identity service
 * is a sentence with no obvious cause.
 *
 * @returns Knex's constructor
 */
function loadKnex() {
  log.debug("Entering loadKnex().");
  let loaded;
  try {
    loaded = require('knex');
  } catch (err) {
    log.debug("Caught in loadKnex(): " + ((err && err.message) || err));
    log.debug("Leaving loadKnex(). Not installed.");
    throw notInstalled(err);
  }
  log.debug("Leaving loadKnex().");
  return loaded && typeof loaded.knex === 'function' ? loaded.knex : loaded;
}

/**
 * The refusal for a missing `knex` or `pg`.
 *
 * @param err - what the require or Knex said
 * @returns the error, tagged STS-STORE-0028
 */
function notInstalled(err) {
  log.debug("Entering notInstalled().");
  log.debug("Leaving notInstalled().");
  return new Error(errorCodes.tag('STS-STORE-0028') +
                   'persistence.mode is "postgres" but the "knex" package, ' +
                   'or the "pg" package it dials PostgreSQL with, is not ' +
                   'installed (' + String((err && err.message) || err) +
                   '). Run `npm install` in this package, or use ' +
                   'persistence.mode=ldif, which needs nothing but a ' +
                   'directory to write in.');
}

/**
 * Whether an error is Knex's "no pool slot came free in time" — what
 * `pg-pool` said as "timeout exceeded when trying to connect", and what the
 * driver's maintenance passes wait out and try again (`maintenance()`).
 * A connection the DATABASE did not answer within the connect timeout is
 * not this: it is `pg`'s own error, propagated as the acquire's.
 *
 * @param err - the error
 * @returns true for a wait for a pool slot that timed out
 */
function timedOutWaiting(err) {
  log.debug("Entering timedOutWaiting().");
  log.debug("Leaving timedOutWaiting().");
  return !!err && (err.name === 'KnexTimeoutError' ||
                   ACQUIRE_TIMEOUT_TEXT.test(String(err.message || err)));
}

// ---------------------------------------------------------------------------
// A CONNECTION CHECKED OUT OF THE POOL: the shape `pg-pool` handed out —
// `query()`, `release(err)`, `on()`, `removeListener()` — because that is
// the shape the driver's transactions, `bulk_import.js` and
// `cell_convert.js` were written against, and the statements they run are
// unchanged. `release()` gives the connection back to KNEX; a second call is
// ignored, as a client released twice is a pool corrupted.
// ---------------------------------------------------------------------------
class StoreClient {
  /**
   * @param pool - the StorePool it came from
   * @param connection - the dialect's connection Knex acquired
   * @param [scope] - the operation it was asked for in
   *   (`store_metrics.js`), or null
   */
  constructor(pool, connection, scope) {
    log.debug("Entering StoreClient.constructor().");
    this.pool = pool;
    this.connection = connection;
    this.released = false;
    // COUNTED AGAINST THE OPERATION THAT ASKED FOR IT (#1590 P0), not the
    // one running when a statement is sent: another may run between awaits.
    this.scope = scope || null;
    this.lentAt = Date.now();
    log.debug("Leaving StoreClient.constructor().");
  }

  /**
   * One statement, `$n` text and its values, on the held connection.
   *
   * @param text - the statement
   * @param [values] - its parameters
   * @returns the dialect's result (`rows`, `rowCount`)
   */
  query(text, values) {
    log.debug("Entering StoreClient.query().");
    const pool = this.pool;
    storeMetrics.statement(this.scope, text);
    log.debug("Leaving StoreClient.query().");
    return runOn(pool.engine, this.connection, text, values)
      .catch(function (err) {
        noteCancelled(pool, err);
        throw err;
      });
  }

  on(event, fn) {
    log.debug("Entering StoreClient.on(). " + event);
    this.connection.on(event, fn);
    log.debug("Leaving StoreClient.on().");
    return this;
  }

  /**
   * Says that the borrower reset the session (`RESET ALL`, or MariaDB's
   * `max_statement_time` set back to 0), so the pool's statement bound
   * (`StorePool.boundStatements()`) is set on it again before it is next
   * lent (#2220).
   */
  sessionReset() {
    log.debug("Entering StoreClient.sessionReset().");
    // -1: no bound value, so the next lend sets the pool's again, 0 or not.
    this.connection.__stsStatementMs = -1;
    log.debug("Leaving StoreClient.sessionReset().");
  }

  removeListener(event, fn) {
    log.debug("Entering StoreClient.removeListener(). " + event);
    this.connection.removeListener(event, fn);
    log.debug("Leaving StoreClient.removeListener().");
    return this;
  }

  /**
   * Gives the connection back; with an error, it is never handed out again.
   *
   * @param [err] - why the borrower is giving it back broken, if it is
   */
  release(err) {
    log.debug("Entering StoreClient.release().");
    if (this.released) {
      log.debug("Leaving StoreClient.release(). Already released.");
      return;
    }
    this.released = true;
    storeMetrics.returned(this.scope, Date.now() - this.lentAt);
    this.pool.giveBack(this.connection, err);
    log.debug("Leaving StoreClient.release().");
  }
}

// ---------------------------------------------------------------------------
// A CONNECTION OF ITS OWN, OUTSIDE THE POOL — the LISTEN connection (a
// pooled one cannot hold a subscription: the pool hands it to the next
// caller), the liveness connection (a lease must not queue behind the
// writes), the directory bridge's thread, a test's connection beside the
// service. The shape is `pg.Client`'s — `on()`, `connect()`, `query()`,
// `end()` — and the connection is the dialect's, made by the SAME Knex
// instance as the pool it is asked of, so it dials the same database the
// same way: a listener with different TLS settings from the pool would be a
// second, weaker connection to the same store that nothing would report.
//
// Listeners given before `connect()` are attached the moment the connection
// exists, and Knex's own `'error'` listener is on it from before it
// connects, so no error is ever emitted with nobody listening.
// ---------------------------------------------------------------------------
class StoreConnection {
  /**
   * @param pool - the StorePool whose Knex instance dials it
   * @param [owned] - true when ending it also ends that pool (a connection
   *   opened by `openConnection()`, whose pool exists only for it)
   */
  constructor(pool, owned) {
    log.debug("Entering StoreConnection.constructor().");
    this.pool = pool;
    this.owned = !!owned;
    this.connection = null;
    this.listeners = [];
    this.ended = false;
    log.debug("Leaving StoreConnection.constructor().");
  }

  on(event, fn) {
    log.debug("Entering StoreConnection.on(). " + event);
    this.listeners.push({ event: event, fn: fn });
    if (this.connection) {
      this.connection.on(event, fn);
    }
    log.debug("Leaving StoreConnection.on().");
    return this;
  }

  /**
   * Dials, through the Knex instance's dialect.
   *
   * @returns this, connected
   */
  connect() {
    log.debug("Entering StoreConnection.connect().");
    const self = this;
    log.debug("Leaving StoreConnection.connect().");
    return this.pool.withLoginRetry(function () {
      return self.pool.knex.client.acquireRawConnection();
    }).then(function (connection) {
      if (self.ended) {
        // Ended while it was being dialled: closed at once, not kept.
        return self.pool.knex.client.destroyRawConnection(connection)
          .catch(function (e) {
            log.debug("Caught in a callback in StoreConnection.connect(): " +
                      ((e && e.message) || e));
          }).then(function () {
            throw new Error('the connection was ended while it was being ' +
                            'made');
          });
      }
      self.connection = connection;
      self.listeners.forEach(function (one) {
        connection.on(one.event, one.fn);
      });
      if (self.pool.engine !== 'mariadb') {
        return self;
      }
      // Outside the pool, so the pool's afterCreate did not run: the same
      // session setup here (MARIADB_SESSION).
      let chain = Promise.resolve();
      MARIADB_SESSION.forEach(function (statement) {
        chain = chain.then(function () {
          return runOn('mariadb', connection, statement, []);
        });
      });
      return chain.then(function () {
        return self;
      });
    });
  }

  /**
   * One statement, `$n` text and its values.
   *
   * @param text - the statement
   * @param [values] - its parameters
   * @returns the dialect's result
   */
  query(text, values) {
    log.debug("Entering StoreConnection.query().");
    if (!this.connection) {
      log.debug("Leaving StoreConnection.query(). Not connected.");
      return Promise.reject(new Error('the connection is not open'));
    }
    log.debug("Leaving StoreConnection.query().");
    return runOn(this.pool.engine, this.connection, text, values);
  }

  /**
   * Closes it. Never rejects: closing a connection that has already gone
   * is the expected case after a drop, and there is nothing to report.
   *
   * @returns when it is closed
   */
  end() {
    log.debug("Entering StoreConnection.end().");
    this.ended = true;
    const connection = this.connection;
    const self = this;
    this.connection = null;
    const closed = connection
      ? this.pool.knex.client.destroyRawConnection(connection)
      : Promise.resolve();
    log.debug("Leaving StoreConnection.end().");
    return Promise.resolve(closed).catch(function (e) {
      log.debug("Caught in StoreConnection.end(): " +
                ((e && e.message) || e));
    }).then(function () {
      return self.owned ? self.pool.end() : null;
    });
  }
}

// ---------------------------------------------------------------------------
// A POOL: one Knex instance over one database. The shape is `pg.Pool`'s —
// `query()`, `connect()`, `on('error')`, `end()` — plus `stats()` (the
// numbers `/admin/database` draws, which `pg-pool` kept as properties) and
// `dedicated()`.
// ---------------------------------------------------------------------------
class StorePool {
  /**
   * @param knex - Knex's constructor
   * @param settings - `{ connectionString, ssl, connectionTimeoutMillis }`,
   *   what the dialect's `pg.Client` is given (`dialOptions()` decides the
   *   TLS, once, in `persistence_postgres.js`)
   * @param options - `max` (connections), `idleTimeoutMillis`,
   *   `acquireTimeoutMillis` (the wait for a free connection, the connect
   *   timeout where it is not given)
   */
  constructor(knex, settings, options) {
    log.debug("Entering StorePool.constructor().");
    const self = this;
    const opts = options || {};
    const connectMs = Number(settings.connectionTimeoutMillis) > 0
      ? Number(settings.connectionTimeoutMillis) : CONNECT_TIMEOUT_MS;
    this.idleListeners = [];
    // The connections a borrower holds: an error on one of them is the
    // borrower's (`guardClient()`), not the pool's idle report.
    this.held = new Set();
    this.max = Number(opts.max) > 0 ? Number(opts.max) : 4;
    // WHAT A REFUSED LOGIN ASKS BEFORE ITS ONE RETRY (#2412): null until
    // `setLoginRecovery()`.
    this.loginRecovery = null;
    // THE STATEMENT BOUND (#2220): 0, none, until `boundStatements()`.
    this.statementMs = 0;
    // How long a caller waits for a free connection (#2220,
    // `persistence.poolWaitMs`): the connect timeout where it is not given,
    // which is what it always was.
    const waitMs = Number(opts.acquireTimeoutMillis) > 0
      ? Number(opts.acquireTimeoutMillis) : connectMs;
    // Which engine (#677): `pg` for PostgreSQL, `mysql2` for MariaDB.
    this.engine = engineOf(Object.assign({}, settings,
                                         { engine: opts.engine ||
                                                   settings.engine }));
    const mariadb = this.engine === 'mariadb';
    const pgSettings = Object.assign({}, settings);
    delete pgSettings.engine;
    // What `setConnectionString()` rebuilds the dialect's settings from
    // (#2220): the settings as given, and the connect timeout in force.
    this.settings = Object.assign({}, settings);
    this.connectMs = connectMs;
    try {
      this.knex = knex({
        client: mariadb ? 'mysql2' : 'pg',
        connection: mariadb
          ? mariadbConnection(Object.assign({}, settings,
                                            { connectionTimeoutMillis:
                                                connectMs }))
          : Object.assign(pgSettings, { connectionTimeoutMillis: connectMs }),
        log: KNEX_LOG,
        pool: {
          // Made on demand, as `pg-pool` made them: a process that never
          // writes holds no connection.
          min: 0,
          max: this.max,
          idleTimeoutMillis: Number(opts.idleTimeoutMillis) > 0
            ? Number(opts.idleTimeoutMillis) : IDLE_TIMEOUT_MS,
          // How long a caller waits for a slot: `pg-pool`'s
          // `connectionTimeoutMillis` bounded that wait too.
          acquireTimeoutMillis: waitMs,
          // A connection the database does not answer fails with `pg`'s own
          // connect timeout, which is the error a caller should see; tarn's
          // create timeout is set past it so that it never fires first.
          createTimeoutMillis: connectMs + 1000,
          // A failed connection fails the acquire waiting on it at once,
          // with the database's own reason, as `pg-pool` did.
          propagateCreateError: true,
          afterCreate: function (connection, done) {
            self.watchIdle(connection);
            if (!mariadb) {
              done(null, connection);
              return;
            }
            // A MariaDB session read like PostgreSQL's (MARIADB_SESSION).
            let chain = Promise.resolve();
            MARIADB_SESSION.forEach(function (statement) {
              chain = chain.then(function () {
                return runOn('mariadb', connection, statement, []);
              });
            });
            chain.then(function () {
              done(null, connection);
            }, function (err) {
              log.debug("Caught in afterCreate(): " +
                        ((err && err.message) || err));
              done(err, connection);
            });
          }
        }
      });
    } catch (err) {
      // Knex loads its dialect's driver as it is constructed, and says
      // "run npm install pg" when that fails.
      log.debug("Caught in StorePool.constructor(): " +
                ((err && err.message) || err));
      log.debug("Leaving StorePool.constructor(). Not installed.");
      throw notInstalled(err);
    }
    log.debug("Leaving StorePool.constructor().");
  }

  // -------------------------------------------------------------------------
  // A NEW PASSWORD FOR NEW CONNECTIONS (#2220). The database password is read
  // again from its secret store while the service runs, and a changed one
  // must reach the connections made AFTER it without a restart. Knex keeps
  // the dialect's settings as `client.connectionSettings` and dials every
  // new connection — pooled or dedicated (`StoreConnection`) — with what it
  // holds then, so replacing that object is the whole change: a connection
  // already open keeps its session (PostgreSQL and MariaDB do not end a
  // session when its role's password changes), and the next one made logs
  // in with the new password. It is the dialect's own settings object, as
  // the constructor would build it, never a function: a function would make
  // Knex resolve it lazily in the pool and not in `acquireRawConnection()`.
  // -------------------------------------------------------------------------
  /**
   * Dials every connection made from now on with another connection string —
   * the same database, a new password.
   *
   * @param connectionString - the string, already decided by `dialOptions()`
   */
  setConnectionString(connectionString) {
    log.debug("Entering StorePool.setConnectionString().");
    this.useSettings(Object.assign({}, this.settings,
                                   { connectionString:
                                       String(connectionString) }));
    log.debug("Leaving StorePool.setConnectionString().");
  }

  // A RENEWED CLIENT CERTIFICATE FOR NEW CONNECTIONS (#2254): the TLS
  // options replaced the way a connection string is, for the same reason
  // and with the same effect — Knex dials every connection made from now
  // on, pooled or dedicated, with the settings it holds then, and a
  // connection already open keeps its session.
  /**
   * Dials every connection made from now on with other TLS options — the
   * same database, a renewed client certificate.
   *
   * @param ssl - the `ssl` option, already decided by `dialOptions()`
   */
  setSsl(ssl) {
    log.debug("Entering StorePool.setSsl().");
    this.useSettings(Object.assign({}, this.settings, { ssl: ssl }));
    log.debug("Leaving StorePool.setSsl().");
  }

  // The one place the dialect's settings are rebuilt and handed to Knex:
  // `setConnectionString()` and `setSsl()` change one member each.
  useSettings(next) {
    log.debug("Entering StorePool.useSettings().");
    this.settings = next;
    const built = this.engine === 'mariadb'
      ? mariadbConnection(Object.assign({}, next,
                                        { connectionTimeoutMillis:
                                            this.connectMs }))
      : Object.assign({}, next, { connectionTimeoutMillis: this.connectMs });
    delete built.engine;
    this.knex.client.connectionSettings = built;
    log.debug("Leaving StorePool.useSettings().");
  }

  // -------------------------------------------------------------------------
  // A REFUSED LOGIN IS READ AGAIN AND TRIED ONCE MORE (#2412, ASVS 5.0.0
  // 13.3.4). The service rotates its own database password: the new one is
  // pushed to the secret store FIRST and the role changed after, so a
  // process that has not read it yet is refused on its next NEW connection
  // (open ones keep their sessions). `persistence.js` installs the recovery
  // — read the password again, and hand a changed one to this pool through
  // `setConnectionString()` — and a dial the database refused for its login
  // asks it, then tries ONCE more if the connection string moved meanwhile.
  // The caller never sees the window. A string that did not move is the
  // refusal it was (a wrong password stays wrong), and the retry is never
  // asked twice for one dial.
  // -------------------------------------------------------------------------
  /**
   * Installs what a refused login asks before its one retry.
   *
   * @param fn - `fn(err)`, a promise that settles once the password has been
   *   read again; null to remove it
   */
  setLoginRecovery(fn) {
    log.debug("Entering StorePool.setLoginRecovery().");
    this.loginRecovery = typeof fn === 'function' ? fn : null;
    log.debug("Leaving StorePool.setLoginRecovery().");
  }

  // One dial, and where the database refused its login, the recovery and
  // one more dial — only when the connection string moved.
  withLoginRetry(dial) {
    log.debug("Entering StorePool.withLoginRetry().");
    const self = this;
    const before = String(this.settings.connectionString || '');
    log.debug("Leaving StorePool.withLoginRetry().");
    return Promise.resolve().then(dial).catch(function (err) {
      if (!self.loginRecovery || !isLoginRefusal(err)) {
        throw err;
      }
      return Promise.resolve().then(function () {
        return self.loginRecovery(err);
      }).catch(function (e) {
        log.debug("Caught in StorePool.withLoginRetry(): " +
                  ((e && e.message) || e));
      }).then(function () {
        if (String(self.settings.connectionString || '') === before) {
          throw err;
        }
        log.info('persistence: the database refused a login with the ' +
                 'password held; it was read again and has changed, so the ' +
                 'connection is made once more with the new one.');
        return dial();
      });
    });
  }

  /**
   * Calls `fn(err)` whenever making a pooled connection fails — the way a
   * refused password shows itself (#2220).
   *
   * @param fn - the listener
   */
  onCreateFailure(fn) {
    log.debug("Entering StorePool.onCreateFailure().");
    const p = this.knex.client.pool;
    if (p && typeof p.on === 'function') {
      p.on('createFail', function (_eventId, err) {
        fn(err);
      });
    }
    log.debug("Leaving StorePool.onCreateFailure().");
  }

  // An idle connection's error goes to the pool's listeners, as `pg-pool`
  // emitted it on the pool. Knex's own listener has already marked the
  // connection disposed, so the next acquire destroys it and makes another.
  watchIdle(connection) {
    log.debug("Entering StorePool.watchIdle().");
    const self = this;
    connection.on('error', function (err) {
      if (self.held.has(connection)) {
        return;
      }
      self.idleListeners.forEach(function (fn) {
        fn(err);
      });
    });
    log.debug("Leaving StorePool.watchIdle().");
  }

  on(event, fn) {
    log.debug("Entering StorePool.on(). " + event);
    if (event === 'error') {
      this.idleListeners.push(fn);
    }
    log.debug("Leaving StorePool.on().");
    return this;
  }

  /**
   * A connection from Knex's pool, held until `giveBack()`.
   *
   * @returns the dialect's connection
   */
  acquire() {
    log.debug("Entering StorePool.acquire().");
    const self = this;
    log.debug("Leaving StorePool.acquire().");
    return this.withLoginRetry(function () {
      return self.knex.client.acquireConnection();
    }).then(function (connection) {
      self.held.add(connection);
      // A connection never bound is under no bound: nothing to set until
      // `boundStatements()` asks for one.
      if ((connection.__stsStatementMs || 0) === self.statementMs) {
        return connection;
      }
      return self.applyBound(connection);
    });
  }

  // -------------------------------------------------------------------------
  // A STATEMENT TIMEOUT ON ORDINARY QUERIES (#2220, ASVS 5.0.0 13.1.3).
  //
  // Set as the SESSION's default on each pooled connection, once, the first
  // time it is lent after the bound is set or changed — PostgreSQL's
  // `statement_timeout`, MariaDB's `max_statement_time` (in seconds) — so it
  // costs one statement per connection, not one per query. A statement past
  // it is cancelled by the server, which hands the connection back: a
  // timer here would abandon the promise and leave the statement running.
  //
  // THE HEAVY STATEMENTS ARE NOT UNDER IT, by where they run:
  //   * opening the store — the schema, its migrations, and the restore of
  //     every table into memory — runs before `persistence.start()` calls
  //     `boundStatements()`, on connections that carry no bound;
  //   * the online index builds and the LISTEN, liveness and bridge
  //     connections are `dedicated()` ones, outside the pool and outside
  //     the bound (and the liveness queries set their own, `SET LOCAL`);
  //   * the backfills run in batches of a few thousand rows, each a
  //     statement far inside a bound measured in minutes;
  //   * `bulk_import.js` and the tools open pools that are never bound.
  // A statement that sets its own (`SET LOCAL statement_timeout`, the
  // metrics page's `SET`) overrides it for itself.
  // -------------------------------------------------------------------------
  /**
   * Sets the statement bound every pooled connection is lent under.
   *
   * @param ms - milliseconds; 0 for none
   */
  boundStatements(ms) {
    log.debug("Entering StorePool.boundStatements(). " + ms);
    this.statementMs = Math.max(0, Math.floor(Number(ms) || 0));
    log.debug("Leaving StorePool.boundStatements().");
  }

  // The bound set on one connection before it is lent. A connection that
  // will not take it is given back broken and the acquire fails, as a
  // connection whose session cannot be set up fails (afterCreate).
  applyBound(connection) {
    log.debug("Entering StorePool.applyBound().");
    const self = this;
    const ms = this.statementMs;
    const sql = this.engine === 'mariadb'
      ? 'SET SESSION max_statement_time = ' + (ms / 1000)
      : 'SET statement_timeout = ' + ms;
    log.debug("Leaving StorePool.applyBound().");
    return runOn(this.engine, connection, sql, []).then(function () {
      connection.__stsStatementMs = ms;
      return connection;
    }, function (err) {
      log.debug("Caught in StorePool.applyBound(): " +
                ((err && err.message) || err));
      self.giveBack(connection, err);
      throw err;
    });
  }

  /**
   * A held connection back to Knex's pool. With an error it is marked the
   * way Knex's own error listener marks a dead one (`__knex__disposed`), so
   * Knex's validation refuses it at the next acquire and destroys it: a
   * connection whose statement failed, or whose session could not be reset,
   * is not handed to the next caller — `pg-pool`'s `release(err)`.
   *
   * @param connection - the dialect's connection
   * @param [err] - why it is not to be reused
   */
  giveBack(connection, err) {
    log.debug("Entering StorePool.giveBack().");
    this.held.delete(connection);
    if (err) {
      connection.__knex__disposed = connection.__knex__disposed || err;
    }
    this.knex.client.releaseConnection(connection);
    log.debug("Leaving StorePool.giveBack().");
  }

  /**
   * A connection checked out for several statements (a transaction).
   *
   * @returns a StoreClient
   */
  connect() {
    log.debug("Entering StorePool.connect().");
    const self = this;
    const scope = storeMetrics.current();
    const askedAt = Date.now();
    log.debug("Leaving StorePool.connect().");
    return this.acquire().then(function (connection) {
      storeMetrics.lent(scope, Date.now() - askedAt);
      return new StoreClient(self, connection, scope);
    });
  }

  /**
   * One statement on a pooled connection, given back when it answers; a
   * statement that fails gives it back broken (`pg-pool`'s `query()`).
   *
   * @param text - the statement
   * @param [values] - its parameters
   * @returns the dialect's result
   */
  query(text, values) {
    log.debug("Entering StorePool.query().");
    const self = this;
    const scope = storeMetrics.current();
    const askedAt = Date.now();
    log.debug("Leaving StorePool.query().");
    return this.acquire().then(function (connection) {
      const lentAt = Date.now();
      storeMetrics.lent(scope, lentAt - askedAt);
      storeMetrics.autocommit(scope);
      return Promise.resolve().then(function () {
        return runOn(self.engine, connection, text, values);
      }).then(function (result) {
        storeMetrics.returned(scope, Date.now() - lentAt);
        self.giveBack(connection);
        return result;
      }, function (err) {
        noteCancelled(self, err);
        storeMetrics.returned(scope, Date.now() - lentAt);
        self.giveBack(connection, err);
        throw err;
      });
    });
  }

  /**
   * A connection of its own, outside the pool, dialled the pool's way.
   *
   * @returns a StoreConnection, not yet connected
   */
  dedicated() {
    log.debug("Entering StorePool.dedicated().");
    log.debug("Leaving StorePool.dedicated().");
    return new StoreConnection(this, false);
  }

  /**
   * The pool's own numbers, which are this PROCESS's and in no catalog
   * view: connections open (made, being made), idle, callers waiting, the
   * bound.
   *
   * @returns `{ total, idle, waiting, max }`
   */
  stats() {
    log.debug("Entering StorePool.stats().");
    const p = this.knex.client.pool;
    if (!p) {
      log.debug("Leaving StorePool.stats(). Ended.");
      return { total: 0, idle: 0, waiting: 0, max: this.max };
    }
    log.debug("Leaving StorePool.stats().");
    return {
      total: p.numUsed() + p.numFree() + p.numPendingCreates(),
      idle: p.numFree(),
      waiting: p.numPendingAcquires(),
      max: this.max
    };
  }

  /**
   * Closes every connection, waiting for the held ones to come back.
   *
   * @returns when the pool is closed
   */
  end() {
    log.debug("Entering StorePool.end().");
    log.debug("Leaving StorePool.end().");
    return this.knex.destroy();
  }
}

/**
 * Says whether a connection error is the database refusing the login:
 * PostgreSQL's 28P01 (password) or 28000 (authorization), MariaDB's 1045.
 *
 * @param err - the error
 * @returns true for a refused login
 */
function isLoginRefusal(err) {
  log.debug("Entering isLoginRefusal().");
  const code = String((err && err.code) || '');
  log.debug("Leaving isLoginRefusal().");
  return code === '28P01' || code === '28000' ||
         code === 'ER_ACCESS_DENIED_ERROR' || Number(err && err.errno) === 1045;
}

/**
 * A pool over one database.
 *
 * @param settings - `{ connectionString, ssl, connectionTimeoutMillis }`
 * @param [options] - `max`, `idleTimeoutMillis`
 * @returns a StorePool
 */
function openPool(settings, options) {
  log.debug("Entering openPool().");
  const pool = new StorePool(loadKnex(), settings || {}, options || {});
  log.debug("Leaving openPool().");
  return pool;
}

/**
 * One connection over one database, with nothing else: a pool of its own
 * that never holds a connection, ended with it.
 *
 * @param settings - as `openPool()`'s
 * @returns a StoreConnection, not yet connected
 */
function openConnection(settings) {
  log.debug("Entering openConnection().");
  const connection = new StoreConnection(openPool(settings, { max: 1 }),
                                         true);
  log.debug("Leaving openConnection().");
  return connection;
}

// ---------------------------------------------------------------------------
// THE HOST CHECK A STORE CONNECTION MAKES, IN ONE PLACE (#951's review,
// 2026-11-13).
//
// `persistence_postgres.dialOptions()` decides what is checked of the
// server's certificate, and the directory bridge's thread
// (`common/sync_query_thread.ts`) dials with the same decision. A function
// cannot be posted to a thread, so the driver's `bridgeConnection()` posts
// the decision as DATA (`postableSsl()`) and the thread turns it back into
// options (`restoredSsl()`). Until this section the thread built its own
// hook beside the one `dialOptions()` installs, so a change to how the
// database's name is checked had two places to be made and one to be
// forgotten — and the forgotten one is the connection a review cannot see,
// on a thread, dialled by address. Both hooks are made HERE now:
//
//   * `hostCheck(host)` checks the certificate against the host from the
//     connection string, not the `localhost` `pg` leaves node for an
//     address. It calls `tls.checkServerIdentity` AT THE HANDSHAKE, so the
//     process-wide check `common/outbound_tls.ts` installs — RFC 9525's
//     names and the path rules (#201) — is what runs, in the thread exactly
//     as in the front process (the thread installs it before it dials).
//   * `chainOnlyCheck()` is libpq's verify-ca: the chain, and no name.
//
// A LEAF: node's `tls` only. The hooks are anonymous closures and log
// nothing, because they run on the driver's handshake.
// ---------------------------------------------------------------------------
/**
 * The hook that checks a database's certificate against the host named in
 * its connection string.
 *
 * @param host - the host from the connection string, without brackets
 * @returns a `checkServerIdentity` for node
 */
function hostCheck(host) {
  log.debug("Entering hostCheck().");
  const name = String(host);
  log.debug("Leaving hostCheck().");
  return function (_presented, cert) {
    return tls.checkServerIdentity(name, cert);
  };
}

/**
 * The hook for libpq's verify-ca: node checks the name whenever it verifies
 * the chain, and answering "no error" leaves out that check and only that.
 *
 * @returns a `checkServerIdentity` that checks nothing
 */
function chainOnlyCheck() {
  log.debug("Entering chainOnlyCheck().");
  log.debug("Leaving chainOnlyCheck().");
  return function () {
    return undefined;
  };
}

/**
 * Says a connection's `ssl` option as data a thread can be posted: the
 * hook as `checkHost` (the host it checks) or `hostnameUnchecked`.
 *
 * @param ssl - what `dialOptions()` answered as `ssl`
 * @returns the same decision with no function in it
 */
function postableSsl(ssl) {
  log.debug("Entering postableSsl().");
  if (!ssl || typeof ssl.checkServerIdentity !== 'function') {
    log.debug("Leaving postableSsl(). No hook.");
    return ssl;
  }
  /** @type {Record<string, unknown>} */
  const posted = { rejectUnauthorized: ssl.rejectUnauthorized };
  if (ssl.checkHost) {
    posted.checkHost = String(ssl.checkHost);
  } else {
    posted.hostnameUnchecked = true;
  }
  if (ssl.ca) {
    posted.ca = ssl.ca;
  }
  // The client certificate and key (#2254) cross as the anchors do: text.
  if (ssl.cert && ssl.key) {
    posted.cert = ssl.cert;
    posted.key = ssl.key;
  }
  if (ssl.stsOutboundVariant) {
    posted.stsOutboundVariant = ssl.stsOutboundVariant;
  }
  log.debug("Leaving postableSsl().");
  return posted;
}

/**
 * Turns what `postableSsl()` posted back into the options the driver's own
 * pools dial with: the same hook, the trust anchors, the store's row of the
 * outbound gate.
 *
 * @param posted - the posted `ssl` option
 * @returns node's `ssl` option, or what was posted when it named no hook
 */
function restoredSsl(posted) {
  log.debug("Entering restoredSsl().");
  if (!posted || (posted.hostnameUnchecked !== true && !posted.checkHost)) {
    log.debug("Leaving restoredSsl(). No hook.");
    return posted;
  }
  /** @type {Record<string, unknown>} */
  const restored = { rejectUnauthorized: posted.rejectUnauthorized };
  if (posted.checkHost) {
    restored.checkHost = String(posted.checkHost);
    restored.checkServerIdentity = hostCheck(String(posted.checkHost));
  } else {
    restored.checkServerIdentity = chainOnlyCheck();
  }
  if (posted.ca) {
    restored.ca = posted.ca;
  }
  if (posted.cert && posted.key) {
    restored.cert = posted.cert;
    restored.key = posted.key;
  }
  if (posted.stsOutboundVariant) {
    restored.stsOutboundVariant = posted.stsOutboundVariant;
  }
  log.debug("Leaving restoredSsl().");
  return restored;
}

module.exports = {
  openPool: openPool,
  openConnection: openConnection,
  hostCheck: hostCheck,
  chainOnlyCheck: chainOnlyCheck,
  postableSsl: postableSsl,
  restoredSsl: restoredSsl,
  timedOutWaiting: timedOutWaiting,
  isLoginRefusal: isLoginRefusal,
  engineOf: engineOf,
  MARIADB_SESSION: MARIADB_SESSION
};
