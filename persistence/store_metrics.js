// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence/store_metrics.js
//
// ---------------------------------------------------------------------------
// WHAT A WRITE COSTS THE STORE, COUNTED (#1590 phase 0, ASVS 5.0.0 2.3.3).
//
// #1590 moves every write a flush makes into ONE transaction (its design,
// section 2), and argues from the code that this lowers the transactions and
// round trips a flush and a key row cost, at the price of holding a key row's
// lock for longer. That argument is reasoned, not measured; this module is
// the measurement, taken before anything changes so that phase 4 has a
// baseline to be held to.
//
// **WHAT IS COUNTED.** Every connection the write pool, the read pool and the
// tally pool lend (`knex_store.js`'s `StorePool`, which is the one door both
// engines go through, so PostgreSQL and MariaDB are counted by the same
// lines), and on each one:
//
//   * a ROUND TRIP for every statement sent;
//   * a TRANSACTION for every `BEGIN` / `START TRANSACTION`, and an
//     AUTOCOMMIT for a statement the pool runs on a connection of its own
//     (`pool.query()`), which is a transaction the server opens and commits
//     around one statement;
//   * the CONNECTION-HOLD time, from the moment the pool lent the connection
//     to the moment it was given back, and the WAIT for the pool to lend it;
//   * a RETRY for every transaction run again after a deadlock, a
//     serialization failure or (MariaDB) a lock-wait timeout.
//
// **WHO IT IS COUNTED AGAINST** is the operation the connection was asked
// for in, carried by AsyncLocalStorage from `measure()`:
//
//   * `flush` — one `persistence.flush()`: the realm, settings and directory
//     transactions and the minted write it ends with;
//   * `mintedFlush` — one minted write sent to the driver (`saveMinted()`),
//     whether a flush or one of `flushMinted()`'s other callers sent it;
//   * `keyRow` — one write of a `sts_keys` row (`saveKeys()`, `mergeKeys()`,
//     `deleteKeys()`). Since #1590 P4a part 2 (b) a merge is queued and the
//     rows waiting share one transaction, or ride a flush's; the statements
//     of a shared transaction are counted against the merge that started
//     it, so `transactions` and `roundTrips` per `count` is the saving;
//   * `other` — everything asked outside those: reads, claims, the change-log
//     pull, the scheduler. Its `count` is the connections lent.
//
// A measure inside another is counted against BOTH: a minted write made by a
// flush is in that flush's numbers and in `mintedFlush`'s. So the kinds are
// not a partition, and summing them double-counts; `other` is the only one
// nothing else contains.
//
// **THE NUMBERS ARE THIS PROCESS'S.** Every request worker opens pools of its
// own and flushes its own writes, so `/admin-api/persistence` reports the
// process that answered it. That is also how `status().minted` and
// `status().eventLoop` already read. The totals run from the process's start;
// `recent` is the spread over the last `WINDOW` operations of each kind.
//
// SHARED STATE: the totals and the rings below, mutated only on this
// process's one thread, each in one synchronous step; nothing here awaits
// between a read and a write of them. A scope is owned by the operation that
// made it, and a connection captures its scope when it is asked for, so a
// statement is counted against the operation that sent it even when another
// operation runs between its awaits.
//
// A LEAF: node's `async_hooks` and bunyan. It changes nothing it counts.
// ---------------------------------------------------------------------------

const { AsyncLocalStorage } = require('async_hooks');

const log = require('bunyan').createLogger({
  name: 'sts-store-metrics',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info'
});

// The kinds an operation is measured as, in the order they are reported.
const KINDS = Object.freeze(['flush', 'mintedFlush', 'keyRow']);

// How many of each kind's latest operations the spread is taken over.
const PersistenceProperties = require('./properties');
const WINDOW = PersistenceProperties.WINDOW;

// The statements that open a transaction, on either engine.
const OPENS_TRANSACTION = /^\s*(BEGIN|START\s+TRANSACTION)\b/i;

const scopes = new AsyncLocalStorage();

// When the counting began: this process's first require of this module.
const since = new Date().toISOString();

/**
 * A fresh set of counters, all zero.
 *
 * @returns the counters
 */
function zero() {
  log.debug("Entering zero().");
  log.debug("Leaving zero().");
  return { count: 0, transactions: 0, autocommits: 0, roundTrips: 0,
           retries: 0, connections: 0, holdMs: 0, waitMs: 0,
           durationMs: 0 };
}

// THE TOTALS, per kind and for `other`, since the process started.
/** @type {Record<string, ReturnType<typeof zero>>} */
const totals = { other: zero() };
// THE LATEST OPERATIONS of each kind, a ring of WINDOW entries each.
/** @type {Record<string, { at: number, items: Array<object> }>} */
const rings = {};
KINDS.forEach(function (kind) {
  totals[kind] = zero();
  rings[kind] = { at: 0, items: [] };
});

/**
 * One operation being measured: its own counters, and the operation it runs
 * inside, which is counted too.
 */
class Scope {
  /**
   * @param kind - one of KINDS
   * @param parent - the scope it runs inside, or null
   */
  constructor(kind, parent) {
    log.debug("Entering Scope.constructor(). " + kind);
    this.kind = kind;
    this.parent = parent;
    this.counts = zero();
    this.startedAt = Date.now();
    log.debug("Leaving Scope.constructor().");
  }
}

/**
 * Adds `n` to one counter of a scope and of every scope it runs inside, or
 * to `other` when there is none. Hot path: every statement the store is sent
 * comes here, so no Entering/Leaving pair, which would add two lines to each.
 *
 * @param scope - the scope, or null
 * @param field - the counter
 * @param n - how much
 */
function add(scope, field, n) {
  if (!scope) {
    totals.other[field] += n;
    return;
  }
  for (let s = scope; s; s = s.parent) {
    s.counts[field] += n;
  }
}

/**
 * The operation the caller is running in, for a connection to be counted
 * against. Hot path: asked once per connection lent.
 *
 * @returns the scope, or null outside every measure
 */
function current() {
  return scopes.getStore() || null;
}

/**
 * Runs `fn` as one operation of `kind`, and counts what it asked of the
 * store when the promise it answered settles.
 *
 * @param kind - one of KINDS
 * @param fn - the operation; answers a value or a promise
 * @returns what `fn` answered, as a promise
 */
function measure(kind, fn) {
  log.debug("Entering measure(). " + kind);
  const scope = new Scope(kind, current());
  let out;
  try {
    out = scopes.run(scope, fn);
  } catch (e) {
    log.debug("Caught in measure(): " + ((e && e.message) || e));
    finish(scope);
    log.debug("Leaving measure(). It threw.");
    return Promise.reject(e);
  }
  log.debug("Leaving measure().");
  return Promise.resolve(out).then(function (value) {
    finish(scope);
    return value;
  }, function (err) {
    finish(scope);
    throw err;
  });
}

/**
 * Opens one operation of `kind` whose work is a chain of steps rather than
 * one call (`persistence.flush()`): each step given to `within()` runs in
 * it, and `end()` counts it, once.
 *
 * @param kind - one of KINDS
 * @returns `{ within(fn), end() }`
 */
function begin(kind) {
  log.debug("Entering begin(). " + kind);
  const scope = new Scope(kind, current());
  let ended = false;
  log.debug("Leaving begin().");
  return {
    within: function (fn) {
      return function () {
        const args = Array.from(arguments);
        return scopes.run(scope, function () {
          return fn.apply(null, args);
        });
      };
    },
    end: function () {
      if (!ended) {
        ended = true;
        finish(scope);
      }
    }
  };
}

/**
 * Folds an ended operation into its kind's totals and ring.
 *
 * @param scope - the operation
 */
function finish(scope) {
  log.debug("Entering finish(). " + scope.kind);
  const c = scope.counts;
  c.count = 1;
  c.durationMs = Date.now() - scope.startedAt;
  const total = totals[scope.kind];
  Object.keys(c).forEach(function (field) {
    total[field] += c[field];
  });
  const ring = rings[scope.kind];
  ring.items[ring.at] = { transactions: c.transactions + c.autocommits,
                          roundTrips: c.roundTrips, holdMs: c.holdMs,
                          waitMs: c.waitMs, durationMs: c.durationMs };
  ring.at = (ring.at + 1) % WINDOW;
  log.debug("Leaving finish().");
}

/**
 * A connection lent to `scope` after `waitMs` in the pool's queue. Hot path.
 *
 * @param scope - the scope it was asked for in, or null
 * @param waitMs - the wait for the pool to lend it
 */
function lent(scope, waitMs) {
  add(scope, 'connections', 1);
  add(scope, 'waitMs', waitMs);
}

/**
 * One statement sent on a held connection. Hot path.
 *
 * @param scope - the connection's scope, or null
 * @param text - the statement, to tell a BEGIN
 */
function statement(scope, text) {
  add(scope, 'roundTrips', 1);
  if (OPENS_TRANSACTION.test(String(text))) {
    add(scope, 'transactions', 1);
  }
}

/**
 * One statement the pool ran on a connection of its own, which is its own
 * transaction. Hot path.
 *
 * @param scope - the scope it was sent in, or null
 */
function autocommit(scope) {
  add(scope, 'roundTrips', 1);
  add(scope, 'autocommits', 1);
}

/**
 * A connection given back after being held `holdMs`. Hot path.
 *
 * @param scope - the connection's scope, or null
 * @param holdMs - how long it was held
 */
function returned(scope, holdMs) {
  add(scope, 'holdMs', holdMs);
}

/**
 * A transaction run again after a deadlock, a serialization failure or a
 * lock-wait timeout, counted against the operation running now.
 */
function retried() {
  log.debug("Entering retried().");
  add(current(), 'retries', 1);
  log.debug("Leaving retried().");
}

/**
 * The mean, median, 95th percentile and largest of some numbers.
 *
 * @param values - the numbers
 * @returns `{ mean, p50, p95, max }`, all 0 for none
 */
function spread(values) {
  log.debug("Entering spread().");
  if (!values.length) {
    log.debug("Leaving spread(). None.");
    return { mean: 0, p50: 0, p95: 0, max: 0 };
  }
  const sorted = values.slice().sort(function (a, b) {
    return a - b;
  });
  const at = function (q) {
    return sorted[Math.min(sorted.length - 1,
                           Math.ceil(q * sorted.length) - 1)];
  };
  const sum = sorted.reduce(function (a, b) {
    return a + b;
  }, 0);
  log.debug("Leaving spread().");
  return { mean: Math.round((sum / sorted.length) * 100) / 100,
           p50: at(0.5), p95: at(0.95), max: sorted[sorted.length - 1] };
}

/**
 * What `status().flush` reports: the totals of each kind and of `other`,
 * and each kind's spread per operation over its latest WINDOW.
 *
 * @returns the report
 */
function snapshot() {
  log.debug("Entering snapshot().");
  /** @type {Record<string, any>} */
  const out = { since: since, window: WINDOW };
  KINDS.forEach(function (kind) {
    const items = rings[kind].items;
    const pick = function (field) {
      return spread(items.map(function (item) {
        return item[field];
      }));
    };
    out[kind] = Object.assign({}, totals[kind], {
      recent: {
        operations: items.length,
        transactions: pick('transactions'),
        roundTrips: pick('roundTrips'),
        holdMs: pick('holdMs'),
        waitMs: pick('waitMs'),
        durationMs: pick('durationMs')
      }
    });
  });
  out.other = Object.assign({}, totals.other);
  // `other` is never measured as an operation: its count is connections.
  out.other.count = out.other.connections;
  log.debug("Leaving snapshot().");
  return out;
}

module.exports = {
  KINDS: KINDS,
  WINDOW: WINDOW,
  measure: measure,
  begin: begin,
  current: current,
  lent: lent,
  statement: statement,
  autocommit: autocommit,
  returned: returned,
  retried: retried,
  snapshot: snapshot
};
