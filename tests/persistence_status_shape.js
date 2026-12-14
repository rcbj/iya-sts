// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence_status_shape.js
//
// ===========================================================================
// WHAT A WRITE COSTS THE STORE, AND WHERE `status().flush` SAYS IT (#1590 P0).
//
// #1590 moves a flush's writes into one transaction and is held, in its
// phase 4, to the numbers this phase records first. Those numbers are only
// worth holding something to if they are counted against the right
// operation, so this file asserts the counting rather than a figure:
//
//   A. THE COUNTER (`persistence/store_metrics.js`) behind the one door both
//      engines go through (`persistence/knex_store.js`, over a Knex double):
//      a statement is counted against the operation that ASKED FOR the
//      connection, even when another operation is running when it is sent;
//      two operations interleaved across awaits are counted apart; one
//      inside another is counted in both; what nothing measures is `other`;
//      an operation that fails is counted; the spread is over a bounded
//      window.
//   B. THE DRIVER (`persistence/persistence_postgres.js`, over a `pg`
//      double): each key-row write is one `keyRow` operation and each
//      minted write one `mintedFlush`, and a transaction run again after a
//      deadlock is a retry of the key row that met it.
//   C. THE STATUS (`persistence.status()`), in a child process with an
//      ldif store: `flush` is there, in exactly the shape the management
//      API's model declares, and a flush is counted as one.
// ===========================================================================

const EventEmitter = require('events');
const path = require('path');
const fs = require('fs');
const os = require('os');
const childProcess = require('child_process');
const storeDouble = require('./tools/store_double');

const log = require('bunyan').createLogger({
  name: 'persistence_status_shape',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const LAYER = require.resolve(path.join(ROOT, 'persistence', 'knex_store'));
const CHILD_FLAG = 'STS_PERSISTENCE_STATUS_SHAPE_CHILD';

// What a kind reports, and what its spread reports: the model's members.
const KIND_KEYS = ['autocommits', 'connections', 'count', 'durationMs',
                   'holdMs', 'recent', 'retries', 'roundTrips',
                   'transactions', 'waitMs'];
const RECENT_KEYS = ['durationMs', 'holdMs', 'operations', 'roundTrips',
                     'transactions', 'waitMs'];
const SPREAD_KEYS = ['max', 'mean', 'p50', 'p95'];
const REPORT_KEYS = ['flush', 'keyRow', 'mintedFlush', 'other', 'since',
                     'window'];

function tick() {
  log.debug("Entering tick().");
  log.debug("Leaving tick().");
  return new Promise(function (resolve) {
    setImmediate(resolve);
  });
}

// The counters of every kind, copied, so a section reads what IT added.
function counts(metrics) {
  log.debug("Entering counts().");
  const snap = metrics.snapshot();
  const out = {};
  ['flush', 'mintedFlush', 'keyRow', 'other'].forEach(function (kind) {
    out[kind] = Object.assign({}, snap[kind]);
    delete out[kind].recent;
  });
  log.debug("Leaving counts().");
  return out;
}

function delta(before, after, kind) {
  log.debug("Entering delta(). " + kind);
  const out = {};
  Object.keys(after[kind]).forEach(function (field) {
    out[field] = after[kind][field] - before[kind][field];
  });
  log.debug("Leaving delta().");
  return out;
}

// ---------------------------------------------------------------------------
// A Knex double, as `tests/knex_store.js` builds one: a tarn-shaped pool of
// fake connections that answer every statement.
// ---------------------------------------------------------------------------
function fakeKnex() {
  log.debug("Entering fakeKnex().");
  function connection(id) {
    const c = new EventEmitter();
    c.id = id;
    c.query = function () {
      return Promise.resolve({ rows: [], rowCount: 0 });
    };
    c.on('error', function () {});
    return c;
  }
  function knex(config) {
    const free = [];
    let made = 0;
    const client = {
      pool: {
        numUsed: function () {
          return 0;
        },
        numFree: function () {
          return free.length;
        },
        numPendingCreates: function () {
          return 0;
        },
        numPendingAcquires: function () {
          return 0;
        }
      },
      acquireConnection: function () {
        let c = free.shift();
        if (!c) {
          c = connection('pooled-' + (++made));
          config.pool.afterCreate(c, function () {});
        }
        return Promise.resolve(c);
      },
      releaseConnection: function (c) {
        free.push(c);
        return Promise.resolve();
      }
    };
    return { client: client, destroy: function () {
      return Promise.resolve();
    } };
  }
  log.debug("Leaving fakeKnex().");
  return knex;
}

// The layer, fresh, over the double; `restore()` puts the cache back.
function layerOver(fake) {
  log.debug("Entering layerOver().");
  const knexPath = require.resolve('knex', { paths: [ROOT] });
  const previousKnex = require.cache[knexPath];
  const previousLayer = require.cache[LAYER];
  delete require.cache[LAYER];
  require.cache[knexPath] = /** @type {any} */ ({
    id: knexPath, filename: knexPath, loaded: true, exports: fake });
  const layer = require(LAYER);
  log.debug("Leaving layerOver().");
  return {
    layer: layer,
    restore: function () {
      if (previousKnex) {
        require.cache[knexPath] = previousKnex;
      } else {
        delete require.cache[knexPath];
      }
      if (previousLayer) {
        require.cache[LAYER] = previousLayer;
      } else {
        delete require.cache[LAYER];
      }
    }
  };
}

async function theCounter(t) {
  log.debug("Entering theCounter().");
  t.log.info('=== A. the counter, behind the store\'s one door ===');
  const metrics = require('../persistence/store_metrics');
  const over = layerOver(fakeKnex());
  try {
    const pool = over.layer.openPool({ connectionString: 'postgres://db/sts' },
                                     { max: 4 });

    let before = counts(metrics);
    await pool.query('SELECT 1');
    let after = counts(metrics);
    const other = delta(before, after, 'other');
    t.check(other.autocommits === 1 && other.roundTrips === 1 &&
            other.connections === 1 && other.transactions === 0,
            'A1. a statement outside every measure is `other`: one ' +
            'autocommit, one round trip, one connection',
            JSON.stringify(other));

    before = counts(metrics);
    await metrics.measure('flush', async function () {
      const client = await pool.connect();
      await client.query('BEGIN');
      await client.query('SELECT 1 FROM sts_keys');
      await client.query('COMMIT');
      client.release();
    });
    after = counts(metrics);
    const one = delta(before, after, 'flush');
    t.check(one.count === 1 && one.transactions === 1 &&
            one.roundTrips === 3 && one.connections === 1 &&
            one.autocommits === 0 && one.holdMs >= 0 &&
            one.durationMs >= 0,
            'A2. one flush that ran one transaction of three statements ' +
            'is one operation, one transaction, three round trips and one ' +
            'connection', JSON.stringify(one));
    t.equal(delta(before, after, 'other').roundTrips, 0,
            'A2b. and none of it is `other`');

    // TWO OPERATIONS INTERLEAVED ACROSS AWAITS (the concurrency the counter
    // has to survive: one thread, many operations between their awaits).
    before = counts(metrics);
    let keyClient = null;
    let release = null;
    const gate = new Promise(function (resolve) {
      release = resolve;
    });
    const flushing = metrics.measure('flush', async function () {
      const client = await pool.connect();
      await client.query('BEGIN');
      await tick();
      await client.query('UPDATE sts_realms SET x = 1');
      await gate;
      // A connection the KEY ROW asked for, sent on from inside the flush:
      // it is the key row's statement, whoever sends it.
      await keyClient.query('SELECT material FROM sts_keys FOR UPDATE');
      await client.query('COMMIT');
      client.release();
    });
    const keying = metrics.measure('keyRow', async function () {
      keyClient = await pool.connect();
      await keyClient.query('START TRANSACTION');
      await tick();
      await keyClient.query('UPDATE sts_keys SET material = $1');
      await tick();
      release();
      await tick();
      await tick();
      await keyClient.query('COMMIT');
      keyClient.release();
    });
    await Promise.all([flushing, keying]);
    after = counts(metrics);
    const f = delta(before, after, 'flush');
    const k = delta(before, after, 'keyRow');
    t.check(f.count === 1 && f.roundTrips === 3 && f.transactions === 1 &&
            f.connections === 1,
            'A3. two operations interleaved across awaits are counted ' +
            'apart: the flush has its own three statements',
            JSON.stringify(f));
    t.check(k.count === 1 && k.roundTrips === 4 && k.transactions === 1 &&
            k.connections === 1,
            'A3b. and the key row its four, START TRANSACTION counted as a ' +
            'transaction, including the one the flush sent on the key ' +
            'row\'s connection', JSON.stringify(k));

    before = counts(metrics);
    await metrics.measure('flush', function () {
      return metrics.measure('mintedFlush', async function () {
        const client = await pool.connect();
        await client.query('BEGIN');
        await client.query('COMMIT');
        client.release();
        metrics.retried();
      });
    });
    after = counts(metrics);
    const outer = delta(before, after, 'flush');
    const inner = delta(before, after, 'mintedFlush');
    t.check(outer.count === 1 && inner.count === 1 &&
            outer.roundTrips === 2 && inner.roundTrips === 2 &&
            outer.retries === 1 && inner.retries === 1 &&
            delta(before, after, 'other').roundTrips === 0,
            'A4. a minted write inside a flush is counted in both, and in ' +
            'neither as `other`', JSON.stringify({ outer: outer,
                                                    inner: inner }));

    before = counts(metrics);
    const refused = await metrics.measure('keyRow', async function () {
      const client = await pool.connect();
      await client.query('BEGIN');
      client.release();
      throw new Error('refused on purpose');
    }).then(function () {
      return 'answered';
    }, function (e) {
      log.debug("Caught in theCounter(): " + ((e && e.message) || e));
      return e.message;
    });
    const thrown = await metrics.measure('keyRow', function () {
      throw new Error('thrown on purpose');
    }).then(function () {
      return 'answered';
    }, function (e) {
      log.debug("Caught in theCounter(): " + ((e && e.message) || e));
      return e.message;
    });
    after = counts(metrics);
    t.check(refused === 'refused on purpose' &&
            thrown === 'thrown on purpose' &&
            delta(before, after, 'keyRow').count === 2 &&
            delta(before, after, 'keyRow').transactions === 1,
            'A5. an operation that rejects or throws is still counted, and ' +
            'its failure reaches its caller unchanged',
            refused + ' / ' + thrown);

    for (let i = 0; i < metrics.WINDOW + 10; i += 1) {
      await metrics.measure('keyRow', function () {
        return null;
      });
    }
    const recent = metrics.snapshot().keyRow.recent;
    t.check(recent.operations === metrics.WINDOW &&
            recent.roundTrips.p95 >= recent.roundTrips.p50 &&
            recent.roundTrips.max >= recent.roundTrips.p95,
            'A6. the spread is over the latest ' + metrics.WINDOW +
            ' operations, and p50 <= p95 <= max', JSON.stringify(recent));
    await pool.end();
  } catch (e) {
    log.debug("Caught in theCounter(): " + ((e && e.message) || e));
    t.bad('A. the counter could not be exercised', e && e.stack);
  } finally {
    over.restore();
  }
  log.debug("Leaving theCounter().");
}

// ---------------------------------------------------------------------------
// B. A `pg` double whose first write of a key row meets a deadlock.
// ---------------------------------------------------------------------------
function deadlockOncePg(state) {
  log.debug("Entering deadlockOncePg().");
  function FakeClient() {}
  FakeClient.prototype.query = function (sql) {
    const text = String(sql);
    state.sent.push(text);
    if (state.deadlocks > 0 && /INSERT INTO sts_keys/.test(text)) {
      state.deadlocks -= 1;
      return Promise.reject(Object.assign(new Error('deadlock detected'),
                                          { code: '40P01' }));
    }
    if (/FROM sts_cluster_locks/.test(text)) {
      return Promise.resolve({ rows: [], rowCount: 0 });
    }
    return Promise.resolve({ rows: [], rowCount: 1 });
  };
  FakeClient.prototype.release = function () {};
  FakeClient.prototype.on = function () {};
  FakeClient.prototype.removeListener = function () {};
  FakeClient.prototype.connect = function () {
    return Promise.resolve();
  };
  FakeClient.prototype.end = function () {
    return Promise.resolve();
  };
  function FakePool() {}
  FakePool.prototype.on = function () {};
  FakePool.prototype.connect = function () {
    return Promise.resolve(new FakeClient());
  };
  FakePool.prototype.query = FakeClient.prototype.query;
  FakePool.prototype.end = function () {
    return Promise.resolve();
  };
  log.debug("Leaving deadlockOncePg().");
  return { Pool: FakePool, Client: FakeClient };
}

async function theDriver(t) {
  log.debug("Entering theDriver().");
  t.log.info('=== B. the driver measures its key rows and minted writes ===');
  const metrics = require('../persistence/store_metrics');
  const state = { sent: [], deadlocks: 1 };
  const restore = storeDouble.install(deadlockOncePg(state));
  let driver;
  try {
    driver = require('../persistence/persistence_postgres').create({
      url: 'postgres://sts_app@localhost:5432/sts',
      log: { debug: function () {}, info: function () {},
             warn: function () {}, error: function () {} }
    });
  } finally {
    restore();
  }
  try {
    let before = counts(metrics);
    await driver.saveKeys('acme', 'sealed');
    let after = counts(metrics);
    const saved = delta(before, after, 'keyRow');
    t.check(saved.count === 1 && saved.retries === 1,
            'B1. a key row written is ONE `keyRow` operation, and the ' +
            'deadlock it met and ran again through is its retry',
            JSON.stringify(saved));
    t.check(state.sent.filter(function (s) {
      return /INSERT INTO sts_keys/.test(s);
    }).length === 2, 'B1b. (and it was sent twice)', '');

    before = counts(metrics);
    const merged = await driver.mergeKeys('acme', 'sealed', function () {
      return 'next';
    });
    await driver.deleteKeys('acme');
    after = counts(metrics);
    t.check(delta(before, after, 'keyRow').count === 2 && merged,
            'B2. a merge and a delete are a `keyRow` each',
            JSON.stringify(delta(before, after, 'keyRow')));

    before = counts(metrics);
    await driver.saveMinted([], []).catch(function (e) {
      log.debug("Caught in theDriver(): " + ((e && e.message) || e));
      return null;
    });
    after = counts(metrics);
    t.equal(delta(before, after, 'mintedFlush').count, 1,
            'B3. a minted write handed to the driver is one `mintedFlush`');
  } catch (e) {
    log.debug("Caught in theDriver(): " + ((e && e.message) || e));
    t.bad('B. the driver could not be exercised', e && e.stack);
  }
  log.debug("Leaving theDriver().");
}

// ---------------------------------------------------------------------------
// C. THE CHILD: an ldif store, one setting written, one flush.
// ---------------------------------------------------------------------------
async function child() {
  log.debug("Entering child().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-status-shape-'));
  const out = {};
  try {
    delete process.env.CONFIG_FILE;
    process.env.STS_PERSISTENCE_MODE = 'ldif';
    process.env.STS_PERSISTENCE_DATA_DIR = dir;
    process.env.STS_PERSISTENCE_APPCONFIG = 'true';
    process.env.STS_PERSISTENCE_WRITE_DELAY = '0';
    const config = require('../common/config');
    const persistence = require('../persistence/persistence');
    persistence.setDirectory({
      realmEntries: function () {
        log.debug("Entering realmEntries().");
        log.debug("Leaving realmEntries().");
        return [];
      },
      replaceRealm: function () {
        log.debug("Entering replaceRealm().");
        log.debug("Leaving replaceRealm().");
        return undefined;
      }
    });
    await persistence.start();
    out.before = persistence.status().flush;
    config.setOverride('audit.maxEvents', '1234');
    await persistence.flush();
    out.after = persistence.status().flush;
    await persistence.stop();
  } catch (e) {
    log.debug("Caught in child(): " + ((e && e.message) || e));
    out.error = (e && e.stack) || String(e);
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch (e) {
      log.debug("Caught in child(): " + ((e && e.message) || e));
    }
  }
  process.stdout.write('RESULT ' + JSON.stringify(out) + '\n');
  log.debug("Leaving child().");
}

function runChild() {
  log.debug("Entering runChild().");
  const env = Object.assign({}, process.env);
  env[CHILD_FLAG] = '1';
  env.LOG_LEVEL = 'fatal';
  const done = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: ROOT, env: env, encoding: 'utf8', timeout: 120000,
      maxBuffer: 1 << 26 });
  const line = String(done.stdout || '').split('\n').filter(function (one) {
    return one.indexOf('RESULT ') === 0;
  })[0];
  if (!line) {
    log.debug("Leaving runChild(). No result.");
    return { error: 'the child printed no result (status ' + done.status +
             '): ' + String(done.stderr || '').slice(-2000) };
  }
  log.debug("Leaving runChild().");
  return JSON.parse(line.slice('RESULT '.length));
}

function sorted(obj) {
  log.debug("Entering sorted().");
  log.debug("Leaving sorted().");
  return Object.keys(obj || {}).sort().join(',');
}

function theStatus(t) {
  log.debug("Entering theStatus().");
  t.log.info('=== C. persistence.status().flush ===');
  const got = runChild();
  if (got.error) {
    t.bad('C. the child could not run', got.error);
    log.debug("Leaving theStatus().");
    return;
  }
  const report = got.after || {};
  t.equal(sorted(report), REPORT_KEYS.join(','),
          'C1. status().flush carries since, window and the four kinds, ' +
          'and nothing the model does not declare');
  const shapes = ['flush', 'mintedFlush', 'keyRow', 'other'].map(function (
    kind) {
    const one = report[kind] || {};
    const keys = kind === 'other'
      ? KIND_KEYS.filter(function (k) {
        return k !== 'recent';
      }) : KIND_KEYS;
    const numbers = Object.keys(one).every(function (k) {
      return k === 'recent' || typeof one[k] === 'number';
    });
    let spreads = true;
    if (one.recent) {
      spreads = sorted(one.recent) === RECENT_KEYS.join(',') &&
        RECENT_KEYS.every(function (k) {
          return k === 'operations' ||
            sorted(one.recent[k]) === SPREAD_KEYS.join(',');
        });
    }
    return sorted(one) === keys.join(',') && numbers && spreads;
  });
  t.check(shapes.every(Boolean),
          'C2. each kind is the model\'s StoreWorkCounts: numbers, and a ' +
          'spread of four for each of five counts (`other` has none)',
          JSON.stringify(report));
  t.check(typeof report.since === 'string' &&
          !isNaN(Date.parse(report.since)) && report.window > 0,
          'C3. `since` is an instant and `window` a count', '');
  t.equal((report.flush || {}).count - ((got.before || {}).flush || {}).count,
          1, 'C4. one flush that wrote is counted as one');
  log.debug("Leaving theStatus().");
}

async function run(t) {
  log.debug("Entering run().");
  await theCounter(t);
  await theDriver(t);
  theStatus(t);
  log.debug("Leaving run().");
}

if (process.env[CHILD_FLAG] === '1') {
  child().then(function () {
    process.exit(0);
  }, function (e) {
    log.debug("Caught in the child: " + ((e && e.message) || e));
    process.stdout.write('RESULT ' + JSON.stringify({
      error: (e && e.stack) || String(e) }) + '\n');
    process.exit(1);
  });
}

module.exports = {
  name: 'persistence_status_shape',
  describe: 'status().flush counts transactions, round trips and ' +
            'connection-hold time per flush, minted write and key row, ' +
            'against the operation that asked (#1590 P0)',
  run: run
};
