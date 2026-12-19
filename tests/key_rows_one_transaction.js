// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/key_rows_one_transaction.js
// ===========================================================================
// THE KEY ROWS WAITING IN A PROCESS ARE ONE TRANSACTION, AND A FLUSH CARRIES
// THEM AND ITS MINTED ROWS IN ITS OWN (#1590 P4a part 2 (b), 2026-12-18).
//
// It was `postgres_key_write_slots.js`, which held the interim cap of
// 2026-11-10: at most `pool size - 2` key-row transactions at once. The cap
// is gone with what it capped, a transaction per key row.
//
// THE CASE THE TICKET WAS OPENED FOR, reproduced (A): in the fuzz run on
// 39c8248c8 a certificate-authority rebuild storm queued key-row
// transactions on one hot row's lock, each holding a pooled connection,
// until a flush could not get one within the pool's wait (STS-STORE-0002)
// and its requests were answered 503 (STS-STORE-0066). Here the pool is
// as small as the driver allows to be lent (two), its wait is short, and
// twelve key rows wait on a lock held elsewhere while a minted flush asks
// for a connection.
//
// Against a `pg` double whose pool lends at most `max` connections and
// times a waiter out after `acquireTimeoutMillis`, as knex's does, and whose
// `SELECT … FOR UPDATE` on sts_keys does not answer until the test releases
// it, as a row lock held by another node would:
//
//   A. twelve concurrent key rows on a held lock hold ONE connection and
//      one transaction; a minted flush asked meanwhile is lent another and
//      commits; once the lock goes, every row commits with its own merge
//   B. the rows of one transaction are locked in realm order, whatever
//      order they were asked in (two nodes' groups cannot deadlock)
//   C. a merge that throws is that row's answer; the rest of its group
//      commit in the same transaction
//   D. a statement that fails fails the group, which is sent again one row
//      per transaction: the poison row fails alone, the others commit
//   E. a flush takes the key rows that are waiting into its own transaction
//      (`saveTogether()`), after the realms and settings, and answers them
//      after its COMMIT
//   F. and its minted rows, after them, in the same transaction
//   G. a flush whose transaction fails gives the key rows back to the
//      queue, whose own transaction writes them; the flush's caller gets
//      the error
// ===========================================================================

const storeDouble = require('./tools/store_double');
const flushDouble = require('./tools/minted_flush_double');
const bunyan = require('bunyan');
const postgres = require('../persistence/persistence_postgres');

const log = bunyan.createLogger({
  name: 'key_rows_one_transaction',
  level: process.env.LOG_LEVEL || 'info' });

const QUIET = { debug: function () {}, info: function () {},
                warn: function () {}, error: function () {} };

// The double's pool, as knex's: `max` connections lent, and a waiter
// refused after `acquireTimeoutMillis` with knex's own words.
const POOL_MAX = 2;
const POOL_WAIT_MS = 300;
const ROWS = 12;

// A `pg` that counts open transactions and lent connections, holds every
// key-row lock read while `state.held`, fails the statements
// `state.failIf(text)` names, and plays the minted flush statement.
function fakePg(state) {
  const parked = [];
  state.open = 0;
  state.maxOpen = 0;
  state.lent = 0;
  state.maxLent = 0;
  state.timeouts = 0;
  state.sent = [];
  state.held = true;
  state.db = flushDouble.state();
  state.release = function () {
    log.debug("Entering release().");
    state.held = false;
    parked.splice(0).forEach(function (go) {
      go();
    });
    log.debug("Leaving release().");
  };
  const waiting = [];
  let max = POOL_MAX;
  let waitMs = POOL_WAIT_MS;
  function reply(sql, params) {
    const flush = flushDouble.isFlush(sql);
    const text = flush ? 'MINTED_FLUSH' : String(sql);
    if (!/pg_notify/.test(text)) {
      state.sent.push({ sql: text, params: params || [] });
    }
    if (state.failIf && state.failIf(text, params || [])) {
      const err = /** @type {any} */ (new Error('failed on purpose'));
      err.code = '22P02';
      return Promise.reject(err);
    }
    if (flush) {
      return Promise.resolve(flushDouble.play(state.db, sql, null,
                                              { fenceOk: true }));
    }
    if (/^BEGIN/.test(text)) {
      state.open += 1;
      state.maxOpen = Math.max(state.maxOpen, state.open);
    } else if (/^(COMMIT|ROLLBACK)/.test(text)) {
      state.open -= 1;
    } else if (/FROM sts_keys WHERE realm = \$1 FOR UPDATE/.test(text)) {
      const answer = { rows: [{ material: 'stored' }], rowCount: 1 };
      if (!state.held) {
        return Promise.resolve(answer);
      }
      return new Promise(function (resolve) {
        parked.push(function () {
          resolve(answer);
        });
      });
    } else if (/^SELECT 1 FROM sts_cluster_nodes/.test(text)) {
      return Promise.resolve({ rows: [{}], rowCount: 1 });
    }
    return Promise.resolve({ rows: [], rowCount: 1 });
  }
  function giveBack() {
    state.lent -= 1;
    const next = waiting.shift();
    if (next) {
      next();
    }
  }
  function lend() {
    return new Promise(function (resolve, reject) {
      const go = function () {
        state.lent += 1;
        state.maxLent = Math.max(state.maxLent, state.lent);
        resolve(new FakeClient());
      };
      if (state.lent < max) {
        go();
        return;
      }
      const timer = setTimeout(function () {
        const at = waiting.indexOf(wake);
        if (at >= 0) {
          waiting.splice(at, 1);
        }
        state.timeouts += 1;
        reject(new Error('Knex: Timeout acquiring a connection. The pool ' +
                         'is probably full. Are you missing a ' +
                         '.transacting(trx) call?'));
      }, waitMs);
      const wake = function () {
        clearTimeout(timer);
        go();
      };
      waiting.push(wake);
    });
  }
  function FakeClient() {}
  FakeClient.prototype.query = reply;
  FakeClient.prototype.release = giveBack;
  FakeClient.prototype.on = function () {};
  FakeClient.prototype.removeListener = function () {};
  FakeClient.prototype.connect = function () {
    return Promise.resolve();
  };
  FakeClient.prototype.end = function () {
    return Promise.resolve();
  };
  function FakePool(options) {
    if (options && Number(options.max) > 0) {
      max = Number(options.max);
    }
    if (options && Number(options.acquireTimeoutMillis) > 0) {
      waitMs = Number(options.acquireTimeoutMillis);
    }
  }
  FakePool.prototype.on = function () {};
  FakePool.prototype.connect = lend;
  // A statement on the pool borrows a connection for itself.
  FakePool.prototype.query = function (sql, params) {
    return lend().then(function (client) {
      return Promise.resolve(reply(sql, params)).finally(function () {
        client.release();
      });
    });
  };
  FakePool.prototype.end = function () {
    return Promise.resolve();
  };
  return { Pool: FakePool, Client: FakeClient };
}

function driverWith(state) {
  log.debug("Entering driverWith().");
  const restore = storeDouble.install(fakePg(state));
  try {
    log.debug("Leaving driverWith().");
    return postgres.create({ url: 'postgres://sts_app@localhost:5432/sts',
                             log: QUIET, poolMax: POOL_MAX,
                             poolWaitMs: POOL_WAIT_MS });
  } finally {
    restore();
  }
}

// Lets every pending promise turn run before the next look.
function turns(n) {
  log.debug("Entering turns().");
  let chain = Promise.resolve();
  for (let i = 0; i < n; i++) {
    chain = chain.then(function () {
      return new Promise(function (resolve) {
        setImmediate(resolve);
      });
    });
  }
  log.debug("Leaving turns().");
  return chain;
}

// What a promise settled to, a rejection included.
function settled(promise) {
  log.debug("Entering settled().");
  log.debug("Leaving settled().");
  return promise.then(function (value) {
    return { ok: true, value: value };
  }, function (e) {
    log.debug("Caught in settled(): " + ((e && e.message) || e));
    return { ok: false, error: e };
  });
}

// The realms whose key rows were locked, in the order they were.
function lockedRealms(state) {
  log.debug("Entering lockedRealms().");
  log.debug("Leaving lockedRealms().");
  return state.sent.filter(function (one) {
    return /FROM sts_keys WHERE realm = \$1 FOR UPDATE/.test(one.sql);
  }).map(function (one) {
    return String(one.params[0]);
  });
}

function begins(state) {
  log.debug("Entering begins().");
  log.debug("Leaving begins().");
  return state.sent.filter(function (one) {
    return /^BEGIN/.test(one.sql);
  }).length;
}

function mintedRow(key, body) {
  log.debug("Entering mintedRow().");
  log.debug("Leaving mintedRow().");
  return { handle: 'test.plain', realm: 'default', key: key, body: body,
           journalKey: key, keySealed: 'S$' + key };
}

async function sectionA(t) {
  log.debug("Entering sectionA().");
  t.log.info('=== A. a key-row storm on a held lock leaves the pool to ' +
             'the flush ===');
  const state = {};
  const driver = driverWith(state);
  const merged = [];
  const writes = [];
  for (let i = 0; i < ROWS; i++) {
    writes.push(settled(driver.mergeKeys('realm-' + i, 'cipher',
                                         function (current) {
      merged.push(current);
      return 'written-' + i;
    })));
  }
  await turns(20);
  t.check(state.maxOpen === 1 && state.lent === 1,
          'A1. ' + ROWS + ' key rows waiting on a held lock hold ONE ' +
          'transaction and one connection of the ' + POOL_MAX,
          JSON.stringify({ open: state.maxOpen, lent: state.lent }));
  const flush = await settled(driver.saveMinted([mintedRow('m1', 'M')],
                                                []));
  t.check(flush.ok && state.timeouts === 0,
          'A2. a minted flush asked meanwhile is lent a connection and ' +
          'commits: no "Timeout acquiring a connection" (STS-STORE-0002), ' +
          'so no request waiting on it is answered 503',
          flush.ok ? 'timeouts=' + state.timeouts
            : String(flush.error && flush.error.message));
  state.release();
  const outcomes = await Promise.all(writes);
  t.check(outcomes.every(function (one) {
    return one.ok && one.value && one.value.written === true;
  }) && merged.length === ROWS && state.open === 0,
  'A3. once the lock is released every key row commits, each with its own ' +
  'merge', JSON.stringify({ merged: merged.length, open: state.open }));
  t.check(begins(state) <= 2,
          'A4. in at most two transactions (the first group, and what ' +
          'arrived while it waited), not ' + ROWS,
          'BEGINs=' + begins(state));
  log.debug("Leaving sectionA().");
}

async function sectionB(t) {
  log.debug("Entering sectionB().");
  t.log.info('=== B. one transaction locks its rows in realm order ===');
  const state = {};
  const driver = driverWith(state);
  state.release();
  const asked = ['zeta', 'alpha', 'mu', 'beta'];
  await Promise.all(asked.map(function (id) {
    return driver.mergeKeys(id, 'cipher', function () {
      return 'w';
    });
  }));
  t.equal(lockedRealms(state).join(','), 'alpha,beta,mu,zeta',
          'B1. asked zeta, alpha, mu, beta; locked in realm order, in one ' +
          'transaction');
  t.equal(begins(state), 1, 'B2. one BEGIN for the four');
  log.debug("Leaving sectionB().");
}

async function sectionC(t) {
  log.debug("Entering sectionC().");
  t.log.info('=== C. a merge that throws is its own row\'s answer ===');
  const state = {};
  const driver = driverWith(state);
  state.release();
  const answers = await Promise.all(['good-1', 'bad', 'good-2']
    .map(function (id) {
      return settled(driver.mergeKeys(id, 'cipher', function () {
        if (id === 'bad') {
          throw new Error('the merge failed');
        }
        return 'written';
      }));
    }));
  t.check(!answers[1].ok && /the merge failed/.test(
    String(answers[1].error && answers[1].error.message)),
          'C1. the merge\'s error reaches its caller',
          JSON.stringify(answers[1]));
  t.check(answers[0].ok && answers[2].ok &&
          answers[0].value.written && answers[2].value.written &&
          begins(state) === 1,
          'C2. the other two commit, in the same one transaction',
          'BEGINs=' + begins(state));
  log.debug("Leaving sectionC().");
}

async function sectionD(t) {
  log.debug("Entering sectionD().");
  t.log.info('=== D. a statement that fails: the group row by row ===');
  const state = {};
  const driver = driverWith(state);
  state.release();
  state.failIf = function (text, params) {
    return /^UPDATE sts_keys/.test(text) && params[0] === 'poison';
  };
  const answers = await Promise.all(['a-1', 'poison', 'a-2']
    .map(function (id) {
      return settled(driver.mergeKeys(id, 'cipher', function () {
        return 'written';
      }));
    }));
  t.check(!answers[1].ok && answers[0].ok && answers[2].ok,
          'D1. the poison row fails; the two others commit',
          JSON.stringify(answers.map(function (one) {
            return one.ok;
          })));
  t.equal(begins(state), 4,
          'D2. the group once, then each row alone (1 + 3)');
  log.debug("Leaving sectionD().");
}

async function sectionE(t) {
  log.debug("Entering sectionE().");
  t.log.info('=== E. a flush carries the waiting key rows ===');
  const state = {};
  const driver = driverWith(state);
  state.release();
  const before = driver.keyRowGroups();
  // Asked in one turn with the flush, so the queue's own drain (a
  // microtask later) finds nothing left.
  const keys = ['k-2', 'k-1'].map(function (id) {
    return settled(driver.mergeKeys(id, 'cipher', function () {
      return 'written';
    }));
  });
  const flush = driver.saveTogether({
    overrides: { map: { 'audit.maxEvents': '1001' },
                 delta: { set: { 'audit.maxEvents': '1001' }, cleared: [] } }
  });
  await flush;
  const answers = await Promise.all(keys);
  const stats = driver.keyRowGroups();
  t.check(answers.every(function (one) {
    return one.ok && one.value.written;
  }) && begins(state) === 1,
          'E1. the key rows and the setting are one transaction, and the ' +
          'key rows are answered after it', 'BEGINs=' + begins(state));
  t.equal(stats.inFlush - before.inFlush, 2,
          'E2. counted as two key rows carried by a flush');
  const order = state.sent.map(function (one) {
    return /sts_appconfig/.test(one.sql) ? 'settings'
      : (/sts_keys WHERE realm/.test(one.sql) ? 'keys' : '');
  }).filter(Boolean);
  t.equal(order.join(','), 'settings,keys,keys',
          'E3. the settings first, then the key rows, in realm order');
  t.equal(lockedRealms(state).join(','), 'k-1,k-2', 'E4. realm order');
  log.debug("Leaving sectionE().");
}

async function sectionF(t) {
  log.debug("Entering sectionF().");
  t.log.info('=== F. and its minted rows, after the key rows ===');
  const state = {};
  const driver = driverWith(state);
  state.release();
  const key = settled(driver.mergeKeys('f-1', 'cipher', function () {
    return 'written';
  }));
  const out = await driver.saveTogether({
    minted: { upserts: [mintedRow('f1', 'F')], deletes: [] }
  });
  const answer = await key;
  const order = state.sent.map(function (one) {
    if (/^BEGIN/.test(one.sql)) {
      return 'BEGIN';
    }
    if (/^COMMIT/.test(one.sql)) {
      return 'COMMIT';
    }
    if (one.sql === 'MINTED_FLUSH') {
      return 'minted';
    }
    return /sts_keys WHERE realm/.test(one.sql) ? 'keys' : '';
  }).filter(Boolean);
  t.equal(order.join(','), 'BEGIN,keys,minted,COMMIT',
          'F1. the key row and the minted batch between one BEGIN and its ' +
          'COMMIT, keys first');
  t.check(answer.ok && out && out.minted &&
          Array.isArray(out.minted.refused) &&
          state.db.minted.get('test.plain\ndefault\nf1').body === 'F',
          'F2. the minted row is stored and its answer is the flush\'s',
          JSON.stringify(out));
  log.debug("Leaving sectionF().");
}

async function sectionG(t) {
  log.debug("Entering sectionG().");
  t.log.info('=== G. a failed flush gives its key rows back ===');
  const state = {};
  const driver = driverWith(state);
  state.release();
  let failOnce = true;
  state.failIf = function (text) {
    if (failOnce && /^COMMIT/.test(text)) {
      failOnce = false;
      return true;
    }
    return false;
  };
  const key = settled(driver.mergeKeys('g-1', 'cipher', function () {
    return 'written';
  }));
  const flush = await settled(driver.saveTogether({
    minted: { upserts: [mintedRow('g1', 'G')], deletes: [] }
  }));
  const answer = await key;
  t.check(!flush.ok, 'G1. the flush\'s caller gets the failed COMMIT',
          JSON.stringify(flush.ok));
  t.check(answer.ok && answer.value.written && begins(state) === 2,
          'G2. the key row was written by the queue\'s own transaction ' +
          'after it', 'BEGINs=' + begins(state));
  log.debug("Leaving sectionG().");
}

async function sectionH(t) {
  log.debug("Entering sectionH().");
  t.log.info('=== H. a flush that throws before its transaction ===');
  // The #2928 review: a synchronous throw after the key rows were taken
  // skipped `failed()`, so they were never given back to the queue.
  const state = {};
  const driver = driverWith(state);
  state.release();
  driver.saveDirectory = function () {
    throw new Error('thrown before any statement');
  };
  const key = settled(driver.mergeKeys('h-1', 'cipher', function () {
    return 'written';
  }));
  // In the same turn as the merge, before the queue's own drain takes it.
  let thrown = null;
  let flushing = null;
  try {
    flushing = driver.saveTogether({ directory: { realms: [] } });
  } catch (e) {
    log.debug("Caught in sectionH(): " + ((e && e.message) || e));
    thrown = e;
  }
  const flush = thrown ? { ok: false, error: thrown, sync: true }
    : await settled(flushing);
  // Bounded: a key row nobody gives back is never answered.
  const answer = await Promise.race([key, new Promise(function (resolve) {
    setTimeout(function () {
      resolve({ ok: false, error: 'never answered in 3 s' });
    }, 3000);
  })]);
  t.check(!flush.ok && !flush.sync && /thrown before any statement/.test(
    String(flush.error && flush.error.message)),
          'H1. the flush\'s caller gets the throw as a rejection, not ' +
          'thrown', JSON.stringify({ ok: flush.ok, sync: !!flush.sync }));
  t.check(answer.ok && answer.value.written,
          'H2. the key row it had taken was written by the queue\'s own ' +
          'transaction', JSON.stringify(answer));
  log.debug("Leaving sectionH().");
}

async function run(t) {
  log.debug("Entering run().");
  await sectionA(t);
  await sectionB(t);
  await sectionC(t);
  await sectionD(t);
  await sectionE(t);
  await sectionF(t);
  await sectionG(t);
  await sectionH(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'key_rows_one_transaction',
  describe: 'the key rows waiting in a process are one transaction, a ' +
            'storm of them leaves the pool to the flush (no ' +
            'STS-STORE-0002), and a flush carries them and its minted ' +
            'rows in its own (#1590 P4a part 2 (b))',
  run: run
};
