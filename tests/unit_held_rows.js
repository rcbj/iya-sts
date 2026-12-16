// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_held_rows.js
//
// ===========================================================================
// AN OPEN OPERATION'S ROWS ARE HELD OUT OF THE STORE (ASVS 5.0.0 2.3.3,
// #1590 P4a).
//
//   A  a unit that is rolled back: no row of it ever reaches the store,
//      at any flush, before or after the abort
//   B  a unit that commits without handing its answer over: its rows are
//      written by the next flush
//   C  a unit that hands its answer over: its rows are written then, while
//      it is still open — the barrier's wait, which commits after the store
//   D  a held row does not hold anybody else's wait: a write outside the
//      unit, flushed while the unit is open, is committed and its wait
//      answered
//   E  a wait for the store from INSIDE the unit hands it over, so it
//      cannot wait on itself
//   G  a row a committed unit wrote, and one written outside every unit,
//      are written though a later open unit wrote over them: the earlier
//      value, once, and nothing of the open unit's (the #2767 review's
//      no. 5)
//   H  CONCURRENCY: twenty keys each written by one unit and then by
//      another at once, half of the later ones rolled back: the store ends
//      with what each key came to
//   F  CONCURRENCY: twenty units started together, half rolled back and
//      half committed, with flushes between their writes — exactly the
//      committed half's rows reach the store, and none of the other's
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');

const config = require('../common/config');
const realms = require('../common/realms');
const keystore = require('../common/keystore');
const minted = require('../persistence/persistence_minted');
const writeScope = require('../persistence/write_scope');

const log = require('bunyan').createLogger({ name: 'unit_held_rows',
  level: process.env.LOG_LEVEL || 'info' });

// A store double that remembers every row ever sent, by handle.
function recordingDriver() {
  log.debug("Entering recordingDriver().");
  const sent = [];
  const driver = {
    sent: sent,
    loadMinted: function () {
      log.debug("Entering loadMinted().");
      log.debug("Leaving loadMinted().");
      return Promise.resolve([]);
    },
    saveMinted: function (upserts, deletes) {
      log.debug("Entering saveMinted().");
      upserts.forEach(function (row) {
        sent.push({ handle: row.handle, kind: 'upsert', key: row.journalKey,
                    value: JSON.parse(keystore.open(row.body,
                                                    'minted-rows')) });
      });
      deletes.forEach(function (row) {
        sent.push({ handle: row.handle, kind: 'delete' });
      });
      log.debug("Leaving saveMinted().");
      return Promise.resolve();
    },
    readMinted: function () {
      log.debug("Entering readMinted().");
      log.debug("Leaving readMinted().");
      return Promise.resolve(null);
    },
    purgeMinted: function () {
      log.debug("Entering purgeMinted().");
      log.debug("Leaving purgeMinted().");
      return Promise.resolve(0);
    },
    purgeExpiredMinted: function () {
      log.debug("Entering purgeExpiredMinted().");
      log.debug("Leaving purgeExpiredMinted().");
      return Promise.resolve(0);
    }
  };
  log.debug("Leaving recordingDriver().");
  return driver;
}

function upsertsOf(driver, handle) {
  log.debug("Entering upsertsOf(). " + handle);
  log.debug("Leaving upsertsOf().");
  return driver.sent.filter(function (one) {
    return one.handle === handle && one.kind === 'upsert';
  }).length;
}

async function armKeystore(dir) {
  log.debug("Entering armKeystore().");
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_KEK_FILE = kekFile;
  keystore.reset();
  keystore.setStore({
    loadKeys: function () {
      log.debug("Entering loadKeys().");
      log.debug("Leaving loadKeys().");
      return Promise.resolve([]);
    },
    saveKeys: function () {
      log.debug("Entering saveKeys().");
      log.debug("Leaving saveKeys().");
      return Promise.resolve();
    },
    deleteKeys: function () {
      log.debug("Entering deleteKeys().");
      log.debug("Leaving deleteKeys().");
      return Promise.resolve();
    }
  });
  await keystore.start();
  log.debug("Leaving armKeystore().");
}

function disarmKeystore() {
  log.debug("Entering disarmKeystore().");
  delete process.env.STS_KEYS_SOURCE;
  delete process.env.STS_KEYS_KEK_PROVIDER;
  delete process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS;
  delete process.env.STS_KEYS_KEK_FILE;
  keystore.reset();
  log.debug("Leaving disarmKeystore().");
}

// One unit's write, run inside it.
function inUnit(u, fn) {
  log.debug("Entering inUnit().");
  log.debug("Leaving inUnit().");
  return writeScope.run(u, fn);
}

async function sections(t) {
  log.debug("Entering sections().");
  const driver = recordingDriver();
  minted.reset();
  minted.setDriver(driver, 'postgres');
  const stores = {};
  ['a', 'b', 'c', 'd', 'e', 'g', 'h', 'keep', 'drop'].forEach(function (name) {
    stores[name] = realms.map({ persist: 'test.p4a.held.' + name });
  });

  // A
  const a = writeScope.begin('A an operation that fails', null);
  inUnit(a, function () {
    stores.a.set('a-1', { v: 1 });
    stores.a.set('a-2', { v: 2 });
  });
  await minted.flush();
  t.equal(upsertsOf(driver, 'test.p4a.held.a'), 0,
          'A. a flush while the unit is open writes none of its rows');
  writeScope.end(a, 'abort', 'the test');
  await minted.flush();
  await minted.flush();
  t.equal(upsertsOf(driver, 'test.p4a.held.a'), 0,
          'A. and none after it is rolled back: no row of it ever reached ' +
          'the store');
  t.check(!stores.a.has('a-1'),
          'A. and memory is what it was before the unit');

  // B
  const b = writeScope.begin('B an operation with no store wait', null);
  inUnit(b, function () {
    stores.b.set('b-1', { v: 1 });
  });
  await minted.flush();
  t.equal(upsertsOf(driver, 'test.p4a.held.b'), 0, 'B. held while open');
  writeScope.end(b, 'commit');
  await minted.flush();
  t.equal(upsertsOf(driver, 'test.p4a.held.b'), 1,
          'B. written by the first flush after it commits');

  // C
  const c = writeScope.begin('C an operation that waits for the store',
                             null);
  inUnit(c, function () {
    stores.c.set('c-1', { v: 1 });
  });
  await minted.flush();
  t.equal(upsertsOf(driver, 'test.p4a.held.c'), 0, 'C. held while open');
  const before = minted.generation();
  t.check(writeScope.handOver(c) === true &&
          minted.generation() > before,
          'C. handing it over notes its rows again, at a fresh generation');
  await minted.flushThrough(minted.generation(), 0);
  t.equal(upsertsOf(driver, 'test.p4a.held.c'), 1,
          'C. and the wait that follows writes them while the unit is ' +
          'still open');
  writeScope.end(c, 'commit');

  // D
  const d = writeScope.begin('D a long operation', null);
  inUnit(d, function () {
    stores.d.set('d-1', { v: 1 });
  });
  stores.e.set('outside', { v: 1 });
  const target = minted.generation();
  const answered = await Promise.race([
    minted.flushThrough(target, 0).then(function () {
      return 'answered';
    }),
    new Promise(function (resolve) {
      setTimeout(function () {
        resolve('stalled');
      }, 5000);
    })
  ]);
  t.check(answered === 'answered' &&
          upsertsOf(driver, 'test.p4a.held.e') === 1 &&
          upsertsOf(driver, 'test.p4a.held.d') === 0,
          'D. a write outside the unit is committed and its wait answered ' +
          'while the unit\'s row stays held', answered);
  writeScope.end(d, 'abort', 'the test');

  // E
  const persistence = require('../persistence/persistence');
  const e = writeScope.begin('E an operation that flushes itself', null);
  await inUnit(e, async function () {
    stores.d.set('e-1', { v: 1 });
    const out = await Promise.race([
      persistence.flushMinted().then(function () {
        return 'answered';
      }),
      new Promise(function (resolve) {
        setTimeout(function () {
          resolve('stalled');
        }, 5000);
      })
    ]);
    t.check(out === 'answered' && upsertsOf(driver, 'test.p4a.held.d') === 1,
            'E. a wait for the store from inside the unit hands it over ' +
            'and writes its row', out);
  });
  writeScope.end(e, 'commit');

  // F
  const N = 20;
  let release = null;
  const gate = new Promise(function (resolve) {
    release = resolve;
  });
  const runs = [];
  for (let i = 0; i < N; i += 1) {
    const keep = i % 2 === 0;
    runs.push((async function () {
      const u = writeScope.begin('F ' + i, null);
      await gate;
      await inUnit(u, async function () {
        const store = keep ? stores.keep : stores.drop;
        store.set('f-' + i + '-1', { v: i });
        await minted.flush();
        store.set('f-' + i + '-2', { v: i });
        await new Promise(function (resolve) {
          setImmediate(resolve);
        });
        await minted.flush();
      });
      if (keep) {
        writeScope.handOver(u);
        await minted.flushThrough(minted.generation(), 0);
        writeScope.end(u, 'commit');
      } else {
        writeScope.end(u, 'abort', 'the test');
      }
    })());
  }
  release();
  await Promise.all(runs);
  await minted.flush();
  await minted.flush();
  t.equal(upsertsOf(driver, 'test.p4a.held.drop'), 0,
          'F. none of the ten rolled-back units\' rows reached the store');
  t.equal(stores.keep.size, N, 'F. every committed unit\'s rows are in memory');
  t.check(upsertsOf(driver, 'test.p4a.held.keep') >= N,
          'F. and every one of the ten committed units\' twenty rows was ' +
          'written', String(upsertsOf(driver, 'test.p4a.held.keep')));
  t.equal(stores.drop.size, 0,
          'F. and the rolled-back units left nothing in memory');

  // G
  const valuesOf = function (handle, key) {
    return driver.sent.filter(function (one) {
      return one.handle === handle && one.key === key;
    }).map(function (one) {
      return one.value.v;
    }).join(' ');
  };
  const g1 = writeScope.begin('G the first', null);
  inUnit(g1, function () {
    stores.g.set('g-1', { v: 'first' });
  });
  stores.g.set('g-2', { v: 'outside' });
  const g2 = writeScope.begin('G over both', null);
  inUnit(g2, function () {
    stores.g.set('g-1', { v: 'second' });
    stores.g.set('g-2', { v: 'second' });
  });
  writeScope.end(g1, 'commit');
  await minted.flushThrough(minted.generation(), 0);
  await minted.flush();
  t.equal(valuesOf('test.p4a.held.g', 'g-1'), 'first', 'G. a committed ' +
          'unit\'s row is written though a later open unit wrote over it, ' +
          'once, with its own value');
  t.equal(valuesOf('test.p4a.held.g', 'g-2'), 'outside', 'G. and so is a ' +
          'row no unit wrote');
  writeScope.handOver(g2);
  await minted.flushThrough(minted.generation(), 0);
  writeScope.end(g2, 'commit');
  t.equal(valuesOf('test.p4a.held.g', 'g-1'), 'first second', 'G. and the ' +
          'later unit\'s value when it hands over');

  // H
  await Promise.all(Array.from({ length: N }, async function (_none, i) {
    const key = 'h-' + i;
    const one = writeScope.begin('H first ' + i, null);
    inUnit(one, function () {
      stores.h.set(key, { v: 'first' });
    });
    const two = writeScope.begin('H second ' + i, null);
    inUnit(two, function () {
      stores.h.set(key, { v: 'second' });
    });
    await minted.flush();
    writeScope.end(one, 'commit');
    await minted.flush();
    writeScope.end(two, i % 2 ? 'abort' : 'commit', 'the test');
    await minted.flush();
  }));
  await minted.flush();
  await minted.flush();
  const last = Array.from({ length: N }, function (_none, i) {
    const values = valuesOf('test.p4a.held.h', 'h-' + i).split(' ');
    const wanted = i % 2 ? 'first' : 'second';
    return values.indexOf('first') >= 0 && values[values.length - 1] === wanted
      && !(i % 2 && values.indexOf('second') >= 0) &&
      stores.h.get('h-' + i).v === wanted ? '' : i + ': ' + values.join(',');
  }).filter(Boolean);
  t.check(!last.length, 'H. of twenty keys written twice at once, each ' +
          'first value is written, and the store ends with what each key ' +
          'came to', last.join(' | '));
  log.debug("Leaving sections().");
}

async function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-held-rows-'));
  const hadUnits = config.value('persistence.atomicUnits');
  try {
    await armKeystore(dir);
    config.setOverride('global.mode', 'product');
    config.setOverride('persistence.minted', true);
    if (hadUnits === false) {
      config.setOverride('persistence.atomicUnits', true);
    }
    await sections(t);
  } finally {
    config.clearOverride('global.mode');
    config.clearOverride('persistence.minted');
    if (hadUnits === false) {
      config.clearOverride('persistence.atomicUnits');
    }
    minted.reset();
    disarmKeystore();
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_held_rows',
  describe: 'an open operation\'s rows are held out of the store until its ' +
            'answer is handed over (#1590 P4a): none of a rolled-back ' +
            'unit\'s rows is ever written, a committed one\'s are, and ' +
            'nobody else\'s wait is held by it',
  run: run
};
