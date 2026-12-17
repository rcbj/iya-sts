// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: flush_one_transaction.js
//
// ===========================================================================
// THE REALMS, THE SETTINGS AND THE DIRECTORY OF ONE FLUSH ARE ONE
// TRANSACTION (ASVS 5.0.0 2.3.3, #1590 P4a part 2, rcbj's choice (a)).
//
//   A  a flush with a realm, a setting and an entry to write sends them
//      between ONE BEGIN and its COMMIT, realms first, and counts it
//   B  a flush with only an entry goes as it always went, the one
//      transaction it was already
//   C  a COMMIT that fails: the flush fails, nothing is settled, and the
//      next flush sends all three again, in one transaction
//   D  a permanent data error in the one transaction falls back to the
//      steps (STS-STORE-0205): realms, settings and the directory each
//      their own transaction, and every part commits
//   E  the driver: `saveTogether()` without directory rows is one
//      transaction of realms and settings; the cells driver does not offer
//      it (it would put global rows in the cell). MariaDB's does, and
//      `flush_one_transaction_mariadb.js` is this file on MariaDB
//   G  `persistence.atomicUnits` off: the separate steps, as before
//   F  CONCURRENCY: ten flushes asked at once while realms, settings and
//      entries keep changing: every transaction that touched more than
//      one of them touched all it carried between one BEGIN and COMMIT,
//      and the last value of each reached the store
//
// Over `tests/cluster_lww_stores.js`'s database double, in a CHILD
// PROCESS: it opens a store, which is process-wide state.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'flush_one_transaction',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD_FLAG = 'STS_FLUSH_ONE_TRANSACTION_CHILD';
const REALM = 'fot';
const PERSON = { uid: ['fotdan'], entryuuid: ['fot-1'] };

function entry(dn, attributes) {
  log.debug("Entering entry().");
  log.debug("Leaving entry().");
  return { dn: dn, attributes: attributes, createdAt: '20261214000000Z',
           modifiedAt: '20261214000000Z' };
}

// The statements, cut into transactions: each one's tables, and how it
// ended. A statement outside BEGIN … COMMIT is a transaction of its own.
function transactionsOf(statements) {
  log.debug("Entering transactionsOf().");
  const out = [];
  let open = null;
  statements.forEach(function (text) {
    if (text === 'BEGIN') {
      open = { tables: [], end: '' };
      return;
    }
    if (text === 'COMMIT' || text === 'ROLLBACK') {
      if (open) {
        open.end = text;
        out.push(open);
      }
      open = null;
      return;
    }
    const table = /\b(sts_realms|sts_appconfig|sts_ldap_entries)\b/
      .exec(text);
    if (table && open && open.tables.indexOf(table[1]) < 0) {
      open.tables.push(table[1]);
    }
  });
  log.debug("Leaving transactionsOf().");
  return out.filter(function (one) {
    return one.tables.length > 0;
  });
}

async function childMain() {
  log.debug("Entering childMain().");
  const seen = [];
  const check = function (ok, what, detail) {
    seen.push({ ok: !!ok, what: what,
                detail: detail === undefined ? '' : String(detail) });
  };
  let threw = '';
  try {
    const lww = require('./cluster_lww_stores');
    const db = lww.fakeDatabase();
    const inner = db.query;
    db.trace = [];
    db.realmsWritten = [];
    db.failNext = null;
    db.query = function (sql, params) {
      const text = String(sql).replace(/\s+/g, ' ').trim();
      db.trace.push(text);
      if (/^INSERT INTO sts_realms\b/.test(text)) {
        db.realmsWritten.push(String((params || [])[0]));
      }
      if (db.failNext && db.failNext.test(text)) {
        const why = db.failNext;
        db.failNext = null;
        const err = new Error('failed on purpose at ' + why.source);
        Object.assign(err, { code: db.failCode });
        return Promise.reject(err);
      }
      return inner.call(db, sql, params);
    };
    require('./tools/store_double').install(lww.fakePg(db));
    process.env.STS_PERSISTENCE_MODE = 'postgres';
    process.env.STS_PERSISTENCE_APPCONFIG = 'true';
    process.env.STS_PERSISTENCE_REALMS = 'true';
    const config = require('../common/config');
    const realms = require('../common/realms');
    const persistence = require('../persistence/persistence');
    const dirs = new Map();
    persistence.setDirectory({
      realmEntries: function (realmId) {
        const held = dirs.get(realmId) || new Map();
        return Array.from(held.keys()).map(function (key) {
          return { key: key, entry: held.get(key) };
        });
      },
      replaceRealm: function (realmId, list) {
        const held = new Map();
        list.forEach(function (row) {
          held.set(String(row.dn).toLowerCase(), row);
        });
        dirs.set(realmId, held);
      },
      entryAt: function (realmId, key) {
        return (dirs.get(realmId) || new Map()).get(key) || null;
      },
      applyEntry: function (realmId, key, row) {
        const held = dirs.get(realmId) || new Map();
        held.set(key, row);
        dirs.set(realmId, held);
      },
      removeEntry: function (realmId, key) {
        (dirs.get(realmId) || new Map()).delete(key);
      }
    });
    await persistence.start();
    check(persistence.activeMode() === 'postgres',
          'precondition: the store opened over the double',
          JSON.stringify(persistence.status().lastError || ''));
    realms.create({ id: REALM, name: REALM });
    await persistence.flush();
    dirs.set(REALM, new Map());
    let n = 0;
    const writeEntry = function () {
      n += 1;
      const key = 'uid=fotdan,dc=' + REALM;
      dirs.get(REALM).set(key, entry(key, Object.assign(
        { telephonenumber: ['+1 555 ' + n] }, PERSON)));
      realms.run(REALM, function () {
        persistence.directoryChanged(key);
      });
    };
    const changeRealm = function () {
      realms.update(REALM, { description: 'd' + n });
    };
    const changeSetting = function () {
      config.setOverride('audit.maxEvents', String(1000 + n));
    };
    const since = function (mark) {
      return transactionsOf(db.trace.slice(mark));
    };

    // A.
    let mark = db.trace.length;
    let stats = persistence.togetherStats();
    writeEntry();
    changeRealm();
    changeSetting();
    const a = await persistence.flush();
    const aTx = since(mark);
    const all = aTx.filter(function (one) {
      return one.tables.length === 3;
    });
    check(a.written !== false && all.length === 1 &&
          all[0].end === 'COMMIT' && all[0].tables[0] === 'sts_realms' &&
          aTx.length === 1,
          'A. a realm, a setting and an entry go between one BEGIN and ' +
          'its COMMIT, realms first, and nothing else carries them',
          JSON.stringify(aTx));
    check(persistence.togetherStats().committed === stats.committed + 1,
          'A. and the flush is counted as one transaction',
          JSON.stringify(persistence.togetherStats()));

    // B.
    mark = db.trace.length;
    stats = persistence.togetherStats();
    writeEntry();
    await persistence.flush();
    const bTx = since(mark);
    check(bTx.length === 1 && bTx[0].tables.join() === 'sts_ldap_entries' &&
          persistence.togetherStats().committed === stats.committed,
          'B. an entry alone goes as it always went',
          JSON.stringify(bTx));

    // C.
    mark = db.trace.length;
    writeEntry();
    changeRealm();
    changeSetting();
    db.failNext = /^COMMIT$/;
    db.failCode = '08006';
    const c = await persistence.flush();
    check(c.written === false,
          'C. a COMMIT that fails fails the flush', JSON.stringify(c));
    const retried = db.trace.length;
    await persistence.flush();
    const cTx = since(retried);
    check(cTx.length === 1 && cTx[0].tables.length === 3 &&
          cTx[0].end === 'COMMIT',
          'C. and the next flush sends all three again, in one ' +
          'transaction: nothing was settled by the one that failed',
          JSON.stringify(since(mark)));

    // D.
    mark = db.trace.length;
    stats = persistence.togetherStats();
    writeEntry();
    changeRealm();
    changeSetting();
    db.failNext = /sts_ldap_entries/;
    db.failCode = '22021';
    const d = await persistence.flush();
    const dTx = since(mark);
    const committed = dTx.filter(function (one) {
      return one.end === 'COMMIT';
    });
    check(d.written !== false &&
          persistence.togetherStats().fellBack === stats.fellBack + 1 &&
          dTx[0] && dTx[0].end === 'ROLLBACK' &&
          committed.some(function (one) {
            return one.tables.join() === 'sts_realms';
          }) &&
          committed.some(function (one) {
            return one.tables.join() === 'sts_appconfig';
          }) &&
          committed.some(function (one) {
            return one.tables.join() === 'sts_ldap_entries';
          }),
          'D. a permanent data error rolls the one transaction back and ' +
          'the steps write each part in its own',
          JSON.stringify(dTx));

    // E.
    const driver = persistence.currentDriver();
    mark = db.trace.length;
    await driver.saveTogether({
      realms: { rows: [{ id: REALM, name: REALM, description: 'e',
                         createdAt: new Date().toISOString(),
                         overrides: {} }], delta: null },
      overrides: { map: { 'audit.maxEvents': '77' }, delta: null },
      directory: null });
    const eTx = since(mark);
    check(eTx.length === 1 &&
          eTx[0].tables.join() === 'sts_realms,sts_appconfig' &&
          eTx[0].end === 'COMMIT',
          'E. saveTogether() without directory rows is one transaction ' +
          'of realms and settings', JSON.stringify(eTx));
    // IN ID ORDER, whatever order they are handed over in: `realmsOn()`
    // sorts once, and two nodes taking the rows in opposite orders could
    // deadlock (the review of #2912).
    const made = new Date().toISOString();
    const eRow = function (id) {
      return { id: id, name: id, description: 'e', createdAt: made,
               overrides: {} };
    };
    db.realmsWritten = [];
    await driver.saveTogether({
      realms: { rows: [eRow('e-zulu'), eRow('e-alpha'), eRow('e-mike')],
                delta: null },
      overrides: null, directory: null });
    check(db.realmsWritten.join() === 'e-alpha,e-mike,e-zulu',
          'E. the realms are written in id order, whatever order they come ' +
          'in', db.realmsWritten.join());
    await driver.saveTogether({
      realms: { rows: [], delta: { upserts: [],
                                   removed: ['e-zulu', 'e-alpha', 'e-mike'] } },
      overrides: null, directory: null });
    const tiered = fs.readFileSync(path.join(__dirname, '..',
      'persistence', 'persistence_tiered.js'), 'utf8');
    check(/delete driver\.saveTogether;/.test(tiered),
          'E. the cells driver does not offer it');

    // F.
    mark = db.trace.length;
    const flushes = [];
    for (let i = 0; i < 10; i += 1) {
      writeEntry();
      if (i % 2 === 0) {
        changeRealm();
      }
      if (i % 3 === 0) {
        changeSetting();
      }
      flushes.push(persistence.flush());
      await Promise.resolve();
    }
    await Promise.all(flushes);
    await persistence.flush();
    const fTx = since(mark);
    const split = fTx.filter(function (one) {
      return one.end !== 'COMMIT';
    });
    const stored = db.realms.get(REALM);
    const storedSetting = db.appconfig.get('audit.maxEvents');
    check(!split.length && fTx.length >= 1,
          'F. of ten flushes asked while everything kept changing, every ' +
          'transaction committed whole', JSON.stringify(fTx));
    check(JSON.stringify(stored || {}).indexOf('"d' + n + '"') >= 0 ||
          JSON.stringify(stored || {}).indexOf('d' + (n - 1)) >= 0,
          'F. and the realm\'s last description reached the store',
          JSON.stringify(stored));
    check(JSON.stringify(storedSetting || '').indexOf(String(1000 + n - 1))
          >= 0 || JSON.stringify(storedSetting || '')
      .indexOf(String(1000 + n)) >= 0,
          'F. and so did the last setting', JSON.stringify(storedSetting));

    // G. `persistence.atomicUnits` off is the way back to the steps.
    config.setOverride('persistence.atomicUnits', false);
    await persistence.flush();
    mark = db.trace.length;
    stats = persistence.togetherStats();
    writeEntry();
    changeRealm();
    changeSetting();
    await persistence.flush();
    const gTx = since(mark);
    check(gTx.length >= 3 && gTx.every(function (one) {
      return one.tables.length === 1 && one.end === 'COMMIT';
    }) && persistence.togetherStats().committed === stats.committed,
          'G. with persistence.atomicUnits off, the realm, the setting and ' +
          'the entry go step by step, each its own transaction',
          JSON.stringify(gTx));
    config.setOverride('persistence.atomicUnits', true);
    await persistence.flush();
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  }
  fs.writeFileSync(process.env.PROBE_OUT,
                   JSON.stringify({ seen: seen, threw: threw }));
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-fot-'));
  const outFile = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { PROBE_OUT: outFile,
                                               LOG_LEVEL: 'fatal' });
  env[CHILD_FLAG] = '1';
  delete env.CONFIG_FILE;
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 180000 });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.bad('the child reported nothing', 'status ' + child.status + ': ' +
          String(child.stderr || '').slice(-2000));
    log.debug("Leaving run().");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the child threw', result.threw);
  }
  t.check(result.seen.length >= 12, 'every assertion of the child ran',
          String(result.seen.length));
  log.debug("Leaving run().");
}

if (process.env[CHILD_FLAG]) {
  childMain();
}

module.exports = {
  name: 'flush_one_transaction',
  describe: 'the realms, the settings and the directory of one flush are ' +
            'one transaction (#1590 P4a part 2): one BEGIN and COMMIT, a ' +
            'failed COMMIT settles nothing, a permanent error falls back ' +
            'to the steps',
  run: run
};
