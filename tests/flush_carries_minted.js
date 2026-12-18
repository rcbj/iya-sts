// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: flush_carries_minted.js
//
// ===========================================================================
// A FLUSH'S MINTED ROWS RIDE ITS ONE TRANSACTION (ASVS 5.0.0 2.3.3, #1590 P4a
// part 2 (b), 2026-12-18).
//
// `flush_one_transaction.js` holds the realms, the settings and the
// directory of a flush to one BEGIN and COMMIT. This is the minted batch,
// handed to that transaction by `persistence_minted.js` (`flush({ via })`)
// when nothing else of it is in flight (`joinable()`):
//
//   H1  an entry and a minted row: one BEGIN … COMMIT carries both, the
//       directory first, and the flush is counted as having joined them
//   H2  a minted row alone goes as it always went, the one statement
//   H3  a COMMIT that fails: the minted row is journalled again, and the
//       next flush sends it again with the entry, in one transaction
//   H4  a minted save in flight is not joinable: a take then would wait
//       for its slot, which a flush must not
//   H5  `persistence.atomicUnits` off: the minted row is its own write
//
// Over `tests/cluster_lww_stores.js`'s database double, in a CHILD PROCESS:
// it opens a store and arms the keystore, which are process-wide.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'flush_carries_minted',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD_FLAG = 'STS_FLUSH_CARRIES_MINTED_CHILD';
const REALM = 'fcm';
const PERSON = { uid: ['fcmdan'], entryuuid: ['fcm-1'] };

function entry(dn, attributes) {
  log.debug("Entering entry().");
  log.debug("Leaving entry().");
  return { dn: dn, attributes: attributes, createdAt: '20261218000000Z',
           modifiedAt: '20261218000000Z' };
}

// The statements, cut into transactions: each one's parts, and how it
// ended. A statement outside BEGIN … COMMIT is a transaction of its own.
function transactionsOf(statements) {
  log.debug("Entering transactionsOf().");
  const out = [];
  let open = null;
  const partOf = function (text) {
    if (text === 'MINTED_FLUSH') {
      return 'minted';
    }
    const table = /\b(sts_ldap_entries|sts_minted)\b/.exec(text);
    if (!table) {
      return '';
    }
    return table[1] === 'sts_minted' ? 'minted' : 'directory';
  };
  statements.forEach(function (text) {
    if (text === 'BEGIN') {
      open = { parts: [], end: '' };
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
    const part = partOf(text);
    if (!part) {
      return;
    }
    if (open) {
      if (open.parts.indexOf(part) < 0) {
        open.parts.push(part);
      }
    } else {
      out.push({ parts: [part], end: 'ALONE' });
    }
  });
  log.debug("Leaving transactionsOf().");
  return out.filter(function (one) {
    return one.parts.length > 0;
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
    const flushDouble = require('./tools/minted_flush_double');
    const db = lww.fakeDatabase();
    const inner = db.query;
    db.trace = [];
    db.failNext = null;
    db.query = function (sql, params) {
      const text = flushDouble.isFlush(sql) ? 'MINTED_FLUSH'
        : String(sql).replace(/\s+/g, ' ').trim();
      db.trace.push(text);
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
    const config = require('../common/config');
    const realms = require('../common/realms');
    const persistence = require('../persistence/persistence');
    const minted = require('../persistence/persistence_minted');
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
    // THE KEYSTORE, ARMED with a key-encryption key and a store of its own,
    // so minted rows are sealed and written (`cluster_lww_stores.js` E).
    const keystore = require('../common/keystore');
    const kekFile = path.join(process.env.PROBE_DIR, 'kek');
    fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                     { encoding: 'utf8', mode: 0o600 });
    process.env.STS_KEYS_SOURCE = 'persisted';
    process.env.STS_KEYS_KEK_PROVIDER = 'file';
    process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
    process.env.STS_KEYS_KEK_FILE = kekFile;
    keystore.reset();
    keystore.setStore({
      loadKeys: function () {
        return Promise.resolve([]);
      },
      saveKeys: function () {
        return Promise.resolve();
      },
      deleteKeys: function () {
        return Promise.resolve();
      }
    });
    await keystore.start();
    const tokens = realms.map({ persist: 'test.fcm.tokens' });
    realms.create({ id: REALM, name: REALM });
    await persistence.flush();
    dirs.set(REALM, new Map());
    let n = 0;
    const writeEntry = function () {
      n += 1;
      const key = 'uid=fcmdan,dc=' + REALM;
      dirs.get(REALM).set(key, entry(key, Object.assign(
        { telephonenumber: ['+1 555 ' + n] }, PERSON)));
      realms.run(REALM, function () {
        persistence.directoryChanged(key);
      });
    };
    const writeToken = function (key) {
      n += 1;
      realms.run(REALM, function () {
        tokens.set(key, { n: n });
      });
    };
    const stored = function (key) {
      return db.minted.has('test.fcm.tokens\n' + REALM + '\n' + key) ||
        Array.from(db.minted.keys()).some(function (id) {
          return id.indexOf('test.fcm.tokens') === 0;
        });
    };
    const since = function (mark) {
      return transactionsOf(db.trace.slice(mark));
    };

    // H1.
    let mark = db.trace.length;
    let stats = persistence.togetherStats();
    writeEntry();
    writeToken('t1');
    await persistence.flush();
    let tx = since(mark);
    const both = tx.filter(function (one) {
      return one.parts.length === 2;
    });
    check(both.length === 1 && both[0].end === 'COMMIT' &&
          both[0].parts.join(',') === 'directory,minted' && tx.length === 1,
          'H1. an entry and a minted row go between one BEGIN and its ' +
          'COMMIT, the directory first, and nothing else carries them',
          JSON.stringify(tx));
    check(persistence.togetherStats().mintedJoined ===
          stats.mintedJoined + 1 && stored('t1') && !minted.dirty(),
          'H1. counted as joined, stored, and nothing is left to write',
          JSON.stringify(persistence.togetherStats()));

    // H2.
    mark = db.trace.length;
    stats = persistence.togetherStats();
    writeToken('t2');
    await persistence.flush();
    tx = since(mark);
    check(tx.length === 1 && tx[0].end === 'ALONE' &&
          persistence.togetherStats().mintedJoined === stats.mintedJoined,
          'H2. a minted row alone is the one statement it always was',
          JSON.stringify(tx));

    // H3.
    mark = db.trace.length;
    db.failNext = /^COMMIT$/;
    db.failCode = '08006';
    writeEntry();
    writeToken('t3');
    const failed = await persistence.flush().then(function (value) {
      return value;
    }, function (e) {
      log.debug("Caught in childMain(): " + ((e && e.message) || e));
      return { error: e.message };
    });
    const dirtyAfter = minted.dirty();
    await persistence.flush();
    tx = since(mark).filter(function (one) {
      return one.end === 'COMMIT';
    });
    check(failed && (failed.error || failed.written === false ||
                     persistence.status().lastError) && dirtyAfter,
          'H3. a COMMIT that fails fails the flush and journals the ' +
          'minted row again', JSON.stringify({ failed: failed,
                                               dirty: dirtyAfter }));
    // The trace holds the COMMIT that failed (it was sent) and the one
    // that did not: the attempt and the resend, each one transaction.
    check(tx.length === 2 && tx.every(function (one) {
      return one.parts.join(',') === 'directory,minted';
    }), 'H3. the next flush sends the entry and the minted row again, ' +
          'in one transaction', JSON.stringify(since(mark)));

    // H4.
    writeToken('t4');
    const inFlight = minted.flush();
    writeToken('t5');
    const joinableMeanwhile = minted.joinable();
    await inFlight;
    await persistence.flush();
    check(!joinableMeanwhile,
          'H4. while a minted save is in flight the minted rows are not ' +
          'joinable, so a flush never waits for its slot',
          String(joinableMeanwhile));

    // H5.
    config.setOverride('persistence.atomicUnits', false);
    await persistence.flush();
    mark = db.trace.length;
    stats = persistence.togetherStats();
    writeEntry();
    writeToken('t6');
    await persistence.flush();
    tx = since(mark);
    check(tx.length === 2 && tx.every(function (one) {
      return one.parts.length === 1;
    }) && persistence.togetherStats().mintedJoined === stats.mintedJoined,
          'H5. with persistence.atomicUnits off the entry and the minted ' +
          'row are written separately, as before', JSON.stringify(tx));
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-fcm-'));
  const outFile = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { PROBE_OUT: outFile,
                                               PROBE_DIR: dir,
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
  t.check(result.seen.length >= 8, 'every assertion of the child ran',
          String(result.seen.length));
  log.debug("Leaving run().");
}

if (process.env[CHILD_FLAG]) {
  childMain();
}

module.exports = {
  name: 'flush_carries_minted',
  describe: 'a flush\'s minted rows ride its one transaction (#1590 P4a ' +
            'part 2 (b)): after the directory, journalled again when the ' +
            'COMMIT fails, never waiting for another minted save',
  run: run
};
