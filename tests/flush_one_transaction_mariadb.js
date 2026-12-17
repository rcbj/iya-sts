// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: flush_one_transaction_mariadb.js
//
// ===========================================================================
// THE REALMS, THE SETTINGS AND THE DIRECTORY OF ONE FLUSH ARE ONE
// TRANSACTION ON MARIADB TOO (ASVS 5.0.0 2.3.3, #1590 P4b).
// `flush_one_transaction.js` is the same on PostgreSQL's statements.
//
// Through `persistence.js` itself, in `mariadb` mode:
//   A  a flush with a realm, a setting and an entry sends them between ONE
//      BEGIN and its COMMIT, realms first, the counts and the key rows with
//      them, and every change row carries that transaction's number
//   B  a flush with only an entry goes as it always went
//   C  A FAILURE AT EVERY STATEMENT, the COMMIT included: the flush fails,
//      the store is exactly what it was, and the next flush stores all of it
//   D  A DEADLOCK AT EVERY STATEMENT (1213: the server has rolled the whole
//      transaction back) and a lock wait timeout at every statement (1205:
//      it has not): the flush succeeds in the one call, in two transactions,
//      and what is stored is what one undisturbed flush stores, the counts
//      and the change rows included — nothing applied twice. Nothing is
//      settled when the deadlock is met
//   E  a deadlock that never clears fails the flush with nothing stored, and
//      the next one stores it
//   F  a permanent data error (1406), and a DN too long for a key
//      (STS-STORE-0140), fall back to the steps: the realm and the setting
//      are stored
//   G  a COMMIT whose answer was lost: found in the store, the flush is
//      settled and not sent again; not found, it fails and is sent again;
//      and a connection KILLED at COMMIT (70100) is asked about too
//   J  `persistence.atomicUnits` off: the steps; and a secret setting
//      flushed with a directory write in the one transaction is sealed
// At the driver, two of them over one store, as two nodes:
//   H  a claim the flush gives back is still held after a failed COMMIT and
//      gone with the one that commits; a guarded write another node
//      overtook is refused in the same transaction
//   I  CONCURRENCY: two nodes flushing the same three realms and settings,
//      each in its own order, with a member each in one group: every flush
//      lands once, in one transaction, and nobody deadlocks, because the
//      rows are taken in one order; and against a third party that takes
//      them in the opposite order, deadlocks happen and every flush still
//      lands exactly once
//
// Over `tests/tools/mariadb_double.js`, which holds the rows, locks them and
// rolls them back; in a CHILD PROCESS, because `persistence.js` has one life
// a process. The gap locks a double cannot show were measured on a real
// server (persistence/CLAUDE.md).
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'flush_one_transaction_mariadb',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD_FLAG = 'STS_FLUSH_ONE_TRANSACTION_MARIADB_CHILD';
const REALM = 'fom';
const ROUNDS = 25;
const QUIET = { debug: function () {}, info: function () {},
                warn: function () {}, error: function () {} };
const URL = 'mariadb://sts_app@localhost:3306/sts';

function entry(dn, attributes) {
  log.debug("Entering entry().");
  log.debug("Leaving entry().");
  return { dn: dn, attributes: attributes, createdAt: '20261216000000Z',
           modifiedAt: '20261216000000Z' };
}

// Which of the flush's tables a transaction's statements wrote, in order.
function tablesOf(tx) {
  log.debug("Entering tablesOf().");
  const out = [];
  tx.names.forEach(function (name) {
    const table = /^store\.saveRealms/.test(name) ? 'realms'
      : /^store\.saveOverrides/.test(name) ? 'appconfig'
        : /^directory\.(insert|replace|delete)/.test(name) ? 'entries' : '';
    if (table && out.indexOf(table) < 0) {
      out.push(table);
    }
  });
  log.debug("Leaving tablesOf().");
  return out;
}

// The sections through persistence.js.
async function throughPersistence(check, db, double) {
  log.debug("Entering throughPersistence().");
  process.env.STS_PERSISTENCE_MODE = 'mariadb';
  process.env.STS_DATABASE_URL = URL;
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
  check(persistence.activeMode() === 'mariadb',
        'precondition: the store opened over the double, as MariaDB',
        JSON.stringify(persistence.status().lastError || ''));
  realms.create({ id: REALM, name: REALM });
  await persistence.flush();
  dirs.set(REALM, new Map());
  let n = 0;
  const key = 'uid=fomdan,dc=' + REALM;
  const noteEntry = function (dn, attributes) {
    dirs.get(REALM).set(dn, entry(dn, attributes));
    realms.run(REALM, function () {
      persistence.directoryChanged(dn);
    });
  };
  const writeEntry = function () {
    n += 1;
    noteEntry(key, { uid: ['fomdan'], entryuuid: ['fom-1'],
                     telephonenumber: ['+1 555 ' + n] });
  };
  // All three parts, every value new. `n` is the value written.
  const changeAll = function () {
    writeEntry();
    realms.update(REALM, { description: 'd' + n });
    config.setOverride('audit.maxEvents', String(1000 + n));
  };
  const stored = function () {
    const person = db.tables.entries.get(REALM + '\n' + key);
    return [(db.tables.realms.get(REALM) || {}).description,
            String(db.tables.appconfig.get('audit.maxEvents')),
            person ? JSON.parse(person.attrs).telephonenumber[0] : '']
      .join(' | ');
  };
  const expected = function () {
    return 'd' + n + ' | {"raw":"' + (1000 + n) + '"} | +1 555 ' + n;
  };
  const flushes = function (mark) {
    return db.transactionsSince(mark).filter(function (one) {
      return tablesOf(one).length > 0;
    });
  };
  const spelled = function (list) {
    return JSON.stringify(list.map(function (one) {
      return tablesOf(one).join('+') + ' ' + one.end;
    }));
  };
  changeAll();
  await persistence.flush();

  // A.
  let mark = db.trace.length;
  let logged = db.changes.length;
  let stats = persistence.togetherStats();
  changeAll();
  const a = await persistence.flush();
  const aTx = flushes(mark);
  const aRows = db.changes.slice(logged);
  check(a.written !== false && aTx.length === 1 &&
        aTx[0].end === 'COMMIT' &&
        tablesOf(aTx[0]).join() === 'realms,appconfig,entries' &&
        aTx[0].names.indexOf('directory.keys.insert') > 0,
        'A. a realm, a setting and an entry go between one BEGIN and its ' +
        'COMMIT, realms first, and nothing else carries them', spelled(aTx));
  check(stored() === expected() &&
        persistence.togetherStats().committed === stats.committed + 1,
        'A. all three are stored, and the flush is counted as one ' +
        'transaction', stored());
  check(aRows.map(function (row) {
    return row.kind;
  }).join() === 'realms,appconfig,directory' && aRows.every(function (row) {
    return Number(row.txn) > 0 && row.txn === aRows[0].txn;
  }), 'A. and their change rows carry the one transaction\'s number',
        JSON.stringify(aRows));

  // B.
  mark = db.trace.length;
  stats = persistence.togetherStats();
  writeEntry();
  await persistence.flush();
  check(flushes(mark).length === 1 &&
        tablesOf(flushes(mark)[0]).join() === 'entries' &&
        persistence.togetherStats().committed === stats.committed,
        'B. an entry alone goes as it always went', spelled(flushes(mark)));

  // What one undisturbed flush of all three sends on its connection, and
  // what it adds to the log.
  mark = db.trace.length;
  logged = db.changes.length;
  changeAll();
  await persistence.flush();
  const length = (db.transactionsSince(mark)[0] || { names: [] })
    .names.length + 1;
  const added = db.changes.length - logged;
  check(length >= 10 && added === 3,
        'C. precondition: a flush of all three is ten statements or more',
        length + ' statements, ' + added + ' change rows');

  // C.
  const leftBehind = [];
  const lostAfter = [];
  for (let at = 1; at <= length; at += 1) {
    const before = db.snapshot();
    const settledBefore = persistence.togetherStats().committed;
    changeAll();
    db.failAt(at, 1105);
    const failed = await persistence.flush();
    if (failed.written !== false || db.failing !== null ||
        db.snapshot() !== before ||
        persistence.togetherStats().committed !== settledBefore) {
      leftBehind.push(at + ': ' + JSON.stringify(failed) + ' ' + stored());
    }
    db.failing = null;
    mark = db.trace.length;
    await persistence.flush();
    if (stored() !== expected() || flushes(mark).length !== 1 ||
        tablesOf(flushes(mark)[0]).length !== 3) {
      lostAfter.push(at + ': ' + stored() + ' ' + spelled(flushes(mark)));
    }
  }
  check(!leftBehind.length,
        'C. A FAILURE AT ANY OF THE ' + length + ' STATEMENTS, the COMMIT ' +
        'included, leaves the store exactly as it was',
        leftBehind.slice(0, 3).join(' || '));
  check(!lostAfter.length,
        'C. and the next flush sends all three again in one transaction: ' +
        'nothing was settled by the one that failed',
        lostAfter.slice(0, 3).join(' || '));

  // D.
  for (const errno of [1213, 1205]) {
    const wrong = [];
    const early = [];
    for (let at = 1; at <= length; at += 1) {
      changeAll();
      logged = db.changes.length;
      mark = db.trace.length;
      const settled = persistence.togetherStats().committed;
      const beforeRetry = stored();
      db.onError = function () {
        db.onError = null;
        if (persistence.togetherStats().committed !== settled ||
            (at === length && stored() !== beforeRetry)) {
          early.push(at);
        }
      };
      db.failAt(at, errno);
      const answered = await persistence.flush();
      db.onError = null;
      const tx = flushes(mark);
      const rows = db.changes.slice(logged);
      const counted = JSON.parse(db.snapshot()).counts;
      const total = db.tables.entries.size;
      const kept = counted.filter(function (one) {
        return /\n\n$/.test(one[0]);
      }).reduce(function (sum, one) {
        return sum + one[1];
      }, 0);
      const begins = db.transactionsSince(mark).filter(function (one) {
        return one.names.length > 0;
      }).length;
      if (answered.written === false || stored() !== expected() ||
          rows.length !== added || tx[tx.length - 1].end !== 'COMMIT' ||
          tablesOf(tx[tx.length - 1]).length !== 3 || begins > 2 ||
          kept !== total || rows.some(function (row) {
            return row.txn !== rows[0].txn;
          })) {
        wrong.push(at + ': ' + stored() + ' rows ' + rows.length +
                   ' counted ' + kept + '/' + total + ' ' + spelled(tx));
      }
    }
    check(!wrong.length,
          'D. ' + (errno === 1213 ? 'A DEADLOCK' : 'A LOCK WAIT TIMEOUT') +
          ' AT ANY STATEMENT is run again whole: the one flush stores all ' +
          'three, once — one set of change rows, the counts right',
          wrong.slice(0, 3).join(' || '));
    check(!early.length,
          'D. and nothing had been settled when it was met (' + errno + ')',
          early.join());
  }

  // E.
  const eBefore = db.snapshot();
  changeAll();
  mark = db.trace.length;
  db.onError = function () {
    db.failAt(1, 1213);
  };
  db.failAt(1, 1213);
  const e = await persistence.flush();
  db.onError = null;
  db.failing = null;
  const tries = db.trace.slice(mark).filter(function (one) {
    return one.name === 'BEGIN';
  }).length;
  check(e.written === false && db.snapshot() === eBefore && tries === 4,
        'E. a deadlock that never clears fails the flush after four tries, ' +
        'with nothing stored', JSON.stringify(e) + ' tries ' + tries);
  await persistence.flush();
  check(stored() === expected(), 'E. and the next flush stores it',
        stored());

  // F.
  mark = db.trace.length;
  stats = persistence.togetherStats();
  changeAll();
  db.failAt(length - 1, 1406);
  await persistence.flush();
  const fTx = flushes(mark);
  check(persistence.togetherStats().fellBack === stats.fellBack + 1 &&
        stored() === expected() && fTx[0].end === 'ROLLBACK' &&
        fTx.slice(1).map(function (one) {
          return tablesOf(one).join('+') + ' ' + one.end;
        }).join() === 'realms COMMIT,appconfig COMMIT,entries COMMIT',
        'F. a permanent data error rolls the one transaction back and the ' +
        'steps write each part in its own', spelled(fTx));
  const long = 'uid=' + 'x'.repeat(360) + ',dc=' + REALM;
  changeAll();
  noteEntry(long, { uid: ['long'], entryuuid: ['fom-long'] });
  const f = await persistence.flush();
  check(f.written === false && /STS-STORE-0140/.test(String(f.error)) &&
        stored().split(' | ').slice(0, 2).join() ===
          expected().split(' | ').slice(0, 2).join(),
        'F. a DN too long for a key fails the directory as it always did, ' +
        'and does not hold the realm and the setting back',
        JSON.stringify(f) + ' ' + stored());
  dirs.get(REALM).delete(long);
  await persistence.flush();
  check(stored() === expected(), 'F. and once it is gone all is stored',
        stored());

  // G.
  const driver = persistence.currentDriver();
  db.onPool = function (sql, params, run) {
    // The read-back's two statements: the server process (gone), then the
    // change row.
    if (/information_schema\.PROCESSLIST/.test(String(sql))) {
      return Promise.resolve({ rows: [{ alive: 0 }], rowCount: 1 });
    }
    if (/^SELECT EXISTS \(SELECT 1 FROM sts_changes WHERE origin/
      .test(String(sql))) {
      return Promise.resolve({ rows: [{ found: db.changes.some(
        function (row) {
          return row.origin === params[0] && row.txn === params[1];
        }) ? 1 : 0 }], rowCount: 1 });
    }
    return run(null, sql, params);
  };
  let outcomes = driver.commitOutcomes();
  changeAll();
  db.commits.push({ lose: true, keep: true });
  logged = db.changes.length;
  const kept = await persistence.flush();
  mark = db.trace.length;
  await persistence.flush();
  check(kept.written !== false && stored() === expected() &&
        db.changes.length === logged + added && !flushes(mark).length &&
        driver.commitOutcomes().committed === outcomes.committed + 1,
        'G. a COMMIT whose answer was lost and that is in the store is ' +
        'settled as committed, and nothing is sent again',
        JSON.stringify([kept, driver.commitOutcomes(),
                        spelled(flushes(mark))]));
  for (const why of ['the connection lost', 'the connection killed']) {
    outcomes = driver.commitOutcomes();
    const gBefore = db.snapshot();
    changeAll();
    db.commits.push(why === 'the connection lost'
      ? { lose: true, keep: false } : { error: double.mysqlError(1927) });
    const gone = await persistence.flush();
    const same = db.snapshot() === gBefore;
    await persistence.flush();
    check(gone.written === false && same && stored() === expected() &&
          driver.commitOutcomes().rolledBack === outcomes.rolledBack + 1,
          'G. ' + why + ' at COMMIT and nothing in the store: asked, ' +
          'failed, and all of it sent again',
          JSON.stringify([gone, same, outcomes, driver.commitOutcomes()]));
  }
  db.onPool = null;

  // J. The review of #2904, on MariaDB.
  config.setOverride('persistence.atomicUnits', false);
  await persistence.flush();
  mark = db.trace.length;
  stats = persistence.togetherStats();
  changeAll();
  await persistence.flush();
  const jTx = flushes(mark);
  check(jTx.length >= 3 && jTx.every(function (one) {
    return tablesOf(one).length === 1 && one.end === 'COMMIT';
  }) && persistence.togetherStats().committed === stats.committed &&
        stored() === expected(),
        'J. with persistence.atomicUnits off, the three parts go step by ' +
        'step, each its own transaction', spelled(jTx));
  config.setOverride('persistence.atomicUnits', true);
  await persistence.flush();
  // A durable key-encryption key, as product mode has: the wrapper seals.
  const keystore = require('../common/keystore');
  const real = { persists: keystore.persists, sealed: keystore.sealed,
                 seal: keystore.seal };
  keystore.persists = function () {
    return true;
  };
  keystore.sealed = function () {
    return true;
  };
  // The seal names the realm whose data key it was asked for, so a realm's
  // secret sealed under the service's key shows (the review of #2912).
  keystore.seal = function (v, _label, _unused, opts) {
    return 'SEALED-FOR-THE-TEST(' + String(v).length + ',' +
      ((opts && opts.realm) || 'service') + ')';
  };
  let secret = '';
  let realmSecret = '';
  let realmSet = null;
  let realmRow = {};
  try {
    mark = db.trace.length;
    stats = persistence.togetherStats();
    writeEntry();
    config.setOverride('scim.digestPassword', 'together-on-mariadb');
    await persistence.flush();
    secret = String(db.tables.appconfig.get('scim.digestPassword'));
    // No second directory write: the fake seal sealed the entry, which
    // then does not open for the merge (STS-STORE-0072).
    realmSet = realms.setOverride(REALM, 'scim.digestPassword',
                                  'realm-on-mariadb');
    await persistence.flush();
    realmRow = db.tables.realms.get(REALM) || {};
    const held = typeof realmRow.overrides === 'string'
      ? JSON.parse(realmRow.overrides) : (realmRow.overrides || {});
    realmSecret = String(held['scim.digestPassword']);
  } finally {
    Object.assign(keystore, real);
  }
  check(/SEALED-FOR-THE-TEST/.test(secret) &&
        secret.indexOf('together-on-mariadb') < 0 &&
        persistence.togetherStats().committed === stats.committed + 1,
        'J. a secret setting flushed with a directory write, in the one ' +
        'transaction, is stored sealed', secret);
  check(realmSecret === 'SEALED-FOR-THE-TEST(16,' + REALM + ')',
        'J. a realm\'s secret override flushed with persistence.atomicUnits ' +
        'on is stored sealed under that realm\'s data key',
        realmSecret + ' ' + JSON.stringify(realmSet));
  log.debug("Leaving throughPersistence().");
}

// One node's flush of all three parts, as `persistence.js` hands it over.
function planOf(ids, value, upserts, more) {
  log.debug("Entering planOf().");
  const set = {};
  ids.forEach(function (id) {
    set['test.' + id] = value;
  });
  log.debug("Leaving planOf().");
  return {
    realms: { rows: [], delta: { removed: [], upserts: ids.map(
      function (id) {
        const own = {};
        own['by.' + value.split('-')[0]] = value;
        return { row: { id: id, name: id, description: '', createdAt: 1,
                        overrides: own }, name: false, description: false,
                 set: own, cleared: [], whole: false };
      }) } },
    overrides: { map: {}, delta: { set: set, cleared: [] } },
    directory: Object.assign({ upserts: upserts, deletes: [], touched: ids,
      removedRealms: [], releaseClaims: [], all: null }, more || {})
  };
}

function put(realm, key, row, base) {
  log.debug("Entering put().");
  log.debug("Leaving put().");
  return { realm: realm, key: key, entry: row, json: JSON.stringify(row),
           base: base ? JSON.stringify(base) : null };
}

async function twoNodes(check, doubles) {
  log.debug("Entering twoNodes().");
  const db = doubles.create();
  const restore = require('./tools/store_double').install(db.fakes());
  const node = function () {
    return require('../persistence/persistence_postgres').create({
      url: URL, engine: 'mariadb', log: QUIET, poolMax: 4 });
  };
  const nodes = [node(), node()];
  restore();

  // H.
  const claim = { scope: 'directory.create', realm: 'r1', key: 'uid=a',
                  reservation: 'res-1' };
  const claimId = [claim.scope, claim.realm, claim.key, claim.reservation]
    .join('\n');
  db.tables.claims.set(claimId, {});
  const dn = 'uid=a,dc=r1';
  const first = entry(dn, { uid: ['a'], entryuuid: ['h-1'],
                            telephonenumber: ['1'] });
  const plan = planOf(['r1'], 'h-1', [put('r1', dn, first)],
                      { releaseClaims: [claim] });
  db.commits.push({ error: doubles.mysqlError(1105) });
  let failed = null;
  try {
    await nodes[0].saveTogether(plan);
  } catch (err) {
    log.debug("Caught in twoNodes(): " + ((err && err.message) || err));
    failed = err;
  }
  check(failed && db.tables.claims.has(claimId) &&
        !db.tables.realms.size && !db.tables.entries.size,
        'H. a COMMIT that fails gives no claim back and stores nothing',
        failed ? failed.message : 'it resolved');
  await nodes[0].saveTogether(plan);
  check(!db.tables.claims.has(claimId) && db.tables.realms.has('r1') &&
        db.tables.entries.has('r1\n' + dn),
        'H. and the one that commits gives it back with the rows');
  const theirs = entry(dn, Object.assign({}, first.attributes,
                                         { telephonenumber: ['2'] }));
  await nodes[1].saveDirectory({ upserts: [put('r1', dn, theirs, first)],
    deletes: [], touched: ['r1'], removedRealms: [], all: null });
  const mine = entry(dn, Object.assign({}, first.attributes,
                                       { telephonenumber: ['3'] }));
  const row = put('r1', dn, mine, first);
  row.guard = [{ compared: ['telephonenumber'], written: [] }];
  db.commits.push({ error: doubles.mysqlError(1213) });
  const decided = await nodes[0].saveTogether(planOf(['r1'], 'h-2', [row]));
  const now = JSON.parse(db.tables.entries.get('r1\n' + dn).attrs);
  check(now.telephonenumber[0] === '2' &&
        JSON.stringify((decided.outcomes[0] || {}).conflicts || [])
          .indexOf('telephonenumber') >= 0 &&
        String(db.tables.appconfig.get('test.r1')) === '{"raw":"h-2"}',
        'H. a guarded write another node overtook is refused there, and ' +
        'the rest of the transaction stands',
        JSON.stringify([now, decided.outcomes]));
  check(!db.commits.length && decided.outcomes.length === 1,
        'H. a COMMIT that deadlocked answers what the attempt that ' +
        'committed decided, once', String(decided.outcomes.length));

  // I.
  const ids = ['i1', 'i2', 'i3'];
  const group = function (id) {
    return 'cn=g,dc=' + id;
  };
  let resent = 0;
  const flushAll = async function (who, mark) {
    const held = new Map();
    for (let i = 0; i < ROUNDS; i += 1) {
      const order = who % 2 ? ids.slice().reverse() : ids.slice();
      const value = mark + who + '-' + i;
      const rows = [];
      order.forEach(function (id) {
        const user = 'uid=' + value + ',dc=' + id;
        rows.push(put(id, user, entry(user, { uid: [value],
                                              entryuuid: [value + id] })));
        const base = held.get(id) || null;
        const members = ((base && base.attributes.member) || [])
          .concat([value]);
        const next = entry(group(id), { cn: ['g'], member: members,
          objectclass: ['top', 'groupOfNames'], entryuuid: ['g' + id] });
        rows.push(put(id, group(id), next, base));
        held.set(id, next);
      });
      const plan = planOf(order, value, rows);
      let out = null;
      while (!out) {
        try {
          out = await nodes[who].saveTogether(plan);
        } catch (err) {
          // Out of tries: the next flush sends the same, as
          // `persistence.js` does. Any other failure is a failure.
          log.debug("Caught in flushAll(): " + ((err && err.message) || err));
          if (err.errno !== 1213 || resent > 20) {
            throw err;
          }
          resent += 1;
        }
      }
      out.outcomes.forEach(function (one) {
        if (one.key === group(one.realm)) {
          held.set(one.realm, one.entry);
        }
      });
    }
  };
  const verify = function (marks) {
    const missing = [];
    ids.forEach(function (id) {
      const members = JSON.parse(db.tables.entries.get(id + '\n' +
                                                       group(id)).attrs)
        .member;
      marks.forEach(function (mark) {
        [0, 1].forEach(function (who) {
          for (let i = 0; i < ROUNDS; i += 1) {
            const value = mark + who + '-' + i;
            if (members.filter(function (one) {
              return one === value;
            }).length !== 1 ||
                !db.tables.entries.has(id + '\nuid=' + value + ',dc=' +
                                       id)) {
              missing.push(id + ' ' + value);
            }
          }
          if (JSON.parse(db.tables.realms.get(id).overrides)[
            'by.' + mark + who] !== mark + who + '-' + (ROUNDS - 1)) {
            missing.push(id + ' override of ' + mark + who);
          }
        });
      });
      const counts = JSON.parse(db.snapshot()).counts.filter(
        function (one) {
          return one[0].indexOf('c3\n' + id + '\n\n') === 0 &&
            /\n$/.test(one[0]);
        });
      const total = counts.reduce(function (sum, one) {
        return sum + one[1];
      }, 0);
      const want = 1 + marks.length * 2 * ROUNDS;
      if (total !== want) {
        missing.push(id + ' counted ' + total + ', not ' + want);
      }
    });
    return missing;
  };
  let logged = db.changes.length;
  await Promise.all([flushAll(0, 'p'), flushAll(1, 'p')]);
  const shapes = function (from) {
    const by = {};
    db.changes.slice(from).forEach(function (one) {
      const id = one.origin + '/' + one.txn;
      by[id] = (by[id] || []).concat([one.kind]);
    });
    return Object.keys(by).map(function (id) {
      return by[id].join();
    });
  };
  const whole = 'realms,appconfig' + ',directory'.repeat(6);
  let seen = shapes(logged);
  check(!verify(['p']).length && seen.length === 2 * ROUNDS &&
        seen.every(function (one) {
          return one === whole;
        }) && db.waits > 0,
        'I. two nodes flushing the same realms, settings and groups: every ' +
        'flush landed once, whole, in a transaction of its own, and the ' +
        'counts are right', verify(['p']).slice(0, 4).join(' | ') + ' ' +
        seen.length + ' waits ' + db.waits);
  check(db.deadlocks === 0 && resent === 0,
        'I. AND NONE DEADLOCKED, though each node sends its rows in its ' +
        'own order: they are taken in one', db.deadlocks + ' deadlocks');
  // Settings and entries alone: no realm row queues the two nodes first.
  const settingsOnly = async function (who) {
    for (let i = 0; i < ROUNDS; i += 1) {
      const user = 'uid=s' + who + '-' + i + ',dc=i1';
      const plan = planOf(who ? ids.slice().reverse() : ids, 's' + i,
                          [put('i1', user, entry(user, { uid: ['s'] }))]);
      plan.realms = null;
      await nodes[who].saveTogether(plan);
    }
  };
  logged = db.changes.length;
  await Promise.all([settingsOnly(0), settingsOnly(1)]);
  check(db.deadlocks === 0 && shapes(logged).length === 2 * ROUNDS,
        'I. nor do two that send the same settings in opposite orders',
        db.deadlocks + ' deadlocks');
  for (const who of [0, 1]) {
    await nodes[who].saveDirectory({ upserts: [], touched: ['i1'],
      removedRealms: [], all: null, deletes: Array.from({ length: ROUNDS },
        function (none, i) {
          return { realm: 'i1', key: 'uid=s' + who + '-' + i + ',dc=i1' };
        }) });
  }

  // The third party: a setting, then a realm — the flush's order reversed.
  const foe = new (db.fakes().Client)();
  db.spared = foe.threadId;
  let stop = false;
  let foes = 0;
  const oppose = async function () {
    while (!stop) {
      await foe.query('BEGIN');
      try {
        await foe.query('insert into `sts_appconfig` (`key`, `value`) ' +
          'values (?, ?) /* sts:store.saveOverrides.set */',
          ['test.i3', '{"raw":"foe"}']);
        await new Promise(function (resolve) {
          setTimeout(resolve, 2);
        });
        await foe.query('select 1 /* sts:store.saveRealms.lock */', ['i1']);
        foes += 1;
      } catch (err) {
        log.debug("Caught in oppose(): " + ((err && err.message) || err));
      }
      await foe.query('ROLLBACK');
      await new Promise(function (resolve) {
        setTimeout(resolve, 12);
      });
    }
  };
  logged = db.changes.length;
  const opposing = oppose();
  const raced = await Promise.all([flushAll(0, 'q'), flushAll(1, 'q')].map(
    function (one) {
      return one.then(function () {
        return '';
      }, function (err) {
        log.debug("Caught in twoNodes(): " + ((err && err.message) || err));
        return String((err && err.stack) || err);
      });
    }));
  stop = true;
  await opposing;
  seen = shapes(logged);
  const flushVictims = db.victims.filter(function (one) {
    return one !== foe.threadId;
  }).length;
  check(flushVictims > 0 && !raced.join('') &&
        !verify(['p', 'q']).length && seen.length === 2 * ROUNDS &&
        seen.every(function (one) {
          return one === whole;
        }),
        'I. and against a party that takes the rows the other way round, ' +
        'flushes deadlock, are run again, and land exactly once',
        db.deadlocks + ' deadlocks, ' + flushVictims + ' of a flush, ' +
        resent + ' resent, ' + db.timeouts + ' timeouts, ' + foes +
        ' opposing transactions, ' +
        seen.length + ' flushes; ' + raced.join('').slice(0, 300) + ' ' +
        verify(['p', 'q']).slice(0, 4).join(' | '));
  log.debug("Leaving twoNodes().");
}

async function childMain() {
  log.debug("Entering childMain().");
  const seen = [];
  const check = function (ok, what, detail) {
    seen.push({ ok: !!ok, what: what,
                detail: detail === undefined ? '' : String(detail) });
  };
  const threw = [];
  const doubles = require('./tools/mariadb_double');
  const db = doubles.create();
  require('./tools/store_double').install(db.fakes());
  for (const section of [throughPersistence, twoNodes]) {
    try {
      await (section === throughPersistence
        ? section(check, db, doubles) : section(check, doubles));
    } catch (e) {
      log.debug("Caught in childMain(): " + ((e && e.message) || e));
      threw.push((e && e.stack) || String(e));
    }
  }
  fs.writeFileSync(process.env.PROBE_OUT,
                   JSON.stringify({ seen: seen, threw: threw.join('\n'),
                                    unknown: Array.from(db.unknown) }));
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-fom-'));
  const outFile = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { PROBE_OUT: outFile,
                                               LOG_LEVEL: 'fatal' });
  env[CHILD_FLAG] = '1';
  delete env.CONFIG_FILE;
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 300000 });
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
  t.log.info('statements the double answered with no rows: ' +
             result.unknown.join(', '));
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the child threw', result.threw);
  }
  t.check(result.seen.length >= 28, 'every assertion of the child ran',
          String(result.seen.length));
  log.debug("Leaving run().");
}

if (process.env[CHILD_FLAG]) {
  childMain();
}

module.exports = {
  name: 'flush_one_transaction_mariadb',
  describe: 'the realms, the settings and the directory of one flush are ' +
            'one transaction on MariaDB (#1590 P4b): a failure at every ' +
            'statement stores nothing, a deadlock at every statement is ' +
            'run again and lands once, and two nodes racing lose nothing',
  run: run
};
