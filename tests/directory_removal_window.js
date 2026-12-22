// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: directory_removal_window.js
//
// ===========================================================================
// A NODE THAT HAS NOT YET HEARD OF A REALM'S REMOVAL ASKS THE STORE, AND ITS
// FLUSH NO LONGER FAILS EVERY REALM'S WRITES ON THE REMOVED REALM'S ROW
// (#2621, the window #2610 left).
//
// #2610 superseded a merged row that does not open (STS-STORE-0072) only
// when THIS process had seen its realm removed. A node the removal had not
// reached retried six times and answered 503 to every request in the flush.
// Now the driver asks the store, on the transaction that holds the lock,
// whether the realm's `sts_realms` row is gone AND `sts_audit_realm_gone`
// holds its tombstone (`persistence/removed_realm_rows.js`).
//
// TWO PROCESSES ON ONE STORE. The store is one shared state behind two
// `pg` doubles; each process is a postgres driver of its own over it. This
// test process's realm registry is process B's: B defines the realms and
// never hears of the removal. Process A is a second driver that removes the
// realm through the driver's own statements (`saveRealms()` with a removal
// delta, then `saveDirectory()` with `removedRealms`), and the double plays
// the schema owner's trigger on `sts_realms` (a DELETE writes a tombstone,
// a row written again clears it), as `postgres/schema.sql` installs it.
//
//   F. (CONCURRENT) B's flush holds a merge into an entry of realm GONE, a
//      merged new entry and a blind entry of realm LIVE, and waits on its
//      locks; A removes GONE meanwhile. B's flush commits on its first try:
//      both of LIVE's rows are written, GONE's is not, and the store was
//      asked once. A's own removal flush, after, deletes GONE's rows.
//   G. THE SAFETY RULE, each refused with STS-STORE-0072 after six tries and
//      nothing written: a LIVE realm's row (registry row present); an id the
//      store NEVER had (no row, no tombstone); a RETIRING realm (row present,
//      tombstone timed); a realm REMOVED AND DEFINED AGAIN (row present,
//      tombstone cleared); and a store whose probe FAILS (rolled back to its
//      savepoint, so the transaction is not lost to it).
//   H. MariaDB's flush body and lost-row merge (`directory_portable.js`) ask
//      the same question in their dialect, and refuse a live realm's row.
//   I. CELLS: a tiered store's cell driver asks the GLOBAL registry, never
//      its own database. A stale tombstone in the cell database for a realm
//      the global registry holds live is refused; a realm the global
//      registry removed is superseded.
//
// Nothing here is sealed: a value that is not an envelope does not open,
// which is the state of a removed realm's row once its data key has gone.
// ===========================================================================

const storeDouble = require('./tools/store_double');
const postgres = require('../persistence/persistence_postgres');
const tiered = require('../persistence/persistence_tiered');
const errorCodes = require('../common/error_codes');
const realms = require('../common/realms');
const directoryPortable = require('../persistence/directory_portable');
const directoryCodec = require('../persistence/directory_codec');
const sqlDialect = require('../persistence/sql_dialect');

const log = require('bunyan').createLogger({
  name: 'directory_removal_window',
  level: process.env.LOG_LEVEL || 'info' });

const QUIET = { debug: function () {}, info: function () {},
                warn: function () {}, error: function () {} };

const GONE = 'rr2621gone';
const LIVE = 'rr2621live';
const NEVER = 'rr2621never';
const RETIRING = 'rr2621retiring';
const AGAIN = 'rr2621again';
const FAILING = 'rr2621failing';

// A key in a realm.
function keyOf(realm, uid) {
  log.debug("Entering keyOf().");
  log.debug("Leaving keyOf().");
  return 'uid=' + uid + ',ou=users,dc=' + realm + ',dc=example,dc=net';
}

// THE SHARED STORE: directory rows, the registry and its tombstones, as one
// database holds them for every process. `rows` maps realm + '\n' + key to
// a stored row; `registry` maps an id to `{ retiringAt }`; `gone` maps an
// id to its tombstone's `gone_at` (null while the realm is live).
function sharedStore() {
  log.debug("Entering sharedStore().");
  log.debug("Leaving sharedStore().");
  return { rows: new Map(), registry: new Map(), gone: new Map(),
           failProbe: new Set() };
}

// A stored row that does not open.
function storeRow(store, realm, key) {
  log.debug("Entering storeRow().");
  store.rows.set(realm + '\n' + key,
                 { realm: realm, dn_key: key, dn: key,
                   attrs: 'not-an-envelope', origin: null, created_at: null,
                   modified_at: null });
  log.debug("Leaving storeRow().");
}

// The schema owner's trigger on `sts_realms` (`sts_audit_realm_note()`):
// a deleted row is gone from now, a row written with `retiring_at` NULL
// clears the claim, one written with it set keeps the earliest time.
function writeRealm(store, id, retiringAt) {
  log.debug("Entering writeRealm().");
  store.registry.set(id, { retiringAt: retiringAt || null });
  if (retiringAt) {
    store.gone.set(id, store.gone.get(id) || Date.now());
  } else {
    store.gone.set(id, null);
  }
  log.debug("Leaving writeRealm().");
}

function deleteRealm(store, id) {
  log.debug("Entering deleteRealm().");
  if (store.registry.delete(id)) {
    store.gone.set(id, store.gone.get(id) || Date.now());
  }
  log.debug("Leaving deleteRealm().");
}

// The registry question, as the database answers it.
function registryGone(store, id) {
  log.debug("Entering registryGone().");
  log.debug("Leaving registryGone().");
  return !store.registry.has(id) && store.gone.has(id) &&
    store.gone.get(id) !== null && store.gone.get(id) !== undefined;
}

// One process's `pg` over the shared store. `statements` is that process's
// log; the ordered locking SELECT waits for `gate` once.
function processPg(store, statements, gate) {
  log.debug("Entering processPg().");
  let waiting = gate || null;
  function reply(sql, params) {
    const text = String(sql);
    const values = params || [];
    statements.push({ sql: text, params: values });
    if (/FOR UPDATE/.test(text) && /sts_ldap_entries/.test(text)) {
      const asked = [];
      if (Array.isArray(values[0])) {
        values[0].forEach(function (realm, i) {
          asked.push(String(realm) + '\n' + String(values[1][i]));
        });
      } else {
        asked.push(String(values[0]) + '\n' + String(values[1]));
      }
      const answer = function () {
        const rows = asked.filter(function (id) {
          return store.rows.has(id);
        }).map(function (id) {
          return Object.assign({}, store.rows.get(id));
        });
        return { rows: rows, rowCount: rows.length };
      };
      if (waiting) {
        const held = waiting;
        waiting = null;
        return held.then(answer);
      }
      return Promise.resolve(answer());
    }
    if (/sts_audit_realm_gone/.test(text)) {
      if (store.failProbe.has(String(values[0]))) {
        return Promise.reject(new Error('permission denied for table ' +
                                        'sts_audit_realm_gone'));
      }
      const gone = registryGone(store, String(values[0]));
      return Promise.resolve({ rows: [{ gone: gone }], rowCount: 1 });
    }
    if (/^DELETE FROM sts_realms WHERE id = \$1/.test(text)) {
      deleteRealm(store, String(values[0]));
      return Promise.resolve({ rows: [], rowCount: 1 });
    }
    if (/^DELETE FROM sts_ldap_entries WHERE realm = \$1/.test(text)) {
      Array.from(store.rows.keys()).forEach(function (id) {
        if (id.split('\n')[0] === String(values[0])) {
          store.rows.delete(id);
        }
      });
      return Promise.resolve({ rows: [], rowCount: 1 });
    }
    if (/^INSERT INTO sts_ldap_entries/.test(text) &&
        Array.isArray(values[0])) {
      const rows = values[0].map(function (realm, i) {
        storeRow(store, String(realm), String(values[1][i]));
        return { realm: realm, dn_key: values[1][i] };
      });
      return Promise.resolve({ rows: rows, rowCount: rows.length });
    }
    return Promise.resolve({ rows: [], rowCount: 0 });
  }
  function FakeClient() {}
  FakeClient.prototype.query = reply;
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
  FakePool.prototype.query = reply;
  FakePool.prototype.end = function () {
    return Promise.resolve();
  };
  log.debug("Leaving processPg().");
  return { Pool: FakePool, Client: FakeClient };
}

// A process's postgres driver over the shared store.
function processDriver(store, statements, gate) {
  log.debug("Entering processDriver().");
  const restore = storeDouble.install(processPg(store, statements, gate));
  try {
    log.debug("Leaving processDriver().");
    return postgres.create({
      url: 'postgres://sts_app@localhost:5432/sts', log: QUIET });
  } finally {
    restore();
  }
}

// One merged upsert (`base` set) of a small entry.
function merged(realm, key) {
  log.debug("Entering merged().");
  log.debug("Leaving merged().");
  return { realm: realm, key: key, base: JSON.stringify({ dn: key,
             attributes: { cn: ['old'] } }),
           json: '{}', entry: { dn: key, attributes: { cn: ['new'] } } };
}

// A merged upsert of an entry new to the store (`base` null: nobody else
// had it, so the merge inserts it).
function mergedNew(realm, key) {
  log.debug("Entering mergedNew().");
  log.debug("Leaving mergedNew().");
  return { realm: realm, key: key, base: null, json: '{}',
           entry: { dn: key, attributes: { uid: ['new'] } } };
}

// A blind upsert (no `base`).
function blindRow(realm, key) {
  log.debug("Entering blindRow().");
  log.debug("Leaving blindRow().");
  return { realm: realm, key: key, json: '{}',
           entry: { dn: key, attributes: { uid: ['blind'] } } };
}

// Whether any write statement carries `key` among its values.
function wrote(statements, key) {
  log.debug("Entering wrote().");
  log.debug("Leaving wrote().");
  return statements.some(function (one) {
    return /^(INSERT INTO|UPDATE) sts_ldap_entries/.test(one.sql) &&
      JSON.stringify(one.params).indexOf(key) >= 0;
  });
}

function count(statements, pattern) {
  log.debug("Entering count().");
  log.debug("Leaving count().");
  return statements.filter(function (one) {
    return pattern.test(one.sql);
  }).length;
}

// Creates a realm in THIS process's registry (process B's), or says why not.
function defineRealm(t, id) {
  log.debug("Entering defineRealm().");
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
  }
  log.debug("Leaving defineRealm().");
  return !!made.ok;
}

// A flush's error, or null.
async function settle(promise) {
  log.debug("Entering settle().");
  try {
    await promise;
    log.debug("Leaving settle(). Committed.");
    return null;
  } catch (e) {
    log.debug("Caught in settle(): " + ((e && e.message) || e));
    log.debug("Leaving settle(). Refused.");
    return e;
  }
}

// MariaDB's directory library over one connection on the shared store.
function portableStore(store, sent) {
  log.debug("Entering portableStore().");
  const codec = directoryCodec.codecFor('cell');
  const client = {
    query: function (text, values) {
      const sql = String(text);
      sent.push({ sql: sql, params: values || [] });
      if (/sts:directory\.lock/.test(sql)) {
        const rows = [];
        for (let i = 0; i + 1 < (values || []).length; i += 2) {
          const id = values[i] + '\n' + values[i + 1];
          if (store.rows.has(id)) {
            rows.push(Object.assign({}, store.rows.get(id)));
          }
        }
        return Promise.resolve({ rows: rows, rowCount: rows.length });
      }
      if (/sts:directory\.realm\.gone/.test(sql)) {
        // MariaDB answers 1 or 0.
        return Promise.resolve({
          rows: [{ gone: registryGone(store, String(values[0])) ? 1 : 0 }],
          rowCount: 1 });
      }
      if (/^\s*(SELECT|WITH|\(SELECT)/.test(sql)) {
        return Promise.resolve({ rows: [], rowCount: 0 });
      }
      return Promise.resolve({ rows: [], rowCount: 1, affectedRows: 1 });
    },
    release: function () {}
  };
  const pool = {
    query: client.query,
    connect: function () {
      return Promise.resolve(client);
    }
  };
  const lib = directoryPortable.forDriver({
    dialect: sqlDialect.create('mariadb'), pool: pool, readPool: pool,
    ensurePool: pool, entryCodec: codec,
    entryFromRow: function (row) {
      const attrs = codec.openAttributes(row.dn_key, row.attrs);
      if (attrs === null) {
        throw errorCodes.mark(new Error(errorCodes.tag('STS-STORE-0072') +
          'does not open'), 'STS-STORE-0072');
      }
      return { dn: row.dn, attributes: attrs };
    },
    openedOfRow: function (row) {
      return JSON.stringify(row.attrs || {});
    },
    withTransaction: function (fn) {
      return fn(client);
    },
    recordChanges: function () {
      return Promise.resolve();
    },
    releaseClaims: function () {
      return Promise.resolve();
    }
  });
  log.debug("Leaving portableStore().");
  return { lib: lib, client: client };
}

// A refused merge of one row of `realm`: the code, the tries and the writes.
async function refusedMerge(store, realm) {
  log.debug("Entering refusedMerge().");
  const key = keyOf(realm, 'sealed');
  storeRow(store, realm, key);
  const statements = [];
  const err = await settle(processDriver(store, statements).saveDirectory({
    upserts: [merged(realm, key)], deletes: [], touched: [realm],
    removedRealms: [], all: null }));
  log.debug("Leaving refusedMerge().");
  return { code: err && errorCodes.codeOf(err),
           tries: count(statements, /FOR UPDATE/),
           asked: count(statements, /sts_audit_realm_gone/),
           written: wrote(statements, key), statements: statements };
}

async function run(t) {
  log.debug("Entering run().");
  const ids = [GONE, LIVE, NEVER, RETIRING, AGAIN, FAILING];
  for (const id of ids) {
    if (!defineRealm(t, id)) {
      ids.forEach(function (one) {
        realms.remove(one);
      });
      log.debug("Leaving run(). No realms.");
      return;
    }
  }
  try {
    t.log.info('=== F. A removes a realm while B\'s flush waits (#2621) ===');
    const store = sharedStore();
    writeRealm(store, GONE, null);
    writeRealm(store, LIVE, null);
    const goneKey = keyOf(GONE, 'gone');
    const newKey = keyOf(LIVE, 'new');
    const blindKey = keyOf(LIVE, 'blind');
    storeRow(store, GONE, goneKey);
    let open = function () {};
    const gate = new Promise(function (resolve) {
      open = resolve;
    });
    const fromB = [];
    const fromA = [];
    const nodeB = processDriver(store, fromB, gate);
    const nodeA = processDriver(store, fromA, null);
    const flushB = settle(nodeB.saveDirectory({
      upserts: [merged(GONE, goneKey), mergedNew(LIVE, newKey),
                blindRow(LIVE, blindKey)],
      deletes: [], touched: [GONE, LIVE], removedRealms: [], all: null }));
    // A bounded wait for B to reach its lock, not a timer that repeats.
    for (let i = 0; i < 400 && !count(fromB, /FOR UPDATE/); i++) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 5);
      });
    }
    t.equal(count(fromB, /FOR UPDATE/), 1,
            'F0. B\'s flush is waiting on its locks when A removes GONE');
    // A removes the realm: its registry row first, as `flush()` commits the
    // realm rows before the directory.
    const removedErr = await settle(nodeA.saveRealms([], {
      upserts: [], removed: [GONE] }));
    t.check(!removedErr && registryGone(store, GONE),
            'F1. A\'s removal deleted GONE\'s registry row and the trigger ' +
            'left its tombstone', removedErr && removedErr.message);
    t.check(realms.acceptsRows(GONE) === true,
            'F2. B has not heard of the removal: its registry still holds ' +
            'GONE live', '');
    open();
    const errB = await flushB;
    t.check(!errB, 'F3. B\'s flush commits', errB && errB.message);
    t.equal(count(fromB, /FOR UPDATE/), 1,
            'F4. on its first try: nothing failed and nothing was retried');
    t.equal(count(fromB, /sts_audit_realm_gone/), 1,
            'F5. the store was asked once, for GONE');
    t.check(count(fromB, /^SAVEPOINT sts_realm_gone/) === 1 &&
            count(fromB, /^RELEASE SAVEPOINT sts_realm_gone/) === 1,
            'F6. under a savepoint it released', '');
    t.check(wrote(fromB, newKey), 'F7. LIVE\'s merged new entry is written',
            '');
    t.check(wrote(fromB, blindKey), 'F8. LIVE\'s blind entry is written', '');
    t.check(!wrote(fromB, goneKey), 'F9. GONE\'s entry is not written', '');
    t.check(store.rows.has(LIVE + '\n' + newKey) &&
            store.rows.has(LIVE + '\n' + blindKey),
            'F10. both of LIVE\'s rows are in the store', '');
    const purgeErr = await settle(nodeA.saveDirectory({
      upserts: [], deletes: [], touched: [GONE], removedRealms: [GONE],
      all: null }));
    t.check(!purgeErr && !store.rows.has(GONE + '\n' + goneKey),
            'F11. A\'s removal flush deletes GONE\'s rows',
            purgeErr && purgeErr.message);
    t.check(store.rows.has(LIVE + '\n' + newKey) &&
            store.rows.has(LIVE + '\n' + blindKey),
            'F12. and nothing of LIVE was lost', '');

    t.log.info('=== G. what the store does not call removed ===');
    const live = await refusedMerge(store, LIVE);
    t.check(live.code === 'STS-STORE-0072' && live.tries === 6 &&
            !live.written,
            'G1. a LIVE realm\'s row (registry row present) is refused ' +
            'after six tries, nothing written',
            live.code + ' ' + live.tries + ' ' + live.written);
    t.check(live.asked >= 1, 'G2. the store was asked, and said live',
            String(live.asked));
    const never = await refusedMerge(store, NEVER);
    t.check(never.code === 'STS-STORE-0072' && !never.written,
            'G3. an id the store NEVER had (no row, no tombstone) is ' +
            'refused', never.code + ' ' + never.written);
    writeRealm(store, RETIRING, Date.now());
    const retiring = await refusedMerge(store, RETIRING);
    t.check(retiring.code === 'STS-STORE-0072' && !retiring.written,
            'G4. a RETIRING realm (row present, tombstone timed) is refused',
            retiring.code + ' ' + retiring.written);
    writeRealm(store, AGAIN, null);
    deleteRealm(store, AGAIN);
    t.check(registryGone(store, AGAIN), 'G5. AGAIN was removed in the store',
            '');
    writeRealm(store, AGAIN, null);
    const again = await refusedMerge(store, AGAIN);
    t.check(again.code === 'STS-STORE-0072' && !again.written,
            'G6. a realm REMOVED AND DEFINED AGAIN under its id is refused',
            again.code + ' ' + again.written);
    writeRealm(store, FAILING, null);
    deleteRealm(store, FAILING);
    store.failProbe.add(FAILING);
    const failing = await refusedMerge(store, FAILING);
    t.check(failing.code === 'STS-STORE-0072' && !failing.written,
            'G7. a probe that fails supersedes nothing: refused',
            failing.code + ' ' + failing.written);
    t.check(count(failing.statements,
                  /^ROLLBACK TO SAVEPOINT sts_realm_gone/) >= 1,
            'G8. and its failure was rolled back to the savepoint', '');

    t.log.info('=== H. MariaDB asks the same question ===');
    const mStore = sharedStore();
    writeRealm(mStore, LIVE, null);
    writeRealm(mStore, GONE, null);
    deleteRealm(mStore, GONE);
    const mGone = keyOf(GONE, 'gone');
    const mLive = keyOf(LIVE, 'sealed');
    storeRow(mStore, GONE, mGone);
    storeRow(mStore, LIVE, mLive);
    const sent = [];
    const portable = portableStore(mStore, sent);
    const ctx = { merging: [merged(GONE, mGone)], blind: [], deletes: [],
                  removedRealms: [], releasing: [], outcomes: [],
                  pendingLost: [] };
    const mErr = await settle((async function () {
      await portable.lib.flushBody(portable.client, ctx);
      await portable.lib.mergeLostRow(portable.client, merged(GONE, mGone),
                                      ctx.outcomes);
    })());
    t.check(!mErr, 'H1. the flush body and the lost-row merge supersede ' +
            'the row of a realm the store removed', mErr && mErr.message);
    t.equal(count(sent, /sts:directory\.realm\.gone/), 2,
            'H2. each transaction asked the store once');
    t.check(!sent.some(function (one) {
      return /^\s*(INSERT|UPDATE|REPLACE)/.test(one.sql) &&
        /sts_ldap_entries/.test(one.sql) &&
        JSON.stringify(one.params).indexOf(mGone) >= 0;
    }), 'H3. and it is not written', '');
    const mLiveErr = await settle(portable.lib.flushBody(portable.client, {
      merging: [merged(LIVE, mLive)], blind: [], deletes: [],
      removedRealms: [], releasing: [], outcomes: [], pendingLost: [] }));
    t.equal(mLiveErr && errorCodes.codeOf(mLiveErr), 'STS-STORE-0072',
            'H4. a live realm\'s row is still refused');

    t.log.info('=== I. a cell asks the global registry ===');
    const globalStore = sharedStore();
    const cellStore = sharedStore();
    // The cell database holds a stale tombstone for AGAIN (removed before
    // the conversion, defined again since — only the global registry has the
    // new row), and nothing for GONE, which the global registry removed.
    writeRealm(cellStore, AGAIN, null);
    deleteRealm(cellStore, AGAIN);
    writeRealm(globalStore, AGAIN, null);
    writeRealm(globalStore, GONE, null);
    deleteRealm(globalStore, GONE);
    const cellStatements = [];
    const globalStatements = [];
    const cellDriver = processDriver(cellStore, cellStatements, null);
    const globalDriver = processDriver(globalStore, globalStatements, null);
    tiered.create({ global: globalDriver, cell: cellDriver, cellId: 'c1' });
    const staleKey = keyOf(AGAIN, 'cell');
    storeRow(cellStore, AGAIN, staleKey);
    const staleErr = await settle(cellDriver.saveDirectory({
      upserts: [merged(AGAIN, staleKey)], deletes: [], touched: [AGAIN],
      removedRealms: [], all: null }));
    t.equal(staleErr && errorCodes.codeOf(staleErr), 'STS-STORE-0072',
            'I1. a stale tombstone in the cell database does not supersede ' +
            'a realm the global registry holds live');
    t.equal(count(cellStatements, /sts_audit_realm_gone/), 0,
            'I2. the cell database was never asked');
    t.check(count(globalStatements, /sts_audit_realm_gone/) >= 1,
            'I3. the global registry was', '');
    const cellGone = keyOf(GONE, 'cell');
    storeRow(cellStore, GONE, cellGone);
    const cellGoneErr = await settle(cellDriver.saveDirectory({
      upserts: [merged(GONE, cellGone)], deletes: [], touched: [GONE],
      removedRealms: [], all: null }));
    t.check(!cellGoneErr && !wrote(cellStatements, cellGone),
            'I4. a realm the global registry removed is superseded in the ' +
            'cell\'s flush', cellGoneErr && cellGoneErr.message);
  } finally {
    ids.forEach(function (one) {
      realms.remove(one);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'directory_removal_window',
  describe: 'a node that has not heard of a realm\'s removal asks the ' +
            'store, supersedes only a realm the store removed, and refuses ' +
            'a live, never-had, retiring or re-created realm\'s row (#2621)',
  run: run
};
