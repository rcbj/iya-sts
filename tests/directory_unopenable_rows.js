// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: directory_unopenable_rows.js
//
// ===========================================================================
// A DIRECTORY ROW THIS PROCESS CANNOT OPEN DOES NOT STOP A FLUSH THAT ONLY
// DELETES IT, AND A MERGE THAT MEETS ONE TRIES ONCE MORE (2026-10-02).
//
// `saveDirectory()` locks every row a flush touches and opened each one it
// locked. A removed realm's rows are deleted after its data keys went with
// it, so the open threw STS-STORE-0072, the whole flush rolled back, and the
// removal was answered 503 — the full run on 1a925cc0, single-node:
// sts_scheduler (a removed realm) and sts_xml_schema_validation (a realm a
// moment old, whose `directory` key another worker thread had made).
//
//   A. a flush that DELETES a row that does not open commits, and the
//      DELETE is issued;
//   B. a flush that MERGES into a row that does not open is tried six times
//      (since 2026-10-27; it was twice) — five more after the data-key rows
//      are read again, a pause between — and then refused with
//      STS-STORE-0072, never written over;
//   C. (#2597, CONCURRENT) a flush holding a merge into an entry of a realm
//      that is REMOVED while the flush waits for its locks commits: the
//      removed realm's row is superseded (STS-STORE-0191), the live realm's
//      row in the same flush is written, nothing is retried. Beside it, at
//      the same moment, a flush merging into a LIVE realm's row that does
//      not open is still refused (B's rule), so no live row is lost;
//   D. a realm removed and defined again under the same id is live: its row
//      that does not open is refused, not superseded;
//   E. MariaDB's flush body and its lost-row merge (`directory_portable.js`)
//      supersede the removed realm's row the same way, and refuse a live
//      one's.
//
// Against a `pg` that records statements (`directory_queries.js`'s), so the
// order of statements is what is asserted. Nothing here is sealed: a value
// that is not a version-2 envelope does not open, which is the state.
// ===========================================================================

const storeDouble = require('./tools/store_double');
const postgres = require('../persistence/persistence_postgres');
const errorCodes = require('../common/error_codes');
const realms = require('../common/realms');
const directoryPortable = require('../persistence/directory_portable');
const directoryCodec = require('../persistence/directory_codec');
const sqlDialect = require('../persistence/sql_dialect');

const log = require('bunyan').createLogger({
  name: 'directory_unopenable_rows',
  level: process.env.LOG_LEVEL || 'info' });

const QUIET = { debug: function () {}, info: function () {},
                warn: function () {}, error: function () {} };

const REALM = 'gone';
const KEY = 'cn=acme,ou=crl,dc=gone,dc=example,dc=net';

// A `pg` that remembers every statement and answers a locking SELECT with
// one row whose blob does not open.
function fakePg(statements) {
  function reply(sql, params) {
    statements.push({ sql: String(sql), params: params || [] });
    const rows = /FOR UPDATE/.test(String(sql)) ?
      [{ realm: REALM, dn_key: KEY, dn: KEY, attrs: 'not-an-envelope',
         origin: null, created_at: null, modified_at: null }] : [];
    return Promise.resolve({ rows: rows, rowCount: rows.length });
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
  return { Pool: FakePool, Client: FakeClient };
}

// C's `pg`: the ordered locking SELECT waits for `gate` (the realm is
// removed while it waits), answers a row that does not open for every key
// in `sealed`, and nothing for any other; an INSERT answers the rows it was
// given, as `RETURNING` does.
function gatedPg(statements, sealed, gate) {
  function reply(sql, params) {
    const text = String(sql);
    statements.push({ sql: text, params: params || [] });
    if (/FOR UPDATE/.test(text)) {
      const asked = [];
      if (Array.isArray((params || [])[0])) {
        params[0].forEach(function (realm, i) {
          asked.push({ realm: String(realm), key: String(params[1][i]) });
        });
      } else {
        asked.push({ realm: String(params[0]), key: String(params[1]) });
      }
      const rows = asked.filter(function (one) {
        return sealed.has(one.realm + '\n' + one.key);
      }).map(function (one) {
        return { realm: one.realm, dn_key: one.key, dn: one.key,
                 attrs: 'not-an-envelope', origin: null, created_at: null,
                 modified_at: null };
      });
      return gate.then(function () {
        return { rows: rows, rowCount: rows.length };
      });
    }
    if (/^INSERT INTO sts_ldap_entries/.test(text) &&
        Array.isArray((params || [])[0])) {
      const rows = params[0].map(function (realm, i) {
        return { realm: realm, dn_key: params[1][i] };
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
  return { Pool: FakePool, Client: FakeClient };
}

function gatedDriver(statements, sealed, gate) {
  log.debug("Entering gatedDriver().");
  const restore = storeDouble.install(gatedPg(statements, sealed, gate));
  try {
    log.debug("Leaving gatedDriver().");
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

// Whether any write statement carries `key` among its values.
function wrote(statements, key) {
  log.debug("Entering wrote().");
  log.debug("Leaving wrote().");
  return statements.some(function (one) {
    return /^(INSERT INTO|UPDATE) sts_ldap_entries/.test(one.sql) &&
      JSON.stringify(one.params).indexOf(key) >= 0;
  });
}

// Creates a realm for this file, or says why not.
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

// MariaDB's directory library over one connection that answers the lock
// with a row that does not open for every key in `sealed`.
function portableStore(sent, sealed) {
  log.debug("Entering portableStore().");
  const codec = directoryCodec.codecFor('cell');
  const client = {
    query: function (text, values) {
      const sql = String(text);
      sent.push({ sql: sql, params: values || [] });
      if (/sts:directory\.lock/.test(sql)) {
        const rows = [];
        for (let i = 0; i + 1 < (values || []).length; i += 2) {
          if (sealed.has(values[i] + '\n' + values[i + 1])) {
            rows.push({ realm: values[i], dn_key: values[i + 1],
                        dn: values[i + 1], attrs: 'not-an-envelope',
                        origin: null, created_at: null, modified_at: null });
          }
        }
        return Promise.resolve({ rows: rows, rowCount: rows.length });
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

function driverWith(statements) {
  log.debug("Entering driverWith().");
  const restore = storeDouble.install(fakePg(statements));
  try {
    log.debug("Leaving driverWith().");
    return postgres.create({
      url: 'postgres://sts_app@localhost:5432/sts', log: QUIET });
  } finally {
    restore();
  }
}

function count(statements, pattern) {
  log.debug("Entering count().");
  log.debug("Leaving count().");
  return statements.filter(function (one) {
    return pattern.test(one.sql);
  }).length;
}

async function run(t) {
  log.debug("Entering run().");

  t.log.info('=== A. a delete of a row that does not open ===');
  const deleting = [];
  let failure = null;
  try {
    await driverWith(deleting).saveDirectory({
      upserts: [], deletes: [{ realm: REALM, key: KEY }],
      touched: [REALM], removedRealms: [], all: null });
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    failure = e;
  }
  t.check(!failure, 'A1. the flush commits although the locked row does ' +
          'not open', failure && failure.message);
  t.check(count(deleting,
                /DELETE FROM sts_ldap_entries WHERE \(realm, dn_key\) IN/) === 1,
          'A2. the DELETE is issued',
          deleting.map(function (one) {
            return one.sql.slice(0, 60);
          }).join(' | '));

  t.log.info('=== B. a merge into a row that does not open ===');
  const merging = [];
  failure = null;
  try {
    await driverWith(merging).saveDirectory({
      upserts: [{ realm: REALM, key: KEY, base: null,
                  json: '{}', entry: { dn: KEY,
                                       attributes: { cn: ['acme'] } } }],
      deletes: [], touched: [REALM], removedRealms: [], all: null });
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    failure = e;
  }
  t.equal(failure && errorCodes.codeOf(failure), 'STS-STORE-0072',
          'B1. it is refused with STS-STORE-0072');
  t.equal(count(merging, /FOR UPDATE/), 6,
          'B2. it was tried six times: once, and five more after the ' +
          'data-key rows were read again, 200 ms apart (2026-10-27)');
  t.equal(count(merging, /INSERT INTO sts_ldap_entries|UPDATE sts_ldap_entries/), 0,
          'B3. nothing was written over the row it could not read');

  t.log.info('=== C. a realm removed while a flush waits (#2597) ===');
  const GONE = 'rr2597gone';
  const LIVE = 'rr2597live';
  const goneKey = 'uid=gone,ou=users,dc=' + GONE + ',dc=example,dc=net';
  const liveKey = 'uid=live,ou=users,dc=' + LIVE + ',dc=example,dc=net';
  const sealedKey = 'uid=sealed,ou=users,dc=' + LIVE + ',dc=example,dc=net';
  if (!defineRealm(t, GONE) || !defineRealm(t, LIVE)) {
    realms.remove(GONE);
    realms.remove(LIVE);
    log.debug("Leaving run(). No realms.");
    return;
  }
  try {
    let open = function () {};
    const gate = new Promise(function (resolve) {
      open = resolve;
    });
    const mixed = [];
    const liveSealed = [];
    // Flush 1: the removed realm's merged row (stored, will not open once
    // the realm's key is gone) beside a new entry of a live realm. Flush 2,
    // at the same moment: a live realm's merged row that does not open.
    const first = gatedDriver(mixed, new Set([GONE + '\n' + goneKey]), gate)
      .saveDirectory({
        upserts: [merged(GONE, goneKey),
                  { realm: LIVE, key: liveKey, base: null, json: '{}',
                    entry: { dn: liveKey, attributes: { uid: ['live'] } } }],
        deletes: [], touched: [GONE, LIVE], removedRealms: [], all: null })
      .then(function () {
        return null;
      }, function (e) {
        return e;
      });
    const second = gatedDriver(liveSealed,
                               new Set([LIVE + '\n' + sealedKey]), gate)
      .saveDirectory({
        upserts: [merged(LIVE, sealedKey)], deletes: [], touched: [LIVE],
        removedRealms: [], all: null })
      .then(function () {
        return null;
      }, function (e) {
        return e;
      });
    // Both flushes are now waiting on their locks; the realm goes, as
    // `POST /admin-api/realms/remove` takes it, and the locks answer.
    // A bounded wait for both to reach the lock, not a timer that repeats.
    for (let i = 0; i < 400 && !(count(mixed, /FOR UPDATE/) &&
                                 count(liveSealed, /FOR UPDATE/)); i++) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 5);
      });
    }
    t.check(count(mixed, /FOR UPDATE/) === 1 &&
            count(liveSealed, /FOR UPDATE/) === 1,
            'C0. both flushes are waiting on their locks when the realm ' +
            'is removed', count(mixed, /FOR UPDATE/) + ' ' +
            count(liveSealed, /FOR UPDATE/));
    realms.remove(GONE);
    open();
    const [firstErr, secondErr] = await Promise.all([first, second]);
    t.check(!firstErr, 'C1. the flush holding the removed realm\'s row ' +
            'commits', firstErr && firstErr.message);
    t.equal(count(mixed, /FOR UPDATE/), 1,
            'C2. and was not tried again: nothing failed');
    t.check(wrote(mixed, liveKey), 'C3. the live realm\'s entry in the ' +
            'same flush is written', '');
    t.check(!wrote(mixed, goneKey), 'C4. the removed realm\'s entry is ' +
            'not written', '');
    t.equal(secondErr && errorCodes.codeOf(secondErr), 'STS-STORE-0072',
            'C5. the concurrent flush merging into a LIVE realm\'s row ' +
            'that does not open is still refused');
    t.check(!wrote(liveSealed, sealedKey), 'C6. and nothing was written ' +
            'over that live row', '');

    t.log.info('=== D. a realm removed and defined again is live ===');
    if (defineRealm(t, GONE)) {
      const again = [];
      let againErr = null;
      try {
        await gatedDriver(again, new Set([GONE + '\n' + goneKey]),
                          Promise.resolve()).saveDirectory({
          upserts: [merged(GONE, goneKey)], deletes: [], touched: [GONE],
          removedRealms: [], all: null });
      } catch (e) {
        log.debug("Caught in run(): " + ((e && e.message) || e));
        againErr = e;
      }
      t.equal(againErr && errorCodes.codeOf(againErr), 'STS-STORE-0072',
              'D1. its row that does not open is refused, not superseded');
      realms.remove(GONE);
    }

    t.log.info('=== E. MariaDB\'s flush and lost-row merge ===');
    const sent = [];
    const store = portableStore(sent, new Set([GONE + '\n' + goneKey,
                                               LIVE + '\n' + sealedKey]));
    const ctx = { merging: [merged(GONE, goneKey)], blind: [], deletes: [],
                  removedRealms: [], releasing: [], outcomes: [],
                  pendingLost: [] };
    let portableErr = null;
    try {
      await store.lib.flushBody(store.client, ctx);
      await store.lib.mergeLostRow(store.client, merged(GONE, goneKey),
                                   ctx.outcomes);
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      portableErr = e;
    }
    t.check(!portableErr, 'E1. the removed realm\'s row is superseded in ' +
            'the flush body and in the lost-row merge',
            portableErr && portableErr.message);
    t.check(!sent.some(function (one) {
      return /sts_ldap_entries/.test(one.sql) &&
        /^\s*(INSERT|UPDATE|REPLACE)/.test(one.sql) &&
        JSON.stringify(one.params).indexOf(goneKey) >= 0;
    }), 'E2. and is not written', '');
    t.equal(ctx.outcomes.length, 0, 'E3. and no outcome is reported for it');
    let liveErr = null;
    try {
      await store.lib.flushBody(store.client, {
        merging: [merged(LIVE, sealedKey)], blind: [], deletes: [],
        removedRealms: [], releasing: [], outcomes: [], pendingLost: [] });
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      liveErr = e;
    }
    t.equal(liveErr && errorCodes.codeOf(liveErr), 'STS-STORE-0072',
            'E4. a live realm\'s row that does not open is still refused');
  } finally {
    realms.remove(GONE);
    realms.remove(LIVE);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'directory_unopenable_rows',
  describe: 'a directory row that will not open stops no delete, a ' +
            'merge into one is tried once more, and one of a removed realm ' +
            'is superseded without failing the flush (#2597)',
  run: run
};
