// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cluster_lww_stores.js
//
// ===========================================================================
// DATA LOSS FROM LAST-WRITER-WINS AND WHOLE-TABLE WRITES (2026-09-14, #46
// section 3): WHAT A SECOND NODE'S WRITE MUST NOT DESTROY.
//
// Every failure this file holds is silent in the process that causes it — the
// node that wrote answered correctly out of its own memory, and the damage is
// a row another node wrote, gone from the store:
//
//   A. two changes to one directory entry keep both (a group's two new
//      members), two adds of one DN keep the first, and a delete wins;
//   B. the postgres driver's directory flush writes that merge against the
//      row as it is NOW, and reports what the store decided;
//   C. saving the realm registry and the settings deletes no row this process
//      did not remove, and merges a realm's overrides key by key;
//   D. `persistence.js` itself — the shadows, the deltas, `removedHere` — run
//      against the real driver over a table another "node" also writes;
//   E. an ended session is not written back by a copy that is behind, and two
//      copies of one live session merge: the sign-in upgrade stays, and both
//      front-channel client lists survive;
//   F. a change that becomes visible after a newer one of the same row
//      applies the row as the store holds it now (#3459).
//
// WHY IN PROCESS. The rules are decisions in three modules against the rows a
// driver reads, and a `pg` double holding a table in a Map can serve BOTH
// nodes' drivers at once — the arrangement a real database gives only with two
// containers and a race. The two-node run against a real postgres is recorded
// in `persistence/CLAUDE.md`.
//
// IN A CHILD PROCESS, for `minted_flush_order.js`'s reason: section D starts
// `persistence.js` and section E arms `persistence_minted.js`, one life of
// each per process, and the runner shares its process with every other file.
// ===========================================================================

const storeDouble = require('./tools/store_double');
const flushDouble = require('./tools/minted_flush_double');
const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'cluster_lww_stores',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD_FLAG = 'STS_TEST_CLUSTER_LWW_CHILD';
const TOMBSTONE = '$tombstone$1';
const QUIET = { debug: function () {}, info: function () {},
                warn: function () {}, error: function () {} };

// ---------------------------------------------------------------------------
// ONE DATABASE, AS A `pg` DOUBLE: the few statements the driver issues against
// the four tables this file is about, interpreted against Maps. Anything else
// answers no rows, which is what the rest of the driver's reads can live with.
// ---------------------------------------------------------------------------
function fakeDatabase() {
  log.debug("Entering fakeDatabase().");
  const db = { entries: new Map(), realms: new Map(), appconfig: new Map(),
               minted: new Map(), changes: 0, statements: [], log: [] };
  const eid = function (realm, key) {
    return String(realm) + '\n' + String(key);
  };
  const json = function (value) {
    return typeof value === 'string' ? JSON.parse(value) : value;
  };
  db.query = function (sql, params) {
    // THE MINTED FLUSH IS ONE STATEMENT SINCE #820, played against this
    // database's own minted Map (keyed handle\nrealm\nkey, as the double
    // keys it) and change log by `tools/minted_flush_double.js`.
    if (flushDouble.isFlush(sql)) {
      db.statements.push('MINTED_FLUSH');
      const state = { minted: db.minted, sessions: new Map(),
                      index: new Set(), changes: [] };
      const played = flushDouble.play(state, sql);
      db.minted.forEach(function (row) {
        if (!row.written_ms) {
          row.written_ms = Date.now();
        }
      });
      state.changes.forEach(function (one) {
        db.log.push({ seq: db.log.length + 1, origin: one.origin,
                      kind: one.kind, realm: one.realm, key: one.key });
      });
      if (state.changes.length) {
        db.changes += 1;
      }
      return Promise.resolve(played);
    }
    const text = String(sql).replace(/\s+/g, ' ').trim();
    const p = params || [];
    db.statements.push(text);
    const rows = function (list) {
      return Promise.resolve({ rows: list, rowCount: list.length });
    };
    if (/^COMMIT$/.test(text) && db.hold) {
      // A COMMIT the test is holding open, so a flush stays in flight.
      return db.hold.then(function () {
        return { rows: [], rowCount: 0 };
      });
    }
    if (/^(BEGIN|COMMIT|ROLLBACK)$/.test(text)) {
      return rows([]);
    }
    if (/^SELECT to_regclass/.test(text)) {
      const row = {};
      for (let i = 0; i < 200; i++) {
        row['o' + i] = 'present';
      }
      return rows([row]);
    }
    if (/^INSERT INTO sts_changes/.test(text)) {
      // A row is five parameters since `txn` (#1590 P5): counted from
      // the statement's column list, so either shape reads.
      const width = /sts_changes \(([^)]*)\)/.exec(text)[1].split(',')
        .length;
      for (let i = 0; i + width - 1 < p.length; i += width) {
        db.log.push({ seq: db.log.length + 1, origin: p[i], kind: p[i + 1],
                      realm: p[i + 2], key: p[i + 3],
                      txn: width > 4 ? p[i + 4] : null });
      }
      db.changes += 1;
      return rows([]);
    }
    if ((/SELECT COALESCE\(MAX\(seq\), 0\) AS seq FROM sts_changes/
          .test(text) || /sts:(latestChangeSeq|changeCeiling) /.test(text))) {
      return rows([{ seq: db.log.length }]);
    }
    if (/sts:changesSince /.test(text)) {
      return rows(db.log.filter(function (row) {
        return row.seq > Number(p[0]);
      }).slice(0, Number(p[1]) || 500));
    }
    // `changesAt()` is built with `whereIn` (#677): one bound value a seq.
    if (/sts:changesAt /.test(text)) {
      return rows(db.log.filter(function (row) {
        return p.map(Number).indexOf(row.seq) >= 0;
      }));
    }
    // ---- the directory ----------------------------------------------------
    // THE FLUSH'S SET-BASED WRITES (2026-10-21): fourteen parallel arrays,
    // the INSERT's fifteenth the ids of the blind rows it may update.
    if (/^DELETE FROM sts_ldap_entries WHERE \(realm, dn_key\) IN/
          .test(text)) {
      p[0].forEach(function (r, i) {
        db.entries.delete(eid(r, p[1][i]));
      });
      return rows([]);
    }
    if (/^(INSERT INTO|UPDATE) sts_ldap_entries/.test(text) &&
        Array.isArray(p[0])) {
      const inserting = /^INSERT/.test(text);
      const blind = new Set(p[14] || []);
      const written = [];
      p[0].forEach(function (r, i) {
        const k = eid(r, p[1][i]);
        if (inserting ? db.entries.has(k) && !blind.has(r + '\n' + p[1][i])
                      : !db.entries.has(k)) {
          return;
        }
        db.entries.set(k, { realm: r, dn_key: p[1][i], dn: p[2][i],
                            attrs: json(p[3][i]), origin: p[4][i],
                            created_at: p[5][i], modified_at: p[6][i] });
        written.push({ realm: r, dn_key: p[1][i] });
      });
      return Promise.resolve({ rows: written, rowCount: written.length });
    }
    if (/FROM sts_ldap_entries ORDER BY realm, dn_key$/.test(text)) {
      return rows(Array.from(db.entries.values()));
    }
    if (/FROM sts_ldap_entries WHERE \(realm, dn_key\) IN/.test(text)) {
      const wanted = new Set(p[0].map(function (r, i) {
        return eid(r, p[1][i]);
      }));
      return rows(Array.from(db.entries.keys()).filter(function (k) {
        return wanted.has(k);
      }).sort().map(function (k) { return db.entries.get(k); }));
    }
    if (/FROM sts_ldap_entries WHERE realm = \$1 AND dn_key = \$2/
          .test(text)) {
      const one = db.entries.get(eid(p[0], p[1]));
      return rows(one ? [one] : []);
    }
    if (/^INSERT INTO sts_ldap_entries/.test(text)) {
      const k = eid(p[0], p[1]);
      if (db.entries.has(k) && /DO NOTHING/.test(text)) {
        return Promise.resolve({ rows: [], rowCount: 0 });
      }
      db.entries.set(k, { realm: p[0], dn_key: p[1], dn: p[2],
                          attrs: json(p[3]), origin: p[4],
                          created_at: p[5], modified_at: p[6] });
      return Promise.resolve({ rows: [], rowCount: 1 });
    }
    if (/^UPDATE sts_ldap_entries/.test(text)) {
      const k = eid(p[0], p[1]);
      if (!db.entries.has(k)) {
        return Promise.resolve({ rows: [], rowCount: 0 });
      }
      db.entries.set(k, { realm: p[0], dn_key: p[1], dn: p[2],
                          attrs: json(p[3]), origin: p[4],
                          created_at: p[5], modified_at: p[6] });
      return Promise.resolve({ rows: [], rowCount: 1 });
    }
    if (/^DELETE FROM sts_ldap_entries WHERE realm = \$1 AND dn_key/
          .test(text)) {
      db.entries.delete(eid(p[0], p[1]));
      return rows([]);
    }
    if (/^DELETE FROM sts_ldap_entries WHERE realm = \$1$/.test(text)) {
      Array.from(db.entries.keys()).forEach(function (k) {
        if (k.indexOf(String(p[0]) + '\n') === 0) {
          db.entries.delete(k);
        }
      });
      return rows([]);
    }
    // ---- the realm registry -----------------------------------------------
    // The driver's read names `domain` and `retiring_at` too (the realm's
    // DNS domain, #33; a retiring realm), so the pattern allows them: a
    // double answering NO rows to the registry read makes the applier
    // remove every realm this process defined (2026-10-27, found by 5c).
    if (/^SELECT id, name, description, created_at, overrides(, domain, retiring_at)? FROM sts_realms/
          .test(text)) {
      return rows(Array.from(db.realms.values()).map(function (row) {
        return Object.assign({ domain: null, retiring_at: null }, row);
      }));
    }
    if (/^DELETE FROM sts_realms WHERE NOT/.test(text)) {
      const keep = new Set(p[0]);
      Array.from(db.realms.keys()).forEach(function (id) {
        if (!keep.has(id)) {
          db.realms.delete(id);
        }
      });
      return rows([]);
    }
    if (/^DELETE FROM sts_realms WHERE id = \$1/.test(text)) {
      db.realms.delete(p[0]);
      return rows([]);
    }
    if (/^INSERT INTO sts_realms/.test(text)) {
      const had = db.realms.get(p[0]);
      if (!had || p.length < 10) {
        db.realms.set(p[0], { id: p[0], name: p[1], description: p[2],
                              created_at: p[3], overrides: json(p[4]) });
      } else {
        const overrides = p[9] ? json(p[4])
          : Object.assign({}, had.overrides || {});
        if (!p[9]) {
          p[7].forEach(function (key) { delete overrides[key]; });
          Object.assign(overrides, json(p[8]));
        }
        db.realms.set(p[0], { id: p[0], name: p[5] ? p[1] : had.name,
                              description: p[6] ? p[2] : had.description,
                              created_at: had.created_at || p[3],
                              overrides: overrides });
      }
      return rows([]);
    }
    // ---- the settings -----------------------------------------------------
    if (/^SELECT key, value FROM sts_appconfig/.test(text)) {
      return rows(Array.from(db.appconfig.keys()).map(function (key) {
        return { key: key, value: db.appconfig.get(key) };
      }));
    }
    if (/^DELETE FROM sts_appconfig WHERE NOT/.test(text)) {
      const keep = new Set(p[0]);
      Array.from(db.appconfig.keys()).forEach(function (key) {
        if (!keep.has(key)) {
          db.appconfig.delete(key);
        }
      });
      return rows([]);
    }
    if (/^DELETE FROM sts_appconfig WHERE key = ANY/.test(text)) {
      p[0].forEach(function (key) { db.appconfig.delete(key); });
      return rows([]);
    }
    if (/^INSERT INTO sts_appconfig/.test(text)) {
      db.appconfig.set(p[0], json(p[1]));
      return rows([]);
    }
    // ---- minted rows ------------------------------------------------------
    // A flush's set-based statements since 2026-10-21: each parameter an
    // array over the rows.
    if (/^SELECT handle, realm, key, body FROM sts_minted WHERE \(handle/
        .test(text)) {
      const found = [];
      p[0].forEach(function (h, i) {
        const one = db.minted.get(eid(h, eid(p[1][i], p[2][i])));
        if (one) {
          found.push({ handle: h, realm: p[1][i], key: p[2][i],
                       body: one.body });
        }
      });
      return rows(found);
    }
    if (/^INSERT INTO sts_minted .* SELECT u\.h/.test(text)) {
      const guarded = /WHERE sts_minted.body <> \$7/.test(text);
      const written = [];
      p[0].forEach(function (h, i) {
        const k = eid(h, eid(p[1][i], p[2][i]));
        const had = db.minted.get(k);
        if (had && guarded && had.body === p[6]) {
          return;
        }
        db.minted.set(k, { handle: h, realm: p[1][i], key: p[2][i],
                           body: p[3][i], written_ms: Date.now() });
        written.push({ handle: h, realm: p[1][i], key: p[2][i] });
      });
      return Promise.resolve({ rows: written, rowCount: written.length });
    }
    if (/^DELETE FROM sts_minted WHERE \(handle, realm, key\) IN/
        .test(text)) {
      p[0].forEach(function (h, i) {
        db.minted.delete(eid(h, eid(p[1][i], p[2][i])));
      });
      return rows([]);
    }
    // A page's rows in one read: `readMintedMany()`.
    if (/FROM sts_minted m JOIN \(VALUES/.test(text)) {
      const found = [];
      for (let i = 0; i + 2 < p.length; i += 3) {
        const one = db.minted.get(eid(p[i], eid(p[i + 1], p[i + 2])));
        if (one) {
          found.push(Object.assign({}, one, { handle: p[i], realm: p[i + 1],
                                              key: p[i + 2] }));
        }
      }
      return rows(found);
    }
    if (/^SELECT ([a-z_]+, )*body\b.* FROM sts_minted WHERE handle = /
        .test(text)) {
      const one = db.minted.get(eid(p[0], eid(p[1], p[2])));
      return rows(one ? [{ body: one.body }] : []);
    }
    if (/^INSERT INTO sts_minted/.test(text)) {
      const k = eid(p[0], eid(p[1], p[2]));
      const had = db.minted.get(k);
      // The guard's tombstone is the seventh parameter since #222 added
      // `key_sealed` as the sixth (#333 added `expires_at` as the fifth).
      if (had && /WHERE sts_minted.body <> \$7/.test(text) &&
          had.body === p[6]) {
        return Promise.resolve({ rows: [], rowCount: 0 });
      }
      db.minted.set(k, { handle: p[0], realm: p[1], key: p[2], body: p[3],
                         written_ms: Date.now() });
      return Promise.resolve({ rows: [], rowCount: 1 });
    }
    if (/^DELETE FROM sts_minted WHERE handle = \$1/.test(text)) {
      db.minted.delete(eid(p[0], eid(p[1], p[2])));
      return rows([]);
    }
    return rows([]);
  };
  log.debug("Leaving fakeDatabase().");
  return db;
}

function fakePg(db) {
  log.debug("Entering fakePg().");
  function FakeClient() {}
  FakeClient.prototype.query = function (sql, params) {
    return db.query(sql, params);
  };
  FakeClient.prototype.release = function () {};
  FakeClient.prototype.on = function () {};
  FakeClient.prototype.removeListener = function () {};
  FakeClient.prototype.connect = function () { return Promise.resolve(); };
  FakeClient.prototype.end = function () { return Promise.resolve(); };
  function FakePool() {}
  FakePool.prototype.on = function () {};
  FakePool.prototype.connect = function () {
    return Promise.resolve(new FakeClient());
  };
  FakePool.prototype.query = FakeClient.prototype.query;
  FakePool.prototype.end = function () { return Promise.resolve(); };
  log.debug("Leaving fakePg().");
  return { Pool: FakePool, Client: FakeClient };
}

// The database double stays in the layer's place (`tests/tools/
// store_double.js`) for the child's whole life, so `persistence.js` finds it
// when it creates its own driver in section D.
function installFakePg(db) {
  log.debug("Entering installFakePg().");
  storeDouble.install(fakePg(db));
  log.debug("Leaving installFakePg().");
}

function driverOver() {
  log.debug("Entering driverOver().");
  log.debug("Leaving driverOver().");
  return require('../persistence/persistence_postgres').create({
    url: 'postgres://sts_app@localhost:5432/sts', log: QUIET });
}

function entry(dn, attributes) {
  log.debug("Entering entry().");
  log.debug("Leaving entry().");
  return { dn: dn, attributes: attributes, createdAt: '20260914000000Z',
           modifiedAt: '20260914000000Z' };
}

// ---------------------------------------------------------------------------
// A. THE MERGE RULE.
// ---------------------------------------------------------------------------
function sectionA(t) {
  log.debug("Entering sectionA().");
  t.log.info('=== A. one entry changed on two nodes ===');
  const merge = require('../persistence/directory_merge');
  const group = entry('cn=ops,ou=groups,dc=example,dc=com',
                      { cn: ['ops'], entryuuid: ['g-1'],
                        member: ['uid=a,ou=users'] });
  const mine = entry(group.dn, Object.assign({}, group.attributes,
    { member: ['uid=a,ou=users', 'uid=x,ou=users'] }));
  const theirs = entry(group.dn, Object.assign({}, group.attributes,
    { member: ['uid=a,ou=users', 'uid=y,ou=users'] }));
  const both = merge.mergeEntry(group, mine, theirs);
  t.equal(JSON.stringify(both.entry.attributes.member),
          JSON.stringify(['uid=a,ou=users', 'uid=y,ou=users',
                          'uid=x,ou=users']),
          'TWO NODES EACH ADDING A MEMBER KEEP BOTH — the last writer used ' +
          'to write its copy of the group over the other\'s');
  t.equal(both.outcome, 'merged', 'and the merged entry is not this copy');

  const empty = entry(group.dn, { cn: ['ops'], entryuuid: ['g-1'] });
  const onlyX = merge.mergeEntry(empty,
    entry(group.dn, { cn: ['ops'], entryuuid: ['g-1'], member: ['x'] }),
    entry(group.dn, { cn: ['ops'], entryuuid: ['g-1'], member: ['y'] }));
  t.equal(JSON.stringify(onlyX.entry.attributes.member), '["y","x"]',
          'AND FROM A GROUP WITH NO MEMBERS, where every side holds at most ' +
          'one value — the case the more-than-one-value rule alone gets wrong');

  const removed = merge.mergeEntry(group,
    entry(group.dn, Object.assign({}, group.attributes, { member: [] })),
    theirs);
  t.equal(JSON.stringify(removed.entry.attributes.member),
          '["uid=y,ou=users"]',
          'a member removed here and one added there: both happen');

  const person = entry('uid=d,ou=users', { uid: ['d'], entryuuid: ['p-1'],
                                          userpassword: ['h0'] });
  const pw = merge.mergeEntry(person,
    entry(person.dn, { uid: ['d'], entryuuid: ['p-1'], userpassword: ['h1'] }),
    entry(person.dn, { uid: ['d'], entryuuid: ['p-1'], userpassword: ['h2'] }));
  t.equal(JSON.stringify(pw.entry.attributes.userpassword), '["h1"]',
          'A PASSWORD SET ON BOTH IS ONE PASSWORD, this copy\'s — never the ' +
          'union, which would be two that both work');

  const collide = merge.mergeEntry(null,
    entry(person.dn, { uid: ['d'], entryuuid: ['p-mine'],
                       userpassword: ['mine'] }),
    entry(person.dn, { uid: ['d'], entryuuid: ['p-theirs'],
                       userpassword: ['theirs'] }));
  t.equal(collide.outcome + ' ' + collide.entry.attributes.userpassword[0],
          'theirs theirs',
          'TWO ADDS OF ONE DN ARE TWO ENTRIES: the one committed first is ' +
          'kept whole, password hash included, and this copy is replaced');

  // TWO NODES SEEDED ONE ROLE GROUP, AND A GRANT WAS MADE ON THE SECOND
  // (2026-10-02): the member it added must survive the first's commit —
  // sts_realm_administrators in the cluster mode lost it, and the person it
  // was granted to was refused by both nodes.
  const groupDn = 'cn=admin-write,ou=groups,dc=example,dc=com';
  const seeded = merge.mergeEntry(null,
    entry(groupDn, { cn: ['admin-write'], entryuuid: ['g-mine'],
                     objectclass: ['top', 'groupOfNames'],
                     member: ['uid=admin', 'uid=granted'] }),
    entry(groupDn, { cn: ['admin-write'], entryuuid: ['g-theirs'],
                     objectclass: ['top', 'groupOfNames'],
                     member: ['uid=admin'] }));
  t.equal(seeded.outcome + ' ' + seeded.entry.attributes.entryuuid[0] + ' ' +
          JSON.stringify(seeded.entry.attributes.member),
          'merged g-theirs ["uid=admin","uid=granted"]',
          'TWO CREATIONS OF ONE GROUP KEEP THE FIRST\'S IDENTITY AND EVERY ' +
          'MEMBER: a member this copy added is not lost to the other\'s commit');

  t.equal(merge.mergeEntry(person, entry(person.dn, { uid: ['d'],
            entryuuid: ['p-1'], cn: ['changed'] }), null).outcome, 'deleted',
          'a change to an entry another node deleted since is dropped: the ' +
          'delete wins');
  t.equal(merge.mergeEntry(person, entry(person.dn, { uid: ['d'],
            entryuuid: ['p-new'] }), null).outcome, 'mine',
          'unless it was deleted and created again HERE, which a new ' +
          'entryUUID says');
  log.debug("Leaving sectionA().");
}

// ---------------------------------------------------------------------------
// B. THE DRIVER'S DIRECTORY FLUSH, TWO NODES ON ONE TABLE.
// ---------------------------------------------------------------------------
async function sectionB(t, db) {
  log.debug("Entering sectionB().");
  t.log.info('=== B. the directory flush merges with the row as it is now ===');
  const nodeA = driverOver();
  const nodeB = driverOver();
  const dn = 'cn=ops,ou=groups,dc=example,dc=com';
  const base = entry(dn, { cn: ['ops'], entryuuid: ['g-1'],
                           member: ['uid=a'] });
  db.entries.set('default\n' + dn, { realm: 'default', dn_key: dn, dn: dn,
    attrs: base.attributes, origin: null, created_at: base.createdAt,
    modified_at: base.modifiedAt });
  const baseJson = JSON.stringify(base);
  const withX = entry(dn, { cn: ['ops'], entryuuid: ['g-1'],
                            member: ['uid=a', 'uid=x'] });
  const withY = entry(dn, { cn: ['ops'], entryuuid: ['g-1'],
                            member: ['uid=a', 'uid=y'] });
  await nodeA.saveDirectory({ upserts: [{ realm: 'default', key: dn,
    entry: withX, json: JSON.stringify(withX), base: baseJson }],
    deletes: [], touched: ['default'], removedRealms: [], all: null });
  const second = await nodeB.saveDirectory({ upserts: [{ realm: 'default',
    key: dn, entry: withY, json: JSON.stringify(withY), base: baseJson }],
    deletes: [], touched: ['default'], removedRealms: [], all: null });
  t.equal(JSON.stringify(db.entries.get('default\n' + dn).attrs.member),
          JSON.stringify(['uid=a', 'uid=x', 'uid=y']),
          'NODE B\'S FLUSH OF ITS MEMBER KEPT NODE A\'S — the stored group ' +
          'holds both');
  const decided = (second.outcomes || [])[0] || {};
  t.equal(decided.outcome, 'merged',
          'and node B is told the store holds more than its copy, to apply ' +
          'it here', JSON.stringify(second));

  const person = 'uid=dave,ou=users,dc=example,dc=com';
  const first = entry(person, { uid: ['dave'], entryuuid: ['u-first'],
                                userpassword: ['first'] });
  const later = entry(person, { uid: ['dave'], entryuuid: ['u-later'],
                                userpassword: ['later'] });
  await nodeA.saveDirectory({ upserts: [{ realm: 'default', key: person,
    entry: first, json: JSON.stringify(first), base: null }],
    deletes: [], touched: [], removedRealms: [], all: null });
  const collided = await nodeB.saveDirectory({ upserts: [{ realm: 'default',
    key: person, entry: later, json: JSON.stringify(later), base: null }],
    deletes: [], touched: [], removedRealms: [], all: null });
  t.equal(db.entries.get('default\n' + person).attrs.userpassword[0], 'first',
          'A SECOND ADD OF ONE DN DOES NOT REPLACE THE FIRST, password hash ' +
          'included');
  t.equal(((collided.outcomes || [])[0] || {}).outcome, 'theirs',
          'and the node that lost is told to take the stored entry');

  t.check(db.statements.some(function (s) {
    return /FOR UPDATE/.test(s) && /sts_ldap_entries/.test(s);
  }), 'the rows are read under FOR UPDATE inside the flush\'s transaction');
  log.debug("Leaving sectionB().");
}

// ---------------------------------------------------------------------------
// C. THE REGISTRY AND THE SETTINGS, AT THE DRIVER.
// ---------------------------------------------------------------------------
async function sectionC(t, db) {
  log.debug("Entering sectionC().");
  t.log.info('=== C. a save deletes nothing another node wrote ===');
  const nodeA = driverOver();
  db.realms.set('beta', { id: 'beta', name: 'Beta', description: '',
                          created_at: 1, overrides: { 'b.key': 1 } });
  db.realms.set('alpha', { id: 'alpha', name: 'Alpha', description: '',
                           created_at: 1, overrides: { 'from.b': 'x' } });
  const alpha = { id: 'alpha', name: 'Alpha', description: '', createdAt: 1,
                  overrides: { 'from.a': 'y' } };
  await nodeA.saveRealms([alpha], { upserts: [{ row: alpha, name: false,
    description: false, set: { 'from.a': 'y' }, cleared: [] }],
    removed: [] });
  t.check(db.realms.has('beta'),
          'A REALM ANOTHER NODE CREATED SURVIVES THIS NODE SAVING ITS OWN — ' +
          'the wholesale save deleted every realm this process did not hold');
  t.equal(JSON.stringify(db.realms.get('alpha').overrides),
          JSON.stringify({ 'from.b': 'x', 'from.a': 'y' }),
          'and a setting another node made on the same realm survives: ' +
          'overrides are merged key by key');
  await nodeA.saveRealms([alpha], { upserts: [], removed: ['beta'] });
  t.check(!db.realms.has('beta'),
          'a realm is deleted when this process says it removed it, and ' +
          'only then');

  db.appconfig.set('set.by.b', { raw: 'b' });
  db.appconfig.set('known.to.a', { raw: 'old' });
  await nodeA.saveOverrides({ 'new.from.a': 'a' },
                            { set: { 'new.from.a': 'a' },
                              cleared: ['known.to.a'] });
  t.check(db.appconfig.has('set.by.b'),
          'A SETTING ANOTHER NODE WROTE SURVIVES THIS NODE\'S SAVE');
  t.check(!db.appconfig.has('known.to.a') && db.appconfig.has('new.from.a'),
          'while what this process cleared is deleted and what it set is ' +
          'written');
  const source = fs.readFileSync(path.join(__dirname, '..', 'persistence',
    'persistence_postgres.js'), 'utf8');
  t.check(!/DELETE FROM sts_(realms|appconfig) WHERE NOT/.test(source),
          'and no statement in the driver deletes a row for being absent ' +
          'from a list');
  log.debug("Leaving sectionC().");
}

// ---------------------------------------------------------------------------
// D. `persistence.js` ITSELF, OVER THE SAME DOUBLE.
// ---------------------------------------------------------------------------
function tick(ms) {
  log.debug("Entering tick().");
  log.debug("Leaving tick().");
  return new Promise(function (resolve) { setTimeout(resolve, ms || 5); });
}

async function sectionD(t, db) {
  log.debug("Entering sectionD().");
  t.log.info('=== D. persistence.js writes deltas, never the whole table ===');
  const config = require('../common/config');
  const realms = require('../common/realms');
  const persistence = require('../persistence/persistence');
  process.env.STS_PERSISTENCE_MODE = 'postgres';
  process.env.STS_PERSISTENCE_COORDINATE = 'true';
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
  t.equal(persistence.activeMode(), 'postgres',
          'the store opened over the double', persistence.status().lastError);

  await persistence.coordinate();

  realms.create({ id: 'lwwa', name: 'A' });
  await persistence.flush();
  t.check(db.realms.has('lwwa'), 'a realm created here is written down');

  // NODE B CREATES A REALM, and its directory rows reach this process before
  // its registry row does — the order a flush commits them in.
  const ghostDn = 'cn=ghost,dc=ghost';
  db.entries.set('ghost\n' + ghostDn, { realm: 'ghost', dn_key: ghostDn,
    dn: ghostDn, attrs: { cn: ['ghost'], entryuuid: ['gh-1'] },
    origin: 'seed', created_at: '1', modified_at: '1' });
  db.log.push({ seq: db.log.length + 1, origin: 'node-b', kind: 'directory',
                realm: 'ghost', key: ghostDn });
  await persistence.syncNow();
  // HELD, NOT APPLIED, UNTIL THE REALM'S OWN ROW IS (2026-10-27): applied
  // resident before the realm was defined here, the entry was forgotten
  // once the realm made its people windowed, and the next flush deleted it
  // from the store as a row the shadow held and memory lacked.
  t.check(!(dirs.get('ghost') || new Map()).get(ghostDn),
          'node B\'s entry for a realm this process does not define yet is ' +
          'held, not applied');

  // NODE B, writing straight into the table: a realm of its own and a
  // setting, neither of which this process has applied.
  db.realms.set('lwwb', { id: 'lwwb', name: 'B', description: '',
                          created_at: Date.now(), overrides: {} });
  db.appconfig.set('audit.maxEvents', { raw: '4321' });

  const runtimeKey = 'oauth2.consentRequired';
  realms.setOverride('lwwa', runtimeKey, 'false');
  await persistence.flush();
  t.check(db.realms.has('lwwb'),
          'A REALM CREATED ON ANOTHER NODE SURVIVES A REALM CHANGE SAVED ' +
          'HERE — the save that deleted it is gone');
  t.check(db.entries.has('ghost\n' + ghostDn),
          'AND ITS DIRECTORY SURVIVES THE FULL WALK THAT CHANGE FORCED: a ' +
          'realm whose entries are here and whose registry row is not yet ' +
          'is not a realm this process removed');
  t.equal(String((db.realms.get('lwwa').overrides || {})[runtimeKey]),
          'false', 'and the change itself was written');
  db.realms.set('ghost', { id: 'ghost', name: 'Ghost', description: '',
                           created_at: Date.now(), overrides: {} });
  db.log.push({ seq: db.log.length + 1, origin: 'node-b', kind: 'realms',
                realm: '', key: 'ghost' });
  await persistence.syncNow();
  t.check(!!realms.get('ghost') &&
          !!(dirs.get('ghost') || new Map()).get(ghostDn),
          'and once the realm\'s own row has been applied here, the held ' +
          'entry follows it');

  config.setOverride('oid4vci.batchSize', '7');
  await persistence.flush();
  t.check(db.appconfig.has('audit.maxEvents'),
          'A SETTING WRITTEN ON ANOTHER NODE SURVIVES A SETTING SAVED HERE');
  t.check(db.appconfig.has('oid4vci.batchSize'),
          'and the setting made here was written');
  config.clearAllOverrides();
  await persistence.flush();
  t.check(!db.appconfig.has('oid4vci.batchSize'),
          'a reset-all clears every setting this process knows is stored');
  t.check(db.appconfig.has('audit.maxEvents'),
          'and not the one it never saw, which is another node\'s to clear');

  // A CHANGE UNDONE WHILE ITS OWN FLUSH IS OUT (2026-09-23). Carol is
  // disabled (the flush below, held open at its COMMIT) and enabled again
  // before it settles; meanwhile another node writes her entry from a copy
  // that holds the lock. Merged against the SHADOW — which the held flush has
  // not advanced — the enable looked like no change at all, the replicated
  // lock won, and nothing ever wrote the enable: `sts_second_factor_doors`'s
  // person still disabled after /users/enable, in single-node.
  const lockKey = 'uid=lwwcarol,dc=lwwa';
  if (!dirs.has('lwwa')) {
    dirs.set('lwwa', new Map());
  }
  const carol = function (attributes) {
    dirs.get('lwwa').set(lockKey, entry(lockKey, attributes));
    persistence.directoryChanged();
  };
  const PERSON = { uid: ['lwwcarol'], entryuuid: ['lc-1'] };
  const LOCK = ['000001010000Z'];
  carol(Object.assign({}, PERSON));
  await persistence.flush();
  let release = null;
  db.hold = new Promise(function (resolve) {
    release = resolve;
  });
  carol(Object.assign({ pwdaccountlockedtime: LOCK }, PERSON));
  const heldFlush = persistence.flush();
  await tick(20);
  carol(Object.assign({}, PERSON));
  db.entries.set('lwwa\n' + lockKey, { realm: 'lwwa', dn_key: lockKey,
    dn: lockKey, attrs: Object.assign({ pwdaccountlockedtime: LOCK,
                                        description: ['node b'] }, PERSON),
    origin: 'seed', created_at: '1', modified_at: '2' });
  db.log.push({ seq: db.log.length + 1, origin: 'node-b', kind: 'directory',
                realm: 'lwwa', key: lockKey });
  const synced = persistence.syncNow();
  await tick(20);
  db.hold = null;
  release();
  await heldFlush;
  await synced;
  await persistence.flush();
  await tick(20);
  await persistence.flush();
  const carolLive = dirs.get('lwwa').get(lockKey) || { attributes: {} };
  t.check(!carolLive.attributes.pwdaccountlockedtime &&
          String(carolLive.attributes.description) === 'node b',
          'A CHANGE UNDONE WHILE ITS FLUSH WAS OUT SURVIVES A ROW ANOTHER ' +
          'NODE WROTE MEANWHILE: the enable stays, and so does node B\'s ' +
          'change', JSON.stringify(carolLive.attributes));
  const carolStored = db.entries.get('lwwa\n' + lockKey) || { attrs: {} };
  t.check(!carolStored.attrs.pwdaccountlockedtime &&
          String(carolStored.attrs.description) === 'node b',
          'and the store ends up holding both', JSON.stringify(
            carolStored.attrs));

  // THE ENABLE ITSELF IN FLIGHT (2026-09-23). Carol is disabled and that
  // flush COMMITS; she is enabled and that flush is held open; a change
  // notification for her entry arrives meanwhile, and the store — read
  // before the held COMMIT — still answers the committed, locked row. With
  // nothing changed here since the send, the apply put that row over the
  // enable, and the next flush wrote the lock back: the worker that enabled
  // her refused her as disabled 100ms later (`sts_second_factor_doors`).
  const carol2Key = 'uid=lwwcarol2,dc=lwwa';
  const carol2 = function (attributes) {
    dirs.get('lwwa').set(carol2Key, entry(carol2Key, attributes));
    persistence.directoryChanged();
  };
  const PERSON2 = { uid: ['lwwcarol2'], entryuuid: ['lc-2'] };
  carol2(Object.assign({ pwdaccountlockedtime: LOCK }, PERSON2));
  await persistence.flush();
  const lockedRow = JSON.parse(JSON.stringify(
    db.entries.get('lwwa\n' + carol2Key)));
  let release2 = null;
  db.hold = new Promise(function (resolve) {
    release2 = resolve;
  });
  carol2(Object.assign({}, PERSON2));
  const heldEnable = persistence.flush();
  await tick(20);
  const enabledRow = db.entries.get('lwwa\n' + carol2Key);
  db.entries.set('lwwa\n' + carol2Key, lockedRow);
  db.log.push({ seq: db.log.length + 1, origin: 'node-b', kind: 'directory',
                realm: 'lwwa', key: carol2Key });
  const synced2 = persistence.syncNow();
  await tick(20);
  db.entries.set('lwwa\n' + carol2Key, enabledRow);
  db.hold = null;
  release2();
  await heldEnable;
  await synced2;
  await persistence.flush();
  await tick(20);
  await persistence.flush();
  const carol2Live = dirs.get('lwwa').get(carol2Key) || { attributes: {} };
  t.check(!carol2Live.attributes.pwdaccountlockedtime,
          'AN ENABLE WHOSE OWN FLUSH IS OUT IS NOT UNDONE BY THE COMMITTED ' +
          'ROW A CHANGE NOTIFICATION READS MEANWHILE',
          JSON.stringify(carol2Live.attributes));
  const carol2Stored = db.entries.get('lwwa\n' + carol2Key) || { attrs: {} };
  t.check(!carol2Stored.attrs.pwdaccountlockedtime,
          'and the store is not given the lock back',
          JSON.stringify(carol2Stored.attrs));

  await lateDirectoryChange(t, db, dirs);

  realms.remove('lwwa');
  await persistence.flush();
  t.check(!db.realms.has('lwwa') && db.realms.has('lwwb'),
          'A REALM REMOVED HERE IS DELETED, AND ONLY THAT ONE');
  await persistence.stop();
  await tick(20);
  log.debug("Leaving sectionD().");
}

// ---------------------------------------------------------------------------
// E. SESSIONS: A TOMBSTONE AND A MERGE.
// ---------------------------------------------------------------------------
async function armKeystore(dir) {
  log.debug("Entering armKeystore().");
  const keystore = require('../common/keystore');
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_KEK_FILE = kekFile;
  keystore.reset();
  keystore.setStore({
    loadKeys: function () { return Promise.resolve([]); },
    saveKeys: function () { return Promise.resolve(); },
    deleteKeys: function () { return Promise.resolve(); }
  });
  await keystore.start();
  log.debug("Leaving armKeystore().");
}

async function sectionE(t, db, dir) {
  log.debug("Entering sectionE().");
  t.log.info('=== E. an ended session stays ended; two copies merge ===');
  const authn = require('../authn/authn');
  const merge = authn.mergeSessionRows;
  const arrival = { id: 's1', chosen: false, authenticated: false,
                    authTime: 100, lastSeenAt: 1000, expires: 5000,
                    user: { username: 'anonymous' } };
  const signedIn = Object.assign({}, arrival, { chosen: true,
    authenticated: true, authTime: 200, expires: 90000,
    user: { username: 'alice' } });
  const stale = Object.assign({}, arrival, { lastSeenAt: 3000 });
  const upgraded = merge(stale, signedIn);
  t.equal(upgraded.user.username + ' ' + upgraded.chosen + ' ' +
          upgraded.lastSeenAt,
          'alice true 3000',
          'A STALE ARRIVAL COPY DOES NOT UNDO A SIGN-IN: the upgraded copy ' +
          'is the base, and only the later clock is taken from the stale one');
  t.equal(JSON.stringify(merge(signedIn, stale).user),
          JSON.stringify(upgraded.user), 'whichever side it arrives from');

  const a = Object.assign({}, signedIn, {
    oidcClients: { app1: { first: 1, last: 5, count: 2 } },
    wsfedRealms: { 'urn:rp:1': 'https://rp1/' } });
  const b = Object.assign({}, signedIn, {
    oidcClients: { app2: { first: 3, last: 4, count: 1 } },
    saml2ServiceProviders: { 'urn:sp:2': { at: 1 } } });
  const lists = merge(a, b);
  t.equal(Object.keys(lists.oidcClients).sort().join(','), 'app1,app2',
          'A CLIENT EITHER COPY SIGNED INTO IS ON THE FRONT-CHANNEL LIST — ' +
          'a client lost from it never gets its logout iframe');
  t.check(lists.wsfedRealms['urn:rp:1'] &&
          lists.saml2ServiceProviders['urn:sp:2'],
          'and so are the WS-Federation realms and SAML service providers');

  // A CLIENT BOTH COPIES HOLD KEEPS ITS `iss` AND `sub` (run 27,
  // 2026-11-14): the merge rebuilt the entry from first/last/count, so the
  // front-channel iframe fell back to the sign-out's issuer and the Logout
  // Token was dead-lettered STS-OAUTH-0542.
  const named = 'https://sts.example/realm/r/fcx';
  const c1 = Object.assign({}, signedIn, { oidcClients: { app1: {
    first: 1, last: 5, count: 2, iss: named, sub: 'urn:uuid:alice' } } });
  const c2 = Object.assign({}, signedIn, { oidcClients: { app1: {
    first: 3, last: 4, count: 1, iss: '', sub: '' } } });
  [merge(c1, c2), merge(c2, c1)].forEach(function (one, i) {
    const row = one.oidcClients.app1;
    t.equal(row.iss + ' ' + row.sub + ' ' + row.first + ' ' + row.last +
            ' ' + row.count, named + ' urn:uuid:alice 1 5 2',
            'A CLIENT IN BOTH COPIES KEEPS THE iss AND sub ITS ID TOKEN ' +
            'NAMED, with the counters merged (' + (i ? 'theirs' : 'mine') +
            ' first)');
  });
  const c3 = Object.assign({}, signedIn, { oidcClients: { app1: {
    first: 2, last: 9, count: 3, iss: 'https://sts.example/realm/r',
    sub: 'urn:uuid:alice' } } });
  t.equal(merge(c1, c3).oidcClients.app1.iss + ' ' +
          merge(c3, c1).oidcClients.app1.iss,
          'https://sts.example/realm/r https://sts.example/realm/r',
          'and the later answer\'s iss wins, noteClient()\'s rule, from ' +
          'either side');

  // The flush, over the real driver: the store declares a tombstone and the
  // session merge, and product mode arms minted persistence.
  await armKeystore(dir);
  const config = require('../common/config');
  const realms = require('../common/realms');
  const keystore = require('../common/keystore');
  const minted = require('../persistence/persistence_minted');
  // A row's place in the stand-in: its key column is the keyed digest of its
  // name since #222.
  const at = function (handle, name) {
    return handle + '\ndefault\n' +
           minted.keyColumnOf(handle, 'default', name);
  };
  config.setOverride('global.mode', 'product');
  config.setOverride('persistence.minted', true);
  const store = realms.map({ persist: 'test.lww.sessions', tombstone: true,
                             mergeRow: merge });
  minted.reset();
  const driver = driverOver();
  minted.setDriver(driver, 'postgres');

  store.set('ended', Object.assign({}, signedIn, { id: 'ended' }));
  await minted.flush();
  // NODE A signs the session out: its delete reaches the table first.
  db.minted.set(at('test.lww.sessions', 'ended'),
                { handle: 'test.lww.sessions', realm: 'default',
                  key: minted.keyColumnOf('test.lww.sessions', 'default',
                                          'ended'),
                  body: TOMBSTONE, written_ms: Date.now() });
  // …and this node, a moment behind, touches its copy.
  const behind = store.get('ended');
  behind.lastSeenAt = Date.now();
  store.set('ended', behind);
  const result = await minted.flush();
  t.equal(db.minted.get(at('test.lww.sessions', 'ended')).body, TOMBSTONE,
          'A SESSION ANOTHER NODE ENDED IS NOT WRITTEN BACK BY A NODE ' +
          'HOLDING AN OLDER COPY — the tombstone refused the upsert in SQL',
          JSON.stringify(result));
  t.check(!store.has('ended'),
          'and the stale copy is dropped here, so this node stops honouring ' +
          'a session that was signed out');

  // A STORE WITH A TOMBSTONE AND NO MERGE — an authorization code's shape —
  // is refused by the upsert's own guard.
  const codes = realms.map({ persist: 'test.lww.codes', tombstone: true });
  codes.set('code-1', { client: 'app1' });
  await minted.flush();
  db.minted.set(at('test.lww.codes', 'code-1'),
                { handle: 'test.lww.codes', realm: 'default',
                  key: minted.keyColumnOf('test.lww.codes', 'default',
                                          'code-1'),
                  body: TOMBSTONE, written_ms: Date.now() });
  codes.set('code-1', { client: 'app1', touched: true });
  await minted.flush();
  t.equal(db.minted.get(at('test.lww.codes', 'code-1')).body, TOMBSTONE,
          'A CODE ANOTHER NODE SPENT IS NOT WRITTEN BACK EITHER — the ' +
          'guarded upsert did nothing');
  t.check(!codes.has('code-1'), 'and it is dropped here');

  store.set('merged', Object.assign({}, a, { id: 'merged' }));
  await minted.flush();
  // NODE B writes its copy of the same session with a different client.
  const theirs = Object.assign({}, b, { id: 'merged' });
  db.minted.get(at('test.lww.sessions', 'merged')).body =
    keystore.seal(JSON.stringify(theirs), 'minted-rows');
  const mine = store.get('merged');
  mine.lastSeenAt = Date.now();
  store.set('merged', mine);
  await minted.flush();
  const stored = JSON.parse(keystore.open(
    db.minted.get(at('test.lww.sessions', 'merged')).body, 'minted-rows'));
  t.equal(Object.keys(stored.oidcClients).sort().join(','), 'app1,app2',
          'TWO NODES\' COPIES OF ONE SESSION MERGE IN THE STORE: both ' +
          'relying parties are on the stored row');
  t.equal(Object.keys((store.get('merged') || {}).oidcClients || {}).sort()
            .join(','), 'app1,app2',
          'and on this node\'s copy, which took what the store holds');

  store.delete('merged');
  await minted.flush();
  t.equal(db.minted.get(at('test.lww.sessions', 'merged')).body, TOMBSTONE,
          'a delete of a tombstoned store leaves a tombstone, not an absence');
  const rows = await driver.loadMinted({ realms: ['', 'default'],
                                         nowMs: Date.now() });
  t.check(!rows.some(function (row) { return row.body === TOMBSTONE; }),
          'and no reader ever sees one: a restore skips it');

  // A SHARED SIGNALS STREAM (#1590): the store as ssf_streams.ts declares it.
  const ssfStreams = require('../ssf/ssf_streams');
  const SSF = 'ssf_streams.streams';
  const streamRow = function (id) {
    return db.minted.get(at(SSF, id));
  };
  const openRow = function (id) {
    return JSON.parse(keystore.open(streamRow(id).body, 'minted-rows'));
  };
  const makeStream = async function (context) {
    const made = ssfStreams.createStream(
      { delivery: { method: 'urn:ietf:rfc:8936' } },
      Object.assign({ issuer: 'https://sts.test', principal: 'lww-receiver',
                      audience: 'https://receiver.test/lww' }, context));
    await minted.flush();
    return made.stream;
  };
  const stream = await makeStream({});
  // NODE A pauses it: what its own setStatus() stores.
  const paused = JSON.parse(JSON.stringify(stream));
  paused.status = 'paused';
  ssfStreams.revised(paused, ['status']);
  paused.counters.acknowledged = 7;
  streamRow(stream.stream_id).body =
    keystore.seal(JSON.stringify(paused), 'minted-rows');
  // This node, a moment behind, records what became of a push.
  stream.counters.delivered = 3;
  ssfStreams.note(stream, 'push', 'Delivered one');
  await minted.flush();
  const after = openRow(stream.stream_id);
  t.equal([after.status, after.counters.delivered,
           after.counters.acknowledged].join(' '), 'paused 3 7',
          'A PUSH RECORDED BY A NODE THAT HAD NOT HEARD OF A PAUSE LEAVES ' +
          'THE STREAM PAUSED, with both nodes\' counts');
  t.equal(ssfStreams.getStream(stream.stream_id).status, 'paused',
          'and this node now holds it paused');
  // ITS ROW ARRIVES WHILE A CHANGE MADE HERE IS NOT SAVED YET: the two-node
  // protocol job's finding, over a real PostgreSQL. The older row replaced
  // the copy in memory and was then saved in the change's place, after the
  // change had been answered 200.
  const arrives = function () {
    return minted.applyChange({ realm: 'default', origin: 'node-a',
      kind: 'minted', key: Buffer.from(SSF).toString('base64url') + '.' +
        Buffer.from(stream.stream_id).toString('base64url') });
  };
  const writeScope = require('../persistence/write_scope');
  ssfStreams.setStatus(stream.stream_id, 'enabled', 'here');
  await arrives();
  const kept = ssfStreams.getStream(stream.stream_id).status;
  await minted.flush();
  t.equal(kept + ' ' + openRow(stream.stream_id).status, 'enabled enabled',
          'A CHANGE NOT SAVED YET SURVIVES ANOTHER NODE\'S OLDER ROW ' +
          'ARRIVING, here and in the store');
  const changedThere = openRow(stream.stream_id);
  changedThere.description = 'changed at node A';
  ssfStreams.revised(changedThere, ['description']);
  streamRow(stream.stream_id).body =
    keystore.seal(JSON.stringify(changedThere), 'minted-rows');
  const unit = writeScope.begin('a pause that fails', null);
  writeScope.run(unit, function () {
    ssfStreams.setStatus(stream.stream_id, 'paused', 'here');
  });
  await arrives();
  t.equal(writeScope.end(unit, 'abort', 'the test').state, 'rolledBack',
          'an operation another node\'s row arrived during is rolled back');
  const undone = ssfStreams.getStream(stream.stream_id);
  t.equal(undone.status + ', ' + undone.description,
          'enabled, changed at node A',
          'WHICH UNDOES ITS OWN CHANGE AND KEEPS THE OTHER NODE\'S');
  await minted.flush();
  // NODE A deletes it.
  const ended = ssfStreams.getStream(stream.stream_id);
  streamRow(stream.stream_id).body = TOMBSTONE;
  ssfStreams.note(ended, 'push', 'Delivered another');
  await minted.flush();
  t.check(streamRow(stream.stream_id).body === TOMBSTONE &&
          !ssfStreams.getStream(stream.stream_id),
          'nor does one bring back a stream another node deleted');
  // DELETED HERE, AND AN OLDER ROW OF IT ARRIVES: first while the delete is
  // not saved, then with the row read before the delete was and applied
  // after it.
  const doomed = await makeStream({});
  const older = Object.assign({}, streamRow(doomed.stream_id));
  const lateRow = function () {
    streamRow(doomed.stream_id).body = older.body;
    return minted.applyChange({ realm: 'default', origin: 'node-a',
      kind: 'minted', key: Buffer.from(SSF).toString('base64url') + '.' +
        Buffer.from(doomed.stream_id).toString('base64url') });
  };
  const failed = writeScope.begin('a delete that fails', null);
  writeScope.run(failed, function () {
    ssfStreams.removeStream(doomed.stream_id);
  });
  await lateRow();
  const during = ssfStreams.getStream(doomed.stream_id);
  writeScope.end(failed, 'abort', 'the test');
  t.check(!during && ssfStreams.getStream(doomed.stream_id),
          'a row arriving during a delete does not undo it, and a delete ' +
          'rolled back does');
  ssfStreams.removeStream(doomed.stream_id);
  await minted.flush();
  const atRest = streamRow(doomed.stream_id).body;
  await lateRow();
  t.check(atRest === TOMBSTONE && !ssfStreams.getStream(doomed.stream_id),
          'A STREAM DELETED HERE IS NOT PUT BACK BY A ROW READ BEFORE THE ' +
          'DELETE AND APPLIED AFTER IT');
  const OWN = { internalSurface: 'lww', streamId: 'ssf-internal-lww' };
  await makeStream(OWN);
  ssfStreams.removeStream(OWN.streamId);
  await minted.flush();
  await makeStream(OWN);
  t.check(streamRow(OWN.streamId) &&
          streamRow(OWN.streamId).body !== TOMBSTONE &&
          ssfStreams.getStream(OWN.streamId),
          'and this service\'s own receiver stream is made again under the ' +
          'id it had');
  // ENDED AT NODE A WHILE AN OPERATION HERE IS OPEN, WHICH IS THEN ROLLED
  // BACK (#1590). `arrives()` is the change-log page that says so.
  const endedAtA = function (handle, name) {
    db.minted.get(at(handle, name)).body = TOMBSTONE;
    return minted.applyChange({ realm: 'default', origin: 'node-a',
      kind: 'minted', key: Buffer.from(handle).toString('base64url') + '.' +
        Buffer.from(name).toString('base64url') });
  };
  const touched = function (name) {
    const held = Object.assign({}, store.get(name));
    held.lastSeenAt = Date.now();
    store.set(name, held);
  };
  store.set('signed-out', Object.assign({}, signedIn, { id: 'signed-out' }));
  codes.set('code-2', { client: 'app1' });
  await minted.flush();
  const failing = writeScope.begin('an operation that fails', null);
  writeScope.run(failing, function () {
    touched('signed-out');
    codes.set('code-2', { client: 'app1', touched: true });
  });
  const held = store.has('signed-out') && codes.has('code-2');
  await endedAtA('test.lww.sessions', 'signed-out');
  await endedAtA('test.lww.codes', 'code-2');
  t.equal(writeScope.end(failing, 'abort', 'the test').state, 'rolledBack',
          'an operation another node ended its session during is rolled back');
  t.check(held && !store.has('signed-out') && !codes.has('code-2'),
          'A ROLLBACK DOES NOT BRING BACK A SESSION SIGNED OUT, OR A CODE ' +
          'SPENT, AT ANOTHER NODE MEANWHILE — before any save of this node');
  await minted.flush();
  t.check(db.minted.get(at('test.lww.sessions', 'signed-out')).body ===
            TOMBSTONE && !store.has('signed-out'), 'nor does its next save');

  // CONCURRENCY: twenty such operations at once, every other session signed
  // out at node A while they are open; a savepoint in each, and half of them
  // commit.
  const names = Array.from({ length: 20 }, function (_none, i) {
    return 'at-once-' + i;
  });
  names.forEach(function (name) {
    store.set(name, Object.assign({}, signedIn, { id: name,
                                                  lastSeenAt: 1 }));
  });
  await minted.flush();
  await Promise.all(names.map(async function (name, i) {
    const unit = writeScope.begin(name, null);
    await tick(i % 4);
    writeScope.run(unit, function () {
      touched(name);
    });
    const inner = writeScope.begin(name + ', a savepoint', unit);
    writeScope.run(inner, function () {
      touched(name);
    });
    if (i % 2) {
      await endedAtA('test.lww.sessions', name);
    }
    await tick(i % 3);
    writeScope.end(inner, 'commit');
    writeScope.end(unit, i % 4 < 2 ? 'abort' : 'commit', 'the test');
  }));
  const wrong = function () {
    return names.filter(function (name, i) {
      const now = store.get(name);
      return i % 2 ? !!now : !now || (now.lastSeenAt === 1) !== (i % 4 < 2);
    });
  };
  const atOnce = wrong();
  await minted.flush();
  t.equal(JSON.stringify([atOnce, wrong()]), '[[],[]]',
          'of twenty at once, the ten signed out stay so and the other ten ' +
          'are kept, undone where their operation was');

  // AN ON-DEMAND ROW THIS NODE NO LONGER HOLDS (a refresh token's shape):
  // the operation deleted it, and node A ended it meanwhile. Its change is
  // not read for a row held nowhere, except where a rollback would put one
  // back.
  const REFRESH = 'test.lww.refresh';
  const refresh = realms.map({ persist: REFRESH, tombstone: true,
                               onDemand: { maxEntries: 50 } });
  const handles = Array.from({ length: 20 }, function (_none, i) {
    return 'refresh-' + i;
  });
  handles.forEach(function (name) {
    refresh.set(name, { rotated: false });
  });
  await minted.flush();
  await Promise.all(handles.map(async function (name, i) {
    const unit = writeScope.begin(name, null);
    await tick(i % 4);
    writeScope.run(unit, function () {
      refresh.delete(name);
    });
    if (i % 2) {
      await endedAtA(REFRESH, name);
    }
    await tick(i % 3);
    writeScope.end(unit, 'abort', 'the test');
  }));
  const heldHere = realms.handleFor(REFRESH);
  const back = handles.map(function (name) {
    return heldHere.read('default', name).present ? 'held' : 'gone';
  });
  t.equal(back.join(' '), handles.map(function (_none, i) {
    return i % 2 ? 'gone' : 'held';
  }).join(' '), 'A TOKEN ENDED AT ANOTHER NODE WHILE AN OPERATION HERE HAD ' +
          'DELETED IT is not put back by that operation\'s rollback, and ' +
          'one nobody ended is, twenty at once');
  t.check(!realms.handleFor('oauth2_bcp.refreshTokens') ||
          realms.handleFor('oauth2_bcp.refreshTokens').onDemand,
          'and refresh tokens are such a store');

  // A REVOCATION KEPT AS A VALUE: an opaque access token's own store.
  const opaque = require('../oauth-oidc/opaque_access_token');
  const OPAQUE = 'oauth2.opaqueAccessTokens';
  const seconds = Math.floor(Date.now() / 1000);
  const token = opaque.mint({ jti: 'lww-opaque', sub: 'alice', iat: seconds,
                              exp: seconds + 3600 }, {});
  await minted.flush();
  const revoking = writeScope.begin('a revocation that fails', null);
  writeScope.run(revoking, function () {
    opaque.markRevoked(token);
  });
  const row = Array.from(db.minted.values()).find(function (one) {
    return one.handle === OPAQUE;
  });
  row.body = keystore.seal(JSON.stringify(Object.assign(
    JSON.parse(keystore.open(row.body, 'minted-rows')), { revokedAt: 77 })),
                           'minted-rows');
  const digest = require('../common/crypto').digest('sha256', token,
                                                    'base64url');
  await minted.applyChange({ realm: 'default', origin: 'node-a',
    kind: 'minted', key: Buffer.from(OPAQUE).toString('base64url') + '.' +
      Buffer.from(digest).toString('base64url') });
  writeScope.end(revoking, 'abort', 'the test');
  t.equal(opaque.lookup(token).kind, 'inactive', 'AN OPAQUE TOKEN REVOKED ' +
          'AT ANOTHER NODE IS STILL REVOKED after a revocation here that ' +
          'failed is rolled back, before any save');
  // EDITED IN PLACE, AS A SESSION IS: the image taken from what was last
  // saved is ended too, with the session window on and off.
  for (const on of [false, true]) {
    config.setOverride('authn.sessionWindow', on ? 'on' : 'off');
    const IN_PLACE = 'authn.sessions';
    const inPlace = authn.sessions;
    const windowed = require('../authn/session_window').active
      ? require('../authn/session_window').active() : 'unknown';
    const ids = Array.from({ length: 20 }, function (_none, i) {
      return 'in-place-' + on + i;
    });
    ids.forEach(function (name) {
      inPlace.set(name, Object.assign({}, signedIn, { id: name, acr: '1',
        expires: Date.now() + 3600000 }));
    });
    await minted.flush();
    await Promise.all(ids.map(async function (name, i) {
      const unit = writeScope.begin(name, null);
      await tick(i % 4);
      writeScope.run(unit, function () {
        const held = inPlace.get(name);
        held.acr = 'mfa';
        inPlace.set(name, held);
      });
      if (i % 2) {
        await endedAtA(IN_PLACE, name);
      }
      await tick(i % 3);
      writeScope.end(unit, 'abort', 'the test');
    }));
    t.equal(ids.map(function (name) {
      const row = inPlace.get(name);
      return row ? row.acr : '-';
    }).join(''), '1-'.repeat(10), 'A SESSION EDITED IN PLACE, SIGNED OUT AT ' +
            'ANOTHER NODE AND ROLLED BACK HERE STAYS SIGNED OUT, and one ' +
            'nobody signed out is as it was (session window ' +
            (on ? 'on' : 'off') + ', active: ' + windowed + ')');
  }
  log.debug("Leaving sectionE().");
}

// ---------------------------------------------------------------------------
// F. A CHANGE THAT ARRIVES LATE, BEHIND A NEWER ONE OF THE SAME ROW (#3459). A
// change says which row to look at and not what was written, and the row is
// read when the change is applied. So each applies the state the store holds
// then, whichever of them comes last. A directory entry's is in section D,
// where `persistence.js` is running.
// ---------------------------------------------------------------------------
// The later number becomes visible first and the earlier one after it, each
// applied before the next is there. True when the first was waited for.
async function lateAfterNewer(db, kind, realm, key, follower) {
  log.debug("Entering lateAfterNewer().");
  const row = { origin: 'node-b', kind: kind, realm: realm, key: key };
  const first = db.log.length + 1;
  db.log.push(Object.assign({ seq: first + 1 }, row));
  await follower.syncNow();
  const waiting = follower.status().holes;
  db.log.push(Object.assign({ seq: first }, row));
  db.log.sort(function (a, b) {
    return a.seq - b.seq;
  });
  await follower.syncNow();
  log.debug("Leaving lateAfterNewer().");
  return waiting === 1 && follower.status().holes === 0;
}

async function lateDirectoryChange(t, db, dirs) {
  log.debug("Entering lateDirectoryChange().");
  const follower = require('../persistence/persistence_replication');
  const dn = 'uid=lwwlate,dc=lwwa';
  const store = function (attributes) {
    log.debug("Entering store().");
    db.entries.set('lwwa\n' + dn, { realm: 'lwwa', dn_key: dn, dn: dn,
      attrs: Object.assign({ uid: ['lwwlate'], entryuuid: ['ll-1'] },
                           attributes),
      origin: 'seed', created_at: '1', modified_at: '1' });
    log.debug("Leaving store().");
  };
  const held = function () {
    log.debug("Entering held().");
    log.debug("Leaving held().");
    return (dirs.get('lwwa') || new Map()).get(dn) || null;
  };
  store({});
  db.log.push({ seq: db.log.length + 1, origin: 'node-b', kind: 'directory',
                realm: 'lwwa', key: dn });
  await follower.syncNow();
  t.check(held() && !held().attributes.pwdaccountlockedtime,
          'a person another node made is here');
  store({ pwdaccountlockedtime: ['000001010000Z'] });
  const disabled = await lateAfterNewer(db, 'directory', 'lwwa', dn, follower);
  t.check(disabled && held() && held().attributes.pwdaccountlockedtime,
          'THE ENTRY IS HELD AS THE STORE HOLDS IT, ITS LOCK INCLUDED, when ' +
          'an earlier change of it becomes visible last',
          JSON.stringify(held()));
  db.entries.delete('lwwa\n' + dn);
  const gone = await lateAfterNewer(db, 'directory', 'lwwa', dn, follower);
  t.check(gone && !held(), 'and an entry the store no longer holds is not ' +
          'held here either');
  log.debug("Leaving lateDirectoryChange().");
}

async function sectionF(t, db) {
  log.debug("Entering sectionF().");
  t.log.info('=== F. a late change applies the row as it is now ===');
  const minted = require('../persistence/persistence_minted');
  const keystore = require('../common/keystore');
  const stats = require('../common/admin_stats');
  const realms = require('../common/realms');
  const names = function (handle, name) {
    log.debug("Entering names().");
    log.debug("Leaving names().");
    return Buffer.from(handle).toString('base64url') + '.' +
      Buffer.from(name).toString('base64url');
  };
  const put = function (handle, name, body) {
    log.debug("Entering put().");
    const key = minted.keyColumnOf(handle, 'default', name);
    db.minted.set(handle + '\ndefault\n' + key,
                  { handle: handle, realm: 'default', key: key,
                    body: body === null ? TOMBSTONE
                      : keystore.seal(JSON.stringify(body), 'minted-rows'),
                    written_ms: Date.now() });
    log.debug("Leaving put().");
  };
  process.env.STS_PERSISTENCE_COORDINATE = 'true';
  const follower = require('../persistence/persistence_replication')
    .createReplication('late');
  const started = await follower.start(driverOver(), {
    minted: function (change) {
      log.debug("Entering minted().");
      log.debug("Leaving minted().");
      return minted.applyChange(change);
    }
  });
  t.equal(started.coordinating, true, 'this process reads the change log');

  const store = realms.handleFor('test.lww.sessions');
  const held = function () {
    log.debug("Entering held().");
    const found = store.read('default', 'late');
    log.debug("Leaving held().");
    return !!found && found.present;
  };
  put('test.lww.sessions', 'late',
      { id: 'late', chosen: true, authenticated: true, authTime: 100,
        lastSeenAt: 1000, expires: 9e12, user: { username: 'lwwlate' } });
  db.log.push({ seq: db.log.length + 1, origin: 'node-b', kind: 'minted',
                realm: 'default', key: names('test.lww.sessions', 'late') });
  await follower.syncNow();
  t.check(held(), 'a session another node began is held here');
  put('test.lww.sessions', 'late', null);
  const ended = await lateAfterNewer(db, 'minted', 'default',
                                     names('test.lww.sessions', 'late'),
                                     follower);
  t.check(ended && !held(), 'A SESSION THE STORE NO LONGER HOLDS IS NOT ' +
          'HELD HERE when an earlier change of it becomes visible last');

  t.check(!stats.isRevoked('lww-late-jti'), 'a token is not revoked');
  put('admin_stats.revokedJtis', 'lww-late-jti',
      { at: new Date().toISOString(), reason: 'node b',
        exp: Math.floor(Date.now() / 1000) + 3600 });
  const revoked = await lateAfterNewer(db, 'minted', 'default',
    names('admin_stats.revokedJtis', 'lww-late-jti'), follower);
  t.check(revoked && stats.isRevoked('lww-late-jti'),
          'A REVOCATION THE STORE HOLDS IS HELD HERE when an earlier change ' +
          'of it becomes visible last');
  await follower.stop();
  follower.reset();
  log.debug("Leaving sectionF().");
}

// ---------------------------------------------------------------------------
// THE CHILD, and a harness that records for the parent to replay.
// ---------------------------------------------------------------------------
function recordingHarness() {
  log.debug("Entering recordingHarness().");
  const seen = [];
  function check(condition, what, detail) {
    log.debug("Entering check().");
    seen.push({ ok: !!condition, what: what, detail: detail || '' });
    log.debug("Leaving check().");
    return !!condition;
  }
  log.debug("Leaving recordingHarness().");
  return {
    log: log,
    seen: seen,
    check: check,
    equal: function (actual, expected, what, detail) {
      log.debug("Entering equal().");
      log.debug("Leaving equal().");
      return check(actual === expected, what,
                   'expected ' + JSON.stringify(expected) + ', got ' +
                   JSON.stringify(actual) + (detail ? ' — ' + detail : ''));
    }
  };
}

async function childMain() {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
  const out = process.env.PROBE_OUT;
  const t = recordingHarness();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-lww-'));
  let threw = '';
  const db = fakeDatabase();
  installFakePg(db);
  try {
    sectionA(t);
    await sectionB(t, db);
    await sectionC(t, db);
    await sectionD(t, db);
    await sectionE(t, db, dir);
    await sectionF(t, db);
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch (e) {
      log.debug("Caught in childMain(): " + ((e && e.message) || e));
    }
  }
  fs.writeFileSync(out, JSON.stringify({ seen: t.seen, threw: threw }));
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-lww-out-'));
  const outFile = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { PROBE_OUT: outFile,
                                               LOG_LEVEL: 'fatal' });
  env[CHILD_FLAG] = '1';
  delete env.CONFIG_FILE;
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 120000 });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.bad('the child process reported nothing',
          'status ' + child.status + ', signal ' + child.signal + ': ' +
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
    t.bad('the child process threw', result.threw);
  }
  t.check(result.seen.length >= 30,
          'every section ran — a section that stopped being reached would ' +
          'take its assertions with it and still say "passed"',
          String(result.seen.length) + ' assertion(s) recorded');
  log.debug("Leaving run().");
}

if (require.main === module && process.env[CHILD_FLAG] === '1') {
  childMain();
}

module.exports = {
  name: 'cluster_lww_stores',
  describe: 'issue #46 section 3: directory merges, saves that delete ' +
            'nothing foreign, tombstoned and merged sessions',
  run: run,
  // The database double and its `pg` shape, for `own_flush_wait_bound.js`
  // (#1934), which holds a directory flush open at its COMMIT as section D
  // does. Not tests: the runner calls `run` and nothing else.
  fakeDatabase: fakeDatabase,
  fakePg: fakePg
};
