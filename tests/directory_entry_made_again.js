// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: directory_entry_made_again.js
//
// ===========================================================================
// AN ENTRY DELETED AT ONE PROCESS AND MADE AGAIN AT ANOTHER IS ONE NEW ENTRY
// FOR EVERY PROCESS, AND A CHANGE ANSWERED AS DONE IS WHAT THE STORE HOLDS
// (#3327).
//
// A policy deleted, made again and disabled within a second, each request at
// another request worker, was found enabled: the third request was answered
// 200 and its change was gone. A process that read the delete and the
// creation in one pull saw only a different entry at the DN it held, took the
// two for one creation made twice at once, and wrote the old entry's
// entryUUID over the new one's. The change, made to the new entry, then met
// "a different entry" in the store and was dropped.
//
//   A. five kinds of entry, deleted and made again by another process and
//      seen here in one pull: the new entry is what this process holds and
//      what the store goes on holding, with nothing of the old one;
//   B. a change made here of the old entry is not stored and the request
//      that made it is told, whichever moment the other process's writes
//      reach this one; nobody else is;
//   C. what is done here WHILE a flush of the entry is out — a delete, a
//      change, another creation — is kept, or is reported as not stored;
//   D. two real creations of one name still end as they did: the first
//      committed is the entry, with what the other alone holds added;
//   E. a request worker's window keeps the same rules;
//   F. where there are cells, a group's members do not follow it either;
//   G. a change lost for good and one that can be sent again are each told.
//
// OVER BOTH DIALECTS' DRIVERS, each against its database double, with
// `ldap_server.js` and `persistence.js` as they run; the other process is a
// second driver on the same database. The whole order of events over HTTP,
// against a real database, is `tests/protocol/sts_directory_made_again.js`.
// STS_TEST_MADE_AGAIN_POSTGRES_URL and STS_TEST_MADE_AGAIN_MARIADB_URL, by
// hand, each name an EMPTY database with this service's schema, which then
// stands in the double's place.
//
// A CHILD FOR EACH DIALECT: `persistence.js` starts once in a process.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'directory_entry_made_again',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD_FLAG = 'STS_TEST_MADE_AGAIN_CHILD';
const QUIET = { debug: function () {}, info: function () {},
                warn: function () {}, error: function () {} };
const OLD = 'aaaaaaaa-0000-4000-8000-00000000000';
const NEW = 'bbbbbbbb-0000-4000-8000-00000000000';
// Lower than OLD: whichever of the two was the lower used to matter.
const LOW = '11111111-0000-4000-8000-00000000000';

// The database double of a dialect, installed, and a second process's driver.
function openDatabase(dialect) {
  log.debug("Entering openDatabase(). " + dialect);
  const store = require('./tools/store_double');
  const real = process.env['STS_TEST_MADE_AGAIN_' + dialect.toUpperCase() +
                           '_URL'] || '';
  const known = new Map();
  let read;
  if (real) {
    // What the store held when last asked: `refresh()`.
    read = function (id) {
      return known.get(id) || null;
    };
  } else if (dialect === 'mariadb') {
    const db = require('./tools/mariadb_double').create();
    store.install(db.fakes());
    read = function (id) {
      const row = db.tables.entries.get(id);
      return row ? JSON.parse(row.attrs) : null;
    };
  } else {
    const doubles = require('./cluster_lww_stores');
    const db = doubles.fakeDatabase();
    store.install(doubles.fakePg(db));
    read = function (id) {
      const row = db.entries.get(id);
      return row ? (typeof row.attrs === 'string' ? JSON.parse(row.attrs)
        : row.attrs) : null;
    };
  }
  const url = real || dialect + '://sts_app@localhost:' +
    (dialect === 'mariadb' ? '3306' : '5432') + '/sts';
  process.env.STS_PERSISTENCE_MODE = dialect;
  process.env.STS_PERSISTENCE_COORDINATE = 'true';
  process.env.STS_DATABASE_URL = url;
  // The rules of a directory held whole; section E has the window's, whose
  // reads need a server to ask.
  process.env.LDAP_WORKER_DIRECTORY = 'memory';
  const other = require('../persistence/persistence_postgres').create(
    Object.assign({ url: url, log: QUIET },
                  dialect === 'mariadb' ? { engine: 'mariadb' } : {}));
  log.debug("Leaving openDatabase().");
  return {
    real: !!real,
    stored: read,
    other: other,
    refresh: async function (keys) {
      for (const one of real ? keys : []) {
        const at = one.indexOf('\n');
        const row = await other.readEntry(one.slice(0, at),
                                          one.slice(at + 1));
        known.set(one, row ? row.entry.attributes : null);
      }
    }
  };
}

async function childMain() {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
  const seen = [];
  const check = function (ok, what, detail) {
    seen.push({ ok: !!ok, what: what,
                detail: detail === undefined ? '' : String(detail) });
  };
  let threw = '';
  try {
    const database = openDatabase(process.env[CHILD_FLAG]);
    await sections(check, database);
    windowRules(check);
    dropRules(check);
    await cellHalves(check);
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  }
  fs.writeFileSync(process.env.PROBE_OUT,
                   JSON.stringify({ seen: seen, threw: threw }));
  log.debug("Leaving childMain().");
  process.exit(0);
}

async function sections(check, database) {
  log.debug("Entering sections().");
  const persistence = require('../persistence/persistence');
  const writeScope = require('../persistence/write_scope');
  const realms = require('../common/realms');
  const ldap = require('../ldap/ldap_server');
  const REALM = realms.DEFAULT_ID;
  await persistence.start();
  await persistence.coordinate();
  await database.other.open();
  check(persistence.activeMode() === process.env[CHILD_FLAG],
        'the store opened', persistence.status().lastError);
  const root = ldap.usersDn().split(',').slice(1).join(',');
  const keyOf = ldap.normalizeDn;
  const stored = function (dn) {
    return database.stored(REALM + '\n' + keyOf(dn)) || {};
  };
  const live = function (dn) {
    const entry = ldap.entries.get(keyOf(dn));
    return entry ? entry.attributes : {};
  };
  // The rows this file reads back, asked again after each step.
  const watched = new Set();
  const refresh = function () {
    return database.refresh(watched);
  };
  const now = function () {
    return new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
  };
  // The other process: a delete, a write of a whole entry, each committed.
  const other = {
    remove: function (dn) {
      return database.other.saveDirectory({ upserts: [], removedRealms: [],
        deletes: [{ realm: REALM, key: keyOf(dn) }] });
    },
    put: function (dn, attributes, base) {
      watched.add(REALM + '\n' + keyOf(dn));
      const entry = { dn: dn, attributes: attributes, origin: 'test',
                      createdAt: now(), modifiedAt: now() };
      return database.other.saveDirectory({ deletes: [], removedRealms: [],
        upserts: [{ realm: REALM, key: keyOf(dn), entry: entry,
                    json: JSON.stringify(entry), base: base || null }] });
    }
  };
  // Two saves, seen here in one pull. A real database announces each, and
  // the first could be read here before the second is made: there it is one
  // save, of a process that did both before it saved.
  const remake = async function (dn, attributes) {
    if (database.real) {
      const was = await database.other.readEntry(REALM, keyOf(dn));
      return other.put(dn, attributes, JSON.stringify(was.entry));
    }
    await other.remove(dn);
    return other.put(dn, attributes);
  };
  const settle = async function () {
    for (let i = 0; i < 3; i += 1) {
      await persistence.flush();
      await persistence.syncNow();
    }
    await refresh();
  };
  const make = function (dn, attributes) {
    watched.add(REALM + '\n' + keyOf(dn));
    ldap.adoptEntry(dn, attributes, 'test');
    return persistence.flush();
  };
  const edit = function (dn, name, value) {
    ldap.entries.get(keyOf(dn)).attributes[name] = [value];
    persistence.directoryChanged(keyOf(dn));
  };
  // A request: what it writes is recorded, and what it is told of it.
  const request = function (fn) {
    const record = writeScope.record();
    writeScope.run(record, fn);
    return record;
  };
  const told = async function (record) {
    const answers = await persistence.commitThrough(
      persistence.writeGeneration(), null, record);
    await refresh();
    return answers.some(function (one) {
      return one && one.replaced && one.replaced.length;
    });
  };
  const brief = function (dn) {
    return JSON.stringify({ live: live(dn), stored: stored(dn) });
  };

  // A.
  const KINDS = [
    ['a policy', 'cn=ma-policy,ou=policies,' + root, 'xacmlenabled',
      { objectclass: ['top', 'xacmlPolicy'], cn: ['ma-policy'] }],
    ['a role', 'cn=ma-role,ou=roles,' + root, 'description',
      { objectclass: ['top', 'groupOfNames'], cn: ['ma-role'] }],
    ['a group', 'cn=ma-group,ou=groups,' + root, 'member',
      { objectclass: ['top', 'groupOfNames'], cn: ['ma-group'] }],
    ['an application', 'cn=ma-app,ou=applications,' + root, 'description',
      { objectclass: ['top', 'applicationProcess'], cn: ['ma-app'] }],
    ['a person', 'uid=ma-person,' + ldap.usersDn(), 'userpassword',
      { objectclass: ['top', 'inetOrgPerson'], uid: ['ma-person'],
        cn: ['ma-person'], sn: ['Person'] }]
  ];
  for (let i = 0; i < KINDS.length; i += 1) {
    const [what, dn, mark, base] = KINDS[i];
    // The old entry's value is the lower one in turn, and the higher.
    const was = (i % 2 ? OLD : LOW) + i;
    const old = mark === 'member' ? 'uid=old,' + ldap.usersDn() : 'old';
    const fresh = mark === 'member' ? 'uid=new,' + ldap.usersDn() : 'new';
    await make(dn, Object.assign({}, base, { entryuuid: [was],
                                             [mark]: [old] }));
    await remake(dn, Object.assign({}, base, { entryuuid: [NEW + i],
                                               [mark]: [fresh] }));
    await settle();
    check(String(live(dn).entryuuid) === NEW + i &&
          String(stored(dn).entryuuid) === NEW + i,
          'A. ' + what + ' deleted and made again elsewhere keeps the new ' +
          'entryUUID here and in the store', brief(dn));
    check(!live(dn).stsentryuuidalias && !stored(dn).stsentryuuidalias &&
          String(live(dn)[mark]) === fresh &&
          String(stored(dn)[mark]) === fresh,
          'A. and nothing of the old one is on it, an alias included',
          brief(dn));
  }
  const helpers = require('../common/helpers');
  check(helpers.nameForSubject('urn:uuid:' + NEW + 4) === 'ma-person' &&
        helpers.nameForSubject('urn:uuid:' + LOW + 4) !== 'ma-person',
        'A. the new person\'s subject names them, and the old one\'s does ' +
        'not');

  // B.
  const policy = async function (name, n) {
    const dn = 'cn=' + name + ',ou=policies,' + root;
    await make(dn, { objectclass: ['top', 'xacmlPolicy'], cn: [name],
                     entryuuid: [OLD + n], xacmlenabled: ['TRUE'] });
    return dn;
  };
  const again = function (dn, n) {
    return remake(dn, { objectclass: ['top', 'xacmlPolicy'],
      entryuuid: [NEW + n], xacmlenabled: ['TRUE'] });
  };
  let dn = await policy('mb-flush', 1);
  await again(dn, 1);
  let writer = request(function () {
    edit(dn, 'xacmlenabled', 'FALSE');
  });
  const bystander = request(function () {
    edit(KINDS[1][1], 'description', 'other');
  });
  check(await told(writer), 'B. a change of an entry deleted and made again ' +
        'before it was stored is told to the request that made it');
  check(!(await told(bystander)), 'B. and to no other request of the flush');
  await settle();
  check(String(live(dn).entryuuid) === NEW + 1 &&
        String(live(dn).xacmlenabled) === 'TRUE' &&
        String(stored(dn).xacmlenabled) === 'TRUE',
        'B. the new entry stands as it was made', brief(dn));
  writer = request(function () {
    edit(dn, 'xacmlenabled', 'FALSE');
  });
  check(!(await told(writer)) && String(stored(dn).xacmlenabled) === 'FALSE' &&
        String(stored(dn).entryuuid) === NEW + 1,
        'B. and the same change sent again is stored', brief(dn));

  dn = await policy('mb-pull', 2);
  await again(dn, 2);
  writer = request(function () {
    edit(dn, 'xacmlenabled', 'FALSE');
    persistence.syncNow();
  });
  await persistence.syncNow();
  check(await told(writer), 'B. and when the new entry reaches this process ' +
        'before the change is sent');

  dn = await policy('mb-gone', 3);
  await other.remove(dn);
  writer = request(function () {
    edit(dn, 'xacmlenabled', 'FALSE');
  });
  check(await told(writer) && !Object.keys(stored(dn)).length &&
        !Object.keys(live(dn)).length,
        'B. a change of an entry deleted elsewhere is told, and the delete ' +
        'stands', brief(dn));

  // The refused request is rolled back, and what it had seen before its
  // change was the old entry.
  const refusedUnit = async function (name, n, elsewhere) {
    const at = await policy(name, n);
    await elsewhere(at);
    const unit = writeScope.begin(name, null);
    writeScope.run(unit, function () {
      edit(at, 'xacmlenabled', 'FALSE');
    });
    writeScope.handOver(unit);
    const heard = await told(unit);
    writeScope.end(unit, 'abort', 'the entry is no longer there');
    await settle();
    return heard ? at : '';
  };
  dn = await refusedUnit('mb-undo', 4, function (at) {
    return again(at, 4);
  });
  check(dn && String(live(dn).entryuuid) === NEW + 4 &&
        String(stored(dn).entryuuid) === NEW + 4 &&
        String(stored(dn).xacmlenabled) === 'TRUE' &&
        !stored(dn).stsentryuuidalias,
        'B. rolling the refused request back leaves the new entry, not the ' +
        'old one it had read', dn && brief(dn));
  dn = await refusedUnit('mb-undone', 5, other.remove);
  check(dn && !Object.keys(live(dn)).length &&
        !Object.keys(stored(dn)).length,
        'B. and leaves a deleted entry deleted', dn && brief(dn));

  // C. `flush()` takes what it sends in the turn it is called in, so what
  // follows it in that turn is done while the flush is out.
  dn = await policy('mc-later', 1);
  await again(dn, 1);
  edit(dn, 'description', 'first');
  let out = persistence.flush();
  writer = request(function () {
    edit(dn, 'xacmlenabled', 'FALSE');
  });
  await out;
  check(await told(writer), 'C. a change made while an older one of the ' +
        'same entry was out is lost with it, and is told');
  await settle();
  check(String(stored(dn).entryuuid) === NEW + 1 &&
        String(stored(dn).xacmlenabled) === 'TRUE' &&
        !stored(dn).description, 'C. and is not written over the new entry',
        brief(dn));

  dn = await policy('mc-delete', 2);
  await other.put(dn, { objectclass: ['top', 'xacmlPolicy'],
    cn: ['mc-delete'], entryuuid: [OLD + 2], xacmlenabled: ['TRUE'],
    xacmlrevision: ['7'] });
  edit(dn, 'description', 'first');
  out = persistence.flush();
  writer = request(function () {
    ldap.entries.delete(keyOf(dn));
    persistence.directoryChanged(keyOf(dn));
  });
  await out;
  await settle();
  check(!Object.keys(live(dn)).length && !Object.keys(stored(dn)).length &&
        !(await told(writer)),
        'C. an entry deleted here while its flush was out, which met a ' +
        'change made elsewhere, stays deleted', brief(dn));

  dn = await policy('mc-again', 3);
  await other.remove(dn);
  edit(dn, 'description', 'first');
  out = persistence.flush();
  writer = request(function () {
    ldap.entries.delete(keyOf(dn));
    ldap.adoptEntry(dn, { objectclass: ['top', 'xacmlPolicy'],
      cn: ['mc-again'], entryuuid: [LOW + 3], xacmlenabled: ['TRUE'] },
    'test');
  });
  await out;
  await settle();
  check(String(live(dn).entryuuid) === LOW + 3 &&
        String(stored(dn).entryuuid) === LOW + 3 && !(await told(writer)),
        'C. an entry made again here while a change of the old one was ' +
        'being refused is kept', brief(dn));

  // D.
  dn = 'cn=md-race,ou=groups,' + root;
  const member = function (name) {
    return 'uid=' + name + ',' + ldap.usersDn();
  };
  await other.put(dn, { objectclass: ['top', 'groupOfNames'],
    cn: ['md-race'], entryuuid: [NEW + 1], member: [member('theirs')] });
  writer = request(function () {
    ldap.adoptEntry(dn, { objectclass: ['top', 'groupOfNames'],
      cn: ['md-race'], entryuuid: [LOW + 1], member: [member('mine')] },
    'test');
  });
  check(!(await told(writer)), 'D. a creation that lost to another\'s is ' +
        'not refused');
  await settle();
  check(String(stored(dn).entryuuid) === NEW + 1 &&
        String(live(dn).entryuuid) === NEW + 1,
        'D. the first committed is the entry, whichever value is the lower',
        brief(dn));
  check((stored(dn).member || []).length === 2 &&
        String(stored(dn).stsentryuuidalias) === LOW + 1,
        'D. with the member only the other had, and its entryUUID as an ' +
        'alias', brief(dn));
  await other.put(dn, Object.assign({}, stored(dn), {
    description: ['later'] }));
  await settle();
  check(String(stored(dn).entryuuid) === NEW + 1 &&
        String(stored(dn).stsentryuuidalias) === LOW + 1 &&
        String(stored(dn).description) === 'later',
        'D. and it stays so when either is changed', brief(dn));

  // A creation changed here after it was sent, which then lost.
  dn = 'cn=md-since,ou=policies,' + root;
  await other.put(dn, { objectclass: ['top', 'xacmlPolicy'],
    cn: ['md-since'], entryuuid: [NEW + 2], xacmlenabled: ['TRUE'] });
  ldap.adoptEntry(dn, { objectclass: ['top', 'xacmlPolicy'],
    cn: ['md-since'], entryuuid: [LOW + 2], xacmlenabled: ['TRUE'] }, 'test');
  out = persistence.flush();
  writer = request(function () {
    edit(dn, 'xacmlenabled', 'FALSE');
  });
  await out;
  check(!(await told(writer)) &&
        String(stored(dn).xacmlenabled) === 'FALSE' &&
        String(stored(dn).entryuuid) === NEW + 2,
        'D. a change made here to a creation that then lost is stored on ' +
        'the entry that won', brief(dn));

  // A realm made at two processes at once: each seeds it with entries of its
  // own, and the other's were committed first.
  const rowsOf = function (id) {
    const rows = [];
    realms.run(id, function () {
      ldap.entries.forEach(function (entry, key) {
        rows.push({ key: key, entry: JSON.parse(JSON.stringify(entry)) });
      });
    });
    return rows;
  };
  realms.create({ id: 'maseeda', name: 'S', domain: 'maseeda.test' });
  const template = JSON.stringify(rowsOf('maseeda'))
    .replace(/maseeda/g, 'maseedb');
  let n = 0;
  const theirs = JSON.parse(template).map(function (row) {
    n += 1;
    row.entry.attributes.entryuuid = ['cccccccc-0000-4000-8000-' +
      String(n).padStart(12, '0')];
    watched.add('maseedb\n' + row.key);
    return { realm: 'maseedb', key: row.key, entry: row.entry,
             json: JSON.stringify(row.entry) };
  });
  await database.other.saveDirectory({ upserts: theirs, deletes: [],
                                       removedRealms: [] });
  writer = request(function () {
    realms.create({ id: 'maseedb', name: 'S', domain: 'maseedb.test' });
    persistence.directoryChanged();
  });
  check(!(await told(writer)), 'D. a realm seeded at two processes at once ' +
        'refuses neither');
  await settle();
  const wrong = theirs.filter(function (row) {
    const kept = database.stored('maseedb\n' + row.key) || {};
    return String(kept.entryuuid) !== String(row.entry.attributes.entryuuid);
  });
  const here = rowsOf('maseedb').filter(function (row) {
    return String(row.entry.attributes.entryuuid).indexOf('cccc') !== 0;
  });
  check(theirs.length > 5 && !wrong.length && !here.length,
        'D. and every entry of it is the first committed, here and in the ' +
        'store', JSON.stringify([theirs.length, wrong.length,
          here.map(function (row) {
            return row.key;
          })]).slice(0, 600));
  await persistence.stop();
  log.debug("Leaving sections().");
}

// G. A key is refused for good, and a later change of it can be sent again:
// each request hears its own, whichever was noted last.
function dropRules(check) {
  log.debug("Entering dropRules().");
  const writeScope = require('../persistence/write_scope');
  const wrote = function (key) {
    const record = writeScope.record();
    writeScope.run(record, function () {
      writeScope.wrote('d', key);
    });
    return record;
  };
  const heard = function (record) {
    return writeScope.lostFor(record).join() + '|' +
      writeScope.replacedFor(record).join();
  };
  const first = wrote('cn=drop-one');
  writeScope.dropped('d', 'cn=drop-one', 'lost');
  const second = wrote('cn=drop-one');
  writeScope.replaced('d', 'cn=drop-one', 'again');
  const third = wrote('cn=drop-one');
  check(heard(first).split('|')[0] === 'lost',
        'G. a change lost for good is still told after a later one of the ' +
        'same key could be sent again', heard(first));
  check(heard(second) === '|again',
        'G. and that later one is told as its own', heard(second));
  check(heard(third) === '|', 'G. and one made after both is told nothing',
        heard(third));
  const before = wrote('cn=drop-two');
  writeScope.replaced('d', 'cn=drop-two', 'again');
  const after = wrote('cn=drop-two');
  writeScope.dropped('d', 'cn=drop-two', 'lost');
  check(heard(before).split('|')[1] === 'again',
        'G. the other way round too: the one that can be sent again',
        heard(before));
  check(heard(after) === 'lost|', 'G. and the one lost for good',
        heard(after));
  log.debug("Leaving dropRules().");
}

// E. `ldap/directory_window.ts` alone: what a flush's answer does to a key
// changed since, and a row adopted over a change.
function windowRules(check) {
  log.debug("Entering windowRules().");
  const DirectoryWindow = require('../ldap/directory_window');
  const KEY = 'uid=we,ou=users,dc=t';
  const entry = function (uuid, attributes) {
    return { dn: KEY, createdAt: '1', modifiedAt: '1', attributes:
      Object.assign({ entryuuid: [uuid] }, attributes) };
  };
  const windowOf = function (held) {
    const Window = DirectoryWindow.DirectoryWindow || DirectoryWindow;
    const w = new Window({
      currentId: function () { return 'r'; },
      onRemove: function () {},
      windowedContainers: function () { return ['ou=users,dc=t']; },
      fromRow: function (_realm, row) { return row; },
      maxEntries: function () { return 100; },
      onTouched: function () { return true; }
    });
    w.adopt('r', KEY, held);
    return w;
  };
  // A change sent, `since` done while it is out, and the store's answer;
  // answers what the next flush would send.
  const after = function (since, outcome) {
    const w = windowOf(entry(OLD + 1, { sn: ['a'] }));
    w.getIn('r', KEY).attributes.sn = ['b'];
    const sent = w.collect(null);
    since(w);
    w.committed(sent, [Object.assign({ realm: 'r', key: KEY }, outcome)]);
    return w.collect(null);
  };
  const theirs = { outcome: 'theirs', entry: entry(NEW + 1, { sn: ['n'] }) };
  const gone = { outcome: 'deleted', entry: null };
  const change = function (w) {
    w.getIn('r', KEY).attributes.title = ['t'];
  };
  const remake = function (w) {
    w.deleteIn('r', KEY);
    w.setIn('r', KEY, entry(LOW + 1, { sn: ['m'] }));
  };
  [['made again', theirs], ['deleted', gone]].forEach(function (one) {
    const next = after(change, one[1]);
    check(!next.upserts.length && !next.deletes.length,
          'E. a windowed entry ' + one[0] + ' elsewhere is not written ' +
          'again from a copy changed while its flush was out',
          JSON.stringify(next));
    const made = after(remake, one[1]);
    check(made.upserts.length === 1 && made.upserts[0].base === null,
          'E. and one made again here since is a creation',
          JSON.stringify(made));
  });
  const dropped = after(function (w) {
    w.deleteIn('r', KEY);
  }, theirs);
  check(!dropped.deletes.length && !dropped.upserts.length,
        'E. nor does a delete of the old entry reach the new one',
        JSON.stringify(dropped));
  const mine = windowOf(entry(NEW + 1, {}));
  mine.forget('r', KEY);
  mine.setIn('r', KEY, entry(LOW + 1, { sn: ['m'] }));
  const created = mine.collect(null);
  change(mine);
  mine.committed(created, [Object.assign({ realm: 'r', key: KEY }, theirs)]);
  const onto = mine.collect(null).upserts[0];
  check(!!onto && String(onto.entry.attributes.entryuuid) === NEW + 1 &&
        String(onto.entry.attributes.title) === 't' &&
        String(onto.entry.attributes.sn) === 'n',
        'E. a change made here to a creation that then lost goes to the ' +
        'entry that won', JSON.stringify(onto));
  const both = after(change, { outcome: 'merged',
    entry: entry(OLD + 1, { sn: ['b'], mail: ['x@y'] }) });
  check(both.upserts.length === 1 &&
        String(both.upserts[0].entry.attributes.mail) === 'x@y' &&
        String(both.upserts[0].entry.attributes.title) === 't',
        'E. what another process added is not taken out by a change made ' +
        'while the flush was out', JSON.stringify(both.upserts));
  const w = windowOf(entry(OLD + 1, { sn: ['a'] }));
  w.setIn('r', KEY, entry(OLD + 1, { sn: ['b'] }));
  w.adopt('r', KEY, entry(NEW + 1, { sn: ['n'] }));
  const kept = w.collect(null).upserts[0];
  check(kept && JSON.parse(kept.base).attributes.entryuuid[0] === OLD + 1,
        'E. a change keeps the base it was made on when another entry\'s ' +
        'row arrives', JSON.stringify(kept));
  log.debug("Leaving windowRules().");
}

// F. The two halves of a group, each in its own database.
async function cellHalves(check) {
  log.debug("Entering cellHalves().");
  const tiered = require('../persistence/persistence_tiered');
  const KEY = 'cn=mf,ou=groups,dc=t';
  const member = function (name) {
    return 'uid=' + name + ',ou=users,dc=t';
  };
  const group = function (uuid, members) {
    return { dn: KEY, createdAt: '1', modifiedAt: '1', attributes: {
      objectclass: ['top', 'groupOfNames'], cn: ['mf'], entryuuid: [uuid],
      member: members.map(member) } };
  };
  const save = async function (outcome, cellRow) {
    const sent = [];
    const half = function (name, outcomes) {
      return new Proxy({}, { get: function (_target, method) {
        if (method === 'then') {
          return undefined;
        }
        return function (first) {
          if (method === 'saveDirectory') {
            first.upserts.forEach(function (row) {
              sent.push(name + ' ' + JSON.stringify(
                row.entry.attributes.member || []));
            });
            return Promise.resolve({ outcomes: outcomes });
          }
          return Promise.resolve(method === 'readEntry' ? cellRow : null);
        };
      } });
    };
    const driver = tiered.create({ cellId: 'c1',
      global: half('global', [Object.assign({ realm: 'r', key: KEY },
                                            outcome)]),
      cell: half('cell', []) });
    const result = await driver.saveDirectory({ deletes: [],
      removedRealms: [], upserts: [{ realm: 'r', key: KEY,
        entry: group(OLD + 1, ['one', 'two']),
        json: JSON.stringify(group(OLD + 1, ['one', 'two'])),
        base: JSON.stringify(group(OLD + 1, ['one'])) }] });
    return { cell: sent.filter(function (one) {
      return one.indexOf('cell') === 0;
    }), outcome: result.outcomes[0] };
  };
  const fresh = group(NEW + 1, []);
  delete fresh.attributes.member;
  const made = await save({ outcome: 'theirs', entry: fresh },
    { realm: 'r', key: KEY, entry: { dn: KEY, attributes: {
      member: [member('three')] } } });
  check(!made.cell.length && made.outcome.outcome === 'theirs' &&
        JSON.stringify(made.outcome.entry.attributes.member) ===
          JSON.stringify([member('three')]),
        'F. a member added to a group that was made again elsewhere is not ' +
        'written to the new group\'s half, and the new one\'s are read',
        JSON.stringify(made));
  const empty = await save({ outcome: 'theirs', entry: fresh }, null);
  check(!empty.cell.length && empty.outcome.outcome === 'theirs' &&
        !empty.outcome.entry.attributes.member,
        'F. nor where the new group has no member in this cell',
        JSON.stringify(empty));
  const gone = await save({ outcome: 'deleted', entry: null }, null);
  check(!gone.cell.length && gone.outcome.outcome === 'deleted',
        'F. and nothing is left in the cell of a group that was deleted',
        JSON.stringify(gone));
  log.debug("Leaving cellHalves().");
}

function runOver(t, dialect) {
  log.debug("Entering runOver(). " + dialect);
  t.log.info('=== over ' + dialect + '\'s driver ===');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-made-again-'));
  const outFile = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { PROBE_OUT: outFile,
                                               LOG_LEVEL: 'fatal' });
  env[CHILD_FLAG] = dialect;
  delete env.CONFIG_FILE;
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 180000 });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch (e) {
    log.debug("Caught in runOver(): " + ((e && e.message) || e));
    t.bad('the child reported nothing', 'status ' + child.status + ': ' +
          String(child.stderr || '').slice(-2000));
    log.debug("Leaving runOver().");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, dialect + ' ' + one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the child threw', result.threw);
  }
  t.check(result.seen.length >= 47, 'every assertion of the child ran',
          String(result.seen.length));
  log.debug("Leaving runOver().");
}

function run(t) {
  log.debug("Entering run().");
  runOver(t, 'postgres');
  runOver(t, 'mariadb');
  log.debug("Leaving run().");
}

if (require.main === module && process.env[CHILD_FLAG]) {
  childMain();
}

module.exports = {
  name: 'directory_entry_made_again',
  describe: 'an entry deleted at one process and made again at another is ' +
            'one new entry for every process, and a change of the old one ' +
            'is refused rather than answered as done (#3327)',
  run: run
};
