// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_held_directory.js
//
// ===========================================================================
// AN OPEN OPERATION'S DIRECTORY ENTRIES ARE HELD OUT OF THE STORE (ASVS
// 5.0.0 2.3.3, #1590 P4a).
//
// `unit_held_rows.js` holds the minted stores to this and nothing held the
// directory to it. A review found three ways round it (#2767): the
// directory window's rows were sent unfiltered, a create's claim was given
// back before its entry was stored, and a guarded write was answered "held"
// with the store never asked.
//
// Each half runs in a CHILD over the `pg` double, since a process has one
// persistence and one directory.
//
//   A  a RESIDENT entry: never in the store while its unit is open, gone
//      after a rollback, stored after a hand-over
//   B  a CREATE'S CLAIM: still held while the unit is open, given back in
//      the transaction that writes the entry; given back with nothing
//      stored when the unit is rolled back; at once outside a unit
//   C  a GUARDED WRITE inside a unit: the store decides it. Another node's
//      write is found, and stands; with none the write holds and is stored;
//      one whose key a second open unit has written waits for that unit
//   D  CONCURRENCY: twenty units creating with a claim each, every other
//      one rolled back, flushes between them
//   E  a WINDOWED person (the real `ldap_server.js`, as a request worker on
//      postgres holds it): a create, an edit and a delete, each rolled back
//      after a flush; the same three handed over and committed
//   F  a second operation rolled back over a first one's change that had
//      not been flushed: the first one's change stands
//   G  the image of a committed write is not kept: a later rollback puts
//      back what ANOTHER node wrote since, not what this one did
//   H  CONCURRENCY: twenty units on twenty windowed people, every other one
//      rolled back, flushes between them
//   I  A ROLLBACK AFTER THE HAND-OVER NEVER TAKES BACK WHAT ANOTHER NODE
//      COMMITTED SINCE (the #2767 review's no. 4), in both children, with
//      the other node's change known here and not yet known: its values
//      stand, in attributes the unit wrote and in those it did not, a list
//      keeps the member it added, and only what the unit left is undone
//   J  the security case: a sign-in upgrades a password's hash, which is
//      guarded and so stored before the sign-in ends; an administrator
//      resets the password at another node; the sign-in is rolled back; and
//      the old hash does not come back
//   K  CONCURRENCY: twenty such units at once, the other node writing
//      between their flush and their rollback
//   M  a rolled-back create removes the entry it made, and not another one
//      another node made at that DN since: known here, and not yet known,
//      and twenty at once
//   N  A BEATEN GUARD, AND THEN A ROLLBACK (the #2766 review's no. 1): the
//      store refused the unit's write, so another node's value stands
//      through the rollback. A resident entry, the real upgrade of a
//      password's hash, and the real rotation of a service key; rolled back
//      once the verdict is known, while its save is at the database, and
//      before it was sent
//   L  an entry a committed unit wrote is stored by the next flush though a
//      later unit, still open, wrote over it: the first unit's value, and
//      nothing of the second's (the #2767 review's no. 5)
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'unit_held_directory',
  level: process.env.LOG_LEVEL || 'info' });

const PART = 'UNIT_HELD_DIRECTORY_PART';
const OUT = 'UNIT_HELD_DIRECTORY_OUT';
const REALM = 'uhd';
const N = 20;
const CHILD_TIMEOUT_MS = 120000;
// How long a child works before it reports where it stopped.
const CHILD_DEADLINE_MS = 100000;
// How long a promise that must NOT have settled is watched.
const STILL_MS = 60;

function tick(ms) {
  log.debug("Entering tick().");
  log.debug("Leaving tick().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// 'waiting' when `promise` has not settled after STILL_MS, else its answer.
function soon(promise) {
  log.debug("Entering soon().");
  log.debug("Leaving soon().");
  return Promise.race([promise, tick(STILL_MS).then(function () {
    return 'waiting';
  })]);
}

// The `pg` double with each claim DELETE's reservations and each entry
// written noted in order, between the transaction's own statements.
function storeUnderTest() {
  log.debug("Entering storeUnderTest().");
  const doubles = require('./cluster_lww_stores');
  const db = doubles.fakeDatabase();
  const query = db.query;
  db.events = [];
  db.query = function (sql, params) {
    const text = String(sql).replace(/\s+/g, ' ').trim();
    if (text === 'COMMIT' && db.atCommit) {
      const at = db.atCommit;
      db.atCommit = null;
      at();
    }
    if (/^(BEGIN|COMMIT|ROLLBACK)$/.test(text)) {
      db.events.push(text);
    } else if (/DELETE FROM sts_cluster_claims/.test(text)) {
      [].concat((params || [])[3] || []).forEach(function (one) {
        db.events.push('claim ' + one);
      });
    } else if (/^(INSERT INTO|UPDATE) sts_ldap_entries/.test(text)) {
      [].concat((params || [])[1] || []).forEach(function (key) {
        db.events.push('entry ' + key);
      });
    }
    return query.call(db, sql, params);
  };
  require('./tools/store_double').install(doubles.fakePg(db));
  log.debug("Leaving storeUnderTest().");
  return db;
}

// Whether a claim was given back in the transaction that wrote `key`.
function together(events, claim, key) {
  log.debug("Entering together().");
  const at = events.indexOf('claim ' + claim);
  const entryAt = events.indexOf('entry ' + key);
  const from = Math.min(at, entryAt);
  const to = Math.max(at, entryAt);
  log.debug("Leaving together().");
  return from >= 0 && !events.slice(from, to).some(function (one) {
    return /^(BEGIN|COMMIT|ROLLBACK)$/.test(one);
  });
}

// Another node's commit to a stored entry: its attributes changed in the
// database, with the change row it records. `known` has this process apply
// it, which a real node does within a second.
async function elsewhere(db, realmId, key, attributes, known) {
  log.debug("Entering elsewhere().");
  Object.assign(db.entries.get(realmId + '\n' + key).attrs, attributes);
  db.log.push({ seq: db.log.length + 1, origin: 'node-b',
                kind: 'directory', realm: realmId, key: key });
  if (known) {
    await require('../persistence/persistence').syncNow();
  }
  log.debug("Leaving elsewhere().");
}

// Another node's delete of an entry and its creation of another at the same
// DN.
async function replacedElsewhere(db, realmId, key, known) {
  log.debug("Entering replacedElsewhere().");
  const row = structuredClone(db.entries.get(realmId + '\n' + key));
  row.attrs.entryuuid = ['another-' + key];
  row.attrs.title = ['another'];
  db.entries.set(realmId + '\n' + key, row);
  await elsewhere(db, realmId, key, {}, known);
  log.debug("Leaving replacedElsewhere().");
}

const WHEN = ['once the verdict is known', 'while its save is at the store',
              'before it was sent'];

// N: `act` makes a guarded write in a unit and answers its promise. `beat`
// changes the same value in the store, unknown here. The unit then rolls
// back at `when`.
async function beatenThenRolledBack(db, when, act, beat, flush) {
  log.debug("Entering beatenThenRolledBack(). " + when);
  const writeScope = require('../persistence/write_scope');
  const unit = writeScope.begin('N ' + when, null);
  const back = function () {
    writeScope.end(unit, 'abort', 'the test');
  };
  await beat();
  const deciding = Promise.resolve(writeScope.run(unit, act));
  if (when === WHEN[1]) {
    db.atCommit = back;
  } else if (when === WHEN[2]) {
    back();
  }
  await flush();
  const verdict = await soon(deciding);
  if (when === WHEN[0]) {
    back();
  }
  await flush();
  await require('../persistence/persistence').syncNow();
  await flush();
  log.debug("Leaving beatenThenRolledBack().");
  return verdict;
}

// --- A to D, I to L: a directory held whole --------------------------------

async function resident(t) {
  log.debug("Entering resident().");
  const db = storeUnderTest();
  const writeScope = require('../persistence/write_scope');
  const persistence = require('../persistence/persistence');
  const realms = require('../common/realms');
  const dirs = new Map();
  const rowsOf = function (realmId) {
    if (!dirs.has(realmId)) {
      dirs.set(realmId, new Map());
    }
    return dirs.get(realmId);
  };
  persistence.setDirectory({
    realmEntries: function (realmId) {
      return Array.from(rowsOf(realmId)).map(function (pair) {
        return { key: pair[0], entry: pair[1] };
      });
    },
    replaceRealm: function (realmId, list) {
      dirs.set(realmId, new Map(list.map(function (one) {
        return [one.dn.toLowerCase(), one];
      })));
    },
    entryAt: function (realmId, key) {
      return rowsOf(realmId).get(key) || null;
    },
    applyEntry: function (realmId, key, row) {
      rowsOf(realmId).set(key, row);
    },
    removeEntry: function (realmId, key) {
      rowsOf(realmId).delete(key);
    },
    restoreLocal: function (realmId, key, json) {
      const row = typeof json === 'string' ? JSON.parse(json)
        : json && structuredClone(json);
      if (row) {
        rowsOf(realmId).set(key, row);
      } else {
        rowsOf(realmId).delete(key);
      }
    }
  });
  await persistence.start();
  t.equal(persistence.activeMode(), 'postgres',
          'the store opened over the double', persistence.status().lastError);
  await persistence.coordinate();
  realms.create({ id: REALM, name: REALM });
  await persistence.flush();
  dirs.set(REALM, new Map());

  const here = function (fn) {
    return realms.run(realms.get(REALM), fn);
  };
  const write = function (key, value) {
    here(function () {
      rowsOf(REALM).set(key, { dn: key, createdAt: '20261216000000Z',
        modifiedAt: '20261216000000Z',
        attributes: { entryuuid: [key], title: [value] } });
      persistence.directoryChanged(key);
    });
  };
  const live = function (key) {
    const row = rowsOf(REALM).get(key);
    return row ? row.attributes.title[0] : 'ABSENT';
  };
  const stored = function (key) {
    const row = db.entries.get(REALM + '\n' + key);
    return row ? row.attrs.title[0] : 'ABSENT';
  };
  const release = function (name) {
    return persistence.releaseClaimsAtCommit([{ scope: 'directory.dn',
      realm: REALM, key: name, reservation: name }]);
  };
  // The flush the write timer runs: in no unit.
  const flush = function () {
    return writeScope.independent(function () {
      return persistence.flush();
    });
  };
  const claimGone = function (name) {
    return db.events.indexOf('claim ' + name) >= 0;
  };

  // A.
  let key = 'cn=a1,dc=uhd';
  write(key, 'before');
  await flush();
  let u = writeScope.begin('A, rolled back', null);
  writeScope.run(u, function () {
    write(key, 'uncommitted');
  });
  await flush();
  t.equal(stored(key), 'before', 'A. a resident entry an open unit wrote ' +
          'is not in the store after a flush');
  writeScope.end(u, 'abort', 'the test');
  await flush();
  t.check(stored(key) === 'before' && live(key) === 'before',
          'A. nor after its rollback, and memory has what it had',
          stored(key) + ' / ' + live(key));
  u = writeScope.begin('A, handed over', null);
  writeScope.run(u, function () {
    write(key, 'after');
  });
  writeScope.handOver(u);
  await flush();
  t.equal(stored(key), 'after', 'A. a unit that hands its answer over is ' +
          'stored then');
  writeScope.end(u, 'commit');

  // B.
  key = 'cn=b1,dc=uhd';
  u = writeScope.begin('B, a create', null);
  let released = writeScope.run(u, function () {
    write(key, 'made');
    return release('b1');
  });
  await flush();
  t.check(!claimGone('b1') && await soon(released) === 'waiting',
          'B. a create\'s claim is still held while its entry is held out ' +
          'of the store', JSON.stringify(db.events.slice(-6)));
  writeScope.handOver(u);
  t.equal((await released).released, true, 'B. it is given back once the ' +
          'unit hands over');
  t.check(stored(key) === 'made' && together(db.events, 'b1', key),
          'B. in the transaction that writes the entry',
          JSON.stringify(db.events.slice(-8)));
  writeScope.end(u, 'commit');
  key = 'cn=b2,dc=uhd';
  u = writeScope.begin('B, a create rolled back', null);
  released = writeScope.run(u, function () {
    write(key, 'made');
    return release('b2');
  });
  await flush();
  writeScope.end(u, 'abort', 'the test');
  t.check((await released).released === true && claimGone('b2') &&
          stored(key) === 'ABSENT' && live(key) === 'ABSENT',
          'B. a create rolled back gives its claim back, and stores nothing',
          stored(key));
  key = 'cn=b3,dc=uhd';
  write(key, 'made');
  released = release('b3');
  t.check((await released).released === true && together(db.events, 'b3',
                                                         key),
          'B. outside a unit it goes with the entry, as it did');

  // C.
  key = 'cn=c1,dc=uhd';
  const guard = function () {
    return here(function () {
      return persistence.guardDirectoryWrite(key, ['title']);
    });
  };
  write(key, 'seed');
  await flush();
  db.entries.get(REALM + '\n' + key).attrs.title = ['other-node'];
  u = writeScope.begin('C, beaten', null);
  let verdict = await writeScope.run(u, async function () {
    write(key, 'mine');
    return soon(guard());
  });
  t.check(verdict && verdict.held === false,
          'C. a guarded write in a unit is decided by the store: another ' +
          'node\'s write is found', JSON.stringify(verdict));
  writeScope.end(u, 'commit');
  await flush();
  t.check(stored(key) === 'other-node' && live(key) === 'other-node',
          'C. and that write stands, there and here',
          stored(key) + ' / ' + live(key));
  u = writeScope.begin('C, alone', null);
  verdict = await writeScope.run(u, async function () {
    write(key, 'mine');
    return soon(guard());
  });
  t.check(verdict && verdict.held === true && stored(key) === 'mine',
          'C. with no other writer it holds, and "held" means stored',
          JSON.stringify(verdict) + ' ' + stored(key));
  writeScope.end(u, 'commit');
  await flush();
  db.entries.get(REALM + '\n' + key).attrs.title = ['other-again'];
  const first = writeScope.begin('C, guarded', null);
  const second = writeScope.begin('C, writes on top', null);
  const waiting = writeScope.run(first, function () {
    write(key, 'guarded');
    return guard();
  });
  writeScope.run(second, function () {
    write(key, 'guarded');
    rowsOf(REALM).get(key).attributes.l = ['second'];
  });
  await flush();
  verdict = await soon(waiting);
  const under = db.entries.get(REALM + '\n' + key).attrs;
  t.check(verdict && verdict.held === false && stored(key) === 'other-again'
            && !under.l, 'C. a guard on a key a second open unit has ' +
          'written is decided without that unit, and nothing of it is sent',
          JSON.stringify(verdict) + ' ' + JSON.stringify(under));
  writeScope.end(first, 'commit');
  writeScope.handOver(second);
  writeScope.end(second, 'commit');
  await flush();
  t.check(stored(key) === 'other-again' && String(db.entries.get(
    REALM + '\n' + key).attrs.l) === 'second', 'C. and what the second unit ' +
          'changed is stored when it commits', stored(key));

  // N.
  for (const when of WHEN) {
    const at = 'cn=n' + WHEN.indexOf(when) + ',dc=uhd';
    write(at, 'old');
    await flush();
    verdict = await beatenThenRolledBack(db, when, function () {
      write(at, 'mine');
      return here(function () {
        return persistence.guardDirectoryWrite(at, ['title']);
      });
    }, function () {
      return elsewhere(db, REALM, at, { title: ['winner'] }, false);
    }, flush);
    t.check((when !== WHEN[0] || (verdict && verdict.held === false)) &&
            stored(at) === 'winner' && live(at) === 'winner',
            'N. a guarded write the store refused, rolled back ' + when +
            ', leaves the other node\'s value', JSON.stringify(verdict) +
            ' ' + stored(at) + ' / ' + live(at));
  }

  // N. CONCURRENCY: twenty at once in one save, every other one rolled back
  // while it is at the store and the rest after it, each with an attribute
  // of its own that nobody else changed.
  const many = Array.from({ length: 20 }, function (_none, i) {
    return 'cn=nn' + i + ',dc=uhd';
  });
  many.forEach(function (at) {
    write(at, 'old');
  });
  await flush();
  for (const at of many) {
    await elsewhere(db, REALM, at, { title: ['winner'] }, false);
  }
  const beaten = many.map(function (at) {
    const unit = writeScope.begin('N ' + at, null);
    writeScope.run(unit, function () {
      write(at, 'mine');
      rowsOf(REALM).get(at).attributes.l = ['mine'];
      return here(function () {
        return persistence.guardDirectoryWrite(at, ['title']);
      });
    });
    return unit;
  });
  const endOf = function (which) {
    beaten.forEach(function (unit, i) {
      if (i % 2 === which) {
        writeScope.end(unit, 'abort', 'the test');
      }
    });
  };
  db.atCommit = function () {
    endOf(0);
  };
  await flush();
  endOf(1);
  await flush();
  await persistence.syncNow();
  await flush();
  const astray = many.filter(function (at) {
    return stored(at) !== 'winner' || live(at) !== 'winner' ||
      db.entries.get(REALM + '\n' + at).attrs.l ||
      rowsOf(REALM).get(at).attributes.l;
  });
  t.check(!astray.length, 'N. of twenty beaten at once and rolled back, ' +
          'every winner stands and nothing of the twenty is left',
          JSON.stringify(astray));

  // D.
  const keyOf = function (i) {
    return 'cn=d' + i + ',dc=uhd';
  };
  const answers = [];
  await Promise.all(Array.from({ length: N }, async function (_none, i) {
    const unit = writeScope.begin('D ' + i, null);
    await tick(i % 5);
    answers.push(writeScope.run(unit, function () {
      write(keyOf(i), 'made');
      return release('d' + i);
    }));
    await tick(i % 3);
    await flush();
    if (i % 2) {
      writeScope.end(unit, 'abort', 'the test');
      return;
    }
    writeScope.handOver(unit);
    await flush();
    writeScope.end(unit, 'commit');
  }));
  const settled = await Promise.all(answers);
  await flush();
  const wrong = [];
  for (let i = 0; i < N; i += 1) {
    const wanted = i % 2 ? 'ABSENT' : 'made';
    const written = db.events.indexOf('entry ' + keyOf(i)) >= 0;
    if (stored(keyOf(i)) !== wanted || live(keyOf(i)) !== wanted ||
        written !== !(i % 2) || !claimGone('d' + i) ||
        (!(i % 2) && !together(db.events, 'd' + i, keyOf(i)))) {
      wrong.push(i);
    }
  }
  t.check(!wrong.length && settled.every(function (one) {
    return one.released === true;
  }), 'D. of twenty creates at once, the ten committed are stored each ' +
          'with the end of its claim, and no row of the other ten was ever ' +
          'sent', JSON.stringify(wrong));

  // I.
  const attrsOf = function (row) {
    return row ? [].concat(row.title, row.l, row.member.slice().sort(),
                           row.userPassword).join(' ') : 'ABSENT';
  };
  const seed = function (at) {
    here(function () {
      rowsOf(REALM).set(at, { dn: at, createdAt: '20261216000000Z',
        modifiedAt: '20261216000000Z',
        attributes: { entryuuid: [at], title: ['t0'], l: ['l0'],
                      member: ['a', 'b'], userPassword: ['h0'] } });
      persistence.directoryChanged(at);
    });
  };
  const change = function (at, attributes) {
    here(function () {
      const row = structuredClone(rowsOf(REALM).get(at));
      Object.assign(row.attributes, attributes);
      rowsOf(REALM).set(at, row);
      persistence.directoryChanged(at);
    });
  };
  const bothAre = function (at, wanted, what) {
    const there = attrsOf(db.entries.get(REALM + '\n' + at).attrs);
    const mine = attrsOf(rowsOf(REALM).get(at).attributes);
    t.check(there === wanted && mine === wanted, what,
            'stored ' + there + ', here ' + mine + ', wanted ' + wanted);
  };
  for (const known of [true, false]) {
    const how = known ? 'known here' : 'not yet known here';
    key = 'cn=i' + (known ? 1 : 2) + ',dc=uhd';
    seed(key);
    await flush();
    u = writeScope.begin('I, ' + how, null);
    writeScope.run(u, function () {
      change(key, { title: ['t1'], member: ['a', 'b', 'unit'] });
    });
    writeScope.handOver(u);
    await flush();
    await elsewhere(db, REALM, key, { l: ['l2'],
      member: ['a', 'b', 'unit', 'other'] }, known);
    writeScope.end(u, 'abort', 'the test');
    await flush();
    await persistence.syncNow();
    await flush();
    bothAre(key, 't0 l2 a b other h0', 'I. a rollback after the hand-over ' +
            'undoes what its unit wrote and nothing another node did (' +
            how + ')');
    key = 'cn=j' + (known ? 1 : 2) + ',dc=uhd';
    seed(key);
    await flush();
    u = writeScope.begin('J, ' + how, null);
    verdict = await writeScope.run(u, async function () {
      change(key, { userPassword: ['h1'], title: ['t1'] });
      return here(function () {
        return persistence.guardDirectoryWrite(key, ['userPassword']);
      });
    });
    await elsewhere(db, REALM, key, { userPassword: ['reset'] }, known);
    writeScope.end(u, 'abort', 'the test');
    await flush();
    await persistence.syncNow();
    await flush();
    t.equal(verdict.held, true, 'J. the hash upgrade held, so it is stored');
    bothAre(key, 't0 l0 a b reset', 'J. a password reset at another node ' +
            'stands when the operation that had upgraded the old hash is ' +
            'rolled back (' + how + ')');
  }

  // K.
  const raced = Array.from({ length: N }, function (_none, i) {
    return 'cn=k' + i + ',dc=uhd';
  });
  raced.forEach(seed);
  await flush();
  await Promise.all(raced.map(async function (at, i) {
    const unit = writeScope.begin('K ' + i, null);
    await tick(i % 5);
    writeScope.run(unit, function () {
      change(at, { title: ['t1'], userPassword: ['h1'] });
    });
    writeScope.handOver(unit);
    await flush();
    await elsewhere(db, REALM, at, { userPassword: ['reset'], l: ['l2'] },
                    i % 3 === 0);
    await tick(i % 3);
    writeScope.end(unit, i % 2 ? 'abort' : 'commit', 'the test');
  }));
  await flush();
  await persistence.syncNow();
  await flush();
  const lost = raced.filter(function (at, i) {
    const wanted = (i % 2 ? 't0' : 't1') + ' l2 a b reset';
    return attrsOf(db.entries.get(REALM + '\n' + at).attrs) !== wanted ||
      attrsOf(rowsOf(REALM).get(at).attributes) !== wanted;
  });
  t.check(!lost.length, 'K. of twenty at once, every reset stands, and the ' +
          'ten rolled back left nothing of their own', JSON.stringify(lost));

  // L.
  for (const outcome of ['abort', 'commit']) {
    key = 'cn=l-' + outcome + ',dc=uhd';
    write(key, 'before');
    await flush();
    const one = writeScope.begin('L, the first', null);
    writeScope.run(one, function () {
      write(key, 'first');
    });
    const two = writeScope.begin('L, over it', null);
    writeScope.run(two, function () {
      write(key, 'second');
    });
    writeScope.end(one, 'commit');
    await flush();
    t.check(stored(key) === 'first' && live(key) === 'second', 'L. a ' +
            'committed unit\'s entry is stored though a later open unit ' +
            'wrote over it, without that unit\'s value (' + outcome + ')',
            stored(key) + ' / ' + live(key));
    if (outcome === 'commit') {
      writeScope.handOver(two);
    }
    writeScope.end(two, outcome, 'the test');
    await flush();
    const wanted = outcome === 'commit' ? 'second' : 'first';
    t.check(stored(key) === wanted && live(key) === wanted, 'L. and then ' +
            'what the later unit came to (' + outcome + ')',
            stored(key) + ' / ' + live(key));
  }

  // M.
  const made = Array.from({ length: N }, function (_none, i) {
    return 'cn=m' + i + ',dc=uhd';
  });
  await Promise.all(made.map(async function (at, i) {
    const unit = writeScope.begin('M ' + i, null);
    writeScope.run(unit, function () {
      write(at, 'made');
    });
    writeScope.handOver(unit);
    await flush();
    await tick(i % 5);
    if (i % 2) {
      await replacedElsewhere(db, REALM, at, i % 4 === 1);
    }
    writeScope.end(unit, 'abort', 'the test');
  }));
  await flush();
  await persistence.syncNow();
  await flush();
  const misplaced = made.filter(function (at, i) {
    const wanted = i % 2 ? 'another' : 'ABSENT';
    return stored(at) !== wanted || live(at) !== wanted;
  }).map(function (at) {
    return at + ' ' + stored(at) + ' / ' + live(at);
  });
  t.check(!misplaced.length, 'M. twenty creates rolled back remove their ' +
          'own entry, and not the one another node made at the DN since',
          misplaced.join(' | '));
  log.debug("Leaving resident().");
}

// --- E to J, and L: a window, as a request worker on postgres holds it ----

async function windowed(t) {
  log.debug("Entering windowed().");
  const db = storeUnderTest();
  const writeScope = require('../persistence/write_scope');
  const persistence = require('../persistence/persistence');
  // The password store the directory hands to `credentials.ts`.
  const credentials = require('../common/credentials');
  const install = credentials.setDirectory;
  let passwords = null;
  credentials.setDirectory = function (hooks) {
    passwords = hooks;
    return install(hooks);
  };
  const ldap = require('../ldap/ldap_server');
  const personEditor = require('../ldap/person_editor');
  const fakeBridge = require('./directory_window').fakeBridge;
  await persistence.start();
  const win = ldap.directoryWindow;
  t.check(!!win, 'the directory is held as a window');
  win.attach(fakeBridge(db.entries));
  await persistence.coordinate();
  const users = ldap.usersDn().toLowerCase();
  const keyOf = function (who) {
    return 'uid=' + who + ',' + users;
  };
  const stored = function (who) {
    const row = db.entries.get('default\n' + keyOf(who));
    return row ? String((row.attrs.title || [])[0]) : 'ABSENT';
  };
  const live = function (who) {
    const found = ldap.existingUserEntry(who);
    return found ? String((found.attributes.title || [])[0]) : 'ABSENT';
  };
  const create = function (who) {
    const made = ldap.createUser(who, { invent: false, attributes: {
      cn: who, sn: who, title: 'before', mail: who + '@example.com' } });
    if (!made || made.ok === false) {
      throw new Error('createUser refused: ' + JSON.stringify(made));
    }
  };
  const setTitle = function (who, value) {
    const set = personEditor.update(who, { attribute: 'title', mode: 'set',
      value: value }, { actor: 'tester', via: 'test' });
    if (!set.ok) {
      throw new Error('update refused: ' + JSON.stringify(set));
    }
  };
  const remove = function (who) {
    const gone = ldap.deletePerson(ldap.existingUserEntry(who).dn, {});
    if (!gone.ok) {
      throw new Error('deletePerson refused: ' + JSON.stringify(gone));
    }
  };
  const flush = async function () {
    for (let i = 0; i < 2; i += 1) {
      await writeScope.independent(function () {
        return persistence.flush();
      });
      await tick(1);
    }
  };
  // `fn` in a unit, a flush while it is open, then its end. What the store
  // held during that flush is answered.
  const inUnit = async function (who, outcome, fn) {
    const u = writeScope.begin(outcome + ' ' + who, null);
    writeScope.run(u, fn);
    await flush();
    const during = stored(who);
    if (outcome === 'commit') {
      writeScope.handOver(u);
      await flush();
    }
    writeScope.end(u, outcome, 'the test');
    await flush();
    return during;
  };

  // E.
  let during = await inUnit('made', 'abort', function () {
    create('made');
  });
  t.check(during === 'ABSENT' && stored('made') === 'ABSENT' &&
          live('made') === 'ABSENT',
          'E. a person a rolled-back operation created is never in the ' +
          'store, and is gone here',
          [during, stored('made'), live('made')].join(' / '));
  during = await inUnit('made', 'commit', function () {
    create('made');
  });
  t.check(during === 'ABSENT' && stored('made') === 'before' &&
          live('made') === 'before', 'E. the same create committed is ' +
          'stored once its unit hands over',
          [during, stored('made'), live('made')].join(' / '));
  during = await inUnit('made', 'abort', function () {
    setTitle('made', 'uncommitted');
    setTitle('made', 'uncommitted twice');
  });
  t.check(during === 'before' && stored('made') === 'before' &&
          live('made') === 'before', 'E. an edit rolled back leaves the ' +
          'person as they were, in the store and here',
          [during, stored('made'), live('made')].join(' / '));
  during = await inUnit('made', 'abort', function () {
    remove('made');
  });
  t.check(during === 'before' && stored('made') === 'before' &&
          live('made') === 'before', 'E. and so does a delete',
          [during, stored('made'), live('made')].join(' / '));
  during = await inUnit('made', 'commit', function () {
    setTitle('made', 'after');
  });
  t.check(during === 'before' && stored('made') === 'after',
          'E. an edit committed is stored', during + ' / ' + stored('made'));

  // F.
  create('two');
  await flush();
  const first = writeScope.begin('F, the first', null);
  writeScope.run(first, function () {
    setTitle('two', 'first');
  });
  writeScope.end(first, 'commit');
  const second = writeScope.begin('F, the second', null);
  writeScope.run(second, function () {
    setTitle('two', 'second');
  });
  writeScope.end(second, 'abort', 'the test');
  t.equal(live('two'), 'first', 'F. a rollback over a committed change not ' +
          'yet flushed puts that change back, not the store\'s value');
  await flush();
  t.equal(stored('two'), 'first', 'F. and that change is what is stored');

  // G.
  setTitle('two', 'ours');
  await flush();
  db.entries.get('default\n' + keyOf('two')).attrs.title = ['theirs'];
  db.log.push({ seq: db.log.length + 1, origin: 'node-b',
                kind: 'directory', realm: 'default', key: keyOf('two') });
  await persistence.syncNow();
  await flush();
  t.equal(live('two'), 'theirs', 'G. another node\'s change is read here');
  during = await inUnit('two', 'abort', function () {
    setTitle('two', 'uncommitted');
  });
  t.check(stored('two') === 'theirs' && live('two') === 'theirs',
          'G. and a rollback after it puts back that change',
          stored('two') + ' / ' + live('two'));

  // H.
  const people = Array.from({ length: N }, function (_none, i) {
    return 'h' + i;
  });
  people.forEach(create);
  await flush();
  const seen = await Promise.all(people.map(async function (who, i) {
    const u = writeScope.begin('H ' + who, null);
    await tick(i % 5);
    writeScope.run(u, function () {
      setTitle(who, 'changed');
    });
    await flush();
    const early = stored(who);
    await tick(i % 3);
    if (i % 2) {
      writeScope.end(u, 'abort', 'the test');
    } else {
      writeScope.handOver(u);
      writeScope.end(u, 'commit');
    }
    return early;
  }));
  await flush();
  const wrong = people.filter(function (who, i) {
    const wanted = i % 2 ? 'before' : 'changed';
    return seen[i] !== 'before' || stored(who) !== wanted ||
      live(who) !== wanted;
  });
  t.check(!wrong.length, 'H. of twenty people changed at once, the ten ' +
          'committed are stored and the ten rolled back never were',
          JSON.stringify(wrong));
  t.equal(win.stats().dirty, 0, 'H. and the window holds nothing unwritten',
          JSON.stringify(win.stats()));

  // I and J, with the person let go by the window once stored.
  // The real write of an upgraded hash, over that store.
  const signIn = {
    deps: { log: log, crypto: require('../common/crypto'),
            errorCodes: require('../common/error_codes') },
    directory: passwords,
    notifyPassword: function () {
      log.debug("The password observers are not under test.");
    }
  };
  const attributeOf = function (who, name) {
    const row = db.entries.get('default\n' + keyOf(who));
    return String((row.attrs[name] || [])[0]);
  };
  for (const known of [true, false]) {
    const how = known ? 'known here' : 'not yet known here';
    const who = known ? 'ida' : 'jon';
    create(who);
    passwords.writePassword(who, 'old-hash');
    await flush();
    const unit = writeScope.begin('J ' + how, null);
    const deciding = writeScope.run(unit, function () {
      setTitle(who, 'uncommitted');
      return credentials.Credentials.prototype.rehashWrite.call(signIn, who,
        'a password', 'old-hash', 'upgraded-hash');
    });
    // The flush the write timer would run.
    await flush();
    const held = await deciding;
    t.check(held === true &&
            attributeOf(who, 'userpassword') === 'upgraded-hash',
            'J. a sign-in\'s upgraded hash is stored before the sign-in ' +
            'ends', attributeOf(who, 'userpassword'));
    await elsewhere(db, 'default', keyOf(who),
                    { userpassword: ['reset-hash'], l: ['elsewhere'] },
                    known);
    writeScope.end(unit, 'abort', 'the test');
    await flush();
    await persistence.syncNow();
    await flush();
    t.check(attributeOf(who, 'userpassword') === 'reset-hash' &&
            passwords.readPassword(who) === 'reset-hash' &&
            attributeOf(who, 'l') === 'elsewhere' &&
            stored(who) === 'before' && live(who) === 'before',
            'J. and rolled back after an administrator\'s reset at another ' +
            'node, it leaves the reset password, not the old one (' + how +
            ')', [attributeOf(who, 'userpassword'), passwords.readPassword(who),
                  attributeOf(who, 'l'), stored(who), live(who)].join(' / '));
  }

  // N.
  for (const when of WHEN) {
    const who = 'ned' + WHEN.indexOf(when);
    create(who);
    passwords.writePassword(who, 'old-hash');
    await flush();
    const upgraded = await beatenThenRolledBack(db, when, function () {
      return credentials.Credentials.prototype.rehashWrite.call(signIn, who,
        'a password', 'old-hash', 'upgraded-hash');
    }, function () {
      return elsewhere(db, 'default', keyOf(who),
                       { userpassword: ['reset-hash'] }, false);
    }, flush);
    t.check((when !== WHEN[0] || upgraded === false) &&
            attributeOf(who, 'userpassword') === 'reset-hash' &&
            passwords.readPassword(who) === 'reset-hash',
            'N. an upgraded hash beaten by a reset, rolled back ' + when +
            ', leaves the reset password', [upgraded,
              attributeOf(who, 'userpassword'),
              passwords.readPassword(who)].join(' / '));
  }
  const serviceKeys = require('../kerberos/krb5_person_keys');
  for (const when of WHEN) {
    const spn = 'HTTP/n' + WHEN.indexOf(when) + '.example.com';
    const making = Promise.resolve(serviceKeys.createServicePrincipal(spn,
      { actor: 'tester', via: 'test' }));
    await flush();
    const made = await soon(making);
    const row = Array.from(db.entries.values()).find(function (one) {
      return JSON.stringify(one.attrs).indexOf(spn) >= 0;
    });
    const at = row && Array.from(db.entries.keys()).find(function (one) {
      return db.entries.get(one) === row;
    }).split('\n')[1];
    const name = row && Object.keys(row.attrs).find(function (one) {
      return /krb.*keys?$/i.test(one);
    });
    if (!t.check(made && made.ok && name, 'N. a service key is stored',
                 JSON.stringify([made && made.ok,
                                 row && Object.keys(row.attrs)]))) {
      continue;
    }
    const keyNow = function () {
      return String(db.entries.get('default\n' + at).attrs[name][0]);
    };
    const was = keyNow();
    const rotated = await beatenThenRolledBack(db, when, function () {
      return serviceKeys.rotateServicePrincipal(spn,
        { actor: '', via: 'scheduler' });
    }, function () {
      const change = {};
      change[name] = ['the other node\'s key'];
      return elsewhere(db, 'default', at, change, false);
    }, flush);
    t.check((when !== WHEN[0] || (rotated && rotated.ok === false)) &&
            keyNow() === 'the other node\'s key',
            'N. a service key another node rotated first, rolled back ' +
            when + ', stays the other node\'s',
            JSON.stringify([rotated && rotated.ok, keyNow() === was,
                            keyNow().slice(0, 40)]));
  }

  // N, as the service-key job makes it (#1590 P7): three keys, each its own
  // item, the second beaten by another node.
  const spns = ['a', 'b', 'c'].map(function (one) {
    return 'HTTP/item-' + one + '.example.com';
  });
  const rowOf = function (spn) {
    return Array.from(db.entries.entries()).find(function (one) {
      return JSON.stringify(one[1].attrs).indexOf(spn) >= 0;
    });
  };
  const keyName = function (spn) {
    return Object.keys(rowOf(spn)[1].attrs).find(function (one) {
      return /krb.*keys?$/i.test(one);
    });
  };
  const storedKey = function (spn) {
    return String(rowOf(spn)[1].attrs[keyName(spn)][0]);
  };
  for (const spn of spns) {
    const making = Promise.resolve(serviceKeys.createServicePrincipal(spn,
      { actor: 'tester', via: 'test' }));
    await flush();
    await soon(making);
  }
  const firstKeys = spns.map(storedKey);
  const beat = {};
  beat[keyName(spns[1])] = ['the other node\'s key'];
  await elsewhere(db, 'default', rowOf(spns[1])[0].split('\n')[1], beat,
                  false);
  const items = spns.map(function (spn) {
    return writeScope.item('the rotation of ' + spn, function () {
      return serviceKeys.rotateServicePrincipal(spn,
        { actor: '', via: 'scheduler' });
    });
  });
  await tick(1);
  await flush();
  const results = await Promise.all(items.map(soon));
  await flush();
  await persistence.syncNow();
  await flush();
  t.check(results[0].ok && results[1].ok === false && results[2].ok &&
          storedKey(spns[0]) !== firstKeys[0] &&
          storedKey(spns[1]) === 'the other node\'s key' &&
          storedKey(spns[2]) !== firstKeys[2],
          'N. of three service keys rotated as job items, the one another ' +
          'node beat keeps that node\'s key and the others are rotated',
          JSON.stringify(results.map(function (one) {
            return one && one.ok;
          })));

  // M.
  for (const known of [true, false, null]) {
    const who = 'mia' + String(known);
    const unit = writeScope.begin('M ' + who, null);
    writeScope.run(unit, function () {
      create(who);
    });
    writeScope.handOver(unit);
    await flush();
    const early = stored(who);
    if (known !== null) {
      await replacedElsewhere(db, 'default', keyOf(who), known);
    }
    writeScope.end(unit, 'abort', 'the test');
    await flush();
    await persistence.syncNow();
    await flush();
    const wanted = known === null ? 'ABSENT' : 'another';
    t.check(early === 'before' && stored(who) === wanted &&
            live(who) === wanted, 'M. a rolled-back create of a person ' +
            (known === null ? 'removes them' : 'leaves the person another ' +
             'node made there since (' + (known ? 'known here' :
                                          'not yet known here') + ')'),
            [early, stored(who), live(who)].join(' / '));
  }

  // L.
  create('lee');
  await flush();
  const under = writeScope.begin('L, the first', null);
  writeScope.run(under, function () {
    setTitle('lee', 'first');
  });
  const over = writeScope.begin('L, over it', null);
  writeScope.run(over, function () {
    setTitle('lee', 'second');
  });
  writeScope.end(under, 'commit');
  await flush();
  t.check(stored('lee') === 'first' && live('lee') === 'second', 'L. a ' +
          'committed unit\'s person is stored though a later open unit ' +
          'wrote over it', stored('lee') + ' / ' + live('lee'));
  writeScope.end(over, 'abort', 'the test');
  await flush();
  t.check(stored('lee') === 'first' && live('lee') === 'first', 'L. and ' +
          'stands when that unit is rolled back',
          stored('lee') + ' / ' + live('lee'));
  log.debug("Leaving windowed().");
}

// --- the children ----------------------------------------------------------

async function childMain() {
  log.debug("Entering childMain().");
  const seen = [];
  const t = {
    check: function (ok, what, detail) {
      seen.push({ ok: !!ok, what: what, detail: detail || '' });
      return !!ok;
    },
    equal: function (got, wanted, what, detail) {
      t.check(got === wanted, what, 'expected ' + JSON.stringify(wanted) +
              ', got ' + JSON.stringify(got) + (detail ? ' — ' + detail : ''));
    }
  };
  const report = function (threw) {
    log.debug("Entering report().");
    fs.writeFileSync(process.env[OUT],
                     JSON.stringify({ seen: seen, threw: threw }));
    log.debug("Leaving report().");
    process.exit(0);
  };
  // WHAT KEEPS THIS PROCESS ALIVE, AND SAYS WHERE IT STOPPED. A save waits on
  // a timer that does not hold the process open (`persistence.js`'s
  // `schedule()`), which a service's listeners do and a child over a database
  // double has nothing to: it ended with status 0 in the middle of an await
  // and reported nothing (run of #2782, job 153760093979; 16 runs of 60 under
  // load). So this timer is never unref'd, and an await that really never
  // settles is a failure naming the check before it.
  setTimeout(function () {
    const last = seen.length ? seen[seen.length - 1].what : 'nothing';
    report('stopped waiting after ' + CHILD_DEADLINE_MS + ' ms; the last ' +
           'check reached was: ' + last);
  }, CHILD_DEADLINE_MS);
  let threw = '';
  try {
    await (process.env[PART] === 'windowed' ? windowed(t) : resident(t));
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  }
  log.debug("Leaving childMain().");
  report(threw);
}

function inChild(t, part, minimum) {
  log.debug("Entering inChild(). " + part);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-held-dir-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'fatal',
    STS_PERSISTENCE_MODE: 'postgres', STS_PERSISTENCE_COORDINATE: 'true' });
  env[PART] = part;
  env[OUT] = out;
  ['CONFIG_FILE', 'LDAP_WORKER_DIRECTORY', 'STS_REQUEST_WORKER',
   'STS_REQUEST_WORKER_SLOT'].forEach(function (name) {
    delete env[name];
  });
  if (part === 'windowed') {
    // A request worker with no slot: the double answers no origin claim.
    env.STS_REQUEST_WORKER = '1';
    env.LDAP_WORKER_DIRECTORY = 'postgres-lru';
  }
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: CHILD_TIMEOUT_MS });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inChild(): " + ((e && e.message) || e));
    t.bad('the ' + part + ' child reported nothing', 'status ' +
          child.status + ': ' + String(child.stderr || '').slice(-2000));
    log.debug("Leaving inChild(). Nothing.");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the ' + part + ' child threw', result.threw);
  }
  t.check(result.seen.length >= minimum, 'every assertion of the ' + part +
          ' child ran', String(result.seen.length));
  log.debug("Leaving inChild().");
}

function run(t) {
  log.debug("Entering run().");
  inChild(t, 'resident', 31);
  inChild(t, 'windowed', 31);
  log.debug("Leaving run().");
}

if (require.main === module && process.env[PART]) {
  childMain();
}

module.exports = {
  name: 'unit_held_directory',
  describe: 'an open operation\'s directory entries, resident and ' +
            'windowed, are held out of the store, a create\'s claim with ' +
            'them, and a guarded write is decided by the store (#1590 P4a)',
  run: run
};
