// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/directory_guarded_writes.js
//
// ===========================================================================
// A DIRECTORY WRITE'S COMPARE IS DECIDED BY THE STORE (#2503, 2026-12-08).
//
// A door that compares an entry before writing it (#2484's `seen` token, the
// password-hash upgrade, the Kerberos key writes) compared against its own
// process's copy, so two request workers or nodes could each pass their own
// compare, and the flush's merge kept the later write. A guarded write now
// names what it compared, the flush hands that to the driver, and the driver
// decides it against the row it already reads under `FOR UPDATE`
// (`persistence/directory_merge.js`, `persistence.js`'s *A guarded directory
// write*). Held here:
//
//   A. THE RULE, in `mergeEntry()`: a compared attribute the store still holds
//      as the base holds; one that moved fails, the guarded attributes take
//      the stored values, the rest still merges, `conflicts` names them; a
//      deleted or replaced row fails; no guard is last-writer-wins.
//   B. TWO STORE CLIENTS, ONE TABLE: guarded writers spread over two
//      drivers, barrier-started, many rounds — exactly one holds per round,
//      and the stored value is the winner's. Without a guard every write is
//      written and none is refused.
//   C. `persistence.js` ITSELF as one process against two other store
//      clients, barrier-started, many rounds: exactly one of the three holds
//      each round, both sides win some rounds, and this process's memory
//      ends with the stored value whether it won or lost. Then the applier
//      path (the other process's row applied here BEFORE this process's
//      flush), a write without a guard still winning last (1.1), and an
//      unguarded write in the same flush as an overtaken guard on the same
//      attribute keeping its own value while the guard does not hold; and
//      the portal's `seen` write (`PersonEditor.replaceValues()`, #2484)
//      racing two other processes: one of three holds, the editor 409s
//      STS-LDAP-0303 when it is not the one.
//   D. A PERSON PROJECTED INTO A VISITING CELL, at the visiting cell's
//      tiered driver: a guarded write is never sent as the unguarded
//      `projection-write`; it goes home as `projection-write-guarded` and
//      the door hears home's answer. A home that cannot decide it —
//      unreachable, or an older version answering 404 — is a refusal, back
//      to what was projected, and nothing is written unguarded.
//   E. THE VISITING CELL AND THE HOME CELL, RACED (rcbj 2026-12-08): the
//      home is this process's `persistence.js` (section C's store life) and
//      a `CellSessions` built over its directory, its operations installed
//      on an in-process channel; the visiting cell is a tiered driver whose
//      hook is a second `CellSessions`, whose channel calls the first.
//      Each round the visitor and two other processes of the home cell
//      write one compared attribute from one read: exactly one holds, both
//      kinds win some rounds, and a visitor that lost is handed home's
//      value.
//
// WHY IN PROCESS (tests/CLAUDE.md's first question): a race between
// processes on one row, decided inside a transaction, cannot be arranged
// over HTTP. The two "other processes" are drivers of their own over the
// `pg` double `cluster_lww_stores.js` exports; the double is made to
// SERIALISE its transactions here (a BEGIN waits for the COMMIT before it),
// which is what the row lock does to two writers of one row. A request
// worker is a process that shares nothing with the front but the store, so
// a driver of its own is what it is at this layer.
//
// IN A CHILD PROCESS, for `cluster_lww_stores.js`'s reason: `persistence.js`
// has one life a process.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'directory_guarded_writes', level: process.env.LOG_LEVEL || 'info' });

const CHILD_FLAG = 'STS_TEST_DIRECTORY_GUARDED_WRITES_CHILD';
const QUIET = { debug: function () {}, info: function () {},
                warn: function () {}, error: function () {} };
const ROUNDS_B = 60;
const ROUNDS_C = 40;
const REALM = 'dgw';
const KEY = 'uid=dgwdan,dc=dgw';
const PERSON = { uid: ['dgwdan'], entryuuid: ['dgw-1'] };

function tick(ms) {
  log.debug("Entering tick().");
  log.debug("Leaving tick().");
  return new Promise(function (resolve) { setTimeout(resolve, ms || 5); });
}

// The promise's answer, or `'wedged'` when it has not settled by `ms`.
function settledWithin(promise, ms) {
  log.debug("Entering settledWithin().");
  let timer = null;
  const deadline = new Promise(function (resolve) {
    timer = setTimeout(function () {
      resolve('wedged');
    }, ms);
  });
  log.debug("Leaving settledWithin().");
  return Promise.race([promise, deadline]).finally(function () {
    clearTimeout(timer);
  });
}

function entry(dn, attributes) {
  log.debug("Entering entry().");
  log.debug("Leaving entry().");
  return { dn: dn, attributes: attributes, createdAt: '20261208000000Z',
           modifiedAt: '20261208000000Z' };
}

function withPhone(value) {
  log.debug("Entering withPhone().");
  log.debug("Leaving withPhone().");
  return Object.assign({ telephonenumber: [value] }, PERSON);
}

// ---------------------------------------------------------------------------
// THE DOUBLE, SERIALISED. Every BEGIN waits until the transaction before it
// has committed or rolled back — two writers of one row under a row lock —
// and `holdNext` holds exactly the next COMMIT open (section C's applier
// case) while every other transaction waits behind it as it would.
// ---------------------------------------------------------------------------
function serialised(db) {
  log.debug("Entering serialised().");
  const inner = db.query;
  let tail = Promise.resolve();
  let release = null;
  db.holdNext = null;
  db.query = function (sql, params) {
    const text = String(sql).replace(/\s+/g, ' ').trim();
    if (text === 'BEGIN') {
      const previous = tail;
      let mine = null;
      tail = new Promise(function (resolve) {
        mine = resolve;
      });
      return previous.then(function () {
        release = mine;
        return inner.call(db, sql, params);
      });
    }
    if (text === 'COMMIT' || text === 'ROLLBACK') {
      const held = text === 'COMMIT' ? db.holdNext : null;
      if (held) {
        db.holdNext = null;
      }
      const done = release;
      release = null;
      return Promise.resolve(held).then(function () {
        return inner.call(db, sql, params);
      }).finally(function () {
        if (done) {
          done();
        }
      });
    }
    return inner.call(db, sql, params);
  };
  log.debug("Leaving serialised().");
  return db;
}

// ---------------------------------------------------------------------------
// A. THE RULE.
// ---------------------------------------------------------------------------
function sectionA(check) {
  log.debug("Entering sectionA().");
  const merge = require('../persistence/directory_merge');
  const base = entry(KEY, Object.assign({ cn: ['Dan'] }, withPhone('1')));
  const mine = entry(KEY, Object.assign({ cn: ['Dan'] }, withPhone('2')));
  const guard = { compared: ['telephonenumber'], written: [] };
  const same = merge.mergeEntry(base, mine, base, guard);
  check(same.outcome === 'mine' && !same.conflicts,
        'A1 a compared attribute the store still holds as the base: the ' +
        'write holds', JSON.stringify(same));
  const theirs = entry(KEY, Object.assign({ cn: ['Daniel'] },
                                          withPhone('3')));
  const moved = merge.mergeEntry(base, mine, theirs, guard);
  check(moved.outcome === 'merged' &&
        JSON.stringify(moved.conflicts) === '["telephonenumber"]' &&
        moved.entry.attributes.telephonenumber[0] === '3' &&
        moved.entry.attributes.cn[0] === 'Daniel',
        'A2 one that moved: the write does not hold, the guarded attribute ' +
        'takes the stored value, the rest still merges, and conflicts ' +
        'names it', JSON.stringify(moved));
  const keysOnly = entry(KEY, Object.assign({ stskrb5keys: ['k2'] },
                                            withPhone('1')));
  const keysBase = entry(KEY, Object.assign({ stskrb5keys: ['k1'] },
                                            withPhone('1')));
  const keysTheirs = entry(KEY, Object.assign({ stskrb5keys: ['k1'],
                                                userpassword: ['new'] },
                                              withPhone('1')));
  const keyed = merge.mergeEntry(keysBase, keysOnly, keysTheirs,
    { compared: ['userpassword'], written: ['stskrb5keys'] });
  check(keyed.entry && keyed.entry.attributes.stskrb5keys[0] === 'k1' &&
        keyed.conflicts.indexOf('stskrb5keys') >= 0,
        'A3 a WRITTEN attribute other than the compared one takes the ' +
        'stored value too when the compare fails', JSON.stringify(keyed));
  const two = merge.mergeEntry(base,
    entry(KEY, Object.assign({ cn: ['Dan'], mail: ['d@x'] },
                             withPhone('2'))),
    theirs,
    [guard, { compared: ['mail'], written: [] }]);
  check(two.entry.attributes.mail && two.entry.attributes.mail[0] === 'd@x' &&
        two.conflicts.indexOf('mail') < 0,
        'A4 two clauses on one entry: only the one whose compare failed ' +
        'takes the stored values', JSON.stringify(two));
  const gone = merge.mergeEntry(base, mine, null, guard);
  check(gone.outcome === 'deleted' && gone.conflicts.length === 1,
        'A5 a row deleted elsewhere fails the guard', JSON.stringify(gone));
  const other = entry(KEY, Object.assign({}, withPhone('1'),
                                         { entryuuid: ['other'] }));
  const replaced = merge.mergeEntry(base, mine, other, guard);
  check(replaced.outcome === 'theirs' && replaced.conflicts.length === 1,
        'A6 a different entry at the DN fails the guard',
        JSON.stringify(replaced));
  const plain = merge.mergeEntry(base, mine, theirs);
  check(plain.entry.attributes.telephonenumber[0] === '2' &&
        !plain.conflicts,
        'A7 NO GUARD IS LAST-WRITER-WINS, AS IN 1.1: mine replaces the ' +
        'stored value', JSON.stringify(plain));
  const later = merge.mergeEntry(base, mine, theirs,
    { compared: ['telephonenumber'], written: [], yields: [] });
  check(later.conflicts && later.conflicts[0] === 'telephonenumber' &&
        later.entry.attributes.telephonenumber[0] === '2',
        'A8 a failed clause whose attribute a LATER write here changed again ' +
        '(not in its yields) still fails, and the later write keeps its ' +
        'last-writer-wins value', JSON.stringify(later));
  const projected = merge.refuseGuarded(JSON.stringify(base),
    entry(KEY, Object.assign({ cn: ['Danny'] }, withPhone('2'))), guard);
  check(projected.entry.attributes.telephonenumber[0] === '1' &&
        projected.entry.attributes.cn[0] === 'Danny' &&
        projected.conflicts[0] === 'telephonenumber',
        'A9 a guard nobody can decide (a projected person): its attributes ' +
        'go back to the base, the rest of the change is kept',
        JSON.stringify(projected));
  log.debug("Leaving sectionA().");
}

// The row as a driver's upsert, with or without a guard.
function upsertOf(value, baseJson, guarded) {
  log.debug("Entering upsertOf().");
  const mineEntry = entry(KEY, withPhone(value));
  const row = { realm: REALM, key: KEY, entry: mineEntry,
                json: JSON.stringify(mineEntry), base: baseJson };
  if (guarded) {
    row.guard = [{ compared: ['telephonenumber'], written: [] }];
  }
  log.debug("Leaving upsertOf().");
  return row;
}

function save(driver, row) {
  log.debug("Entering save().");
  log.debug("Leaving save().");
  return driver.saveDirectory({ upserts: [row], deletes: [],
                                touched: [REALM], removedRealms: [],
                                all: null });
}

function heldBy(answer) {
  log.debug("Entering heldBy().");
  const outcome = ((answer && answer.outcomes) || []).filter(function (one) {
    return one.key === KEY;
  })[0];
  log.debug("Leaving heldBy().");
  return !(outcome && outcome.conflicts && outcome.conflicts.length);
}

function storedPhone(db) {
  log.debug("Entering storedPhone().");
  const row = db.entries.get(REALM + '\n' + KEY);
  log.debug("Leaving storedPhone().");
  return row ? String((row.attrs.telephonenumber || [])[0]) : '';
}

function seedRow(db, value) {
  log.debug("Entering seedRow().");
  const seeded = entry(KEY, withPhone(value));
  db.entries.set(REALM + '\n' + KEY, { realm: REALM, dn_key: KEY, dn: KEY,
    attrs: seeded.attributes, origin: null, created_at: seeded.createdAt,
    modified_at: seeded.modifiedAt });
  log.debug("Leaving seedRow().");
  return JSON.stringify(seeded);
}

// ---------------------------------------------------------------------------
// B. TWO STORE CLIENTS, ONE TABLE.
// ---------------------------------------------------------------------------
async function sectionB(check, db, drivers) {
  log.debug("Entering sectionB().");
  const WRITERS = 4;
  let exactlyOne = 0;
  let storedIsWinner = 0;
  const winners = new Set();
  for (let round = 0; round < ROUNDS_B; round++) {
    const baseJson = seedRow(db, 'b' + round + '-seed');
    let open = null;
    const gate = new Promise(function (resolve) {
      open = resolve;
    });
    const racing = [];
    for (let w = 0; w < WRITERS; w++) {
      const value = 'b' + round + '-w' + w;
      racing.push(gate.then(function () {
        return save(drivers[w % 2], upsertOf(value, baseJson, true));
      }).then(function (answer) {
        return { value: value, held: heldBy(answer) };
      }));
    }
    open();
    const answers = await settledWithin(Promise.all(racing), 15000);
    if (answers === 'wedged') {
      check(false, 'B round ' + round + ' settled', 'wedged');
      log.debug("Leaving sectionB(). Wedged.");
      return;
    }
    const held = answers.filter(function (one) {
      return one.held;
    });
    if (held.length === 1) {
      exactlyOne += 1;
      winners.add(held[0].value.split('-w')[1]);
      if (storedPhone(db) === held[0].value) {
        storedIsWinner += 1;
      }
    }
  }
  check(exactlyOne === ROUNDS_B,
        'B1 GUARDED WRITERS OVER TWO STORE CLIENTS, BARRIER-STARTED: ' +
        'exactly one holds in every round', exactlyOne + ' of ' + ROUNDS_B);
  check(storedIsWinner === ROUNDS_B,
        'B2 and the store holds the winner\'s value, never a loser\'s',
        storedIsWinner + ' of ' + ROUNDS_B);

  let allWritten = 0;
  for (let round = 0; round < 20; round++) {
    const baseJson = seedRow(db, 'u' + round + '-seed');
    let open = null;
    const gate = new Promise(function (resolve) {
      open = resolve;
    });
    const order = [];
    const racing = [];
    for (let w = 0; w < WRITERS; w++) {
      const value = 'u' + round + '-w' + w;
      racing.push(gate.then(function () {
        return save(drivers[w % 2], upsertOf(value, baseJson, false));
      }).then(function (answer) {
        order.push(value);
        return heldBy(answer);
      }));
    }
    open();
    const answers = await settledWithin(Promise.all(racing), 15000);
    if (answers !== 'wedged' && answers.every(Boolean) &&
        storedPhone(db) === order[order.length - 1]) {
      allWritten += 1;
    }
  }
  check(allWritten === 20,
        'B3 WITHOUT A GUARD NOTHING IS REFUSED, AND THE LAST WRITE TO ' +
        'COMMIT IS WHAT THE STORE HOLDS (1.1\'s last-writer-wins)',
        allWritten + ' of 20');
  log.debug("Leaving sectionB().");
}

// ---------------------------------------------------------------------------
// C. persistence.js AS ONE PROCESS, TWO OTHERS BESIDE IT.
// ---------------------------------------------------------------------------
async function sectionC(check, db, drivers) {
  log.debug("Entering sectionC().");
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
        'C0 precondition: the store opened over the double',
        JSON.stringify(persistence.status().lastError || ''));
  await persistence.coordinate();
  realms.create({ id: REALM, name: REALM });
  await persistence.flush();
  dirs.set(REALM, new Map());
  const livePhone = function () {
    const held = dirs.get(REALM).get(KEY);
    return held ? String((held.attributes.telephonenumber || [])[0]) : '';
  };
  // A DOOR GUARDS IN ITS OWN REALM, as every door runs in one.
  const guardHere = function () {
    return realms.run(REALM, function () {
      return persistence.guardDirectoryWrite(KEY, ['telephoneNumber']);
    });
  };
  const writeHere = function (value) {
    dirs.get(REALM).set(KEY, entry(KEY, withPhone(value)));
    persistence.directoryChanged(KEY);
  };
  // ANOTHER PROCESS'S COMMITTED WRITE, announced on the change log.
  const announce = function () {
    db.log.push({ seq: db.log.length + 1, origin: 'node-b',
                  kind: 'directory', realm: REALM, key: KEY });
  };
  // EACH ROUND STARTS FROM ONE STATE everywhere: the store holds the seed,
  // and this process has applied it.
  const seedEverywhere = async function (value) {
    const baseJson = seedRow(db, value);
    announce();
    await persistence.syncNow();
    return baseJson;
  };
  writeHere('c-first');
  await persistence.flush();

  let exactlyOne = 0;
  let memoryAgrees = 0;
  let localWins = 0;
  let foreignWins = 0;
  for (let round = 0; round < ROUNDS_C; round++) {
    const baseJson = await seedEverywhere('c' + round + '-seed');
    if (livePhone() !== 'c' + round + '-seed') {
      check(false, 'C round ' + round + ' started from the seed here',
            livePhone());
      break;
    }
    let open = null;
    const gate = new Promise(function (resolve) {
      open = resolve;
    });
    const local = 'c' + round + '-here';
    const racing = [gate.then(function () {
      writeHere(local);
      return guardHere();
    }).then(function (verdict) {
      return { value: local, held: !!(verdict && verdict.held), here: true };
    })];
    [0, 1].forEach(function (d) {
      const value = 'c' + round + '-there' + d;
      racing.push(gate.then(function () {
        // Every other round the other processes start a turn later, so the
        // local flush gets the row first in some rounds and not in others.
        return round % 2 ? tick(0) : null;
      }).then(function () {
        return save(drivers[d], upsertOf(value, baseJson, true));
      }).then(function (answer) {
        announce();
        return { value: value, held: heldBy(answer), here: false };
      }));
    });
    open();
    const answers = await settledWithin(Promise.all(racing), 15000);
    if (answers === 'wedged') {
      check(false, 'C round ' + round + ' settled', 'wedged');
      break;
    }
    await persistence.syncNow();
    await persistence.flush();
    const held = answers.filter(function (one) {
      return one.held;
    });
    if (held.length === 1 && storedPhone(db) === held[0].value) {
      exactlyOne += 1;
      if (held[0].here) {
        localWins += 1;
      } else {
        foreignWins += 1;
      }
    }
    if (livePhone() === storedPhone(db)) {
      memoryAgrees += 1;
    }
  }
  check(exactlyOne === ROUNDS_C,
        'C1 ONE PROCESS\'S GUARDED WRITE AGAINST TWO OTHER PROCESSES\', ' +
        'BARRIER-STARTED: exactly one of the three holds in every round, ' +
        'and it is what the store holds', exactlyOne + ' of ' + ROUNDS_C);
  check(localWins > 0 && foreignWins > 0,
        'C2 both sides won rounds, so both halves of the decision ran',
        localWins + ' here, ' + foreignWins + ' elsewhere');
  check(memoryAgrees === ROUNDS_C,
        'C3 and this process\'s memory ends with the stored value, whether ' +
        'its write held or not', memoryAgrees + ' of ' + ROUNDS_C);

  // C4: THE APPLIER FIRST. This process writes and guards while an earlier
  // flush (of another entry) is held open at its COMMIT, so the write waits
  // for the next flush; another process's committed row for the same entry
  // is APPLIED here meanwhile, which advances this process's base to it —
  // after which the flush's own check would find the store equal to the
  // base and let the write hold over a value its compare never saw.
  await seedEverywhere('c4-seed');
  const otherKey = 'uid=dgwother,dc=dgw';
  let releaseHeld = null;
  db.holdNext = new Promise(function (resolve) {
    releaseHeld = resolve;
  });
  dirs.get(REALM).set(otherKey, entry(otherKey,
                                      { uid: ['dgwother'],
                                        entryuuid: ['dgw-2'] }));
  persistence.directoryChanged(otherKey);
  const heldFlush = persistence.flush();
  await tick(20);
  writeHere('c4-here');
  const guarded = guardHere();
  // The other process's row, committed (straight into the table) and
  // announced, and pulled here while this process's flush is still held.
  seedRow(db, 'c4-there');
  announce();
  const pulled = await settledWithin(persistence.syncNow(), 10000);
  check(pulled !== 'wedged' && livePhone() === 'c4-there',
        'C4 THE OTHER PROCESS\'S ROW APPLIED HERE BEFORE THIS PROCESS\'S ' +
        'FLUSH: the guarded attribute takes the stored value at once',
        livePhone());
  releaseHeld();
  await heldFlush;
  await persistence.flush();
  const verdict = await settledWithin(guarded, 5000);
  check(verdict !== 'wedged' && verdict.held === false &&
        (verdict.conflicts || []).indexOf('telephonenumber') >= 0,
        'C5 and the guard does not hold, though the flush\'s base now ' +
        'matches the store', JSON.stringify(verdict));
  check(storedPhone(db) === 'c4-there',
        'C6 and the store keeps the other process\'s value', storedPhone(db));

  // C7: A WRITE WITHOUT A GUARD STILL WINS LAST, as in 1.1: the other
  // process committed a value this process has not seen; this one writes
  // after it, unguarded, and its value is what the store keeps.
  const lwwBase = await seedEverywhere('c7-seed');
  await save(drivers[1], upsertOf('c7-there', lwwBase, false));
  writeHere('c7-here');
  await persistence.flush();
  check(storedPhone(db) === 'c7-here' && livePhone() === 'c7-here',
        'C7 A WRITE WITHOUT A GUARD WINS LAST, as in 1.1',
        storedPhone(db) + ' / ' + livePhone());

  // C9: A GUARDED WRITE, THEN AN UNGUARDED ONE OF THE SAME ATTRIBUTE, IN ONE
  // FLUSH, while another process changed it in the store: the guard does
  // not hold, and the unguarded write keeps its last-writer-wins value.
  await seedEverywhere('c9-seed');
  writeHere('c9-guarded');
  const overtaken = guardHere();
  writeHere('c9-plain');
  seedRow(db, 'c9-there');
  await persistence.flush();
  const plainVerdict = await settledWithin(overtaken, 5000);
  check(plainVerdict !== 'wedged' && plainVerdict.held === false,
        'C9 a guarded write overtaken in the store does not hold, though a ' +
        'later unguarded write of the same attribute rode the same flush',
        JSON.stringify(plainVerdict));
  check(storedPhone(db) === 'c9-plain' && livePhone() === 'c9-plain',
        'C10 and the unguarded write keeps its value, in the store and here: ' +
        'it asked for no guard, so it is last-writer-wins',
        storedPhone(db) + ' / ' + livePhone());

  // C11: THE PORTAL'S `seen` WRITE (#2484, `PersonEditor.replaceValues()`)
  // across processes. This process's editor, over a directory slot that
  // writes the same in-memory entry this persistence holds, races two other
  // store clients each round from one drawn page: exactly one of the three
  // holds, the editor answers 409 STS-LDAP-0303 when it is not the one, and
  // this process ends with the stored value.
  const editor = require('../ldap/person_editor');
  const realSlot = editor.setDirectory({
    locate: function () {
      const held = dirs.get(REALM).get(KEY);
      return held ? { dn: KEY, attributes: held.attributes,
                      naming: ['uid'] } : null;
    },
    write: function (dn, name, values) {
      const held = dirs.get(REALM).get(KEY);
      const attributes = Object.assign({}, held.attributes);
      attributes[name] = values.slice();
      dirs.get(REALM).set(KEY, Object.assign({}, held,
                                             { attributes: attributes }));
      persistence.directoryChanged(KEY);
      return true;
    },
    guard: function (dn, compared, written) {
      return persistence.guardDirectoryWrite(KEY, compared, written);
    }
  });
  check(realSlot === true, 'C11 precondition: the editor took the slot');
  const EDIT_ROUNDS = 20;
  let editorOne = 0;
  let editorWins = 0;
  let editorRefusedRight = 0;
  for (let round = 0; round < EDIT_ROUNDS; round++) {
    const seedValue = '+1 555 0' + (100 + round);
    const editBase = await seedEverywhere(seedValue);
    const token = editor.PersonEditor.valuesToken([seedValue]);
    let open = null;
    const gate = new Promise(function (resolve) {
      open = resolve;
    });
    const mineValue = '+1 555 1' + (100 + round);
    const racing = [gate.then(function () {
      return realms.run(REALM, function () {
        return editor.replaceValues(KEY, 'telephoneNumber', [mineValue],
                                    token, { actor: 'dgw', via: 'test' });
      });
    }).then(function (answer) {
      return { value: mineValue, held: !!(answer && answer.ok),
               refusedRight: !!(answer && !answer.ok && answer.conflict &&
                 require('../common/error_codes').codeOf(answer) ===
                   'STS-LDAP-0303'),
               here: true };
    })];
    [0, 1].forEach(function (d) {
      const value = '+1 555 2' + (100 + round) + d;
      racing.push(gate.then(function () {
        return round % 2 ? tick(0) : null;
      }).then(function () {
        return save(drivers[d], upsertOf(value, editBase, true));
      }).then(function (answer) {
        announce();
        return { value: value, held: heldBy(answer), here: false };
      }));
    });
    open();
    const answers = await settledWithin(Promise.all(racing), 15000);
    if (answers === 'wedged') {
      check(false, 'C11 round ' + round + ' settled', 'wedged');
      break;
    }
    await persistence.syncNow();
    await persistence.flush();
    const holders = answers.filter(function (one) {
      return one.held;
    });
    if (holders.length === 1 && storedPhone(db) === holders[0].value &&
        livePhone() === holders[0].value) {
      editorOne += 1;
      if (holders[0].here) {
        editorWins += 1;
      } else if (answers[0].refusedRight) {
        editorRefusedRight += 1;
      }
    }
  }
  editor.setDirectory(null);
  check(editorOne === EDIT_ROUNDS,
        'C11 THE PORTAL\'S seen WRITE AGAINST TWO OTHER PROCESSES: exactly ' +
        'one of the three holds every round, and the store and this process ' +
        'hold its value', editorOne + ' of ' + EDIT_ROUNDS);
  check(editorWins > 0 && editorWins + editorRefusedRight === EDIT_ROUNDS,
        'C12 and the editor answered 200 when it held and 409 ' +
        'STS-LDAP-0303 with conflict: true when another process did',
        editorWins + ' won, ' + editorRefusedRight + ' refused');

  await sectionE(check, db, drivers, { dirs: dirs, announce: announce,
                                      seedEverywhere: seedEverywhere });

  // C8: a guard where the store cannot be asked is decided here at once.
  const none = await persistence.guardDirectoryWrite('', ['cn']);
  check(none && none.held === true,
        'C8 a guard naming no entry is decided in this process',
        JSON.stringify(none));
  await persistence.stop();
  await tick(20);
  log.debug("Leaving sectionC().");
}

// ---------------------------------------------------------------------------
// D. A PERSON PROJECTED INTO A VISITING CELL (#98, #2503): the tiered driver
// never writes their entry here. A guarded write to it goes home as
// `projection-write-guarded` and is decided there; when home cannot decide
// it the write is refused, and it is never sent as the unguarded
// `projection-write`.
// ---------------------------------------------------------------------------
function tieredStub() {
  log.debug("Entering tieredStub().");
  log.debug("Leaving tieredStub().");
  return new Proxy({}, {
    get: function (target, name) {
      if (name === 'then') {
        return undefined;
      }
      return function () {
        return Promise.resolve(name === 'saveDirectory'
          ? { outcomes: [] } : null);
      };
    }
  });
}

function visitingDriver() {
  log.debug("Entering visitingDriver().");
  const tiered = require('../persistence/persistence_tiered');
  log.debug("Leaving visitingDriver().");
  return tiered.create({ global: tieredStub(), cell: tieredStub(),
                         cellId: 'visit',
                         digest: function (realm, kind, value) {
                           return kind + ':' + value;
                         } });
}

function projectedEntry(phone, cn) {
  log.debug("Entering projectedEntry().");
  const one = entry(KEY, Object.assign({ cn: [cn] }, withPhone(phone)));
  one.origin = 'projection:home';
  log.debug("Leaving projectedEntry().");
  return one;
}

async function sectionD(check) {
  log.debug("Entering sectionD().");
  const d = visitingDriver();
  const sent = [];
  const asked = [];
  let answerWith = null;
  d.setCellHooks({
    projectionWrite: function (realm, key, row, base) {
      sent.push({ key: key, row: row, base: base });
    },
    projectionGuardedWrite: function (realm, key, row, base, guard) {
      asked.push({ key: key, row: row, base: base, guard: guard });
      return answerWith;
    }
  });
  const baseJson = JSON.stringify(projectedEntry('1', 'Dan'));
  const guardedRow = { realm: REALM, key: KEY,
                       entry: projectedEntry('2', 'Danny'), base: baseJson,
                       guard: [{ compared: ['telephonenumber'],
                                 written: [] }] };
  const saveRow = function (row) {
    return d.saveDirectory({ upserts: [row], deletes: [], touched: [REALM],
                            removedRealms: [], all: null });
  };
  // D1: home says it held.
  answerWith = Promise.resolve({ held: true, conflicts: [], yielded: [],
                                 current: {} });
  const held = await saveRow(guardedRow);
  check(((held && held.outcomes) || []).length === 0 && asked.length === 1 &&
        sent.length === 0 &&
        asked[0].guard[0].compared[0] === 'telephonenumber' &&
        asked[0].row.attributes.telephonenumber[0] === '2',
        'D1 a guarded write to a projected person goes home WITH its ' +
        'guard, never as the unguarded projection-write, and holds when ' +
        'home says so', JSON.stringify({ held: held, asked: asked,
                                         sent: sent }));
  // D2: home says it did not hold, and what it holds now.
  asked.length = 0;
  answerWith = Promise.resolve({ held: false,
                                 conflicts: ['telephonenumber'],
                                 yielded: ['telephonenumber'],
                                 current: { telephonenumber: ['9'] } });
  const lost = await saveRow(guardedRow);
  const outcome = ((lost && lost.outcomes) || [])[0] || {};
  check(outcome.key === KEY &&
        (outcome.conflicts || [])[0] === 'telephonenumber' &&
        outcome.entry.attributes.telephonenumber[0] === '9' &&
        outcome.entry.attributes.cn[0] === 'Danny' && sent.length === 0,
        'D2 when home says it did not hold, the door hears so and the ' +
        'copy here takes home\'s value; the unguarded rest stays',
        JSON.stringify(outcome));
  // D3: home unreachable, or a home that does not know the operation (an
  // older version answers 404): refused, back to what was projected.
  let refusedRight = 0;
  const failures = [
    function () {
      return Promise.resolve({ held: false,
                               error: 'cell "home": no operation' });
    },
    function () {
      return Promise.reject(new Error('unreachable'));
    },
    function () {
      // An answer without a decision, as a home that dropped the guard
      // would give.
      return Promise.resolve({ written: true });
    },
    function () {
      throw new Error('the hook threw');
    }
  ];
  for (const fail of failures) {
    sent.length = 0;
    d.setCellHooks({
      projectionWrite: function (realm, key, row, base) {
        sent.push({ key: key, row: row, base: base });
      },
      projectionGuardedWrite: function () {
        return fail();
      }
    });
    const refused = await saveRow(guardedRow);
    const one = ((refused && refused.outcomes) || [])[0] || {};
    if ((one.conflicts || [])[0] === 'telephonenumber' &&
        one.entry.attributes.telephonenumber[0] === '1' &&
        sent.length === 0) {
      refusedRight += 1;
    }
  }
  check(refusedRight === failures.length,
        'D3 a home that cannot decide (unreachable, an older version, an ' +
        'answer without a decision, a hook that throws) refuses: back to ' +
        'what was projected, nothing sent unguarded',
        refusedRight + '/' + failures.length);
  // D4: no hook installed at all.
  d.setCellHooks({ projectionWrite: function (realm, key, row, base) {
    sent.push({ key: key, row: row, base: base });
  } });
  sent.length = 0;
  const noHook = await saveRow(guardedRow);
  const none = ((noHook && noHook.outcomes) || [])[0] || {};
  check((none.conflicts || [])[0] === 'telephonenumber' &&
        none.entry.attributes.telephonenumber[0] === '1' && sent.length === 0,
        'D4 with no guarded hook installed the write is refused, not sent ' +
        'unguarded', JSON.stringify(none));
  // D5: an unguarded write goes home whole, as before.
  const plainRow = Object.assign({}, guardedRow);
  delete plainRow.guard;
  const plain = await saveRow(plainRow);
  check(((plain && plain.outcomes) || []).length === 0 &&
        sent.length === 1 &&
        sent[0].row.attributes.telephonenumber[0] === '2',
        'D5 an unguarded write to a projected person goes home whole, as ' +
        'before', JSON.stringify({ plain: plain, sent: sent }));
  log.debug("Leaving sectionD().");
}

// ---------------------------------------------------------------------------
// E. A VISITING CELL AND THE HOME CELL, RACED. Runs inside section C's store
// life: this process is the home cell (its `persistence.js`, its directory
// `dirs`), and drivers[0..1] are two other processes of the home cell.
// ---------------------------------------------------------------------------
async function sectionE(check, db, drivers, home) {
  log.debug("Entering sectionE().");
  const realms = require('../common/realms');
  const persistence = require('../persistence/persistence');
  const CellSessions = require('../common/cell_sessions').CellSessions;
  const dirs = home.dirs;
  const homeDirectory = {
    entryByUuid: function (uuid) {
      const held = dirs.get(realms.currentId()) || new Map();
      let found = null;
      held.forEach(function (one) {
        if ([].concat((one.attributes || {}).entryuuid || [])[0] === uuid) {
          found = one;
        }
      });
      return found;
    },
    writePerson: function (dn, attrs) {
      const key = String(dn).toLowerCase();
      dirs.get(realms.currentId()).set(key, entry(KEY, attrs));
      persistence.directoryChanged(key);
      return { ok: true };
    },
    guardDirectoryWrite: function (dn, compared, written) {
      return persistence.guardDirectoryWrite(String(dn).toLowerCase(),
                                             compared, written);
    }
  };
  // THE HOME CELL'S OPERATIONS, registered by its own `install()` on a
  // channel that is a table in this process; the visiting cell's channel
  // calls into that table as the inter-cell listener would, the body
  // round-tripped through JSON as the wire does.
  const homeOps = new Map();
  const homeCell = new CellSessions({
    channel: function () {
      return { registerOp: function (name, handler) {
        homeOps.set(name, handler);
      } };
    },
    directory: function () {
      return homeDirectory;
    }
  });
  homeCell.install();
  let calls = 0;
  const visitingCell = new CellSessions({
    channel: function () {
      return { call: function (cell, op, body) {
        calls += 1;
        const handler = cell === 'home' ? homeOps.get(op) : null;
        if (!handler) {
          return Promise.reject(new Error('no operation "' + op + '"'));
        }
        return Promise.resolve(handler(JSON.parse(JSON.stringify(body)),
                                       { peer: 'visit' }));
      } };
    }
  });
  const d = visitingDriver();
  d.setCellHooks({
    projectionWrite: function () {
      throw new Error('an unguarded projection-write was sent');
    },
    projectionGuardedWrite: function (realm, key, row, base, guard) {
      return visitingCell.onProjectionGuardedWrite(realm, key, row, base,
                                                   guard);
    }
  });
  let exactlyOne = 0;
  let visitorWins = 0;
  let homeWins = 0;
  let loserSeesHome = 0;
  let visitorLosses = 0;
  let firstBad = '';
  for (let round = 0; round < ROUNDS_C; round++) {
    const baseJson = await home.seedEverywhere('e' + round + '-seed');
    const projectedBase = JSON.parse(baseJson);
    projectedBase.origin = 'projection:home';
    let open = null;
    const gate = new Promise(function (resolve) {
      open = resolve;
    });
    const visiting = 'e' + round + '-visit';
    const mine = entry(KEY, withPhone(visiting));
    mine.origin = 'projection:home';
    const racing = [gate.then(function () {
      return d.saveDirectory({
        upserts: [{ realm: REALM, key: KEY, entry: mine,
                    base: JSON.stringify(projectedBase),
                    guard: [{ compared: ['telephonenumber'],
                              written: [] }] }],
        deletes: [], touched: [REALM], removedRealms: [], all: null });
    }).then(function (answer) {
      const outcome = ((answer && answer.outcomes) || [])[0] || null;
      return { value: visiting, visitor: true, outcome: outcome,
               held: !(outcome && outcome.conflicts &&
                       outcome.conflicts.length) };
    })];
    [0, 1].forEach(function (n) {
      const value = 'e' + round + '-home' + n;
      racing.push(gate.then(function () {
        return round % 2 ? tick(0) : null;
      }).then(function () {
        return save(drivers[n], upsertOf(value, baseJson, true));
      }).then(function (answer) {
        home.announce();
        return { value: value, held: heldBy(answer), visitor: false };
      }));
    });
    open();
    const answers = await settledWithin(Promise.all(racing), 15000);
    if (answers === 'wedged') {
      check(false, 'E round ' + round + ' settled', 'wedged');
      break;
    }
    await persistence.syncNow();
    const winners = answers.filter(function (one) {
      return one.held;
    });
    if (winners.length === 1 && storedPhone(db) === winners[0].value) {
      exactlyOne += 1;
      if (winners[0].visitor) {
        visitorWins += 1;
      } else {
        homeWins += 1;
      }
    } else if (!firstBad) {
      firstBad = 'round ' + round + ': ' + JSON.stringify(answers) +
        ' stored ' + storedPhone(db);
    }
    const visitor = answers[0];
    if (!visitor.held) {
      visitorLosses += 1;
      const told = visitor.outcome && visitor.outcome.entry &&
        visitor.outcome.entry.attributes.telephonenumber;
      if (told && String(told[0]) !== visiting) {
        loserSeesHome += 1;
      }
    }
  }
  check(exactlyOne === ROUNDS_C,
        'E1 a visiting cell and two processes of the home cell, racing one ' +
        'compared attribute from one read: exactly one holds every round, ' +
        'and the store holds its value',
        exactlyOne + '/' + ROUNDS_C + ' ' + firstBad);
  check(visitorWins > 0 && homeWins > 0,
        'E2 both the visiting cell and the home cell\'s processes win ' +
        'some rounds', visitorWins + ' visitor, ' + homeWins + ' home');
  check(visitorLosses > 0 && loserSeesHome === visitorLosses,
        'E3 a visiting cell that lost is handed a value home held, not ' +
        'its own', loserSeesHome + '/' + visitorLosses);
  check(calls >= ROUNDS_C,
        'E4 every round asked home over the (replaced) channel', '' + calls);
  log.debug("Leaving sectionE().");
}

// ---------------------------------------------------------------------------
// THE CHILD.
// ---------------------------------------------------------------------------
async function childMain() {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
  const seen = [];
  const check = function (condition, what, detail) {
    log.debug("Entering check().");
    seen.push({ ok: !!condition, what: what, detail: detail || '' });
    log.debug("Leaving check().");
    return !!condition;
  };
  let threw = '';
  try {
    sectionA(check);
    await sectionD(check);
    // Built before the store opens, as the protocol stack builds it: its
    // stores are declared at require (section E is its home operation).
    require('../common/cell_sessions');
    const lww = require('./cluster_lww_stores');
    const db = serialised(lww.fakeDatabase());
    require('./tools/store_double').install(lww.fakePg(db));
    process.env.STS_PERSISTENCE_MODE = 'postgres';
    process.env.STS_PERSISTENCE_COORDINATE = 'true';
    const driverOver = function () {
      return require('../persistence/persistence_postgres').create({
        url: 'postgres://sts_app@localhost:5432/sts', log: QUIET });
    };
    const drivers = [driverOver(), driverOver()];
    await sectionB(check, db, drivers);
    await sectionC(check, db, drivers);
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-dgw-'));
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
  t.check(result.seen.length >= 29,
          'every section ran — a section that stopped being reached would ' +
          'take its assertions with it and still say "passed"',
          String(result.seen.length) + ' assertion(s) recorded');
  log.debug("Leaving run().");
}

if (require.main === module && process.env[CHILD_FLAG] === '1') {
  childMain();
}

module.exports = {
  name: 'directory_guarded_writes',
  describe: 'issue #2503: a directory write\'s compare decided by the ' +
            'store against the locked row — exactly one of several ' +
            'processes\' guarded writes holds, the applier breaks a guard ' +
            'its row overtook, and an unguarded write still wins last',
  run: run
};
