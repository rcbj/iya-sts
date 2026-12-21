// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_checkpoint.js
//
// ===========================================================================
// NO REMOTE CALL INSIDE AN OPERATION THAT HAS NOT COMMITTED (ASVS 5.0.0
// 2.3.3, #1590; rcbj, 2026-12-16). The primitive in
// `persistence/write_scope.js` (`outside()`, `durably()`, `checkpoint()`,
// `insideUnit()`) and the record in `persistence/remote_intents.js`, over
// the real persistence layer and the `pg` double:
//
//   A. a checkpoint: what was written before it, and its intent, are in the
//      store while the call is made; no unit and no store transaction is
//      open then; the unit is open again after it, and an abort takes back
//      only what came later;
//   B. refused in a savepoint and in a unit that has one open (0211);
//   C. a first commit that fails: no call, everything put back, 503 (0210);
//   D. a degraded unit, no unit at all, units turned off, an answer gone
//      while the call was out;
//   E. a settle that throws, and one whose commit fails, are compensated and
//      leave nothing of the settle;
//   F. twenty operations at once, half failing to settle;
//   G. `insideUnit()`, which is what refuses a write at a funnel;
//   H. a recorded act: its row gone once settled; compensated once and
//      audited when it is not; a call that may have arrived recovered at
//      once; two at once on one target make one call;
//   I. a compensation that keeps failing: tried MAX_ATTEMPTS times, further
//      apart, then an audit row with STS-STORE-0213 and no row;
//   J. A PROCESS KILLED (SIGKILL) while the partner had acted, before and
//      after the answer was recorded: another process over the same store
//      leaves the row alone inside the lease and while another node holds
//      its claim, then compensates it once from two runs of the job at
//      once, with the secret opened;
//   K. the same record in memory mode.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const nodeCrypto = require('crypto');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({ name: 'unit_checkpoint',
  level: process.env.LOG_LEVEL || 'info' });

const PART = 'STS_TEST_CHECKPOINT_PART';
const DIR = 'STS_TEST_CHECKPOINT_DIR';
const N = 20;

function tick(ms) {
  log.debug("Entering tick().");
  log.debug("Leaving tick().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// What a promise rejected with, or null.
async function refusedWith(promise) {
  log.debug("Entering refusedWith().");
  try {
    await promise;
  } catch (e) {
    log.debug("Caught in refusedWith(): " + ((e && e.message) || e));
    log.debug("Leaving refusedWith().");
    return e;
  }
  log.debug("Leaving refusedWith(). Nothing.");
  return null;
}

// The `pg` double, its minted rows and keys kept in a file, so a second
// process starts over what the first one committed. `db.failing` makes the
// minted flush fail; `db.open` counts transactions begun and not ended.
function storeUnderTest(file) {
  log.debug("Entering storeUnderTest().");
  const doubles = require('./cluster_lww_stores');
  const db = doubles.fakeDatabase();
  const inner = db.query;
  const keys = new Map();
  const claims = new Map();
  db.claims = claims;
  db.open = 0;
  db.failing = false;
  if (fs.existsSync(file)) {
    const was = JSON.parse(fs.readFileSync(file, 'utf8'));
    was.minted.forEach(function (pair) {
      db.minted.set(pair[0], pair[1]);
    });
    was.keys.forEach(function (pair) {
      keys.set(pair[0], pair[1]);
    });
  }
  const save = function () {
    fs.writeFileSync(file, JSON.stringify({
      minted: Array.from(db.minted), keys: Array.from(keys) }));
  };
  const answer = function (rows) {
    return Promise.resolve({ rows: rows, rowCount: rows.length });
  };
  const textOf = function (sql) {
    return String(sql && sql.text ? sql.text : sql).replace(/\s+/g, ' ')
      .trim();
  };
  db.query = function (sql, params) {
    const text = textOf(sql);
    const p = params || (sql && sql.values) || [];
    if (/^(BEGIN|START TRANSACTION)\b/.test(text)) {
      db.open += 1;
    } else if (text === 'COMMIT' || text === 'ROLLBACK') {
      db.open -= 1;
    }
    if (/minted-flush/.test(text)) {
      if (db.failing) {
        return Promise.reject(new Error('the test\'s store is away'));
      }
      const done = inner.call(db, sql, params);
      save();
      return done;
    }
    if (/^SELECT realm, material FROM sts_keys/.test(text)) {
      return answer(Array.from(keys).filter(function (pair) {
        return !/LIKE 'dek/.test(text) || pair[0].indexOf('dek:') === 0;
      }).map(function (pair) {
        return { realm: pair[0], material: pair[1] };
      }));
    }
    if (/^SELECT material FROM sts_keys/.test(text)) {
      return answer(keys.has(p[0]) ? [{ material: keys.get(p[0]) }] : []);
    }
    if (/^(INSERT INTO|UPDATE) sts_keys/.test(text)) {
      keys.set(p[0], p[1]);
      save();
      return answer([{}]);
    }
    if (/^SELECT handle, realm, key, body, .* FROM sts_minted/.test(text)) {
      return answer(Array.from(db.minted.values()).filter(function (row) {
        return row.body !== '$tombstone$1';
      }).map(function (row) {
        // The key's sealed name, under the column's own name.
        return Object.assign({ key_sealed: row.keySealed }, row);
      }));
    }
    // This process's own fence, held for its life.
    if (/^SELECT 1 FROM sts_cluster_(locks|claims)/.test(text)) {
      return answer([{}]);
    }
    if (/INSERT INTO sts_cluster_claims/.test(text)) {
      const key = p.slice(0, 3).join('|');
      const had = claims.get(key);
      const now = Date.now();
      if (had && had.expires_at > now) {
        return answer([]);
      }
      const row = { scope: p[0], key: p[2], reservation: p[3],
                    origin: p[4], claimed_at: now, expires_at: now + p[5] };
      claims.set(key, row);
      return answer([row]);
    }
    if (/DELETE FROM "?sts_cluster_claims/i.test(text)) {
      const gone = new Set([].concat.apply([], p).map(String));
      claims.forEach(function (row, key) {
        if (gone.has(row.reservation)) {
          claims.delete(key);
        }
      });
      return answer([]);
    }
    return inner.call(db, sql, params);
  };
  require('./tools/store_double').install(doubles.fakePg(db));
  log.debug("Leaving storeUnderTest().");
  return db;
}

// The rows of one store as the database holds them, by key.
function storedKeys(db, handle) {
  log.debug("Entering storedKeys().");
  log.debug("Leaving storedKeys().");
  return Array.from(db.minted.values()).filter(function (row) {
    return row.handle === handle && row.body !== '$tombstone$1';
  }).length;
}

// The persistence layer and the key store over the double.
async function startStore() {
  log.debug("Entering startStore().");
  const db = storeUnderTest(path.join(process.env[DIR], 'store.json'));
  const persistence = require('../persistence/persistence');
  require('../persistence/remote_intents');
  // No directory is written here; a store opens only over one.
  require('../ldap/ldap_server');
  await persistence.start();
  await require('../common/keystore').start();
  await persistence.restoreMinted();
  log.debug("Leaving startStore().");
  return db;
}

// --- A to G: the primitive -------------------------------------------------

async function primitive(t) {
  log.debug("Entering primitive().");
  const writeScope = require('../persistence/write_scope');
  const realms = require('../common/realms');
  const config = require('../common/config');
  const persistence = require('../persistence/persistence');
  const store = realms.map({ persist: 'test.checkpoint' });
  const db = await startStore();
  t.equal(persistence.activeMode(), 'postgres', 'the store opened over ' +
          'the double');
  const stored = function () {
    return storedKeys(db, 'test.checkpoint');
  };

  // A.
  let seen = null;
  let u = writeScope.begin('A', null);
  const firstId = u.id;
  await writeScope.run(u, async function () {
    store.set('a-before', 1);
    const value = await writeScope.checkpoint('a call', {
      intend: function () {
        store.set('a-intent', 1);
      },
      call: async function () {
        await tick(5);
        seen = { unit: writeScope.current(), stored: stored(),
                 open: db.open };
        return 'answer';
      },
      settle: function (answer) {
        store.set('a-settled', answer);
        return answer + '!';
      },
      compensate: function () {
        seen.compensated = true;
      }
    });
    t.equal(value, 'answer!', 'A. a checkpoint answers what its settling ' +
            'answers');
    t.check(writeScope.current() === u && u.state === 'open' &&
            u.id !== firstId, 'A. and the operation\'s unit is open again, ' +
            'the same object under a fresh id', u.state + ' ' + u.id);
    store.set('a-after', 1);
  });
  t.check(seen && !seen.unit && seen.stored === 2 && seen.open === 0 &&
          !seen.compensated,
          'A. while the call is made no unit and no store transaction is ' +
          'open, and what was written before it, the intent included, is in ' +
          'the store', JSON.stringify(seen));
  writeScope.end(u, 'abort', 'the test');
  await persistence.flushMinted();
  t.check(store.has('a-before') && store.has('a-settled') &&
          !store.has('a-after') && stored() === 3,
          'A. an abort afterwards takes back what came after the call and ' +
          'nothing before it', String(stored()));

  // B.
  let calls = 0;
  const callIt = {
    call: function () {
      calls += 1;
      return Promise.resolve('ok');
    },
    settle: function () {
      store.set('settled', 1);
    },
    compensate: function () {}
  };
  u = writeScope.begin('B', null);
  let inner = null;
  await writeScope.run(u, async function () {
    store.set('b-1', 1);
    inner = await refusedWith(writeScope.unit('a savepoint', function () {
      return writeScope.checkpoint('b', callIt);
    }));
  });
  t.check(inner && inner.errorCode === 'STS-STORE-0211' && calls === 0 &&
          u.state === 'open', 'B. a checkpoint inside a savepoint is ' +
          'refused (STS-STORE-0211), nothing is called, and the operation ' +
          'goes on', String(inner && inner.errorCode) + ' ' + calls);
  writeScope.end(u, 'abort', 'the test');

  // C.
  u = writeScope.begin('C', null);
  db.failing = true;
  const failed = await writeScope.run(u, function () {
    store.set('c-1', 1);
    return refusedWith(writeScope.checkpoint('c', callIt));
  });
  db.failing = false;
  t.check(failed && failed.errorCode === 'STS-STORE-0210' &&
          failed.status === HttpStatus.SERVICE_UNAVAILABLE && calls === 0 && !store.has('c-1') &&
          u.state === 'rolledBack' && (writeScope.refusal(u) || {}).refuse,
          'C. when what was written first cannot be committed the call is ' +
          'not made, it is put back, and the operation is refused with a ' +
          '503 (STS-STORE-0210)', String(failed && failed.errorCode) + ' ' +
          calls + ' ' + u.state);
  await persistence.flushMinted();

  // D.
  const none = await writeScope.checkpoint('d', Object.assign({}, callIt, {
    intend: function () {
      store.set('d-intent', 1);
    },
    call: function () {
      calls += 1;
      return Promise.resolve(stored());
    },
    settle: function (answer) {
      return answer;
    }
  }));
  t.check(none === 4 && calls === 1 && !writeScope.current(),
          'D. with no unit the intent is committed before the call and no ' +
          'unit is left open', String(none));
  config.setOverride('persistence.atomicUnits', false);
  const off = await writeScope.checkpoint('d', Object.assign({}, callIt, {
    intend: function () {
      store.set('d-off', 1);
    },
    call: function () {
      return Promise.resolve(stored());
    },
    settle: function (answer) {
      return answer;
    }
  }));
  config.clearOverride('persistence.atomicUnits');
  t.equal(off, 5, 'D. and the same with units turned off');
  u = writeScope.begin('D, degraded', null);
  u.degraded = true;
  await writeScope.run(u, function () {
    store.set('d-degraded', 1);
    return writeScope.outside('d', function () {
      return Promise.resolve();
    });
  });
  t.check(store.has('d-degraded') && u.state === 'open' && !u.degraded,
          'D. a degraded unit is committed, and opened again whole',
          u.state + ' ' + u.degraded);
  writeScope.end(u, 'commit');
  u = writeScope.begin('D, answered', null);
  await writeScope.run(u, function () {
    return writeScope.outside('d', function () {
      writeScope.answered(u);
      return Promise.resolve();
    });
  });
  t.equal(u.state, 'committed', 'D. an answer that went while the call was ' +
          'out leaves no unit open behind it');

  // E.
  const undone = [];
  const before = stored();
  const settleThrows = await refusedWith(writeScope.checkpoint('e', {
    call: function () {
      return Promise.resolve('made');
    },
    settle: function () {
      store.set('e-1', 1);
      throw new Error('settling failed');
    },
    compensate: function (answer, error) {
      undone.push(answer + ': ' + error.message);
      return Promise.resolve();
    }
  }));
  t.check(settleThrows && settleThrows.message === 'settling failed' &&
          undone.join() === 'made: settling failed' && !store.has('e-1'),
          'E. a settle that throws is put back here and compensated there',
          JSON.stringify(undone));
  const commitFails = await refusedWith(writeScope.checkpoint('e', {
    call: function () {
      db.failing = true;
      return Promise.resolve('made');
    },
    settle: function () {
      store.set('e-2', 1);
    },
    compensate: function (answer, error) {
      db.failing = false;
      undone.push(error.errorCode);
      return Promise.resolve();
    }
  }));
  await persistence.flushMinted();
  t.check(commitFails && undone[1] === 'STS-STORE-0210' &&
          !store.has('e-2') && stored() === before,
          'E. and so is one whose own commit fails', undone.join());

  // F.
  const made = new Set();
  await Promise.all(Array.from({ length: N }, async function (_none, i) {
    const one = writeScope.begin('F ' + i, null);
    await writeScope.run(one, function () {
      store.set('f-' + i, 1);
      return refusedWith(writeScope.checkpoint('f', {
        call: async function () {
          made.add(i);
          await tick(i % 4);
        },
        settle: function () {
          store.set('f-' + i + '-settled', 1);
          if (i % 2) {
            throw new Error('the test');
          }
        },
        compensate: function () {
          made.delete(i);
        }
      }));
    });
    writeScope.end(one, 'commit');
  }));
  let wrong = 0;
  for (let i = 0; i < N; i += 1) {
    const kept = i % 2 === 0;
    wrong += made.has(i) === kept && store.has('f-' + i) &&
      store.has('f-' + i + '-settled') === kept ? 0 : 1;
  }
  t.equal(wrong, 0, 'F. of twenty operations at once, the ten that settled ' +
          'stand at both ends and the ten that did not at neither');

  // G.
  u = writeScope.begin('G', null);
  const why = writeScope.run(u, function () {
    return writeScope.insideUnit('a write');
  });
  const after = [];
  writeScope.run(u, function () {
    writeScope.afterCommit(function () {
      after.push(writeScope.insideUnit('a write'));
    });
  });
  writeScope.end(u, 'commit');
  await tick(5);
  t.check(!!why && after.length === 1 && after[0] === '' &&
          writeScope.insideUnit('a write') === '',
          'G. a write is refused while a unit is open, and neither after ' +
          'its commit nor with none', JSON.stringify([why, after]));
  log.debug("Leaving primitive().");
}

// --- H, I, K: the recorded act ---------------------------------------------

// A partner that makes, and unmakes, things.
function fakePartner() {
  log.debug("Entering fakePartner().");
  const partner = { things: new Set(), calls: 0, undo: 0, refuse: false };
  require('../persistence/remote_intents').define('test.thing', {
    title: 'A thing at a partner',
    seal: function (text) {
      return { ok: true, value: Buffer.from(text).toString('base64') };
    },
    open: function (text) {
      return Buffer.from(text, 'base64').toString();
    },
    recover: function (row, secret) {
      partner.undo += 1;
      if (partner.refuse) {
        return Promise.resolve({ retry: 'it said no' });
      }
      partner.things.delete(row.data.id || row.id);
      partner.lastSecret = secret;
      return Promise.resolve({ done: 'removed' });
    }
  });
  log.debug("Leaving fakePartner().");
  return partner;
}

function makeThing(partner, over) {
  log.debug("Entering makeThing().");
  log.debug("Leaving makeThing().");
  return require('../persistence/remote_intents').perform(Object.assign({
    kind: 'test.thing', target: 'one',
    call: async function (id) {
      partner.calls += 1;
      await tick(10);
      partner.things.add(id);
      return { outcome: 'done', data: { id: id }, secret: 's3cret' };
    },
    settle: function () {
      return 'settled';
    }
  }, over || {}));
}

// The audit rows of compensations, newest first.
function auditRows() {
  log.debug("Entering auditRows().");
  log.debug("Leaving auditRows().");
  return require('../common/audit').list().filter(function (row) {
    return row.action === 'persistence.remote-compensation';
  });
}

async function recorded(t, label) {
  log.debug("Entering recorded().");
  const intents = require('../persistence/remote_intents');
  const partner = fakePartner();
  const fine = await makeThing(partner);
  t.check(fine.ok && fine.value === 'settled' && partner.things.size === 1 &&
          !intents.list().length, label + '. a recorded act that settles ' +
          'leaves no row', JSON.stringify([fine, intents.list()]));
  const boom = await refusedWith(makeThing(partner, {
    settle: function () {
      throw new Error('not recorded');
    }
  }));
  t.check(boom && boom.message === 'not recorded' && partner.undo === 1 &&
          partner.things.size === 1 && partner.lastSecret === 's3cret' &&
          !intents.list().length && auditRows().length === 1 &&
          auditRows()[0].outcome === 'success',
          label + '. one that does not is undone at the partner at once, ' +
          'with the secret it returned, and audited',
          JSON.stringify([partner.undo, intents.list(), auditRows()]));
  const maybe = await makeThing(partner, {
    call: function () {
      return Promise.reject(new Error('the connection broke'));
    },
    settle: function (answer) {
      return answer.outcome;
    }
  });
  t.check(maybe.value === 'unknown' && partner.undo === 2,
          label + '. a call that may have arrived is recovered at once',
          JSON.stringify(maybe));
  partner.calls = 0;
  const pair = await Promise.all([makeThing(partner), makeThing(partner)]);
  t.check(partner.calls === 1 && pair.filter(function (one) {
    return one.ok;
  }).length === 1 && pair.filter(function (one) {
    return one.busy;
  }).length === 1, label + '. two at once on one target make one call, and ' +
          'the other is told it is busy', JSON.stringify(pair));
  log.debug("Leaving recorded().");
  return partner;
}

async function bounded(t, partner) {
  log.debug("Entering bounded().");
  const intents = require('../persistence/remote_intents');
  const realNow = Date.now;
  partner.refuse = true;
  partner.undo = 0;
  await refusedWith(makeThing(partner, {
    settle: function () {
      throw new Error('not recorded');
    }
  }));
  const row = intents.list()[0] || {};
  t.check(partner.undo === 1 && row.attempts === 1 &&
          row.nextAt > realNow() && row.secret === 'held',
          'I. a compensation that fails keeps its row and says when it is ' +
          'tried again', JSON.stringify(row));
  await intents.recoverDue();
  t.equal(partner.undo, 1, 'I. not before then');
  let ahead = 0;
  const waits = [];
  Date.now = function () {
    return realNow() + ahead;
  };
  try {
    for (let i = 0; i < intents.MAX_ATTEMPTS + 3; i += 1) {
      const left = intents.list()[0];
      if (left) {
        waits.push(left.nextAt - Date.now());
        ahead += left.nextAt - Date.now() + 1;
      }
      await intents.recoverDue();
    }
  } finally {
    Date.now = realNow;
  }
  const last = auditRows()[0] || {};
  t.check(partner.undo === intents.MAX_ATTEMPTS && !intents.list().length &&
          waits.every(function (one, i) {
            return i === 0 || one >= waits[i - 1];
          }) && last.outcome === 'error' &&
          last.errorCode === 'STS-STORE-0213' && last.target === 'one',
          'I. it is tried ' + intents.MAX_ATTEMPTS + ' times, further ' +
          'apart, then given up with an audit row an operator can find ' +
          '(STS-STORE-0213)', JSON.stringify([partner.undo, waits, last]));
  partner.refuse = false;
  log.debug("Leaving bounded().");
}

// --- J: a process killed ---------------------------------------------------

// Makes one act and is killed inside it: in `call` after the partner acted,
// or in `settle`, once the answer has been recorded.
async function killed(where) {
  log.debug("Entering killed(). " + where);
  await startStore();
  const partner = fakePartner();
  const die = function (id) {
    fs.writeFileSync(path.join(process.env[DIR], 'partner.json'),
                     JSON.stringify(id));
    process.kill(process.pid, 'SIGKILL');
    return new Promise(function () {});
  };
  log.debug("Leaving killed().");
  return makeThing(partner, {
    call: function (id) {
      return where === 'call' ? die(id)
        : Promise.resolve({ outcome: 'done', data: { id: id },
                            secret: 's3cret' });
    },
    settle: function (answer) {
      return die(answer.data.id);
    }
  });
}

async function afterKill(t, where) {
  log.debug("Entering afterKill().");
  const db = await startStore();
  const intents = require('../persistence/remote_intents');
  const partner = fakePartner();
  const id = JSON.parse(fs.readFileSync(path.join(process.env[DIR],
                                                  'partner.json'), 'utf8'));
  partner.things.add(id);
  const row = intents.list()[0] || {};
  t.check(intents.list().length === 1 && row.id === id &&
          row.state === (where === 'call' ? 'intended' : 'answered'),
          'J. a process killed ' + (where === 'call'
            ? 'while the call was out' : 'before it recorded the result') +
          ' leaves the intent in the store', JSON.stringify(row));
  await intents.recoverDue();
  t.equal(partner.undo, 0, 'J. another process leaves it alone while its ' +
          'lease lasts');
  const realNow = Date.now;
  Date.now = function () {
    return realNow() + intents.LEASE_MS + 1000;
  };
  // Another node, at it already.
  const held = await require('../cluster/cluster_claims').claim({
    scope: 'persistence.remote-intent', value: 'test.thing\none',
    ttlMs: 60000 });
  await intents.recoverDue();
  t.check(held.ok && partner.undo === 0, 'J. and while another node holds ' +
          'its claim', JSON.stringify([held, partner.undo]));
  await require('../cluster/cluster_claims').release(held.handle);
  await Promise.all([intents.recoverDue(), intents.recoverDue()]);
  Date.now = realNow;
  await require('../persistence/persistence').flushMinted();
  t.check(partner.undo === 1 && !partner.things.size &&
          !intents.list().length &&
          storedKeys(db, 'persistence.remoteIntents') === 0 &&
          partner.lastSecret === (where === 'call' ? '' : 's3cret'),
          'J. then it is compensated once, by two runs of the job at once, ' +
          'and the row is gone from the store',
          JSON.stringify([partner.undo, Array.from(partner.things),
                          partner.lastSecret]));
  log.debug("Leaving afterKill().");
}

// --- the children ----------------------------------------------------------

async function childMain() {
  log.debug("Entering childMain().");
  const findings = [];
  const t = {
    check: function (ok, what, detail) {
      findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
      return !!ok;
    },
    equal: function (got, wanted, what) {
      return t.check(got === wanted, what, 'expected ' +
                     JSON.stringify(wanted) + ', got ' + JSON.stringify(got));
    }
  };
  const part = process.env[PART];
  try {
    if (part === 'primitive') {
      await primitive(t);
    } else if (part === 'recorded') {
      await startStore();
      await bounded(t, await recorded(t, 'H'));
    } else if (part === 'memory') {
      await recorded(t, 'K');
    } else if (/^kill-/.test(part)) {
      await killed(part.slice(5));
    } else {
      await afterKill(t, part.slice(6));
    }
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    t.check(false, part + ' ran to its end', (e && e.stack) || e);
  }
  fs.writeFileSync(path.join(process.env[DIR], part + '.out'),
                   JSON.stringify(findings));
  log.debug("Leaving childMain().");
  process.exit(0);
}

function child(dir, part) {
  log.debug("Entering child(). " + part);
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  Object.assign(env, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal' });
  if (part !== 'memory') {
    Object.assign(env, { STS_PERSISTENCE_MODE: 'postgres',
      STS_KEYS_SOURCE: 'persisted', STS_KEYS_KEK_PROVIDER: 'file',
      STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true',
      STS_KEYS_KEK_FILE: path.join(dir, 'kek') });
  }
  env[PART] = part;
  env[DIR] = dir;
  log.debug("Leaving child().");
  return childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 300000 });
}

function run(t) {
  log.debug("Entering run().");
  const groups = [['primitive'], ['recorded'], ['memory'],
                  ['kill-call', 'after-call'],
                  ['kill-settle', 'after-settle']];
  groups.forEach(function (parts) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-checkpoint-'));
    fs.writeFileSync(path.join(dir, 'kek'),
                     nodeCrypto.randomBytes(32).toString('base64'),
                     { encoding: 'utf8', mode: 0o600 });
    parts.forEach(function (part) {
      const result = child(dir, part);
      if (/^kill-/.test(part)) {
        t.equal(result.signal, 'SIGKILL', 'J. the process was killed ' +
                'inside the act');
        return;
      }
      let findings = [];
      try {
        findings = JSON.parse(fs.readFileSync(path.join(dir, part + '.out'),
                                              'utf8'));
      } catch (e) {
        log.debug("Caught in run(): " + ((e && e.message) || e));
      }
      t.check(findings.length > 0, part + ': the child reported',
              'exit ' + result.status + ' ' +
              String(result.stderr || '').slice(-1200));
      findings.forEach(function (one) {
        t.check(one.ok, one.what, one.detail);
      });
    });
    fs.rmSync(dir, { recursive: true, force: true });
  });
  log.debug("Leaving run().");
}

if (require.main === module && process.env[PART]) {
  childMain();
}

module.exports = {
  name: 'unit_checkpoint',
  describe: 'no remote call inside an operation that has not committed ' +
            '(#1590): the checkpoint over the real persistence layer, the ' +
            'recorded act and its compensation, and a process killed in ' +
            'between',
  run: run
};
