// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: write_scope_bounds.js
//
// ===========================================================================
// THE WRITE SCOPE HOLDS ONLY WHAT A SAVE STILL OWES, IS BOUNDED, AND PUTS
// BACK THE RIGHT VALUE WHEN REQUESTS INTERLEAVE (#2483).
//
// `persistence/write_scope.js` (#2454) keeps, per key, the value each
// request replaced and which request wrote it last. Four things are held
// here, each in a child process of its own because the scope is one module
// per process and `tests/run.js` loads every test into one:
//
// A. The scope alone, with an applier over a plain Map: a write with no
//    request keeps nothing; two requests on one key with the earlier
//    refused; a background write in between; requests interleaved across
//    turns, started together on one barrier, half of them refused in a
//    scrambled order; a commit that keeps a later write's image; a key
//    another save has sent, skipped and then released; the bound, which
//    degrades a request to the #1590 behaviour and still refuses it.
// B. The minted journal discarded unwritten — minted state not persisted
//    (development on a database store), and no key-encryption key — frees
//    every frame, owner and writer stamp, however many writes were made.
// C. A minted key held by a save in flight is not put back by another
//    kind's rollback, and is released when that save commits.
// D. A directory entry put back through `restoreLocal()` moves the group
//    index with it (the `touchDirectory()` path).
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'write_scope_bounds',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD_FLAG = 'STS_WRITE_SCOPE_BOUNDS_CHILD';

function recordingHarness() {
  log.debug("Entering recordingHarness().");
  const seen = [];
  function check(condition, what, detail) {
    log.debug("Entering check().");
    seen.push({ ok: !!condition, what: what,
                detail: detail === undefined ? '' : String(detail) });
    log.debug("Leaving check().");
    return !!condition;
  }
  log.debug("Leaving recordingHarness().");
  return { log: log, seen: seen, check: check };
}

function nextTurn() {
  log.debug("Entering nextTurn().");
  log.debug("Leaving nextTurn().");
  return new Promise(function (resolve) {
    setImmediate(resolve);
  });
}

// One request's write of a key of kind `x`, as a store facade makes it:
// the image first, then the mutation, then the note.
function put(scope, store, key, value) {
  log.debug("Entering put().");
  scope.remember('x', key, store.has(key) ? store.get(key) : undefined);
  store.set(key, value);
  scope.wrote('x', key);
  log.debug("Leaving put().");
}

async function theScope(t) {
  log.debug("Entering theScope().");
  const scope = require('../persistence/write_scope');
  const store = new Map();
  const applied = [];
  scope.setApplier('x', function (id, image) {
    applied.push(id);
    if (image === undefined) {
      store.delete(id);
    } else {
      store.set(id, image);
    }
  });
  scope.setApplier('y', function (id, image) {
    store.set('y:' + id, image);
  });

  // A1. A write no request makes keeps nothing.
  for (let i = 0; i < 5000; i += 1) {
    scope.wrote('x', 'background-' + i);
  }
  t.check(scope.stats().owners === 0 && scope.stats().frames === 0,
          'A1. five thousand writes with no request hold no owner and no ' +
          'frame', JSON.stringify(scope.stats()));

  // A2. Two requests on one key, the earlier refused: the later value
  // survives, and its own refusal then restores the original.
  store.set('k', 'orig');
  const early = scope.record();
  const late = scope.record();
  scope.run(early, function () {
    put(scope, store, 'k', 'early');
  });
  scope.run(late, function () {
    put(scope, store, 'k', 'late');
  });
  applied.length = 0;
  scope.rollback(early.id);
  t.check(store.get('k') === 'late' && applied.length === 0,
          'A2. the earlier request refused leaves the later value',
          store.get('k'));
  scope.rollback(late.id);
  t.check(store.get('k') === 'orig',
          'A2. and the later one refused restores what was there before ' +
          'both, not the earlier request\'s value', store.get('k'));
  t.check(scope.stats().frames === 0 && scope.stats().owners === 0,
          'A2. nothing is held after both', JSON.stringify(scope.stats()));

  // A3. A background write between: the request no longer owns the key,
  // so its refusal does not put its image over the background value, and
  // nothing is left behind.
  store.set('b', 'orig');
  const before = scope.record();
  scope.run(before, function () {
    put(scope, store, 'b', 'request');
  });
  store.set('b', 'job');
  scope.wrote('x', 'b');
  scope.rollback(before.id);
  t.check(store.get('b') === 'job',
          'A3. a background write after the request keeps its value',
          store.get('b'));
  t.check(scope.stats().frames === 0 && scope.stats().owners === 0,
          'A3. and the stolen key holds nothing once its frame is gone',
          JSON.stringify(scope.stats()));

  // A4. Requests interleaved across turns, started together. Each writes
  // three of ten keys with a turn between; the odd ones are refused in a
  // scrambled order. Each key must end at the value of the LAST surviving
  // writer, or its original.
  const KEYS = 10;
  const WRITERS = 24;
  for (let k = 0; k < KEYS; k += 1) {
    store.set('i' + k, 'orig-' + k);
  }
  let open = null;
  const barrier = new Promise(function (resolve) {
    open = resolve;
  });
  const order = [];
  const recs = [];
  const runs = [];
  for (let w = 0; w < WRITERS; w += 1) {
    const rec = scope.record();
    recs.push(rec);
    runs.push(scope.run(rec, async function () {
      await barrier;
      for (let j = 0; j < 3; j += 1) {
        const key = 'i' + ((w * 7 + j * 3) % KEYS);
        put(scope, store, key, 'w' + w);
        order.push({ key: key, w: w });
        await nextTurn();
      }
    }));
  }
  open();
  await Promise.all(runs);
  const refuse = [];
  for (let w = 1; w < WRITERS; w += 2) {
    refuse.push(w);
  }
  // Scrambled, deterministically: 1, 23, 3, 21, ...
  const scrambled = [];
  while (refuse.length) {
    scrambled.push(refuse.shift());
    if (refuse.length) {
      scrambled.push(refuse.pop());
    }
  }
  scrambled.forEach(function (w) {
    scope.rollback(recs[w].id);
  });
  const expected = new Map();
  for (let k = 0; k < KEYS; k += 1) {
    expected.set('i' + k, 'orig-' + k);
  }
  order.forEach(function (one) {
    if (one.w % 2 === 0) {
      expected.set(one.key, 'w' + one.w);
    }
  });
  const wrong = [];
  expected.forEach(function (value, key) {
    if (store.get(key) !== value) {
      wrong.push(key + '=' + store.get(key) + ' wanted ' + value);
    }
  });
  t.check(wrong.length === 0,
          'A4. ' + WRITERS + ' requests interleaved across turns, half ' +
          'refused out of order: every key holds its last surviving ' +
          'writer\'s value', wrong.join('; '));
  // The survivors commit: a save that read everything releases it all.
  const allTaken = scope.takePosition();
  for (let k = 0; k < KEYS; k += 1) {
    scope.releaseKey('x', 'i' + k, allTaken);
  }
  t.check(scope.stats().frames === 0 && scope.stats().owners === 0,
          'A4. the survivors\' commit leaves nothing held',
          JSON.stringify(scope.stats()));

  // A5. A commit releases only what it read. A write after the take keeps
  // its frame, and its refusal restores the committed value.
  store.set('p', 'orig');
  const first = scope.record();
  scope.run(first, function () {
    put(scope, store, 'p', 'first');
  });
  const taken = scope.takePosition();
  const second = scope.record();
  scope.run(second, function () {
    put(scope, store, 'p', 'second');
  });
  scope.releaseKey('x', 'p', taken);
  t.check(scope.stats().frames === 1 && scope.owner('x', 'p') === second.id,
          'A5. the save that read "first" keeps the frame and the owner of ' +
          'the write made after it', JSON.stringify(scope.stats()));
  scope.rollback(second.id);
  t.check(store.get('p') === 'first',
          'A5. and that write refused goes back to the committed value, ' +
          'not to the value before the commit', store.get('p'));

  // A6. A key another save has sent is not put back; the failing save's
  // own keys are.
  let sent = new Set(['b2']);
  scope.setBusy('x', function () {
    return function (id) {
      return sent.has(id);
    };
  });
  store.set('a2', 'orig');
  store.set('b2', 'orig');
  const cross = scope.record();
  scope.run(cross, function () {
    put(scope, store, 'a2', 'new');
    put(scope, store, 'b2', 'new');
  });
  const skippedBefore = scope.stats().skipped;
  scope.rollback(cross.id, { kind: 'y', own: new Set() });
  t.check(store.get('a2') === 'orig' && store.get('b2') === 'new',
          'A6. a rollback of another kind leaves the key another save has ' +
          'sent, and restores the rest', store.get('a2') + ' ' +
          store.get('b2'));
  t.check(scope.stats().skipped === skippedBefore + 1,
          'A6. and counts it (STS-STORE-0188)',
          String(scope.stats().skipped));
  scope.releaseKey('x', 'b2', scope.takePosition());
  t.check(scope.stats().frames === 0,
          'A6. that save\'s commit releases the frame it left',
          JSON.stringify(scope.stats()));
  sent = new Set(['c2']);
  store.set('c2', 'orig');
  const ownSave = scope.record();
  scope.run(ownSave, function () {
    put(scope, store, 'c2', 'new');
  });
  scope.rollback(ownSave.id, { kind: 'x', own: new Set(['x\u0000c2']) });
  t.check(store.get('c2') === 'orig',
          'A6. a key in the failing save itself is always put back',
          store.get('c2'));
  scope.setBusy('x', null);

  // A7. The bound. A request that would pass it is degraded: it keeps no
  // frame, stamps nothing, and a value the store drops still refuses it.
  const filler = scope.record();
  scope.run(filler, function () {
    for (let i = 0; i < scope.MAX_FRAMES; i += 1) {
      scope.remember('x', 'fill-' + i, undefined);
    }
  });
  const over = scope.record();
  let stampedBefore = -1;
  let stampedAfter = -1;
  scope.run(over, function () {
    scope.wrote('x', 'over-old');
    stampedBefore = scope.currentId();
    put(scope, store, 'over-new', 'v');
    stampedAfter = scope.currentId();
  });
  const st = scope.stats();
  t.check(st.overflows === 1 && st.frames === scope.MAX_FRAMES,
          'A7. past the bound the request is degraded once and holds no ' +
          'frame (STS-STORE-0187)', JSON.stringify(st));
  t.check(stampedBefore === over.id && stampedAfter === 0 &&
          scope.writerOf(over.id) === 0,
          'A7. its stamps read as no request\'s once degraded, so its rows ' +
          'take the one-by-one path', stampedBefore + ' ' + stampedAfter);
  scope.dropped('x', 'over-new', 'the degraded value', scope.takePosition());
  t.check(scope.lostFor(over).length === 1,
          'A7. and a value the store drops still refuses it',
          JSON.stringify(scope.lostFor(over)));
  scope.rollback(filler.id);
  t.check(scope.stats().frames === 0 && scope.stats().owners === 0,
          'A7. the filler put back frees the bound',
          JSON.stringify(scope.stats()));
  log.debug("Leaving theScope().");
}

function mintedDriver(hold) {
  log.debug("Entering mintedDriver().");
  log.debug("Leaving mintedDriver().");
  return {
    origin: function () {
      return 'write-scope-bounds';
    },
    loadMinted: function () {
      return Promise.resolve([]);
    },
    saveMinted: function () {
      return hold ? hold() : Promise.resolve({});
    }
  };
}

async function theMintedJournal(t) {
  log.debug("Entering theMintedJournal().");
  const config = require('../common/config');
  const realms = require('../common/realms');
  const keystore = require('../common/keystore');
  const minted = require('../persistence/persistence_minted');
  const scope = require('../persistence/write_scope');
  const sessions = realms.map({ persist: 'test.scope_bounds.sessions' });

  // B1. Development on a database store: the journal is discarded at every
  // flush, and the scope with it.
  config.setOverride('persistence.minted', false);
  minted.reset();
  minted.setDriver(mintedDriver(null), 'postgres');
  for (let round = 0; round < 20; round += 1) {
    const recs = [];
    for (let i = 0; i < 100; i += 1) {
      recs.push(scope.record());
    }
    recs.forEach(function (rec, i) {
      scope.run(rec, function () {
        sessions.set('s-' + round + '-' + i, { user: 'u' + i });
        sessions.set('shared', { round: round, i: i });
      });
    });
    await minted.flush();
  }
  const afterOff = scope.stats();
  const writersOff = minted.status().scope;
  t.check(afterOff.frames === 0 && afterOff.owners === 0 &&
          writersOff && writersOff.writers === 0,
          'B1. two thousand requests\' minted writes with minted state not ' +
          'persisted leave no frame, owner or writer stamp',
          JSON.stringify(writersOff));

  // B2. No key-encryption key: the same. A keystore that has started and
  // found no key is the state this branch is for; the start itself is
  // tests/keystore.js's, so it is stood in for here.
  config.setOverride('global.mode', 'product');
  config.setOverride('persistence.minted', true);
  keystore.reset();
  const realStarted = keystore.hasStarted;
  keystore.hasStarted = function () {
    return true;
  };
  minted.reset();
  minted.setDriver(mintedDriver(null), 'postgres');
  for (let i = 0; i < 500; i += 1) {
    scope.run(scope.record(), function () {
      sessions.set('k-' + i, { user: 'u' + i });
    });
  }
  t.check(scope.stats().frames > 0,
          'B2. the writes held frames while journalled',
          JSON.stringify(scope.stats()));
  await minted.flush();
  t.check(scope.stats().frames === 0 && scope.stats().owners === 0 &&
          minted.status().scope.writers === 0,
          'B2. with no key to seal under, the discarded journal frees them',
          JSON.stringify(minted.status().scope));
  keystore.hasStarted = realStarted;
  config.clearOverride('global.mode');
  config.clearOverride('persistence.minted');
  minted.reset();
  log.debug("Leaving theMintedJournal().");
}

async function theHeldMintedKey(t, dir) {
  log.debug("Entering theHeldMintedKey().");
  const nodeCrypto = require('crypto');
  const config = require('../common/config');
  const realms = require('../common/realms');
  const keystore = require('../common/keystore');
  const minted = require('../persistence/persistence_minted');
  const scope = require('../persistence/write_scope');
  const kekFile = path.join(dir, 'kek');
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
  config.setOverride('global.mode', 'product');
  config.setOverride('persistence.minted', true);
  let release = null;
  const gate = new Promise(function (resolve) {
    release = resolve;
  });
  minted.reset();
  minted.setDriver(mintedDriver(function () {
    return gate.then(function () {
      return {};
    });
  }), 'postgres');
  const tokens = realms.map({ persist: 'test.scope_bounds.tokens' });
  tokens.set('held', 'stored');
  release();
  await minted.flush();
  // The next save waits at the driver, holding the key.
  let open = null;
  const second = new Promise(function (resolve) {
    open = resolve;
  });
  minted.reset();
  minted.setDriver(mintedDriver(function () {
    return second.then(function () {
      return {};
    });
  }), 'postgres');
  const rec = scope.record();
  scope.run(rec, function () {
    tokens.set('held', 'request');
  });
  const flight = minted.flush();
  await nextTurn();
  await nextTurn();
  const skippedBefore = scope.stats().skipped;
  // The request's directory row failed: its own save is the directory's.
  scope.rollback(rec.id, { kind: 'd', own: new Set() });
  t.check(tokens.get('held') === 'request',
          'C1. a minted key in a save already sent is not put back by the ' +
          'directory\'s rollback, so memory agrees with what will commit',
          String(tokens.get('held')));
  t.check(scope.stats().skipped === skippedBefore + 1,
          'C1. and it is counted as left to that save',
          String(scope.stats().skipped));
  open();
  await flight;
  t.check(scope.stats().frames === 0,
          'C1. that save\'s commit releases the frame it was left',
          JSON.stringify(scope.stats()));
  config.clearOverride('global.mode');
  config.clearOverride('persistence.minted');
  minted.reset();
  keystore.reset();
  delete process.env.STS_KEYS_SOURCE;
  delete process.env.STS_KEYS_KEK_PROVIDER;
  delete process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS;
  delete process.env.STS_KEYS_KEK_FILE;
  log.debug("Leaving theHeldMintedKey().");
}

async function theDirectoryIndexes(t) {
  log.debug("Entering theDirectoryIndexes().");
  const persistence = require('../persistence/persistence');
  let hooks = null;
  const install = persistence.setDirectory;
  persistence.setDirectory = function (given) {
    hooks = given;
    return install.call(persistence, given);
  };
  const ldap = require('../ldap/ldap_server');
  persistence.setDirectory = install;
  const before = ldap.groupsOfUser('alice');
  const group = before.groups[0];
  if (!t.check(!!hooks && !!group,
               'D. the directory\'s hooks and a group alice is in',
               JSON.stringify(before.groups.map(function (g) {
                 return g.dn;
               })))) {
    log.debug("Leaving theDirectoryIndexes(). Nothing to test.");
    return;
  }
  let key = null;
  let entry = null;
  hooks.realmEntries('default').forEach(function (row) {
    if (row.entry && row.entry.dn === group.dn) {
      key = row.key;
      entry = row.entry;
    }
  });
  const aliceDn = String(before.dn).toLowerCase();
  const without = JSON.parse(JSON.stringify(entry));
  Object.keys(without.attributes).forEach(function (name) {
    if (/^(member|uniquemember)$/i.test(name)) {
      without.attributes[name] = without.attributes[name]
        .filter(function (value) {
          return String(value).toLowerCase().replace(/\s+/g, '') !==
            aliceDn.replace(/\s+/g, '');
        });
    }
  });
  hooks.restoreLocal('default', key, JSON.stringify(without));
  const after = ldap.groupsOfUser('alice').groups.map(function (g) {
    return g.dn;
  });
  t.check(after.indexOf(group.dn) < 0,
          'D. a group put back without alice is no longer one of her ' +
          'groups: the index followed the undo', after.join(', '));
  hooks.restoreLocal('default', key, JSON.stringify(entry));
  const again = ldap.groupsOfUser('alice').groups.map(function (g) {
    return g.dn;
  });
  t.check(again.indexOf(group.dn) >= 0,
          'D. and put back with her, it is again', again.join(', '));
  log.debug("Leaving theDirectoryIndexes().");
}

async function childMain() {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
  const out = process.env.PROBE_OUT;
  const part = process.env.PROBE_PART;
  const t = recordingHarness();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-scope-'));
  let threw = '';
  try {
    if (part === 'scope') {
      await theScope(t);
    } else if (part === 'minted') {
      await theMintedJournal(t);
      await theHeldMintedKey(t, dir);
    } else {
      await theDirectoryIndexes(t);
    }
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch (rmErr) {
      log.debug("Caught in childMain(): " +
                ((rmErr && rmErr.message) || rmErr));
    }
  }
  fs.writeFileSync(out, JSON.stringify({ seen: t.seen, threw: threw }));
  log.debug("Leaving childMain().");
  process.exit(0);
}

function runPart(t, part, least) {
  log.debug("Entering runPart(). " + part);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-scope-out-'));
  const outFile = path.join(dir, 'out.json');
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  Object.assign(env, { PROBE_OUT: outFile, PROBE_PART: part,
                       LOG_LEVEL: 'fatal' });
  env[CHILD_FLAG] = '1';
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 180000 });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch (e) {
    log.debug("Caught in runPart(): " + ((e && e.message) || e));
    t.bad(part + ': the child process reported nothing',
          'status ' + child.status + ', signal ' + child.signal + ': ' +
          String(child.stderr || '').slice(-2000));
    log.debug("Leaving runPart().");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad(part + ': the child process threw', result.threw);
  }
  t.check(result.seen.length >= least,
          part + ': every assertion ran',
          String(result.seen.length) + ' assertion(s) recorded');
  log.debug("Leaving runPart().");
}

function run(t) {
  log.debug("Entering run().");
  runPart(t, 'scope', 17);
  runPart(t, 'minted', 6);
  runPart(t, 'directory', 3);
  log.debug("Leaving run().");
}

if (require.main === module && process.env[CHILD_FLAG] === '1') {
  log.debug("Running a write-scope part as a child process.");
  childMain();
}

module.exports = {
  name: 'write_scope_bounds',
  describe: 'the write scope frees what a save no longer owes, is bounded, ' +
            'skips a key another save has sent, and puts back the right ' +
            'value when requests interleave (#2483)',
  run: run
};
