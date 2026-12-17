// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: registration_fold_windowed.js
//
// ===========================================================================
// SELF-REGISTRATION'S TWO DIRECTORY QUESTIONS, ASKED OF THE STORE IN A
// WINDOWED PROCESS (#1395's review, round four).
//
// On a postgres store `ldap.workerDirectory=auto` windows every process, and
// a windowed process holds no username index. So `personFoldTaken()` (is
// there a person whose name differs from this one only in case and `.`,
// `-`, `_`?) answered null, and the check was off in production; and the
// quota on registrations nobody has activated had no count to read. Both
// are now `byAttribute` questions on two keys the codec derives
// (`usernamefold`, `registrationpending`). This file holds that:
//
//   A. THE STORE'S HALF, in this process: the codec keys each `uid`'s fold
//      and a not-yet-activated status, keyed as a lookup keys them; an
//      active person carries no `registrationpending` key; the codec's list
//      of not-yet-activated statuses is the registration policy's.
//   B. THROUGH THE DIRECTORY, in a child loading it as a windowed request
//      worker over a stand-in bridge that answers `byAttribute` with the
//      real codec's keys: `Al.ice` and `al_ice` are taken by a stored
//      `alice` nobody holds in memory, `bili` beside `bill` is not; the
//      count of not-yet-activated registrations is the stored ones, capped
//      at its limit; and neither question walks a container.
//   B4. before the fold keys are complete (round seven) a miss is null,
//      not known, and the registration refuses it.
// ===========================================================================
delete process.env.CONFIG_FILE;
const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const log = require('bunyan').createLogger({
  name: 'registration_fold_windowed',
  level: process.env.LOG_LEVEL || 'info' });
const CHILD_FLAG = 'STS_TEST_REGISTRATION_FOLD_WINDOWED_CHILD';
// The questions that read a container rather than an index.
const WALKING = ['page', 'namesUnder', 'keysUnder', 'withAttribute',
                 'realmPage'];

// --- A. the store's half -----------------------------------------------------
function storeHalf(t) {
  log.debug('Entering storeHalf().');
  const codec = require('../persistence/directory_codec');
  const policy = require('../common/registration_policy');
  const key = function (attribute, value) {
    return codec.keyArgs('byAttribute', ['default', attribute, value])[2].key;
  };
  const pending = codec.indexOf({ uid: ['Al.ice'],
                                  stsregistrationstatus: ['inactive'] });
  const active = codec.indexOf({ uid: ['bob'],
                                 stsregistrationstatus: ['active'] });
  t.check(pending.valueKeys.indexOf(key('usernamefold', 'alice')) >= 0 &&
          pending.valueKeys.indexOf(key('registrationpending', '1')) >= 0,
          'A1. a uid\'s fold and a not-yet-activated status are in ' +
          'value_keys, keyed as a lookup keys them',
          JSON.stringify(pending.valueKeys));
  t.check(active.valueKeys.indexOf(key('registrationpending', '1')) < 0 &&
          active.valueKeys.indexOf(key('usernamefold', 'bob')) >= 0,
          'A2. an active person carries no registrationpending key',
          JSON.stringify(active.valueKeys));
  t.check(JSON.stringify(codec.UNACTIVATED_STATUSES) ===
          JSON.stringify(policy.UNACTIVATED_STATUSES),
          'A3. the codec\'s not-yet-activated statuses are the policy\'s',
          JSON.stringify([codec.UNACTIVATED_STATUSES,
                          policy.UNACTIVATED_STATUSES]));
  log.debug('Leaving storeHalf().');
}

// --- B. in a child, the directory as a windowed request worker -------------

// A stand-in bridge over `rows`: the shared one, except that a
// `byAttribute` is answered from the real codec's `value_keys`, so a key
// derived from an entry (no attribute of that name) is found as postgres
// finds it. Every question is counted by name.
function codecBridge(rows) {
  log.debug('Entering codecBridge().');
  const shared = require('./directory_window');
  const codec = require('../persistence/directory_codec');
  const queries = require('../persistence/directory_queries');
  const base = shared.fakeBridge(rows);
  const counts = {};
  const answer = function (name, args) {
    counts[name] = (counts[name] || 0) + 1;
    if (name !== 'byAttribute') {
      return base.query(name, args);
    }
    const wanted = codec.keyArgs('byAttribute', args.slice())[2].key;
    const limit = Number(args[3]) || 1000;
    return Array.from(rows.values()).filter(function (r) {
      return r.realm === args[0] &&
        codec.indexOf(r.attrs).valueKeys.indexOf(wanted) >= 0;
    }).sort(function (a, b) {
      return a.dn_key < b.dn_key ? -1 : (a.dn_key > b.dn_key ? 1 : 0);
    }).slice(0, limit).map(function (r) {
      return queries.rowOf(JSON.parse(JSON.stringify(r)));
    });
  };
  const bridge = {
    counts: counts,
    query: function (name, args) {
      return answer(name, args);
    },
    queryAsync: function (name, args) {
      return Promise.resolve(answer(name, args));
    },
    reset: function () {
      Object.keys(counts).forEach(function (k) {
        delete counts[k];
      });
    }
  };
  log.debug('Leaving codecBridge().');
  return bridge;
}

function throughTheDirectory(t) {
  log.debug('Entering throughTheDirectory().');
  const ldap = require('../ldap/ldap_server');
  const shared = require('./directory_window');
  const w = ldap.directoryWindow;
  t.check(!!w, 'B0. the directory is a window onto the store');
  if (!w) {
    log.debug('Leaving throughTheDirectory(). No window.');
    return;
  }
  const users = ldap.usersDn().toLowerCase();
  const rows = new Map();
  const put = function (name, status) {
    const dn = 'uid=' + name + ',' + users;
    const attrs = { uid: [name], objectclass: ['inetOrgPerson'],
                    cn: [name], sn: [name] };
    if (status) {
      attrs.stsregistrationstatus = [status];
    }
    rows.set('default\n' + dn.toLowerCase(), shared.row('default', dn, attrs));
  };
  put('alice', '');
  put('bill', '');
  put('waits1', 'inactive');
  put('waits2', 'pending-verification');
  put('waits3', 'pending-approval');
  put('done1', 'active');
  for (let i = 0; i < 200; i++) {
    put('p' + String(i).padStart(4, '0'), '');
  }
  w.residentRows('default').forEach(function (one) {
    rows.set('default\n' + one.key, { realm: 'default', dn_key: one.key,
      dn: one.entry.dn, attrs: one.entry.attributes,
      origin: one.entry.origin || null, created_at: '1', modified_at: '1' });
  });
  const bridge = codecBridge(rows);
  w.attach(bridge);
  bridge.reset();
  // THE FOLD KEYS ARE COMPLETE here (the backfill's mark seen); B4 asks
  // the same questions before it is.
  const backfill = require('../persistence/fold_index_backfill');
  const realComplete = backfill.keysComplete;
  backfill.keysComplete = function () {
    return true;
  };
  const answers = ['Al.ice', 'al_ice', 'alice', 'bili', 'a1ice', 'B.ill']
    .map(function (name) {
      return name + '=' + ldap.personFoldTaken(name);
    });
  backfill.keysComplete = function () {
    return false;
  };
  const before = ['Al.ice', 'bili'].map(function (name) {
    return name + '=' + ldap.personFoldTaken(name);
  });
  backfill.keysComplete = realComplete;
  t.check(JSON.stringify(before) === JSON.stringify(['Al.ice=true',
          'bili=null']), 'B4. before the fold keys are complete a hit is ' +
          'still a hit, and a miss is not known (null), never "free" ' +
          '(round seven: it failed open)', JSON.stringify(before));
  t.check(JSON.stringify(answers) === JSON.stringify(['Al.ice=true',
          'al_ice=true', 'alice=true', 'bili=false', 'a1ice=false',
          'B.ill=true']), 'B1. a stored person nobody holds in memory takes ' +
          'every name that differs only in case and separators, and no other',
          JSON.stringify(answers));
  const counted = [ldap.unactivatedRegistrationCount(10),
                   ldap.unactivatedRegistrationCount(2)];
  t.check(JSON.stringify(counted) === JSON.stringify([3, 2]),
          'B2. the count of registrations nobody has activated is the ' +
          'stored ones, and stops at its limit', JSON.stringify(counted));
  const walked = WALKING.reduce(function (sum, name) {
    return sum + (bridge.counts[name] || 0);
  }, 0);
  t.check(walked === 0 && (bridge.counts.byAttribute || 0) === 10,
          'B3. each question is one byAttribute, and nothing is walked',
          JSON.stringify(bridge.counts));
  log.debug('Leaving throughTheDirectory().');
}

function childMain() {
  log.debug('Entering childMain().');
  const seen = [];
  const t = {
    check: function (ok, what, detail) {
      seen.push({ ok: !!ok, what: what, detail: detail || '' });
      return !!ok;
    }
  };
  let threw = '';
  try {
    throughTheDirectory(t);
  } catch (e) {
    log.debug('Caught in childMain(): ' + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  }
  fs.writeFileSync(process.env.PROBE_OUT,
                   JSON.stringify({ seen: seen, threw: threw }));
  log.debug('Leaving childMain().');
  process.exit(0);
}

function inChild(t, minimum) {
  log.debug('Entering inChild().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-rfw-'));
  const outFile = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { PROBE_OUT: outFile,
                                               LOG_LEVEL: 'fatal' });
  env[CHILD_FLAG] = '1';
  delete env.CONFIG_FILE;
  env.STS_REQUEST_WORKER = '1';
  env.LDAP_WORKER_DIRECTORY = 'postgres-lru';
  env.STS_PERSISTENCE_MODE = 'postgres';
  env.LDAP_WORKER_CACHE_ENTRIES = '100';
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 180000 });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch (e) {
    log.debug('Caught in inChild(): ' + ((e && e.message) || e));
    t.bad('the windowed child reported nothing', 'status ' + child.status +
          ': ' + String(child.stderr || '').slice(-2000));
    log.debug('Leaving inChild(). Nothing.');
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the windowed child threw', result.threw);
  }
  t.check(result.seen.length >= minimum, 'every assertion of the windowed ' +
          'child ran', String(result.seen.length));
  log.debug('Leaving inChild().');
}

function run(t) {
  log.debug('Entering run().');
  storeHalf(t);
  inChild(t, 5);
  log.debug('Leaving run().');
}

if (require.main === module && process.env[CHILD_FLAG] === '1') {
  childMain();
}

module.exports = {
  name: 'registration_fold_windowed',
  describe: 'self-registration asks the store for a name\'s fold and for ' +
            'the count of registrations nobody has activated, in a ' +
            'windowed process (#1395, PR #2754)',
  run: run
};
