// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_job_items.js
//
// ===========================================================================
// ONE ITEM OF A MULTI-STEP JOB IS A UNIT OF ITS OWN (ASVS 5.0.0 2.3.3,
// #1590 P7, rcbj's Q6).
//
// A job stays writer 0, so one poison item loses only itself (*No lost
// revocations*), and an item of several steps is `writeScope.item()`:
//
//   A  an item that throws after writing is undone, and the throw reaches
//      the job as before
//   B  an item that answers `{ ok: false }` after writing is undone, and
//      its answer reaches the job
//   C  an item that succeeds commits
//   D  an item the store rolls back (it wrote on top of a unit that was
//      rolled back) answers `{ ok: false }` with the cascade's code, and
//      the job goes on
//   E  units switched off: an item runs as plain code
//   F  the krbtgt and service-key rotations and the CA renewals put their
//      register's call inside an item. The rotations of a REALM'S KEY SET
//      do not (signing, credential signers, request decryption): a key set
//      is no unit's write, so an item would claim an undo it cannot do. Nor
//      does the service-account rotation: it pushes first and commits after
//   H  THE REAL ROTATIONS, REFUSED, in a child process over an ldif store:
//      a krbtgt rotation that made its entry and could not store the key
//      leaves no entry, and the next one works; a signing rotation is one
//      proposal of the whole set (#2781), refused it throws and moves
//      nothing, and the next rotation moves every key
//   G  CONCURRENCY: thirty items of three jobs at once, every third one
//      failing: exactly the failed ones are undone
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'unit_job_items',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function bodyOf(file, start) {
  log.debug("Entering bodyOf(). " + file);
  const src = fs.readFileSync(path.join(ROOT, file), 'utf8');
  const at = src.indexOf(start);
  log.debug("Leaving bodyOf().");
  return at < 0 ? '' : src.slice(at, at + 6000);
}

// A store of this file's own, its writes remembered as the facades' are.
function makeStore(scope) {
  log.debug("Entering makeStore().");
  const held = new Map();
  scope.setApplier('j', function (id, image) {
    if (image === undefined) {
      held.delete(id);
    } else {
      held.set(id, image);
    }
  });
  log.debug("Leaving makeStore().");
  return {
    get: function (key) {
      return held.get(key);
    },
    set: function (key, value) {
      scope.remember('j', key, held.has(key) ? held.get(key) : undefined);
      held.set(key, value);
      scope.wrote('j', key);
    }
  };
}

// H, in the child.
async function childMain() {
  log.debug("Entering childMain().");
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    require('../common/protocol_stack');
    const realms = require('../common/realms');
    const helpers = require('../common/helpers');
    const keystore = require('../common/keystore');
    const errorCodes = require('../common/error_codes');
    const personKeys = require('../kerberos/krb5_person_keys');
    const krbtgt = require('../kerberos/krb5_krbtgt_rotation');
    const signing = require('../common/signing_rotation');
    await require('../persistence/persistence').start();
    const entry = function () {
      return personKeys.currentDirectory()
        .readService(personKeys.krbtgtIdentifier()) ? 1 : 0;
    };
    await realms.run(realms.DEFAULT_REALM, async function () {
      const hooks = personKeys.currentDirectory();
      const write = hooks.writeService;
      const before = entry();
      hooks.writeService = function () {
        return false;
      };
      const refused = await krbtgt.rotate('default', { reason: 'the test' });
      hooks.writeService = write;
      check(refused.ok === false && entry() === before,
            'H. a krbtgt rotation that could not store its key leaves no ' +
            'entry behind', JSON.stringify([refused.errors, before, entry()]));
      const done = await krbtgt.rotate('default', { reason: 'the test' });
      check(done.ok === true && entry() === before + 1,
            'H. and the next one makes it', JSON.stringify(
              [done.ok, done.errors, entry()]));

      const keysNow = function () {
        return helpers.stsKeysFor.of('default');
      };
      const kid = function () {
        return helpers.refreshTokenKeysFor(keysNow()).secretKid;
      };
      const was = kid();
      const generationOf = function () {
        return Number(keysNow().generations &&
                      keysNow().generations.generation) || 0;
      };
      // Every move of a key set is proposed through the keystore (#1392's
      // `proposeKeySet()`, which ends in `replaceKeySet()` inside the
      // module). A rotation is ONE proposal since #2781 — the refresh-token
      // keys and every promotion on one copy — and it is refused here.
      const replace = keystore.proposeKeySet;
      const units = function () {
        return helpers.signingUnitsOf(keysNow()).map(function (u) {
          return u.unit + '=' + u.kid;
        }).join(',');
      };
      // Behind the next-key mint a new set starts in the background.
      await helpers.ensureNextGenerations('default', {});
      const unitsWere = units();
      const generationWas = generationOf();
      let calls = 0;
      const whys = [];
      // Only the rotation's offer: a next-key mint the new set started in
      // the background goes through.
      keystore.proposeKeySet = function (_realm, _keys, why) {
        if (!/rotation of/.test(String(why))) {
          return replace.apply(this, arguments);
        }
        calls += 1;
        whys.push(String(why));
        return Promise.resolve({ ok: false, reason: 'the test' });
      };
      let threw = null;
      try {
        await signing.rotate('default', { reason: 'the test' });
      } catch (e) {
        log.debug("Caught in childMain(): " + ((e && e.message) || e));
        threw = e;
      } finally {
        keystore.proposeKeySet = replace;
      }
      const between = kid();
      check(threw && errorCodes.codeOf(threw) === 'STS-KEYS-0063' &&
            calls === 1 && /refresh-token keys/.test(whys[0] || '') &&
            kid() === was && units() === unitsWere &&
            generationOf() === generationWas,
            'H. a signing rotation is one proposal, and refused it moves ' +
            'nothing: the refresh-token keys and every unit keep their keys ' +
            '(#2781)',
            JSON.stringify([String(threw), calls, was, kid(), whys,
                            generationWas, generationOf()]));
      const generation = generationOf();
      const again = await signing.rotate('default', { reason: 'the test' });
      check(again.rotated.length > 1 && generationOf() > generation &&
            kid() !== between, 'H. and the next rotation moves every key',
            JSON.stringify([again.rotated.length, generation,
                            generationOf()]));
    });
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    check(false, 'the child threw', e && e.stack);
  }
  fs.writeSync(1, '\nRESULT ' + JSON.stringify(out) + '\n');
  log.debug("Leaving childMain().");
  process.exit(0);
}

function realRotations(t) {
  log.debug("Entering realRotations().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-uji-'));
  const child = childProcess.spawnSync(process.execPath, [__filename], {
    env: Object.assign({}, process.env, { UNIT_JOB_ITEMS_CHILD: '1',
      STS_PERSISTENCE_MODE: 'ldif', STS_PERSISTENCE_DATA_DIR: dir,
      STS_PERSISTENCE_WRITE_DELAY: '0' }),
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 180000 });
  fs.rmSync(dir, { recursive: true, force: true });
  const line = /RESULT (.*)/.exec(child.stdout || '');
  const rows = line ? JSON.parse(line[1]) : [];
  rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.equal(rows.length, 4, 'H. every assertion of the child ran',
          String(child.stderr || '').slice(-500));
  log.debug("Leaving realRotations().");
}

async function run(t) {
  log.debug("Entering run().");
  const scope = require('../persistence/write_scope');
  const realms = require('../common/realms');
  await realms.run(realms.DEFAULT_REALM, async function () {
    const store = makeStore(scope);

    // A. A THROW.
    store.set('a', 'before');
    let thrown = null;
    try {
      await scope.item('A', async function () {
        store.set('a', 'half');
        await Promise.resolve();
        throw new Error('the second step failed');
      });
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      thrown = e;
    }
    t.check(thrown && /second step/.test(thrown.message) &&
            store.get('a') === 'before',
            'A. an item that throws after writing is undone, and its throw ' +
            'reaches the job', String(store.get('a')));

    // B. A REFUSAL.
    store.set('b', 'before');
    const refused = await scope.item('B', function () {
      store.set('b', 'half');
      return { ok: false, errors: ['the key could not be stored'] };
    });
    t.check(refused.ok === false && store.get('b') === 'before',
            'B. an item that answers { ok: false } after writing is undone',
            JSON.stringify(refused) + ' ' + store.get('b'));

    // C. A SUCCESS.
    const done = await scope.item('C', function () {
      store.set('c', 'after');
      return { ok: true, kvno: 2 };
    });
    t.check(done.ok && done.kvno === 2 && store.get('c') === 'after',
            'C. an item that succeeds commits', JSON.stringify(done));

    // D. ROLLED BACK BY THE STORE.
    store.set('d', 'before');
    const first = scope.begin('D the unit underneath', null);
    scope.run(first, function () {
      store.set('d', 'underneath');
    });
    const onTop = scope.item('D', function () {
      store.set('d', 'on top');
      return { ok: true };
    });
    scope.end(first, 'abort', 'the test');
    const cascaded = await onTop;
    t.check(cascaded.ok === false && cascaded.code === 'STS-STORE-0194' &&
            store.get('d') === 'before',
            'D. an item the store rolls back answers { ok: false } with ' +
            'the cascade\'s code, and does not reject',
            JSON.stringify(cascaded) + ' ' + store.get('d'));

    // E. UNITS OFF.
    const config = require('../common/config');
    let off = null;
    try {
      config.setOverride('persistence.atomicUnits', false);
      store.set('e', 'before');
      off = await scope.item('E', function () {
        store.set('e', 'half');
        return { ok: false };
      });
    } finally {
      config.setOverride('persistence.atomicUnits', true);
    }
    t.check(off && off.ok === false && store.get('e') === 'half',
            'E. with units off an item is plain code, as before',
            String(store.get('e')));

    // F. THE JOBS.
    const sites = [
      ['kerberos/krb5_krbtgt_rotation.ts', 'async rotate(realmId',
       'keys().rotateKrbtgt('],
      ['kerberos/krb5_krbtgt_rotation.ts', 'async rotateServicesDue(',
       'keys().rotateServicePrincipal('],
      ['common/key_renewal.ts', 'async renewCasDue(',
       'pki().renewCaCertificate(']
    ];
    sites.forEach(function (site) {
      const body = bodyOf(site[0], site[1]);
      const item = body.indexOf('writeScope.item(');
      const call = body.indexOf(site[2]);
      t.check(item > 0 && call > item,
              'F. ' + site[0] + ' calls ' + site[2].replace(/\($/, '') +
              ' inside writeScope.item()');
    });
    const around = function (file, start, call) {
      const body = bodyOf(file, start);
      return body.slice(0, body.indexOf(call)).slice(-300);
    };
    t.check([around('common/signing_rotation.ts', 'async rotate(realmId',
                    'helpers.rotateKeySet('),
             around('common/key_renewal.ts',
                    'async rotateCredentialSignersDue(',
                    'credentialSigner().rotateFamiliesAsync('),
             around('common/key_renewal.ts', 'async rotateEncryptionKeysDue(',
                    'keys().rotateEncryptionKeys(')].every(function (body) {
      return body && body.indexOf('writeScope.item(') < 0;
    }), 'F. the rotations of a realm\'s key set are not items');
    t.check(bodyOf('common/service_account_rotation.ts',
                   'async rotateOne(').indexOf('writeScope.item(') < 0,
            'F. the service-account rotation is not an item: its push ' +
            'goes first and cannot be taken back');

    // G. THIRTY ITEMS AT ONCE.
    const N = 30;
    let release = null;
    const gate = new Promise(function (resolve) {
      release = resolve;
    });
    const runs = [];
    for (let i = 0; i < N; i += 1) {
      store.set('g' + i, 'before');
      runs.push(scope.item('G ' + i, async function () {
        await gate;
        store.set('g' + i, 'step one');
        await Promise.resolve();
        if (i % 3 === 0) {
          return { ok: false, errors: ['refused'] };
        }
        store.set('g' + i, 'after');
        return { ok: true };
      }));
    }
    release();
    await Promise.all(runs);
    const wrong = [];
    for (let i = 0; i < N; i += 1) {
      const want = i % 3 === 0 ? 'before' : 'after';
      if (store.get('g' + i) !== want) {
        wrong.push(i + '=' + store.get('g' + i));
      }
    }
    t.check(!wrong.length, 'G. of thirty items raced, exactly the failed ' +
            'ones were undone', wrong.join(', '));
  });
  realRotations(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_job_items',
  describe: 'one item of a multi-step job is a unit of its own (#1590 P7): ' +
            'a throw or a refusal undoes what it wrote, a store rollback ' +
            'answers { ok: false }, and each rotation and renewal job puts ' +
            'its register\'s call inside one',
  run: run
};

if (process.env.UNIT_JOB_ITEMS_CHILD === '1') {
  childMain();
}
