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
//   F  each job puts its register's call inside an item: the krbtgt and
//      service-key rotations, the CA renewals, the credential signers, the
//      request-decryption keys and the signing rotation's key moves (whose
//      emergency revocations stay outside). The service-account rotation
//      does not: it pushes first and commits after, and a rollback after
//      the push would leave the destination holding a password the
//      directory does not
//   G  CONCURRENCY: thirty items of three jobs at once, every third one
//      failing: exactly the failed ones are undone
// ===========================================================================

const fs = require('fs');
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
       'pki().renewCaCertificate('],
      ['common/key_renewal.ts', 'async rotateCredentialSignersDue(',
       'credentialSigner().rotateFamilyAsync('],
      ['common/key_renewal.ts', 'async rotateEncryptionKeysDue(',
       'keys().rotateEncryptionKeys('],
      ['common/signing_rotation.ts', 'async rotate(realmId',
       'helpers.promoteGenerations(']
    ];
    sites.forEach(function (site) {
      const body = bodyOf(site[0], site[1]);
      const item = body.indexOf('writeScope.item(');
      const call = body.indexOf(site[2]);
      t.check(item > 0 && call > item,
              'F. ' + site[0] + ' calls ' + site[2].replace(/\($/, '') +
              ' inside writeScope.item()');
    });
    const rotation = bodyOf('common/signing_rotation.ts',
                            'async rotate(realmId');
    t.check(rotation.indexOf('this.revokeCompromised(') <
            rotation.indexOf('writeScope.item(') &&
            rotation.indexOf('this.endSessions(') >
            rotation.indexOf('if (!moved.ok)'),
            'F. the emergency\'s revocations and sessions ended are outside ' +
            'the signing rotation\'s unit');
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
