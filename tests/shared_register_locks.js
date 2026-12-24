// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: shared_register_locks.js
//
// ===========================================================================
// ONE CHANGE AT A TIME WHERE THE STORE IS SHARED, in process, over a double
// of the cluster's claims (`holder_lock_cluster.js` holds the lock itself):
//
//   1. a device key being registered on another node is waited for, then
//      refused as busy (STS-DEVICE-0055) and nothing is registered; once the
//      other is done the key it stored is seen, and refused for that;
//   2. a change of a realm's policies likewise (STS-XACML-0356), and one
//      made with the lock free is made;
//   3. a store that cannot be asked refuses both, and changes nothing;
//   4. alone, a policy change is answered at once and takes no lock.
// ===========================================================================

require('../ldap/ldap_server');
const nodeCrypto = require('crypto');
const HttpStatus = require('../common/http_status');
const HolderLock = require('../common/holder_lock');
const devices = require('../common/devices');
const errorCodes = require('../common/error_codes');
const ldap = require('../ldap/ldap_server');
const store = require('../xacml/xacml_store');
const XacmlAdmin = require('../xacml/xacml_admin');

const log = require('bunyan').createLogger({ name: 'shared_register_locks',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = process.pid + '-' + Date.now().toString(36);

// The cluster's claims, and a lock over them of the kind given.
function lockOver(claims, scope, codes) {
  log.debug("Entering lockOver(). " + scope);
  const say = function () {
    return 'Not now.';
  };
  const lock = HolderLock.create({
    claims: function () {
      return claims;
    },
    persistence: function () {
      return { clusterStore: function () { return true; },
               syncNow: function () { return Promise.resolve(); },
               writeGeneration: function () {
                 return { directory: 1, minted: 1 };
               },
               commitThrough: function () { return Promise.resolve([]); } };
    },
    now: Date.now
  }, { scope: scope, ttlMs: 60000, safetyMs: 5000, waitMs: 300,
       status: HttpStatus.CONFLICT,
       codes: codes, says: { busy: say, store: say } });
  log.debug("Leaving lockOver().");
  return lock;
}

function claimsDouble() {
  log.debug("Entering claimsDouble().");
  const rows = new Map();
  const claims = {
    rows: rows, broken: false, taken: 0,
    claim: function (o) {
      if (claims.broken) {
        return Promise.resolve({ ok: false, reason: 'store', why: 'away' });
      }
      const key = o.scope + '|' + (o.realm || '') + '|' + o.value;
      if (rows.has(key)) {
        return Promise.resolve({ ok: false, reason: 'used' });
      }
      claims.taken += 1;
      rows.set(key, claims.taken);
      return Promise.resolve({ ok: true, handle: { key: key } });
    },
    release: function (handle) {
      return Promise.resolve(rows.delete(handle.key));
    }
  };
  log.debug("Leaving claimsDouble().");
  return claims;
}

function jwk() {
  log.debug("Entering jwk().");
  log.debug("Leaving jwk().");
  return nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    .publicKey.export({ format: 'jwk' });
}

async function theDevices(t) {
  log.debug("Entering theDevices().");
  const claims = claimsDouble();
  const lock = lockOver(claims, 'devices.key', { busy: 'STS-DEVICE-0055',
    store: 'STS-DEVICE-0056', commit: 'STS-DEVICE-0057' });
  const Devices = devices.Devices;
  const here = new Devices(Object.assign(Devices.defaultDeps(),
                                         { keyLock: lock }));
  const names = ['srl-a-' + STAMP, 'srl-b-' + STAMP];
  names.forEach(function (name) {
    ldap.createUser(name, { invent: false });
  });
  const key = jwk();
  const spec = function (owner) {
    log.debug("Entering spec().");
    log.debug("Leaving spec().");
    return { owner: owner, label: 'srl', platform: 'linux',
             keys: [{ kind: 'jwk', value: key }] };
  };
  // Another node holds everything this registration needs.
  let release = null;
  const elsewhere = here.underLock(here.lockedByCreate(spec(names[0])),
    function () {
      return new Promise(function (resolve) {
        release = resolve;
      });
    });
  while (!release) {
    await new Promise(setImmediate);
  }
  const busy = await here.createAsync(spec(names[1]));
  t.check(!busy.ok && errorCodes.codeOf(busy) === 'STS-DEVICE-0055' ||
          busy.errorCode === 'STS-DEVICE-0055',
          '1a. a key being registered elsewhere is refused as busy',
          JSON.stringify(busy));
  t.equal(here.listFor(names[1]).length, 0, '1b. and nothing is registered');
  const first = here.create(spec(names[0]));
  release();
  await elsewhere;
  const second = await here.createAsync(spec(names[1]));
  t.check(first.ok && !second.ok &&
          errorCodes.codeOf(second) === 'STS-DEVICE-0005',
          '1c. and afterwards for the device that holds it',
          JSON.stringify([first.ok, second]));
  claims.broken = true;
  const away = await here.createAsync(Object.assign(spec(names[1]),
    { keys: [{ kind: 'jwk', value: jwk() }] }));
  t.check(!away.ok && here.listFor(names[1]).length === 0,
          '3a. a store that cannot be asked registers nothing',
          JSON.stringify(away));
  claims.broken = false;
  t.equal(claims.rows.size, 0, '1d. every lock was given back');
  log.debug("Leaving theDevices().");
}

async function thePolicies(t) {
  log.debug("Entering thePolicies().");
  const claims = claimsDouble();
  const lock = lockOver(claims, 'xacml.policy-change',
    { busy: 'STS-XACML-0356', store: 'STS-XACML-0357',
      commit: 'STS-XACML-0358' });
  let shared = true;
  const Admin = XacmlAdmin.XacmlAdmin;
  const here = new Admin(Object.assign(Admin.defaultDeps(), {
    changeLock: function () {
      return shared ? lock : null;
    } }));
  const name = 'srl-policy-' + STAMP;
  const create = { action: 'create-from-template', template: 'abac',
                   name: name, p_subjectAttribute: 'employeeType',
                   p_subjectValue: 'staff' };
  const made = await here.combinedAction(create);
  t.check(made.ok && !!store.read(name), '2a. a change is made under the lock',
          JSON.stringify(made));
  const rules = function () {
    log.debug("Entering rules().");
    log.debug("Leaving rules().");
    return store.parseDocument(store.read(name).document).rules.length;
  };
  const had = rules();
  let release = null;
  const elsewhere = lock.withLock({ kind: 'policies', purpose: 'change',
    holderKind: 'realm', holder: 'repository', noun: 'policy change' },
  function () {
    return new Promise(function (resolve) {
      release = resolve;
    });
  });
  while (!release) {
    await new Promise(setImmediate);
  }
  const edit = { action: 'add-rule', policy: name, path: '',
                 effect: 'Deny' };
  const busy = await here.combinedAction(edit);
  t.check(!busy.ok && busy.errorCode === 'STS-XACML-0356' &&
          !!busy.why && rules() === had,
          '2b. one made while another is being made waits, and is refused ' +
          'with nothing changed', JSON.stringify(busy));
  release({ ok: true });
  await elsewhere;
  claims.broken = true;
  const away = await here.combinedAction(edit);
  t.check(!away.ok && away.errorCode === 'STS-XACML-0357' && rules() === had,
          '3b. a store that cannot be asked changes no policy',
          JSON.stringify(away));
  shared = false;
  const alone = here.combinedAction(edit);
  t.check(alone.ok === true && rules() === had + 1,
          '4. alone, a change is answered at once', JSON.stringify(alone));
  here.combinedAction({ action: 'delete', name: name });
  log.debug("Leaving thePolicies().");
}

async function run(t) {
  log.debug("Entering run().");
  await theDevices(t);
  await thePolicies(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'shared_register_locks',
  describe: 'a device key and a policy change are made one at a time where ' +
            'the store is shared',
  run: run
};
