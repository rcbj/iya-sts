// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: tests/tools/krb5-person-keys-vectors.js
//
// ---------------------------------------------------------------------------
// A PERSON'S KERBEROS KEYS AS `kerberos/krb5_person_keys.ts` STORES THEM
// (#444): the sealed record and its public half after each of a series of
// password acts, for the runtime's `family_kerberos/person_key_tests.rs`.
// `crypto-vectors.js` runs it (`krb5-person-keys-node.json`).
//
// The class is the service's own; the directory is one entry held here, and
// the record is stored in the clear so that it can be compared. What differs
// in every run (dates, and the stamp, a digest of the salted password hash)
// is left out; a stamp is compared as "of the hash now stored" or not.
//
// Nothing here is secret: the passwords are written below. A tool, so it
// logs nothing.
// ---------------------------------------------------------------------------

'use strict';

const path = require('path');

const REALM = 'EXAMPLE.COM';
const FIRST = 'Correct-Horse-Battery-9';
const SECOND = 'Zw\u00f6lf Boxk\u00e4mpfer jagen \u2603 7';

const SERIES = [
  { name: 'set, verified, set again', who: 'krbvec1', iterations: 0,
    acts: [['set', FIRST], ['verified', FIRST], ['set', SECOND],
           ['set', SECOND]] },
  { name: 'first seen at a sign-in', who: 'krbvec2', iterations: 0,
    acts: [['verified', FIRST], ['verified', FIRST]] },
  { name: 'a raised count', who: 'krbvec3', iterations: 40000,
    acts: [['set', FIRST], ['set', SECOND]] },
  { name: 'a count raised between two sign-ins', who: 'krbvec4',
    iterations: 0,
    acts: [['set', FIRST], ['verified', FIRST, 40000],
           ['verified', FIRST, 40000]] }
];

const shownKeys = function (record) {
  return { kvno: record.kvno, salt: record.salt, keys: record.keys };
};

const shown = function (entry, stamp) {
  if (!entry.keys) {
    return null;
  }
  const record = JSON.parse(entry.keys);
  const info = JSON.parse(entry.info);
  return {
    record: Object.assign(shownKeys(record), {
      v: record.v, name: record.name, realm: record.realm,
      iterations: record.iterations, stamped: record.stamp === stamp,
      previous: record.previous.map(shownKeys)
    }),
    info: {
      kvno: info.kvno, etypes: info.etypes, iterations: info.iterations,
      event: info.event, stamped: info.stamp === stamp,
      retained: info.retained.map(function (one) {
        return { kvno: one.kvno, etypes: one.etypes };
      }),
      members: Object.keys(info).sort()
    }
  };
};

const build = async function (ROOT) {
  const at = function (file) { return require(path.join(ROOT, file)); };
  const crypto = at('common/crypto.js');
  const config = at('common/config.js');
  const { Krb5PersonKeys } = at('kerberos/krb5_person_keys.js');
  const real = Krb5PersonKeys.defaultDeps();
  const world = { iterations: 0, entry: null };
  const keys = new Krb5PersonKeys(Object.assign({}, real, {
    config: {
      value: function (key) {
        return key === 'krb5.s2kIterations' ? world.iterations
                                            : config.value(key);
      }
    },
    keystore: { persists: function () { return false; } },
    audit: { audit: function () {}, failure: function () {} },
    principals: {
      REALM: REALM, KDC_ETYPES: [18, 17, 20, 19], seedsDemoPrincipals: false,
      enabledIn: function () { return true; },
      userSalt: real.principals.userSalt
    }
  }));
  const none = function () { return []; };
  if (!keys.setDirectory({
    readPerson: function () { return Object.assign({}, world.entry); },
    writePerson: function (name, value, info) {
      Object.assign(world.entry, { keys: value, info: info });
      return true;
    },
    personKeyInfos: none, readService: none, writeService: none,
    serviceKeyInfos: none
  })) {
    throw new Error('the directory was refused');
  }
  const series = [];
  for (const one of SERIES) {
    world.entry = { keys: '', info: '', passwordHash: '' };
    const steps = [];
    let sets = 0;
    for (const act of one.acts) {
      world.iterations = act[2] || one.iterations;
      if (act[0] === 'set' || !world.entry.passwordHash) {
        sets += 1;
        world.entry.passwordHash = 'hash ' + sets + ' of ' + act[1];
      }
      const hash = world.entry.passwordHash;
      keys.observePassword(one.who, act[1], { event: act[0], hash: hash });
      await keys.idle();
      steps.push({ event: act[0], password: act[1],
                   iterations: world.iterations,
                   stored: shown(world.entry, keys.stampOf(hash)) });
    }
    series.push({ name: one.name, who: one.who, steps: steps });
  }
  if (!crypto || series.some(function (one) {
    return one.steps.some(function (step) { return !step.stored; });
  })) {
    throw new Error('a step stored no keys');
  }
  return { realm: REALM, series: series };
};

module.exports = { build: build };
