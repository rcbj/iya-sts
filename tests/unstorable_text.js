// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unstorable_text.js
//
// ===========================================================================
// A VALUE THE STORE CAN NEVER HOLD (#1463).
//
// A NUL in a setting stopped every store write in the process: the fuzz run
// on 4e9585b6a stored one in `saml11.nameIdFormat` and every later flush
// failed with 22P05. This file holds the two halves of the fix:
//
//   A. every door refuses the text, naming the setting and never the value;
//   B. a permanent data error in a realm or settings save drops only what
//      cannot be stored, and a non-permanent one is still thrown.
//
// WHY IN PROCESS: the door is the registry's, and the backstop is reachable
// only by a value the door refuses, so it is driven directly. The SQLSTATEs
// the save stands in for were read from PostgreSQL 18: `\u0000` is 22P05 and
// a lone surrogate 22P02.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const realms = require('../common/realms');
const errorCodes = require('../common/error_codes');
const persistence = require('../persistence/persistence');

const log = require('bunyan').createLogger({ name: 'unstorable_text',
  level: process.env.LOG_LEVEL || 'info' });

const KEY = 'saml11.nameIdFormat';
const NUL = 'a\u0000b';
const LONE = 'a\ud800b';
const STAMP = Date.now().toString(36);
const ID = 'ut-' + STAMP;

function theSettingDoor(t) {
  log.debug("Entering theSettingDoor().");
  [NUL, LONE, '\udc00'].forEach(function (value) {
    const problem = config.checkOverride(KEY, value, true);
    t.check(!!problem, 'the setting door refuses ' + JSON.stringify(value));
    t.check(String(problem).indexOf(value) < 0,
             'the refusal does not quote the value');
    t.check(config.checkOverrideCode(KEY, value, true) === 'STS-CORE-0171',
             'the refusal is STS-CORE-0171');
  });
  t.check(config.checkOverride(KEY, 'urn:x:a😀b', true) === null,
           'a whole surrogate pair is still accepted');
  t.check(config.unstorableText({ a: ['x', { b: NUL }] }),
           'a NUL at depth is found');
  t.check(config.unstorableText({ [NUL]: 'x' }), 'a NUL in a key is found');
  t.check(!config.unstorableText({ a: ['x', 1, null, true] }),
           'clean values are not');
  log.debug("Leaving theSettingDoor().");
}

function theRealmDoors(t) {
  log.debug("Entering theRealmDoors().");
  const bad = realms.create({ id: ID + '-x', name: NUL });
  t.check(!bad.ok && errorCodes.codeOf(bad) === 'STS-CORE-0171',
           'a realm created with a NUL in its name is refused');
  t.check(!realms.get(ID + '-x'), 'and is not made');
  const made = realms.create({ id: ID, name: 'plain' });
  t.check(made.ok, 'a clean realm is made');
  const set = realms.setOverride(ID, KEY, NUL);
  t.check(!set.ok && errorCodes.codeOf(set) === 'STS-CORE-0171',
           'a realm override with a NUL is refused');
  const upd = realms.update(ID, { description: LONE });
  t.check(!upd.ok && errorCodes.codeOf(upd) === 'STS-CORE-0171',
           'a description with a lone surrogate is refused');
  t.check(realms.get(ID).description === '', 'and nothing was changed');
  const whole = realms.update(ID, { overrides: { [KEY]: NUL } });
  t.check(!whole.ok, 'a whole override object with a NUL is refused');
  log.debug("Leaving theRealmDoors().");
}

// PostgreSQL's answer, for a part holding text a `jsonb` cannot.
function refusing(sent) {
  log.debug("Entering refusing().");
  log.debug("Leaving refusing().");
  return function (part) {
    if (config.unstorableText(part.set || part.upserts)) {
      const err = new Error('unsupported Unicode escape sequence');
      err.code = '22P05';
      return Promise.reject(err);
    }
    sent.push(part);
    return Promise.resolve();
  };
}

async function theRealmBackstop(t) {
  log.debug("Entering theRealmBackstop().");
  const sent = [];
  const lost = [];
  const cause = Object.assign(new Error('x'), { code: '22P05' });
  const row = { id: 'r1', name: 'ok', description: NUL,
                overrides: { good: 'y', bad: NUL } };
  await persistence.saveRealmsIsolated({
    removed: ['gone'],
    upserts: [
      { row: row, name: true, description: true,
        set: { good: 'y', bad: NUL }, cleared: ['c'] },
      { row: { id: 'r2', name: 'two', description: '', overrides: { k: 'v' } },
        name: true, description: false, set: { k: 'v' }, cleared: [] }
    ]
  }, refusing(sent), cause, lost);
  t.check(sent.length === 3, 'the removal and both realms were each written');
  t.check(lost.length === 2 && lost.every(function (one) {
    return /realm "r1"/.test(one);
  }) && !lost.some(function (one) {
    return one.indexOf(NUL) >= 0;
  }),
          'WHAT WAS DROPPED IS RECORDED FOR THE REQUEST THAT WROTE IT ' +
          '(#1590) — the two fields of r1, not their values',
          JSON.stringify(lost));
  t.check(sent[0].removed[0] === 'gone', 'the removal is not lost');
  const first = sent[1].upserts[0];
  t.check(first.set.good === 'y' && !('bad' in first.set),
           'the poison key is dropped and the good key beside it kept');
  t.check(first.row.overrides.good === 'y' && !('bad' in first.row.overrides),
           'the row carries no poison either');
  t.check(first.description === false && first.row.description === '',
           'a poison description is not written');
  t.check(first.cleared[0] === 'c', 'a cleared key is kept');
  t.check(sent[2].upserts[0].row.id === 'r2', 'the next realm still commits');

  const stubborn = [];
  await persistence.saveRealmsIsolated({ removed: [], upserts: [
    { row: { id: 'a', name: 'a', description: '', overrides: {} },
      name: true, description: false, set: {}, cleared: [] },
    { row: { id: 'b', name: 'b', description: '', overrides: {} },
      name: true, description: false, set: {}, cleared: [] }
  ] }, function (part) {
    if (part.upserts[0].row.id === 'a') {
      return Promise.reject(Object.assign(new Error('too long'),
                                          { code: '22001' }));
    }
    stubborn.push(part);
    return Promise.resolve();
  }, cause);
  t.check(stubborn.length === 1,
           'a realm failing for another class-22 reason costs only itself');

  let thrown = null;
  await persistence.saveRealmsIsolated({ removed: [], upserts: [
    { row: { id: 'a', name: 'a', description: '', overrides: {} },
      name: true, description: false, set: {}, cleared: [] }
  ] }, function () {
    return Promise.reject(Object.assign(new Error('deadlock'),
                                        { code: '40P01' }));
  }, cause).catch(function (e) {
    thrown = e;
  });
  t.check(thrown && thrown.code === '40P01',
           'a deadlock is thrown, for the flush to retry');
  log.debug("Leaving theRealmBackstop().");
}

async function theSettingsBackstop(t) {
  log.debug("Entering theSettingsBackstop().");
  const sent = [];
  const cause = Object.assign(new Error('x'), { code: '22P05' });
  const lost = [];
  await persistence.saveOverridesIsolated(
    { set: { a: '1', b: NUL, c: '3' }, cleared: ['z'], live: {} },
    refusing(sent), cause, lost);
  t.check(lost.length === 1 && lost[0] === 'the setting "b"',
          'the dropped setting is recorded by its key (#1590)',
          JSON.stringify(lost));
  t.check(sent.length === 3, 'the clear and the two good keys are written');
  t.check(sent[0].cleared[0] === 'z', 'the clear is not lost');
  t.check(sent[1].set.a === '1' && sent[2].set.c === '3',
           'the keys on both sides of the poison are written');
  let thrown = null;
  await persistence.saveOverridesIsolated(
    { set: { a: '1' }, cleared: [], live: {} },
    function () {
      return Promise.reject(Object.assign(new Error('gone'),
                                          { code: '57P01' }));
    }, cause).catch(function (e) {
    thrown = e;
  });
  t.check(thrown && thrown.code === '57P01', 'an outage is thrown');
  log.debug("Leaving theSettingsBackstop().");
}

// #1590's smaller option: what the store dropped is the failure of the
// request whose OWN record holds the key — persistence/write_scope.js, as
// `commitThrough()` reads it.
async function theLostWindow(t) {
  log.debug("Entering theLostWindow().");
  const writeScope = require('../persistence/write_scope');
  const wroteIt = writeScope.record();
  const wroteOther = writeScope.record();
  writeScope.run(wroteIt, function () {
    writeScope.wrote('r', 'lw-realm');
  });
  writeScope.run(wroteOther, function () {
    writeScope.wrote('r', 'lw-other');
  });
  writeScope.dropped('r', 'lw-realm', 'the setting "b" of the realm');
  t.check(writeScope.lostFor(wroteIt).length === 1,
          'the request that wrote the dropped value is told what it lost');
  t.check(writeScope.lostFor(wroteOther).length === 0,
          'a request writing something else at the same moment lost nothing');
  writeScope.dropped('r', 'lw-realm', 'the setting "b" of the realm');
  t.check(writeScope.lostFor(wroteIt).length === 1,
          'a value dropped twice is told once');
  for (let i = 0; i < 200; i += 1) {
    writeScope.dropped('d', 'other-' + i, 'a directory entry');
  }
  t.check(writeScope.lostFor(wroteIt).length === 1,
          'and two hundred later drops do not evict it before the request ' +
          'asks (the record is kept by time, not by a count of 64)');
  const answers = await persistence.commitThrough(
    { directory: 0, minted: 0 }, { directory: 0, minted: 0 }, wroteIt);
  t.check(answers.some(function (one) {
    return one && one.lost && one.lost.length === 1 && !one.error;
  }), 'commitThrough() answers it as lost, with no error to retry',
          JSON.stringify(answers));
  const clean = await persistence.commitThrough(
    { directory: 0, minted: 0 }, { directory: 0, minted: 0 }, wroteOther);
  t.check(!clean.some(function (one) {
    return one && one.lost;
  }), 'and another request is answered as before', JSON.stringify(clean));
  const later = writeScope.record();
  writeScope.run(later, function () {
    writeScope.wrote('r', 'lw-realm');
  });
  t.check(writeScope.lostFor(later).length === 0,
          'a request that began after the drop lost nothing by it');
  // A later good write of the same key is not the value the flush took.
  const poisonReq = writeScope.record();
  const goodReq = writeScope.record();
  writeScope.run(poisonReq, function () {
    writeScope.wrote('s', 'k');
  });
  const takenK = writeScope.takePosition();
  writeScope.run(goodReq, function () {
    writeScope.wrote('s', 'k');
  });
  writeScope.dropped('s', 'k', 'the setting "k"', takenK);
  t.check(writeScope.lostFor(poisonReq).length === 1,
          'the request whose value of K was taken is refused');
  t.check(writeScope.lostFor(goodReq).length === 0,
          'a later good write of K is not refused for the earlier poison');
  writeScope.run(poisonReq, function () {
    writeScope.wrote('s', 'k');
  });
  t.check(writeScope.lostFor(poisonReq).length === 0,
          'that request writing K again after the take is not refused');
  const adminA = writeScope.record();
  const adminB = writeScope.record();
  writeScope.run(adminA, function () {
    writeScope.wrote('s', 'x');
  });
  writeScope.run(adminB, function () {
    writeScope.wrote('s', 'y');
  });
  const takenXY = writeScope.takePosition();
  writeScope.dropped('s', 'y', 'the setting "y"', takenXY);
  t.check(writeScope.lostFor(adminA).length === 0,
          'admin A saving X is not refused for admin B\'s poisoned Y');
  t.check(writeScope.lostFor(adminB).length === 1,
          'admin B is refused for the setting it wrote');
  const realmA = writeScope.record();
  const realmB = writeScope.record();
  writeScope.run(realmA, function () {
    writeScope.wrote('r', 'realm\0x');
  });
  writeScope.run(realmB, function () {
    writeScope.wrote('r', 'realm\0y');
  });
  const takenRealm = writeScope.takePosition();
  writeScope.dropped('r', 'realm\0y', '"y" of the realm "realm"',
                     takenRealm);
  t.check(writeScope.lostFor(realmA).length === 0 &&
          writeScope.lostFor(realmB).length === 1,
          'a realm field drop refuses only the writer of that field');
  log.debug("Leaving theLostWindow().");
}

// One request's realm fields, and one request's settings, stand or fall
// together. A permanent failure writes none of that request and puts
// memory back. The other request still commits (#2454).
async function theOperation(t) {
  log.debug("Entering theOperation().");
  const writeScope = require('../persistence/write_scope');
  const cause = Object.assign(new Error('too long'), { code: '22001' });
  const guiltyId = ID + '-g';
  const innocentId = ID + '-i';
  const madeGuilty = realms.create({ id: guiltyId, name: 'before' });
  const madeInnocent = realms.create({ id: innocentId, name: 'other' });
  t.check(madeGuilty.ok && madeInnocent.ok,
          'the two realms of one operation exist',
          JSON.stringify([madeGuilty, madeInnocent]));
  const guilty = writeScope.record();
  const innocent = writeScope.record();
  const guiltyUpdated = writeScope.run(guilty, function () {
    return realms.update(guiltyId, {
      name: 'after', description: 'changed'
    });
  });
  const innocentUpdated = writeScope.run(innocent, function () {
    return realms.update(innocentId, { description: 'kept' });
  });
  t.check(guiltyUpdated.ok && innocentUpdated.ok,
          'both realm updates were accepted',
          JSON.stringify([guiltyUpdated, innocentUpdated]));
  const sent = [];
  await persistence.saveRealmsIsolated({
    removed: [],
    upserts: [
      { row: { id: guiltyId, name: 'after', description: 'changed',
               overrides: {} },
        name: true, description: true, set: {}, cleared: [] },
      { row: { id: innocentId, name: 'other', description: 'kept',
               overrides: {} },
        name: false, description: true, set: {}, cleared: [] }
    ]
  }, function (part) {
    const row = part.upserts && part.upserts[0] && part.upserts[0].row;
    if (row && row.id === guiltyId) {
      return Promise.reject(Object.assign(new Error('too long'),
                                          { code: '22001' }));
    }
    sent.push(part);
    return Promise.resolve();
  }, cause);
  t.check(sent.length === 1 && sent[0].upserts[0].row.id === innocentId,
          'only the other realm was written', JSON.stringify(sent));
  t.check(realms.get(guiltyId).name === 'before' &&
          realms.get(guiltyId).description === '',
          'the refused realm is back to the name and description it had');
  t.check(realms.get(innocentId).description === 'kept',
          'the other realm keeps the description it wrote');
  t.check(writeScope.lostFor(guilty).length >= 1,
          'the request that wrote the refused realm is told',
          JSON.stringify(writeScope.lostFor(guilty)));
  t.check(writeScope.lostFor(innocent).length === 0,
          'the request that wrote the other realm lost nothing');

  const profile = 'saml11.defaultProfile';
  const beforeFormat = config.value(KEY);
  const beforeProfile = config.value(profile);
  const formatSource = config.sourceOf(KEY);
  const profileSource = config.sourceOf(profile);
  const settingsGuilty = writeScope.record();
  const setFormat = writeScope.run(settingsGuilty, function () {
    return config.setOverride(KEY, 'urn:x:plain');
  });
  const setProfile = writeScope.run(settingsGuilty, function () {
    return config.setOverride(profile, 'artifact');
  });
  t.check(setFormat.ok && setProfile.ok,
          'both settings of one request were accepted',
          JSON.stringify([setFormat, setProfile]));
  const settingSaves = [];
  await persistence.saveOverridesIsolated({
    set: { [KEY]: 'urn:x:plain', [profile]: 'artifact' },
    cleared: [],
    live: {}
  }, function (part) {
    settingSaves.push(part);
    return Promise.reject(Object.assign(new Error('too long'),
                                        { code: '22001' }));
  }, cause);
  t.check(settingSaves.length === 1 &&
          settingSaves[0].set[KEY] === 'urn:x:plain' &&
          settingSaves[0].set[profile] === 'artifact',
          'both settings were one save', JSON.stringify(settingSaves));
  t.check(config.value(KEY) === beforeFormat &&
          config.value(profile) === beforeProfile,
          'both settings are back to the values the request replaced');
  t.check(writeScope.lostFor(settingsGuilty).length >= 1,
          'the request that wrote the settings is told',
          JSON.stringify(writeScope.lostFor(settingsGuilty)));
  if (config.sourceOf(KEY) !== formatSource) {
    config.clearOverride(KEY);
  }
  if (config.sourceOf(profile) !== profileSource) {
    config.clearOverride(profile);
  }
  if (realms.get(guiltyId)) {
    realms.remove(guiltyId);
  }
  if (realms.get(innocentId)) {
    realms.remove(innocentId);
  }
  log.debug("Leaving theOperation().");
}

async function run(t) {
  log.debug("Entering run().");
  try {
    theSettingDoor(t);
    theRealmDoors(t);
    await theRealmBackstop(t);
    await theSettingsBackstop(t);
    await theLostWindow(t);
    await theOperation(t);
  } finally {
    if (realms.get(ID)) {
      realms.remove(ID);
    }
    if (realms.get(ID + '-g')) {
      realms.remove(ID + '-g');
    }
    if (realms.get(ID + '-i')) {
      realms.remove(ID + '-i');
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unstorable_text',
  describe: 'a value the store can never hold is refused at every door, and ' +
            'one that reaches a realm or settings save costs only itself',
  run: run
};
