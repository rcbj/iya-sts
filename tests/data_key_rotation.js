// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: data_key_rotation.js
//
// ===========================================================================
// THE DATA ENCRYPTION KEY LIFECYCLE (#391 P2): ROTATE, RE-SEAL, DESTROY, AND A
// ROTATED KEY-ENCRYPTION KEY.
//
// In a CHILD PROCESS, because the keystore's state is the process's and four
// sections restart it against a store this file holds. The store is a fake
// with the two halves the lifecycle needs from postgres: `mergeKeys`/`loadKey`
// (so a data-key row is MERGED under its lock, the way two nodes write one)
// and `countSealed`/`resealSealed` over a table of sealed values. Asserted:
//
//   A. a rotation publishes a successor that is NOT used until its lead has
//      passed, and the key it replaces is then superseded and still opens;
//   B. `reseal()` moves a value to the current key and leaves a current one;
//   C. the re-encryption job re-seals the table, counts nothing left, and
//      destroys the superseded key only once it has been superseded for
//      `keys.dataKeyRetireAfterDays` — never on the same pass otherwise;
//   D. a destroyed key stays destroyed across a restart, and against a stale
//      copy of its row in either direction of the merge;
//   E. the schedule: `rotationDue()` and the daily job after the interval,
//      none before it, and none at an interval of 0;
//   F. a ROTATED key-encryption key: a start with only the new key refuses
//      (STS-KEYS-0091), a start with the previous one beside it re-wraps
//      every data key, and the next start needs only the new key;
//   G. where data keys are derived per run, the jobs are off and a rotation
//      by hand is refused STS-KEYS-0100;
//   H. a keyed digest is made under a stored digest key, so it is the same
//      after the KEK is rotated, and that key is never rotated.
//   J. (#391 P5) the count job records every key's values on the key, the
//      row carries them across a restart and its merge keeps the newer
//      count; a KEK read into the process is not rotated from here
//      (STS-KEYS-0104); a store that cannot count turns the job off.
//   K. (#623) a pass whose superseded keys were all last counted at 0, and
//      none due, asks the store for nothing; a key due is re-sealed and
//      counted again in that pass; while the directory's data-key index is
//      being built, nothing is counted or destroyed; a zero counted before
//      the key was superseded does not skip a pass.
//   I. `keys.directoryCipher=aes-256-siv` seals the directory's classes with
//      AES-256-SIV and nothing else; changing it back makes the class due a
//      rotation, and the re-encryption moves the value to AES-256-GCM.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'data_key_rotation',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.DK_ROOT;
  const OUT = process.env.DK_OUT;
  const DIR = process.env.DK_DIR;
  const fs = require('fs');
  const nodeCrypto = require('crypto');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function sleep(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }
  const DAY = 86400000;
  let shift = 0;
  const realNow = Date.now;
  Date.now = function () {
    return realNow() + shift;
  };

  // THE STORE: key rows, merged under a "lock", and a table of sealed values
  // standing for sts_minted.
  const rows = new Map();
  const table = new Map();
  const SEALED = /\$aes(?:gcm|siv)\$2\$[A-Za-z0-9_.-]+\$[A-Za-z0-9+/=]*\$[A-Za-z0-9+/=]*\$[A-Za-z0-9+/=]*/g;
  // Every pass over the sealed table, counted (#623): a pass with nothing
  // to do must ask for none.
  const calls = { count: 0, countAll: 0, reseal: 0 };
  const store = {
    loadKeys: function () {
      return Promise.resolve(Array.from(rows.entries()).map(function (p) {
        return { realm: p[0], material: p[1] };
      }));
    },
    loadKey: function (key) {
      return Promise.resolve(rows.has(key) ? { realm: key,
                                               material: rows.get(key) }
        : null);
    },
    saveKeys: function (key, text) {
      rows.set(key, text);
      return Promise.resolve();
    },
    deleteKeys: function (key) {
      rows.delete(key);
      return Promise.resolve();
    },
    mergeKeys: function (key, text, merge) {
      return Promise.resolve().then(function () {
        const current = rows.has(key) ? rows.get(key) : null;
        const next = current === null ? text : merge(current);
        if (next !== null && next !== undefined) {
          rows.set(key, next);
        }
        return { material: rows.get(key), merged: current !== null };
      });
    },
    countSealed: function (ids) {
      calls.count += 1;
      const out = {};
      ids.forEach(function (id) {
        out[id] = 0;
        table.forEach(function (v) {
          if (v.indexOf('$2$' + id + '$') >= 0) {
            out[id] += 1;
          }
        });
      });
      return Promise.resolve(out);
    },
    // One pass, every key: postgres's `countAllSealed()` (#391 P5).
    countAllSealed: function () {
      calls.countAll += 1;
      const out = {};
      table.forEach(function (v) {
        (v.match(SEALED) || []).forEach(function (one) {
          const id = one.split('$')[3];
          out[id] = (out[id] || 0) + 1;
        });
      });
      return Promise.resolve(out);
    },
    resealSealed: function (ids, reseal) {
      calls.reseal += 1;
      let n = 0;
      table.forEach(function (v, k) {
        let changed = false;
        const next = v.replace(SEALED, function (one) {
          const id = one.split('$')[3];
          if (ids.indexOf(id) < 0) {
            return one;
          }
          const r = reseal(one);
          if (r) {
            changed = true;
            return r;
          }
          return one;
        });
        if (changed) {
          table.set(k, next);
          n += 1;
        }
      });
      return Promise.resolve({ minted: n, entries: 0, secrets: 0, skipped: 0,
                               changed: [] });
    }
  };

  function writeKek(name) {
    const file = DIR + '/' + name;
    fs.writeFileSync(file, nodeCrypto.randomBytes(32).toString('base64'),
                     { mode: 0o600 });
    return file;
  }
  const kek1 = writeKek('kek1');
  const kek2 = writeKek('kek2');
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_KEK_FILE = kek1;
  process.env.STS_KEYS_DATA_KEY_ACTIVATION_LEAD_SECONDS = '1';

  (async function () {
    const keystore = require(ROOT + '/common/keystore');
    const rotation = require(ROOT + '/common/data_key_rotation');
    const audited = [];
    function job(nowShift) {
      const deps = rotation.DataKeyRotation.defaultDeps();
      deps.audit = function () {
        return { record: function (row) { audited.push(row); } };
      };
      deps.now = function () { return Date.now() + (nowShift || 0); };
      return new rotation.DataKeyRotation(deps);
    }
    async function restart() {
      await keystore.settleAll();
      keystore.reset();
      keystore.setStore(store);
      await keystore.start();
    }
    keystore.setStore(store);
    await keystore.start();
    note(keystore.deksStored(), 'data keys are stored with a durable key');
    const digest1 = keystore.keyedDigest('test', 'carol');
    note(typeof digest1 === 'string' && digest1.length > 20 &&
         /"cls":"keyed-digest"/.test(rows.get('dek:service:default') || ''),
         'H1. a keyed digest is made under a STORED digest key');

    // ---------------------------------------------------------------- A
    const v1 = keystore.seal('alpha', 'minted-rows', undefined,
                             { realm: '' });
    const old = require(ROOT + '/common/crypto').dekIdOf(v1);
    table.set('a', v1);
    await keystore.settleDeks();
    const done = keystore.rotateDeks({ realm: '', cls: 'minted-rows',
                                       reason: 'test' });
    note(done.ok && done.rotated.length === 1,
         'A1. a rotation of one slot makes one successor',
         JSON.stringify(done));
    const fresh = done.rotated[0].id;
    const during = require(ROOT + '/common/crypto')
      .dekIdOf(keystore.seal('beta', 'minted-rows', undefined, { realm: '' }));
    note(during === old, 'A2. within its lead the successor seals nothing',
         during + ' vs ' + old);
    await sleep(1200);
    const after = keystore.seal('gamma', 'minted-rows', undefined,
                                { realm: '' });
    note(require(ROOT + '/common/crypto').dekIdOf(after) === fresh,
         'A3. after its lead the successor seals', after.slice(0, 40));
    table.set('c', after);
    note(keystore.open(v1, 'minted-rows') === 'alpha',
         'A4. the superseded key still opens what it sealed');
    const sup = keystore.supersededDeks().map(function (d) { return d.id; });
    note(sup.indexOf(old) >= 0 && sup.indexOf(fresh) < 0,
         'A5. the replaced key is superseded and the successor is not',
         JSON.stringify(sup));

    // ---------------------------------------------------------------- B
    const moved = keystore.reseal(v1);
    note(moved && require(ROOT + '/common/crypto').dekIdOf(moved) === fresh &&
         keystore.open(moved, 'minted-rows') === 'alpha',
         'B1. reseal() moves a value to the current key, same plaintext');
    note(keystore.reseal(after) === null,
         'B2. and leaves a value already under it alone');

    // ---------------------------------------------------------------- C
    const pass1 = await job(0).reencrypt({ trigger: 'test' });
    note(pass1.resealed === 1 && pass1.remaining === 0 &&
         pass1.destroyed === 0,
         'C1. a pass re-seals the table and destroys nothing before ' +
         'keys.dataKeyRetireAfterDays', JSON.stringify(pass1));
    note(table.get('a').indexOf('$' + fresh + '$') > 0,
         'C2. the stored value now names the current key');
    // ---------------------------------------------------------------- K
    // NOTHING TO DO IS NOT A PASS (#623): the superseded key was counted at
    // 0 after it was superseded and is not due, so the hourly pass asks the
    // store for no re-seal and no count — no walk of anything.
    const beforeQuiet = Object.assign({}, calls);
    const quiet = await job(3600000).reencrypt({ trigger: 'test' });
    note(quiet.skipped === true && quiet.destroyed === 0 &&
         calls.reseal === beforeQuiet.reseal &&
         calls.count === beforeQuiet.count,
         'K1. a pass whose superseded keys were all last counted at 0, none ' +
         'due, asks the store for no re-seal and no count',
         JSON.stringify({ pass: quiet, before: beforeQuiet, after: calls }));
    // A value written back under the superseded key after its zero — a
    // stale copy flushed by some process — waits for the pass that is due
    // to destroy the key, which re-seals and counts it first (C3).
    table.set('stale', v1);
    const beforeDue = Object.assign({}, calls);
    const pass2 = await job(8 * DAY).reencrypt({ trigger: 'test' });
    note(pass2.destroyed === 1,
         'C3. once superseded long enough and nothing names it, it is ' +
         'destroyed', JSON.stringify(pass2));
    note(!pass2.skipped && calls.reseal === beforeDue.reseal + 1 &&
         calls.count === beforeDue.count + 1 &&
         table.get('stale').indexOf('$' + fresh + '$') > 0,
         'K2. a key due to be destroyed is re-sealed and counted again in ' +
         'that pass, so a value written back under it after its zero count ' +
         'is moved before the key goes', JSON.stringify(calls));
    note(audited.some(function (r) {
      return r.action === 'keys.data-key-destroy';
    }) && audited.some(function (r) {
      return r.action === 'keys.data-key-reencrypt';
    }), 'C4. both acts are audited, one row each');
    const row = rows.get('dek:service:default') || '';
    note(/"status":"destroyed"/.test(row) && row.indexOf(old) >= 0,
         'C5. the destruction is written to the data-key row');
    note(keystore.open(v1, 'minted-rows') === null,
         'C6. a value still under the destroyed key no longer opens');
    const stale = keystore.seal('delta', 'minted-rows', undefined,
                                { realm: '' });
    table.set('d', stale);

    // ---------------------------------------------------------------- D
    await restart();
    note(keystore.open(table.get('a'), 'minted-rows') === 'alpha' &&
         keystore.open(table.get('d'), 'minted-rows') === 'delta',
         'D1. after a restart the re-sealed values open');
    note(!keystore.dataKeys().some(function (d) {
      return d.id === old && d.held;
    }), 'D2. and the destroyed key is not held again');
    // A STALE COPY OF THE ROW (one written before the destruction) comes
    // back under a write of ours: the destruction must win.
    const destroyedRow = rows.get('dek:service:default');
    const staleRow = JSON.parse(destroyedRow);
    staleRow.deks.forEach(function (d) {
      if (d.id === old) {
        d.status = 'superseded';
        d.wrapped = '$dekwrap$1$AAAA$AAAA$AAAA';
      }
    });
    rows.set('dek:service:default', JSON.stringify(staleRow));
    // A first value of a new class makes a key, which writes the row.
    keystore.seal('epsilon', 'general', undefined, { realm: '' });
    await keystore.settleDeks();
    note(/"status":"destroyed"/.test(rows.get('dek:service:default')),
         'D3. a stale copy merged with ours keeps the destruction');

    // ---------------------------------------------------------------- E
    note(keystore.rotationDue(365).length === 0,
         'E1. nothing is due a rotation the day it was made');
    note(keystore.rotationDue(0).length === 0,
         'E2. and nothing at an interval of 0');
    shift = 400 * DAY;
    const due = keystore.rotationDue(365);
    note(due.length >= 1, 'E3. a year on, every slot is due',
         JSON.stringify(due));
    const ran = job(0).rotateDue({ trigger: 'test' });
    note(ran.rotated === due.length,
         'E4. and the daily job rotates exactly those', JSON.stringify(ran));
    note(keystore.rotationDue(365).length === 0,
         'E5. a slot with a successor waiting is not due again');
    shift = 0;

    // ---------------------------------------------------------------- F
    await keystore.settleAll();
    process.env.STS_KEYS_KEK_FILE = kek2;
    let refused = '';
    try {
      await restart();
    } catch (e) {
      refused = (e && e.message) || String(e);
    }
    note(/STS-KEYS-0091/.test(refused),
         'F1. a start with only a NEW key-encryption key refuses', refused);
    process.env.STS_PREVIOUS_KEK_PROVIDER = 'file';
    process.env.STS_PREVIOUS_KEK_REF = kek1;
    await restart();
    await keystore.settleAll();
    note(keystore.open(table.get('a'), 'minted-rows') === 'alpha',
         'F2. with the previous key beside it, every value opens');
    delete process.env.STS_PREVIOUS_KEK_PROVIDER;
    delete process.env.STS_PREVIOUS_KEK_REF;
    await restart();
    note(keystore.open(table.get('d'), 'minted-rows') === 'delta',
         'F3. the data keys were re-wrapped: the next start needs only ' +
         'the new key');

    // ---------------------------------------------------------------- H
    note(keystore.keyedDigest('test', 'carol') === digest1,
         'H2. a keyed digest is the same after the KEK was rotated');
    const notRotated = keystore.rotateDeks({ realm: '', cls: 'keyed-digest',
                                             reason: 'test' });
    note(notRotated.ok && notRotated.rotated.length === 0,
         'H3. the digest key is never rotated', JSON.stringify(notRotated));

    // ---------------------------------------------------------------- I
    // THE DIRECTORY CIPHER: AES-256-SIV for the classes stored on directory
    // entries, and nothing else; a change of setting is a rotation.
    process.env.STS_KEYS_DIRECTORY_CIPHER = 'aes-256-siv';
    const sivValue = keystore.seal('JBSWY3DPEHPK3PXP', 'totp-secret',
                                   undefined, { realm: '' });
    const notDir = keystore.seal('epsilon2', 'minted-rows', undefined,
                                 { realm: '' });
    table.set('t', sivValue);
    note(/^\$aessiv\$2\$/.test(sivValue) && /^\$aesgcm\$2\$/.test(notDir),
         'I1. a directory class is sealed with AES-256-SIV, other data with ' +
         'AES-256-GCM', sivValue.slice(0, 30) + ' / ' + notDir.slice(0, 30));
    note(keystore.open(sivValue, 'totp-secret') === 'JBSWY3DPEHPK3PXP',
         'I2. and opens');
    const twice = keystore.seal('JBSWY3DPEHPK3PXP', 'totp-secret', undefined,
                                { realm: '' });
    note(twice !== sivValue,
         'I3. the same value sealed twice is two ciphertexts (the nonce)');
    note(keystore.dataKeys().some(function (d) {
      return d.cls === 'totp-secret' && d.alg === 'aes-256-siv';
    }), 'I4. the data key says its cipher');
    await keystore.settleDeks();
    process.env.STS_KEYS_DIRECTORY_CIPHER = 'aes-256-gcm';
    const mismatch = keystore.rotationDue(365).some(function (d) {
      return d.cls === 'totp-secret';
    });
    note(mismatch, 'I5. a changed setting makes the class due a rotation');
    keystore.rotateDeks({ realm: '', cls: 'totp-secret', reason: 'test' });
    await sleep(1200);
    const back = await job(8 * DAY).reencrypt({ trigger: 'test' });
    note(/^\$aesgcm\$2\$/.test(table.get('t')) &&
         keystore.open(table.get('t'), 'totp-secret') === 'JBSWY3DPEHPK3PXP',
         'I6. and the re-encryption moves the value to AES-256-GCM',
         JSON.stringify(back));
    delete process.env.STS_KEYS_DIRECTORY_CIPHER;

    // ---------------------------------------------------------------- J
    // WHAT IS SEALED UNDER EACH KEY, COUNTED (#391 P5).
    await keystore.settleDeks();
    const expected = {};
    table.forEach(function (v) {
      (v.match(SEALED) || []).forEach(function (one) {
        const id = one.split('$')[3];
        expected[id] = (expected[id] || 0) + 1;
      });
    });
    const tally = await job().countAll({ trigger: 'test' });
    const stored = keystore.dataKeys().filter(function (d) {
      return !d.derived && d.status !== 'destroyed';
    });
    note(tally.keys === stored.length && stored.every(function (d) {
      return d.values === (expected[d.id] || 0) && d.countedAt > 0;
    }), 'J1. the count job records every stored key\'s values, 0 for a ' +
        'key nothing is sealed under', JSON.stringify({ tally: tally,
        expected: expected }));
    await keystore.settleDeks();
    note(/"values":\d+,"countedAt":\d+/.test(rows.get('dek:service:default') ||
                                            ''),
         'J2. and the counts are written on the keys\' row');
    await restart();
    note(keystore.dataKeys().filter(function (d) {
      return !d.derived && d.status !== 'destroyed';
    }).every(function (d) {
      return d.values === (expected[d.id] || 0);
    }), 'J3. a restart reads them back from the row');
    // A newer count in the store, from another node, is kept when this one
    // writes the row with an older one.
    const rowNow = JSON.parse(rows.get('dek:service:default'));
    const target = rowNow.deks.filter(function (d) {
      return d.status !== 'destroyed' && d.countedAt;
    })[0];
    target.values = 4242;
    target.countedAt = Date.now() + 10 * DAY;
    rows.set('dek:service:default', JSON.stringify(rowNow));
    const other = rowNow.deks.filter(function (d) {
      return d.id !== target.id && d.status !== 'destroyed';
    })[0];
    const one = {};
    one[other.id] = 7;
    keystore.recordCounts(one, {});
    await keystore.settleDeks();
    const merged = JSON.parse(rows.get('dek:service:default')).deks;
    note(merged.some(function (d) {
      return d.id === target.id && d.values === 4242;
    }) && merged.some(function (d) {
      return d.id === other.id && d.values === 7;
    }), 'J4. the row\'s merge keeps the newer count of each key',
         JSON.stringify(merged.map(function (d) {
           return [d.id, d.values, d.countedAt];
         })));
    const kekAsk = job().requestKekRotation({ requestedBy: 'test' });
    note(!kekAsk.ok && kekAsk.errorCode === 'STS-KEYS-0104' &&
         /previousKek/.test(kekAsk.why),
         'J5. a key-encryption key read into the process is not rotated ' +
         'from here (STS-KEYS-0104), and the refusal says how',
         JSON.stringify(kekAsk));
    const noCount = rotation.DataKeyRotation.defaultDeps();
    noCount.keystore = function () {
      return Object.assign({}, keystore,
                           { sealedStore: function () { return null; } });
    };
    note(/PostgreSQL/.test(new rotation.DataKeyRotation(noCount)
      .countOffReason()),
         'J6. where the store cannot count, the count job is off and says ' +
         'why');

    // ---------------------------------------------------------------- K
    // AN INDEX STILL BEING BUILT (#623): where the store's data-key index of
    // the directory still lacks entries written before it existed, nothing
    // is counted and nothing destroyed — neither job asks for a count the
    // store would refuse.
    // A year on (E rotated every slot with a successor due then), so keys
    // are superseded; back to now afterwards.
    shift = 401 * DAY;
    const indexing = rotation.DataKeyRotation.defaultDeps();
    let indexAsked = 0;
    indexing.keystore = function () {
      return Object.assign({}, keystore, { sealedStore: function () {
        return Object.assign({}, keystore.sealedStore(), {
          index: function () {
            indexAsked += 1;
            return Promise.resolve({ indexed: 5, remaining: true });
          } });
      } });
    };
    indexing.now = function () { return Date.now() + 30 * DAY; };
    const beforeIndex = Object.assign({}, calls);
    const unindexed = await new rotation.DataKeyRotation(indexing)
      .reencrypt({ trigger: 'test' });
    const uncounted = await new rotation.DataKeyRotation(indexing)
      .countAll({ trigger: 'test' });
    shift = 0;
    note(unindexed.superseded > 0 && indexAsked === 2 &&
         unindexed.destroyed === 0 &&
         unindexed.remaining === null && calls.count === beforeIndex.count &&
         calls.countAll === beforeIndex.countAll && uncounted.values === null,
         'K3. while the directory\'s data-key index is being built, the ' +
         're-encryption destroys nothing and neither job asks for a count',
         JSON.stringify({ reencrypt: unindexed, count: uncounted }));

    // A ZERO COUNTED BEFORE THE KEY WAS SUPERSEDED IS NOT A ZERO (#623):
    // the key was still sealing then. Only a zero taken after it skips.
    const stubbed = function (countedAt) {
      const deps = rotation.DataKeyRotation.defaultDeps();
      const asked = { reseal: 0, count: 0 };
      deps.keystore = function () {
        return {
          settleDeks: function () { return Promise.resolve(); },
          awaitDekRows: function () { return Promise.resolve(); },
          settleAll: function () { return Promise.resolve(); },
          resealOwnRows: function () { return 0; },
          supersededDeks: function () {
            return [{ id: 'k-stubbed-1', supersededAt: 1000000, values: 0,
                      countedAt: countedAt }];
          },
          sealedStore: function () {
            return {
              reseal: function () {
                asked.reseal += 1;
                return Promise.resolve({ minted: 0, entries: 0, secrets: 0,
                                         skipped: 0, changed: [] });
              },
              count: function () {
                asked.count += 1;
                return Promise.resolve({ 'k-stubbed-1': 0 });
              }
            };
          },
          recordCounts: function () { return 1; },
          destroyDeks: function () { return 0; },
          reseal: function () { return null; }
        };
      };
      deps.now = function () { return 1000000 + DAY; };
      return { job: new rotation.DataKeyRotation(deps), asked: asked };
    };
    const early = stubbed(999999);
    const earlyPass = await early.job.reencrypt({ trigger: 'test' });
    const late = stubbed(1000001);
    const latePass = await late.job.reencrypt({ trigger: 'test' });
    note(!earlyPass.skipped && early.asked.reseal === 1 &&
         early.asked.count === 1 && latePass.skipped === true &&
         late.asked.reseal === 0 && late.asked.count === 0,
         'K4. a zero counted before the key was superseded does not skip ' +
         'the pass; one counted after it does',
         JSON.stringify({ early: early.asked, late: late.asked }));

    // THE INDEX IS BUILT ON EVERY RE-ENCRYPTION PASS, AND THE JOB COMES
    // BACK SOONER UNTIL IT IS COMPLETE (#618): on 8081 an hourly ten-second
    // pass would have taken ~62 hours over 2.9M entries, and a store with
    // no superseded key built it only on the daily count.
    const catchUp = function (remainingAfter) {
      const deps = rotation.DataKeyRotation.defaultDeps();
      const asked = { index: 0 };
      deps.keystore = function () {
        return {
          settleDeks: function () { return Promise.resolve(); },
          awaitDekRows: function () { return Promise.resolve(); },
          settleAll: function () { return Promise.resolve(); },
          resealOwnRows: function () { return 0; },
          supersededDeks: function () { return []; },
          sealedStore: function () {
            return {
              index: function () {
                asked.index += 1;
                return Promise.resolve({ indexed: 46500,
                  remaining: asked.index < remainingAfter ? 1 : 0 });
              }
            };
          }
        };
      };
      return { job: new rotation.DataKeyRotation(deps), asked: asked };
    };
    const building = catchUp(3);
    const s1 = await building.job.reencrypt({ trigger: 'test' });
    const pendingAfterFirst = building.job.indexPending;
    await building.job.reencrypt({ trigger: 'test' });
    await building.job.reencrypt({ trigger: 'test' });
    note(building.asked.index === 3 && s1.superseded === 0 &&
         s1.indexed === 46500 && pendingAfterFirst === true &&
         building.job.indexPending === false &&
         rotation.DataKeyRotation.INDEX_CATCHUP_MS === 5 * 60 * 1000,
         'K5. with no superseded key the re-encryption pass still builds ' +
         'the data-key index, and says when it is still incomplete',
         JSON.stringify({ asked: building.asked, s1: s1 }));
    const catching = catchUp(2);
    const hourly = catching.job.reencryptIntervalMs();
    await catching.job.reencrypt({ trigger: 'test' });
    const soon = catching.job.reencryptIntervalMs();
    await catching.job.reencrypt({ trigger: 'test' });
    note(hourly === 3600000 && soon === 5 * 60 * 1000 &&
         catching.job.reencryptIntervalMs() === 3600000,
         'K6. the job comes back in five minutes while the index is ' +
         'incomplete, and hourly once it is',
         JSON.stringify({ hourly: hourly, soon: soon }));

    // ---------------------------------------------------------------- G
    const deps = rotation.DataKeyRotation.defaultDeps();
    deps.keystore = function () {
      return { deksStored: function () { return false; },
               dataKeys: function () { return []; } };
    };
    const derived = new rotation.DataKeyRotation(deps);
    note(/derived per run/.test(derived.offReason()),
         'G1. where data keys are derived the jobs are off and say why');
    const asked = derived.requestRotation({});
    note(!asked.ok && asked.errorCode === 'STS-KEYS-0100',
         'G2. and a rotation by hand is refused STS-KEYS-0100',
         JSON.stringify(asked));

    // ---------------------------------------------------------------- L
    // The key-encryption key's age. A stubbed keystore, so the child's
    // real key is not rotated. One map is the sight.
    function ageDeps(options) {
      const deps = rotation.DataKeyRotation.defaultDeps();
      const realValue = deps.config.value.bind(deps.config);
      const clock = options.clock;
      const map = options.map;
      deps.config = {
        value: function (key) {
          if (key === 'keys.kekMaxAgeDays') {
            return options.days;
          }
          if (key === 'cells.id' && options.cell !== undefined) {
            return options.cell;
          }
          return realValue(key);
        }
      };
      deps.now = function () {
        return clock.t;
      };
      // The lines the job logs at warn and error, so a run can be shown to
      // log no STS-KEYS-0219 (2026-11-30).
      options.logged = [];
      const realLog = deps.log;
      deps.log = Object.create(realLog);
      deps.log.error = function (line) {
        options.logged.push(String(line));
      };
      deps.log.warn = function (line) {
        options.logged.push(String(line));
      };
      deps.keystore = function () {
        const ks = {
          kekFingerprint: function () {
            return options.fingerprint;
          },
          kekCanRotate: function () {
            return options.can;
          },
          rotateKek: function () {
            options.rotations += 1;
            if (options.throwRotate) {
              return Promise.reject(new Error('kms down'));
            }
            if (options.rotateOk === false) {
              return Promise.resolve({ ok: false, why: 'refused' });
            }
            if (options.rotateInProgress) {
              // AWS's ConflictException, as keystore.rotateKek() reports it.
              return Promise.resolve({ ok: true, inProgress: true,
                                       version: '', rewrapped: 0 });
            }
            return Promise.resolve({ ok: true, version: '2',
                                     rewrapped: 1 });
          }
        };
        // What the KMS says of its rotation, when the case sets it.
        if (Object.prototype.hasOwnProperty.call(options, 'facts')) {
          ks.kekRotationFacts = function () {
            options.factsAsked = (options.factsAsked || 0) + 1;
            if (options.facts instanceof Error) {
              return Promise.reject(options.facts);
            }
            return Promise.resolve(options.facts);
          };
        }
        // What the KMS says of its last rotation, when the case sets it.
        if (Object.prototype.hasOwnProperty.call(options, 'lastRotated')) {
          ks.kekLastRotated = function () {
            options.lastAsked = (options.lastAsked || 0) + 1;
            if (options.lastRotated instanceof Error) {
              return Promise.reject(options.lastRotated);
            }
            return Promise.resolve(options.lastRotated);
          };
        }
        return ks;
      };
      deps.realms = function () {
        return {
          currentId: function () {
            return options.realm || '';
          },
          sharedMap: function () {
            return {
              get: function (k) {
                return map.get(k);
              },
              set: function (k, v) {
                map.set(k, v);
                return this;
              }
            };
          }
        };
      };
      const job = new rotation.DataKeyRotation(deps);
      // The due date's spread is held to 0 unless the case asks for it, so
      // the cases above count whole days (L17 holds the spread itself).
      if (!options.realJitter) {
        job.kekDueJitterMs = function () {
          return 0;
        };
      }
      return job;
    }
    const offMap = new Map();
    const offJob = ageDeps({ days: 0, clock: { t: 1000 }, map: offMap,
                             fingerprint: 'fp-a', can: true, rotations: 0 });
    const offReason = offJob.kekAgeOffReason();
    const offRun = await offJob.kekAge();
    note(offReason.indexOf('keys.kekMaxAgeDays is 0') >= 0 &&
         offRun.rotated === false && offRun.refused === false &&
         offMap.size === 0,
         'L1. zero days leaves the key-encryption key to an operator',
         offReason + ' ' + JSON.stringify(offRun));
    const sight = new Map();
    const clock = { t: 1000 };
    const live = { days: 30, clock: clock, map: sight, fingerprint: 'fp-a',
                   can: true, rotations: 0 };
    const liveJob = ageDeps(live);
    const first = await liveJob.kekAge();
    const firstRow = sight.get('current');
    note(first.rotated === false && first.refused === false &&
         live.rotations === 0 && firstRow && firstRow.seenAt === 1000 &&
         firstRow.fingerprint === 'fp-a' &&
         !Object.prototype.hasOwnProperty.call(first, 'fingerprint'),
         'L2. the first sight starts the clock and does not rotate',
         JSON.stringify({ first: first, row: firstRow }));
    clock.t = 1000 + 29 * DAY;
    const earlyAge = await liveJob.kekAge();
    note(earlyAge.rotated === false && earlyAge.refused === false &&
         live.rotations === 0 && sight.get('current').seenAt === 1000,
         'L3. one day short of the age does not rotate',
         JSON.stringify(earlyAge));
    clock.t = 1000 + 30 * DAY;
    const ageDue = await liveJob.kekAge();
    note(ageDue.rotated === true && ageDue.refused === false &&
         live.rotations === 1 &&
         sight.get('current').seenAt === clock.t &&
         sight.get('current').fingerprint === 'fp-a' &&
         !Object.prototype.hasOwnProperty.call(ageDue, 'fingerprint'),
         'L4. at the age a rotatable key is rotated once and the clock ' +
         'starts again',
         JSON.stringify({ due: ageDue, row: sight.get('current'),
                          rotations: live.rotations }));
    const emptyMap = new Map();
    const empty = { days: 30, clock: { t: 5000 }, map: emptyMap,
                    fingerprint: '', can: false, rotations: 0 };
    const emptyJob = ageDeps(empty);
    await emptyJob.kekAge();
    const emptySeen = emptyMap.get('current').seenAt;
    empty.clock.t = 5000 + 30 * DAY;
    const emptyDue = await emptyJob.kekAge();
    note(emptyDue.refused === true && emptyDue.rotated === false &&
         empty.rotations === 0 &&
         emptyMap.get('current').seenAt === emptySeen,
         'L5. a key this process cannot rotate is left, and the sight ' +
         'stays',
         JSON.stringify({ due: emptyDue, rotations: empty.rotations }));
    const refusedMap = new Map();
    const ageRefused = { days: 30, clock: { t: 2000 }, map: refusedMap,
                         fingerprint: 'fp-b', can: true, rotations: 0,
                         rotateOk: false };
    const refusedJob = ageDeps(ageRefused);
    await refusedJob.kekAge();
    const refusedSeen = refusedMap.get('current').seenAt;
    ageRefused.clock.t = 2000 + 30 * DAY;
    const refusedDue = await refusedJob.kekAge();
    note(refusedDue.refused === true && refusedDue.rotated === false &&
         ageRefused.rotations === 1 &&
         refusedMap.get('current').seenAt === refusedSeen,
         'L6. a refused rotation leaves the sight where it was',
         JSON.stringify({ due: refusedDue,
                          rotations: ageRefused.rotations }));
    const thrown = { days: 30, clock: { t: 3000 }, map: new Map(),
                     fingerprint: 'fp-c', can: true, rotations: 0,
                     throwRotate: true };
    const thrownJob = ageDeps(thrown);
    await thrownJob.kekAge();
    const thrownSeen = thrown.map.get('current').seenAt;
    thrown.clock.t = 3000 + 30 * DAY;
    let thrownDue = null;
    let thrownThrew = false;
    try {
      thrownDue = await thrownJob.kekAge();
    } catch (e) {
      thrownThrew = true;
      thrownDue = String((e && e.message) || e);
    }
    note(thrownThrew === false && thrownDue && thrownDue.refused === true &&
         thrown.rotations === 1 &&
         thrown.map.get('current').seenAt === thrownSeen,
         'L6b. a rotation that throws is logged and does not throw',
         JSON.stringify({ due: thrownDue, rotations: thrown.rotations }));
    // ---- L8-L11 (2026-11-30): any rotation restarts the clock. Due by this
    // process's sight, the KMS is asked first; a rotation made elsewhere
    // (another cell through an AWS primary, the KMS's own schedule, an
    // operator) younger than the age resets the clock to its date, with no
    // rotate call and no STS-KEYS-0219 — even where this process could not
    // rotate at all.
    const elsewhere = { days: 30, clock: { t: 7000 }, map: new Map(),
                        fingerprint: 'fp-e', can: false, rotations: 0,
                        lastRotated: null };
    const elsewhereJob = ageDeps(elsewhere);
    await elsewhereJob.kekAge();
    elsewhere.clock.t = 7000 + 30 * DAY;
    const rotatedAt = 7000 + 20 * DAY;
    elsewhere.lastRotated = rotatedAt;
    const reset = await elsewhereJob.kekAge();
    note(reset.rotated === false && reset.refused === false &&
         elsewhere.rotations === 0 && elsewhere.lastAsked === 1 &&
         elsewhere.map.get('current').seenAt === rotatedAt &&
         elsewhere.map.get('current').fingerprint === 'fp-e' &&
         !elsewhere.logged.some(function (l) {
           return l.indexOf('STS-KEYS-0219') >= 0;
         }),
         'L8. a rotation made elsewhere, younger than the age, restarts ' +
         'the clock from its date: no rotate call and no STS-KEYS-0219',
         JSON.stringify({ reset: reset, row: elsewhere.map.get('current'),
                          logged: elsewhere.logged }));
    elsewhere.clock.t = rotatedAt + 29 * DAY;
    const afterReset = await elsewhereJob.kekAge();
    note(afterReset.rotated === false && elsewhere.lastAsked === 1,
         'L9. and the next due date counts from that rotation',
         JSON.stringify(afterReset));
    const aged = { days: 30, clock: { t: 9000 }, map: new Map(),
                  fingerprint: 'fp-o', can: true, rotations: 0,
                  lastRotated: 9000 - 400 * DAY };
    const agedJob = ageDeps(aged);
    await agedJob.kekAge();
    aged.clock.t = 9000 + 30 * DAY;
    const agedDue = await agedJob.kekAge();
    note(agedDue.rotated === true && aged.rotations === 1 &&
         aged.lastAsked === 1 &&
         aged.map.get('current').seenAt === aged.clock.t,
         'L10. a last rotation older than the age is rotated as due',
         JSON.stringify({ due: agedDue, rotations: aged.rotations }));
    const unknown = { days: 30, clock: { t: 11000 }, map: new Map(),
                      fingerprint: 'fp-u', can: true, rotations: 0,
                      lastRotated: new Error('AccessDeniedException') };
    const unknownJob = ageDeps(unknown);
    await unknownJob.kekAge();
    unknown.clock.t = 11000 + 30 * DAY;
    const unknownDue = await unknownJob.kekAge();
    note(unknownDue.rotated === true && unknown.rotations === 1 &&
         unknown.logged.some(function (l) {
           return l.indexOf('STS-KEYS-0221') >= 0;
         }),
         'L11. a KMS that will not say is logged STS-KEYS-0221 and the key ' +
         'is rotated as due',
         JSON.stringify({ due: unknownDue, logged: unknown.logged }));
    // ---- L12-L17 (the review of #2347): never a second rotation.
    const HOUR = DAY / 24;
    function logged(o, code) {
      return o.logged.some(function (l) {
        return l.indexOf(code) >= 0;
      });
    }
    async function dueCase(o, start) {
      const job = ageDeps(o);
      await job.kekAge();
      o.clock.t = start + o.days * DAY;
      return job.kekAge();
    }
    const busyAt = 13000 + 30 * DAY - 2 * HOUR;
    const busy = { days: 30, clock: { t: 13000 }, map: new Map(),
                   fingerprint: 'fp-p', can: true, rotations: 0,
                   facts: { last: 13000 - 400 * DAY, inProgressSince: busyAt,
                            scheduleDays: null, scheduleError: '' } };
    const busyDue = await dueCase(busy, 13000);
    note(busyDue.rotated === false && busyDue.inProgress === true &&
         busy.rotations === 0 && busy.map.get('current').seenAt === busyAt &&
         !logged(busy, 'STS-KEYS-0219'),
         'L12. a rotation still in progress (AWS OnDemandRotationStartDate) ' +
         'restarts the clock from its start, and nothing is rotated',
         JSON.stringify({ due: busyDue, logged: busy.logged }));
    const lastOld = 15000 - 10 * DAY;
    const sched = { days: 30, clock: { t: 15000 }, map: new Map(),
                    fingerprint: 'fp-s', can: true, rotations: 0,
                    facts: { last: lastOld, inProgressSince: null,
                             scheduleDays: 30, scheduleError: '' } };
    const schedDue = await dueCase(sched, 15000);
    note(schedDue.rotated === false && schedDue.leftToProvider === true &&
         sched.rotations === 0 && sched.map.get('current').seenAt === lastOld &&
         /every 30 day/.test(schedDue.summary) &&
         !logged(sched, 'STS-KEYS-0219'),
         'L13. the KMS rotating the key itself no less often than the age: ' +
         'left to it, the clock restarted from its last rotation, reported',
         JSON.stringify(schedDue));
    const longer = { days: 30, clock: { t: 17000 }, map: new Map(),
                     fingerprint: 'fp-l', can: true, rotations: 0,
                     facts: { last: 17000 - 400 * DAY, inProgressSince: null,
                              scheduleDays: 365, scheduleError: '' } };
    const longerDue = await dueCase(longer, 17000);
    note(longerDue.rotated === true && longer.rotations === 1,
         'L14. a KMS schedule LONGER than the age does not stop the rotation',
         JSON.stringify(longerDue));
    const unread = { days: 30, clock: { t: 19000 }, map: new Map(),
                     fingerprint: 'fp-r', can: true, rotations: 0,
                     facts: { last: 19000 - 400 * DAY, inProgressSince: null,
                              scheduleDays: null,
                              scheduleError:
                                'getKeyRotationPolicy: Forbidden' } };
    const unreadDue = await dueCase(unread, 19000);
    note(unreadDue.rotated === true && unread.rotations === 1 &&
         logged(unread, 'STS-KEYS-0222'),
         'L15. a schedule that cannot be read is STS-KEYS-0222 and the key ' +
         'is rotated as due', JSON.stringify({ due: unreadDue,
                                              logged: unread.logged }));
    const conflict = { days: 30, clock: { t: 21000 }, map: new Map(),
                       fingerprint: 'fp-c2', can: true, rotations: 0,
                       rotateInProgress: true,
                       facts: { last: 21000 - 400 * DAY, inProgressSince: null,
                                scheduleDays: null, scheduleError: '' } };
    const conflictDue = await dueCase(conflict, 21000);
    note(conflictDue.rotated === false && conflictDue.inProgress === true &&
         conflictDue.refused === false && conflict.rotations === 1 &&
         conflict.map.get('current').seenAt === conflict.clock.t &&
         !logged(conflict, 'STS-KEYS-0219'),
         'L16. a rotation answered "already rotating" (AWS ' +
         'ConflictException) restarts the clock and logs no STS-KEYS-0219',
         JSON.stringify({ due: conflictDue, logged: conflict.logged }));
    const jitterOf = function (cell, realm) {
      return ageDeps({ days: 30, clock: { t: 0 }, map: new Map(),
                       fingerprint: 'x', can: true, rotations: 0,
                       realJitter: true, cell: cell, realm: realm })
        .kekDueJitterMs();
    };
    const j1 = jitterOf('usw2', '');
    const spread = ['usw2', 'use2', 'euc1', 'euw1', 'apse1', 'apse5']
      .map(function (c) { return jitterOf(c, ''); });
    note(j1 === jitterOf('usw2', '') && spread.every(function (v) {
      return v >= 0 && v <= 72 * HOUR;
    }) && new Set(spread).size > 1 && jitterOf('usw2', 'acme') !== j1,
         'L17. the due date is spread by 0-72 h, fixed per cell and realm',
         JSON.stringify(spread));
    const spreadCase = { days: 30, clock: { t: 23000 }, map: new Map(),
                      fingerprint: 'fp-j', can: true, rotations: 0,
                      realJitter: true, cell: 'usw2' };
    const spreadJob = ageDeps(spreadCase);
    await spreadJob.kekAge();
    const spreadJitter = spreadJob.kekDueJitterMs();
    spreadCase.clock.t = 23000 + 30 * DAY + spreadJitter - 1;
    const beforeSpread = await spreadJob.kekAge();
    spreadCase.clock.t = 23000 + 30 * DAY + spreadJitter;
    const atSpread = await spreadJob.kekAge();
    note(spreadJitter > 0 && beforeSpread.rotated === false &&
         spreadCase.rotations === 1 && atSpread.rotated === true,
         'L17b. and the job waits for it before rotating',
         JSON.stringify({ jitter: spreadJitter, before: beforeSpread,
                          at: atSpread }));
    const view = rotation.lifecycleView();
    note(view.jobs.indexOf('keys.kek-age') >= 0 &&
         rotation.KEK_AGE_JOB === 'keys.kek-age',
         'L7. the lifecycle names the age job',
         JSON.stringify(view.jobs));
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-dek-'));
  const out = path.join(dir, 'findings.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', DK_ROOT: ROOT,
                                  DK_OUT: out, DK_DIR: dir }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings), 'the child process reported its ' +
                                       'findings',
              'exit ' + result.status + ' ' +
              String(result.stderr || '').slice(-1500))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'data_key_rotation',
  describe: 'the data encryption key lifecycle: rotation with a lead, ' +
            're-sealing, destruction, a rotated key-encryption key, and the ' +
            'jobs off where data keys are derived',
  run: run
};
