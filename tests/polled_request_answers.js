// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: polled_request_answers.js
//
// ===========================================================================
// AN ANSWER A PERSON GAVE IS NOT UNDONE BY A CLIENT'S POLL (#1590).
//
// A CIBA request and a device authorization are rows one node writes when the
// person answers and another writes every time the client polls. Two nodes
// over PostgreSQL lost 20 of 20 denials that way: the poll that had read the
// request still waiting was saved over the answer.
//
//   A  `PolledRequest.merge()`: the same from either side, for every pair of
//      states, settled after one merge, and never a step back
//   B  a poll here, behind an answer given at node A: the answer stands in
//      the store and here, and the poll's clock is kept
//   C  an answer given here and not saved yet, when the row node A's poll
//      wrote arrives: the answer stands here and is what is stored
//   D  CONCURRENCY: twenty requests at once, polled here while node A answers
//      every one
//   E  twenty at once, polled or answered here in operations that are rolled
//      back, half of them answered at node A meanwhile
//   F  what a rollback puts back is a copy, whatever the store's merge returns
//
// IN A CHILD PROCESS over `cluster_lww_stores.js`'s database double: a
// process has one persistence.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const nodeCrypto = require('crypto');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'polled_request_answers',
  level: process.env.LOG_LEVEL || 'info' });

const OUT = 'POLLED_REQUEST_ANSWERS_OUT';
const CHILD_TIMEOUT_MS = 120000;
const CHILD_DEADLINE_MS = 100000;
const STATES = ['pending', 'expired', 'approved', 'denied', 'failed',
                'redeemed'];

function sectionA(t) {
  log.debug("Entering sectionA().");
  const merge = require('../oauth-oidc/polled_request').merge;
  const copy = function (state, at) {
    return { key: 'k', state: state, interval: 5 + at, lastPolledAt: at,
             finishedAt: state === 'pending' ? undefined : 100 + at,
             approval: state === 'approved' ? { acr: 'a' + at } : null };
  };
  const bad = [];
  STATES.forEach(function (one, i) {
    STATES.forEach(function (two, j) {
      const a = copy(one, 1);
      const b = copy(two, 2);
      const ab = merge(a, b);
      const same = function (x) {
        return JSON.stringify(Object.entries(x).sort()) ===
               JSON.stringify(Object.entries(ab).sort());
      };
      if (ab.state !== STATES[Math.max(i, j)] || ab.lastPolledAt !== 2 ||
          ab.interval !== 7 || !same(merge(b, a)) || !same(merge(ab, a)) ||
          !same(merge(b, ab))) {
        bad.push(one + '/' + two);
      }
    });
  });
  t.check(!bad.length, 'A. the copy further along is kept, with the later ' +
          'poll, whichever side it comes from', bad.join(' '));
  const told = merge({ key: 'k', state: 'approved', finishedAt: 5 },
                     { key: 'k', state: 'pending', authReqId: 'the-id' });
  const waiting = merge({ key: 'k', state: 'pending', authReqId: 'the-id' },
                        { key: 'k', state: 'pending', authReqId: 'the-id' });
  t.check(told.state === 'approved' && told.authReqId === undefined &&
          waiting.authReqId === 'the-id' && merge('p', 'p') === 'p',
          'A. an id dropped once its notification was queued stays dropped, ' +
          'a waiting one is kept, and a user code\'s pointer passes');
  log.debug("Leaving sectionA().");
}

async function arm(dir) {
  log.debug("Entering arm().");
  const keystore = require('../common/keystore');
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  Object.assign(process.env, { STS_KEYS_SOURCE: 'persisted',
    STS_KEYS_KEK_PROVIDER: 'file', STS_KEYS_KEK_FILE: kekFile,
    STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true' });
  keystore.reset();
  keystore.setStore({
    loadKeys: function () { return Promise.resolve([]); },
    saveKeys: function () { return Promise.resolve(); },
    deleteKeys: function () { return Promise.resolve(); }
  });
  await keystore.start();
  log.debug("Leaving arm().");
  return keystore;
}

// One of the two kinds: how a request is made, answered and polled here.
function kinds() {
  log.debug("Entering kinds().");
  const ciba = require('../oauth-oidc/ciba');
  const device = require('../oauth-oidc/device_authorization');
  log.debug("Leaving kinds().");
  return [{
    name: 'a CIBA request', handle: 'oauth2.cibaRequests',
    make: function () {
      const r = ciba.create({ clientId: 'app', username: 'alice',
                              scope: 'openid', mode: 'poll' }).record;
      return { key: r.key, secret: r.id, answer: r.key };
    },
    answer: function (made, approve) {
      return ciba.answer(made.answer, 'alice', approve, { acr: 'x' })
        .then(function (out) { return out.ok; });
    },
    poll: function (made) { return ciba.poll(made.secret, 'app').state; }
  }, {
    name: 'a device authorization', handle: 'oauth2.deviceCodes',
    make: function () {
      const r = device.create('app', 'App', 'openid', '');
      return { key: 'd|' + r.deviceKey, secret: r.deviceCode,
               answer: r.userCode };
    },
    answer: function (made, approve) {
      return device.answer(made.answer, 'alice', approve, { acr: 'x' })
        .then(function (out) { return out.ok; });
    },
    poll: function (made) { return device.poll(made.secret, 'app').state; }
  }];
}

async function body(t, dir) {
  log.debug("Entering body().");
  sectionA(t);
  const db = require('./cluster_lww_stores').fakeDatabase();
  require('./tools/store_double')
    .install(require('./cluster_lww_stores').fakePg(db));
  const keystore = await arm(dir);
  const config = require('../common/config');
  const minted = require('../persistence/persistence_minted');
  [['global.mode', 'product'], ['persistence.minted', true],
   ['oauth2.ciba', true], ['oauth2.cibaMaxPendingPerPerson', 100],
   ['oauth2.deviceAuthorization', true]].forEach(function (pair) {
    config.setOverride(pair[0], pair[1]);
  });
  const all = kinds();
  // The agent register is the directory's, and an unreadable one refuses
  // (#3028).
  require('../ldap/ldap_server');
  const scope = require('../persistence/write_scope');
  const handsBack = require('../common/realms').map({
    persist: 'test.polled.merge', mergeOnApply: true,
    mergeRow: function (mine, theirs) {
      return theirs.n > mine.n ? theirs : mine;
    } });
  minted.reset();
  const driver = require('../persistence/persistence_postgres').create({
    url: 'postgres://sts_app@localhost:5432/sts',
    log: { debug: function () {}, info: function () {}, warn: function () {},
           error: function () {} } });
  const rowOf = function (handle, key) {
    return Array.from(db.minted.values()).find(function (row) {
      return row.handle === handle &&
        row.key === minted.keyColumnOf(handle, 'default', key);
    });
  };
  // The double answers only the reads its own sections make.
  driver.readMinted = function (handle, realm, key) {
    const found = Array.from(db.minted.values()).find(function (row) {
      return row.handle === handle && row.key === key;
    });
    return Promise.resolve(found || null);
  };
  minted.setDriver(driver, 'postgres');
  const stored = function (handle, key) {
    return JSON.parse(keystore.open(rowOf(handle, key).body, 'minted-rows'));
  };
  // What node A commits.
  const atA = function (handle, key, fields) {
    rowOf(handle, key).body = keystore.seal(JSON.stringify(
      Object.assign(stored(handle, key), fields)), 'minted-rows');
  };
  const arrives = function (handle, key) {
    return minted.applyChange({ realm: 'default', origin: 'node-a',
      kind: 'minted', key: Buffer.from(handle).toString('base64url') + '.' +
        Buffer.from(key).toString('base64url') });
  };
  for (const kind of all) {
    for (const approve of [false, true]) {
      const what = kind.name + (approve ? ' approved' : ' denied');
      const wanted = approve ? 'approved' : 'denied';
      // B.
      const one = kind.make();
      await minted.flush();
      atA(kind.handle, one.key, { state: wanted, finishedAt: 5,
                                  approval: approve ? { acr: 'x' } : null });
      const heard = kind.poll(one);
      await minted.flush();
      const after = stored(kind.handle, one.key);
      t.equal([heard, after.state, after.lastPolledAt > 0,
               kind.poll(one)].join(' '),
              'pending ' + wanted + ' true ' + wanted,
              'B. ' + what + ' at node A stands when a poll here had not ' +
              'heard of it');
      // C.
      const two = kind.make();
      await minted.flush();
      atA(kind.handle, two.key, { lastPolledAt: 7 });
      const ok = await kind.answer(two, approve);
      await arrives(kind.handle, two.key);
      const here = kind.poll(two);
      await minted.flush();
      t.equal([ok, here, stored(kind.handle, two.key).state].join(' '),
              'true ' + wanted + ' ' + wanted,
              'C. ' + what + ' here is not undone by node A\'s poll ' +
              'arriving before it is saved');
    }
    // D.
    const made = Array.from({ length: 20 }, kind.make);
    await minted.flush();
    await Promise.all(made.map(async function (one, i) {
      await new Promise(function (resolve) { setTimeout(resolve, i % 5); });
      kind.poll(one);
      const flushed = i % 2 ? minted.flush() : null;
      atA(kind.handle, one.key, { state: i % 3 ? 'denied' : 'approved',
                                  finishedAt: 5 });
      kind.poll(one);
      await flushed;
      await (i % 4 ? minted.flush() : arrives(kind.handle, one.key));
    }));
    await minted.flush();
    const lost = made.filter(function (one, i) {
      const wanted = i % 3 ? 'denied' : 'approved';
      return stored(kind.handle, one.key).state !== wanted ||
             kind.poll(one) !== wanted;
    });
    t.check(!lost.length, 'D. of twenty at once, polled here while node A ' +
            'answers, no answer to ' + kind.name + ' is lost',
            lost.length + ' lost');
    // E.
    const held = Array.from({ length: 20 }, kind.make);
    await minted.flush();
    await Promise.all(held.map(async function (one, i) {
      const pause = function (ms) {
        return new Promise(function (resolve) { setTimeout(resolve, ms); });
      };
      const unit = scope.begin('an operation that fails', null);
      await pause(i % 4);
      await scope.run(unit, function () {
        if (i % 4 < 2) {
          kind.poll(one);
          return null;
        }
        return kind.answer(one, true);
      });
      if (i % 2) {
        atA(kind.handle, one.key, { state: 'denied', finishedAt: 5 });
        await arrives(kind.handle, one.key);
      }
      await pause(i % 3);
      scope.end(unit, 'abort', 'the test');
    }));
    const wrong = function (read) {
      return held.filter(function (one, i) {
        return read(one) !== (i % 2 ? 'denied' : 'pending');
      }).length;
    };
    const atOnce = wrong(kind.poll);
    await minted.flush();
    const inStore = wrong(function (one) {
      return stored(kind.handle, one.key).state;
    });
    t.equal(atOnce + ' ' + inStore, '0 0', 'E. of twenty polled or ' +
            'approved at once in operations that fail, the ten denied at ' +
            'node A meanwhile stay denied and the rest wait again, for ' +
            kind.name);
  }
  // F.
  const unit = scope.begin('an operation that fails', null);
  handsBack.set('k', { n: 1 });
  await minted.flush();
  scope.run(unit, function () {
    handsBack.set('k', { n: 2 });
  });
  atA('test.polled.merge', 'k', { n: 3 });
  await arrives('test.polled.merge', 'k');
  const live = handsBack.get('k');
  live.n = 4;
  scope.end(unit, 'abort', 'the test');
  t.check(handsBack.get('k') !== live && handsBack.get('k').n === 3,
          'F. what a rollback puts back is never the object a caller could ' +
          'edit, though the store\'s merge hands back the row it was given',
          JSON.stringify(handsBack.get('k')));
  log.debug("Leaving body().");
}

async function childMain() {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
  const seen = [];
  const t = {
    check: function (ok, what, detail) {
      seen.push({ ok: !!ok, what: what, detail: detail || '' });
    },
    equal: function (got, wanted, what) {
      t.check(got === wanted, what, 'expected ' + wanted + ', got ' + got);
    }
  };
  const report = function (threw) {
    log.debug("Entering report().");
    fs.writeFileSync(process.env[OUT],
                     JSON.stringify({ seen: seen, threw: threw }));
    log.debug("Leaving report().");
    process.exit(0);
  };
  // Held while the child works, so an await that never settles is reported.
  setTimeout(function () {
    report('stopped waiting; the last check reached was: ' +
           (seen.length ? seen[seen.length - 1].what : 'nothing'));
  }, CHILD_DEADLINE_MS);
  let threw = '';
  try {
    await body(t, path.dirname(process.env[OUT]));
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  }
  log.debug("Leaving childMain().");
  report(threw);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-polled-'));
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'fatal' });
  env[OUT] = path.join(dir, 'out.json');
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: CHILD_TIMEOUT_MS });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(env[OUT], 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.bad('the child reported nothing', 'status ' + child.status + ': ' +
          String(child.stderr || '').slice(-2000));
    log.debug("Leaving run(). Nothing.");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the child threw', result.threw);
  }
  t.check(result.seen.length === 15, 'every assertion of the child ran',
          String(result.seen.length));
  log.debug("Leaving run().");
}

if (require.main === module && process.env[OUT]) {
  childMain();
}

module.exports = {
  name: 'polled_request_answers',
  describe: 'a CIBA or device answer given at one node is not undone by a ' +
            'poll at another (#1590)',
  run: run
};
