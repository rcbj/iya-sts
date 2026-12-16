// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_undo_images.js
//
// ===========================================================================
// WHAT AN OPERATION THAT IS ROLLED BACK PUTS BACK, WHERE THE ROW WAS EDITED
// IN PLACE OR WAS NOT HELD HERE (ASVS 5.0.0 2.3.3, #1590).
//
//   A  SESSIONS: a re-authentication raises acr, authTime and the cookie
//      handle on the held row and is rolled back: every one is as it was,
//      with the session window off and on; one that commits is kept
//   B  a session READ FROM THE STORE through the window, changed and rolled
//      back: it is as the store has it, and NO DELETE is sent
//   C  a session this process does not hold at all, deleted by an operation
//      that is rolled back: no delete is sent and it is read again
//   D  an ON-DEMAND store, the same two: a write and a delete of a key it
//      does not hold, rolled back, send nothing
//   E  AUTHORIZATION SERVER PROFILES: a rolled-back setMember() of the
//      signing algorithm is not in force; removeMember(), resetMember()
//   F  a SECOND FACTOR STEP: its factor goes back; the count of wrong
//      emailed codes does not, and neither does the end of a step that has
//      used them up
//   G  AN UNCOMMITTED EDIT IS NOT SENT: a row one operation wrote, and a
//      later open one edits in place and sets, is stored as the first wrote
//      it
//   H  CONCURRENCY: forty sessions re-authenticated at once, half rolled
//      back, with flushes between: exactly the other half are raised, in
//      memory and in the store
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'unit_undo_images',
  level: process.env.LOG_LEVEL || 'info' });

const ASSERTIONS = 18;

function nextTurn() {
  log.debug("Entering nextTurn().");
  log.debug("Leaving nextTurn().");
  return new Promise(function (resolve) {
    setImmediate(resolve);
  });
}

async function childMain() {
  log.debug("Entering childMain().");
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    await sections(check);
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    check(false, 'the child threw', e && e.stack);
  }
  fs.writeSync(1, '\nRESULT ' + JSON.stringify(out) + '\n');
  log.debug("Leaving childMain().");
  process.exit(0);
}

async function sections(check) {
  log.debug("Entering sections().");
  require('../common/protocol_stack');
  const config = require('../common/config');
  const realms = require('../common/realms');
  const keystore = require('../common/keystore');
  const minted = require('../persistence/persistence_minted');
  const tiers = require('../persistence/tiers');
  const scope = require('../persistence/write_scope');
  const authn = require('../authn/authn');
  const sessionWindow = require('../authn/session_window');
  const profiles = require('../oauth-oidc/authorization_servers');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'undo-images-'));
  fs.writeFileSync(path.join(dir, 'kek'),
                   nodeCrypto.randomBytes(32).toString('base64'),
                   { mode: 0o600 });
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_KEK_FILE = path.join(dir, 'kek');
  keystore.reset();
  keystore.setStore({
    loadKeys: async function () {
      return [];
    },
    saveKeys: async function () {},
    deleteKeys: async function () {}
  });
  await keystore.start();
  config.setOverride('global.mode', 'product');
  config.setOverride('persistence.minted', true);
  config.setOverride('authn.sessionIdleTimeoutS', '0');

  // A store: the rows it holds, and every delete it was sent.
  const rows = new Map();
  const deletes = [];
  const at = function (handle, key) {
    return handle + ' ' + key;
  };
  minted.reset();
  minted.setDriver({
    loadMinted: async function () {
      return [];
    },
    readMinted: async function () {
      return null;
    },
    saveMinted: async function (upserts, gone) {
      upserts.forEach(function (row) {
        rows.set(at(row.handle, row.key), JSON.parse(
          keystore.open(row.body, 'minted-rows')));
      });
      gone.forEach(function (row) {
        deletes.push(row.handle + ' ' + row.journalKey);
        rows.delete(at(row.handle, row.key));
      });
      return { refused: [], merged: [] };
    }
  }, 'postgres');
  const rowOf = function (handle, key) {
    return rows.get(at(handle, keystore.keyedDigest('minted-key',
      handle + '\n' + realms.currentId() + '\n' + key))) ||
      rows.get(at(handle, key));
  };

  const session = function (id) {
    return { id: id, user: { username: id, sub: '' }, subjectId: id,
             chosen: true, authenticated: true, authTime: 1,
             lastSeenAt: Date.now(), startedAt: 500,
             expires: Date.now() + 3600000, amr: ['pwd'], acr: '1',
             cookieHash: 'first', via: 'Test', events: [] };
  };
  // What a re-authentication does to the row (`reauthenticateSession()`).
  const raise = function (held) {
    held.acr = '2';
    held.amr = ['pwd', 'otp'];
    held.authTime = 99;
    held.cookieHash = 'second';
    held.events.push({ acr: '2' });
    return authn.noteSessionChanged(held);
  };
  const said = function (one) {
    return one ? [one.acr, one.authTime, one.cookieHash, one.amr.join('+'),
                  one.events.length].join(' ') : 'none';
  };
  const FIRST = '1 1 first pwd 0';
  const RAISED = '2 99 second pwd+otp 1';
  const changed = async function (id, outcome, fn) {
    const u = scope.begin(id, null);
    await scope.run(u, async function () {
      fn();
      await nextTurn();
    });
    const how = scope.end(u, outcome, 'the test');
    await minted.flush();
    return how;
  };

  // A
  for (const mode of ['off', 'on']) {
    process.env.STS_AUTHN_SESSION_WINDOW = mode;
    sessionWindow.resetForTests();
    for (const outcome of ['abort', 'commit']) {
      const id = 'a-' + mode + '-' + outcome;
      authn.sessions.set(id, session(id));
      await minted.flush();
      await changed(id, outcome, function () {
        raise(authn.sessions.get(id));
      });
      const want = outcome === 'abort' ? FIRST : RAISED;
      check(said(authn.sessions.get(id)) === want &&
            said(rowOf('authn.sessions', id)) === want,
            'A. window ' + mode + ': a re-authentication that ' +
            (outcome === 'abort' ? 'is rolled back leaves the session as ' +
              'it was' : 'commits is kept'),
            said(authn.sessions.get(id)) + ' / ' +
            said(rowOf('authn.sessions', id)));
    }
  }

  // B and C: the window on, and a session only the store holds. `farNow()` is
  // the read `sessionOf()` makes with the window on.
  const farNow = function () {
    return sessionWindow.get(realms.currentId(), 'far').session;
  };
  const far = session('far');
  const body = keystore.seal(JSON.stringify(far), 'minted-rows',
    tiers.mintedTierOf('authn.sessions'), { realm: realms.currentId() });
  let reads = 0;
  sessionWindow.resetForTests();
  sessionWindow.setQuery(function (name) {
    if (name === 'session.read') {
      reads += 1;
      return { body: body };
    }
    return name === 'session.exists' ? { hit: true }
      : name === 'session.count' ? { n: 1 } : [];
  });
  await changed('b', 'abort', function () {
    raise(farNow());
  });
  check(said(farNow()) === FIRST,
        'B. a session read from the store, raised and rolled back, is as ' +
        'the store has it', said(farNow()));
  check(!deletes.length, 'B. and nothing was deleted from the store',
        deletes.join(', '));
  authn.sessions.realmMap().clear();
  await minted.flush();
  sessionWindow.resetForTests();
  sessionWindow.setQuery(function (name) {
    reads += name === 'session.read' ? 1 : 0;
    return name === 'session.read' ? { body: body }
      : name === 'session.exists' ? { hit: true } : [];
  });
  deletes.length = 0;
  reads = 0;
  await changed('c', 'abort', function () {
    authn.sessions.delete('far');
  });
  check(!deletes.length && said(farNow()) === FIRST &&
        reads === 1, 'C. a session not held here, whose end was rolled ' +
        'back, is not deleted and is read again',
        deletes.join(', ') + ' / ' + said(farNow()) + ' ' +
        reads);

  // D
  const stored = new Map([['d-set', { v: 'stored' }],
                          ['d-delete', { v: 'stored' }]]);
  realms.setOnDemandReader({
    active: function (handle) {
      return handle === 'test.images.demand';
    },
    read: function (_handle, _realm, key) {
      return stored.has(key) ? { present: true, value: stored.get(key) }
        : { present: false };
    },
    journalled: function (handle, realmId, key) {
      return minted.journalled(handle, realmId, key);
    }
  });
  const demand = realms.map({ persist: 'test.images.demand',
                              onDemand: { maxEntries: 10 } });
  deletes.length = 0;
  for (const outcome of ['abort', 'commit']) {
    await changed('d', outcome, function () {
      demand.set('d-set', { v: 'blind' });
      demand.delete('d-delete');
    });
    if (outcome === 'abort') {
      check(!deletes.length && demand.get('d-set').v === 'stored' &&
            (demand.get('d-delete') || {}).v === 'stored',
            'D. a blind write and a delete of keys not held, rolled back, ' +
            'delete nothing and are read again', deletes.join(', '));
      demand.dropHeld(realms.currentId(), 'd-set');
      demand.dropHeld(realms.currentId(), 'd-delete');
    } else {
      check(deletes.join() === 'test.images.demand d-delete' &&
            demand.get('d-set').v === 'blind', 'D. and committed, the ' +
            'delete is sent', deletes.join(', '));
    }
  }

  // E
  const ALG = 'access_token_signing_alg';
  profiles.create({ id: 'images' });
  profiles.setMember('images', 'op_policy_uri', 'https://a.example/');
  const overrides = function () {
    const view = profiles.get('images');
    return JSON.stringify([view.overrides, view.removed]);
  };
  const was = overrides();
  for (const [what, fn] of [
    ['setMember() of the signing algorithm', function () {
      return profiles.setMember('images', ALG, 'ES256');
    }],
    ['removeMember()', function () {
      return profiles.removeMember('images', 'op_policy_uri');
    }],
    ['resetMember()', function () {
      return profiles.resetMember('images', 'op_policy_uri');
    }]
  ]) {
    let during = '';
    let answer = null;
    await changed('e', 'abort', function () {
      answer = fn();
      during = overrides();
    });
    check(answer && answer.ok && during !== was && overrides() === was,
          'E. a rolled-back ' + what + ' is not in force',
          during + ' / ' + overrides() + ' ' + JSON.stringify(answer));
  }

  // F
  const EmailFactor = require('../authn/email_factor').EmailFactor;
  const emailFactor = new EmailFactor(EmailFactor.defaultDeps());
  const stepId = authn.mintMfaStep({ username: 'f', factor: 'email-code',
    decoy: true, expires: Date.now() + 60000,
    emailState: { kind: 'code', attempts: 0 } });
  await changed('f', 'abort', function () {
    const held = authn.mfaStepFor(stepId);
    held.factor = 'webauthn';
    held.lane = 'pq';
    authn.saveMfaStep(stepId, held);
  });
  check(authn.mfaStepFor(stepId).factor === 'email-code' &&
        authn.mfaStepFor(stepId).lane === undefined,
        'F. a step moved to another factor by a rolled-back operation is ' +
        'where it was', JSON.stringify(authn.mfaStepFor(stepId)));
  const guess = function () {
    return emailFactor.countWrong({ locals: {} }, stepId,
      authn.mfaStepFor(stepId), 'code');
  };
  await changed('f', 'abort', guess);
  check((authn.mfaStepFor(stepId) || { emailState: {} }).emailState
    .attempts === 1, 'F. but a wrong emailed code stays counted, though its ' +
    'request was rolled back', JSON.stringify(authn.mfaStepFor(stepId)));
  for (let i = 0; i < 20 && authn.mfaStepFor(stepId); i += 1) {
    await changed('f', 'abort', guess);
  }
  check(!authn.mfaStepFor(stepId), 'F. and the last guess allowed ends the ' +
        'step for good');

  // G
  const g = realms.map({ persist: 'test.images.g', editedInPlace: true });
  const first = scope.begin('g one', null);
  scope.run(first, function () {
    g.set('k', { v: 'first' });
  });
  scope.end(first, 'commit');
  const second = scope.begin('g two', null);
  scope.run(second, function () {
    const held = g.get('k');
    held.v = 'uncommitted';
    g.set('k', held);
  });
  await minted.flush();
  check((rowOf('test.images.g', 'k') || {}).v === 'first', 'G. a row a ' +
        'later open operation has edited is stored as the first wrote it',
        JSON.stringify(rowOf('test.images.g', 'k')));
  scope.end(second, 'abort', 'the test');
  await minted.flush();
  check(g.get('k').v === 'first' && rowOf('test.images.g', 'k').v === 'first',
        'G. and is that after the later one is rolled back',
        JSON.stringify(g.get('k')));

  // H
  process.env.STS_AUTHN_SESSION_WINDOW = 'off';
  sessionWindow.resetForTests();
  const ids = Array.from({ length: 40 }, function (_none, i) {
    return 'h-' + i;
  });
  ids.forEach(function (id) {
    authn.sessions.set(id, session(id));
  });
  await minted.flush();
  await Promise.all(ids.map(function (id, i) {
    return changed(id, i % 2 ? 'abort' : 'commit', function () {
      raise(authn.sessions.get(id));
    });
  }));
  await minted.flush();
  const wrong = ids.filter(function (id, i) {
    const want = i % 2 ? FIRST : RAISED;
    return said(authn.sessions.get(id)) !== want ||
      said(rowOf('authn.sessions', id)) !== want;
  });
  check(!wrong.length, 'H. of forty at once, exactly the twenty committed ' +
        'are raised', wrong.join(' '));
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug("Leaving sections().");
}

function run(t) {
  log.debug("Entering run().");
  const child = childProcess.spawnSync(process.execPath, [__filename], {
    env: Object.assign({}, process.env, { UNIT_UNDO_IMAGES_CHILD: '1' }),
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 180000 });
  const line = /RESULT (.*)/.exec(child.stdout || '');
  const found = line ? JSON.parse(line[1]) : [];
  found.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.equal(found.length, ASSERTIONS, 'every assertion of the child ran');
  if (!found.length) {
    t.log.info(String(child.stderr || child.stdout).slice(-2000));
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_undo_images',
  describe: 'a rolled-back operation puts back a row edited in place as it ' +
            'was, and never deletes a stored row this process had not read ' +
            '(#1590)',
  run: run
};

if (process.env.UNIT_UNDO_IMAGES_CHILD === '1') {
  childMain();
}
