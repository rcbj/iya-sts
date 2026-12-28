// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tombstone_keys.js
//
// ===========================================================================
// A STORE THAT KEEPS TOMBSTONES NEVER USES A KEY TWICE (#2787).
//
// A store declared `tombstone: true` refuses, at the save, a write of a key
// that was deleted: that is what stops a node holding an old copy from
// bringing back a session another node signed out. A store whose keys ARE
// used again loses the second row: the write answers, the save drops it, and
// nothing fails but one information line (STS-STORE-0054). It happened twice:
// `openpgp.challenges` is keyed by the person, so nobody could register a
// second key for seven days, and `credential_expiry.due` by the person and
// the certificate, so a certificate put back was never reminded about.
// Neither shows in memory, where every in-process test of them ran.
//
//   A. Every store that declares a tombstone is in KEYS below, with what
//      makes its key one that never comes back. A new one fails here until
//      somebody has said so.
//   B. The two stores, over the real driver and a table: the same key written
//      again after it was removed is there after the save.
//   C. What the tombstone gave `credential_expiry.due` still holds: a copy
//      another node read before the removal does not bring the row back, in
//      either order, and a step told is not told twice.
//
// IN A CHILD PROCESS, for `cluster_lww_stores.js`'s reason: it arms
// `persistence_minted.js`, one life of each per process.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const nodeCrypto = require('crypto');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'tombstone_keys',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD_FLAG = 'STS_TEST_TOMBSTONE_KEYS_CHILD';
const TOMBSTONE = '$tombstone$1';
const DAY = 24 * 60 * 60 * 1000;
const QUIET = { debug: function () {}, info: function () {},
                warn: function () {}, error: function () {} };

// WHAT MAKES EACH STORE'S KEY ONE THAT NEVER COMES BACK. A key that names
// something (a person, a client, a certificate) is not one, whatever else is
// in it: the thing can be removed and made again.
const KEYS = {
  'agents.evidence': 'a random id per offer',
  'agents.explanations': 'a random UUID per decision',
  'agents.explanationDrops': 'a random UUID per removal',
  'agents.hosts': 'a random UUID per host',
  'agents.notices': 'a random UUID per notice',
  'agents.sessions': 'a random UUID per session',
  'risk.agentAssessments': 'a random UUID per assessment',
  'authn.accountSets': 'a random id per browser',
  'authn.sessions': 'a random session id',
  'cells.deliveries': 'a random id per delivery',
  'conditionalAccess.history': 'a random id per decision',
  'devices.challenges': 'the random challenge itself',
  'devices.events': 'a random UUID per event',
  'mail.outbox': 'a random id per message',
  'oauth2.authorizationRevocationChunks': 'a revocation\'s id and a number',
  'oauth2.authorizationRevocations': 'an id per revocation',
  'oauth2.authzCodes': 'the digest of a random code',
  'oauth2.backchannelDeliveries': 'a random id per delivery',
  'oauth2.cibaDeliveries': 'a random id per delivery',
  'oauth2.clientIdService': 'a random id per document published',
  'oauth2.commandDeliveries': 'a random id per delivery',
  'oauth2.grantIssued': 'a token\'s jti',
  'oauth2.opaqueAccessTokens': 'the digest of a random token',
  'oauth2_bcp.grantTokens': 'a refresh token\'s jti',
  'oauth2_bcp.refreshTokens': 'a refresh token\'s jti',
  'piv.supersedes': 'the serial number of a certificate just issued',
  'registration.signups': 'the digest of a random sign-up token',
  'ssf_streams.streams': 'a random id. This service\'s own receivers are ' +
                         'made again under theirs, and its function of the ' +
                         'key keeps no tombstone of those',
  'scheduler.runs': 'a run\'s id: its job, realm and time slot, or random. ' +
                    'The leader\'s and the processes\' rows are named, and ' +
                    'are never deleted'
};

function declarations(t) {
  log.debug("Entering declarations().");
  require('../common/protocol_stack');
  // Loaded by a multi-cell service only.
  require('../common/cell_deliveries');
  const realms = require('../common/realms');
  const kept = realms.handles().filter(function (row) {
    return !!row.tombstone;
  }).map(function (row) {
    return row.handle;
  }).sort();
  const unnamed = kept.filter(function (handle) {
    return !Object.prototype.hasOwnProperty.call(KEYS, handle);
  });
  t.check(unnamed.length === 0,
          'A1. every store that keeps tombstones says in KEYS why its key ' +
          'never comes back (a key that names a person, a client or a ' +
          'certificate does: use `mergeRow` and a mark instead)',
          unnamed.join(', '));
  const stale = Object.keys(KEYS).filter(function (handle) {
    return kept.indexOf(handle) < 0;
  });
  t.check(stale.length === 0 && kept.length > 10,
          'A2. and KEYS names no store that keeps none', stale.join(', '));
  log.debug("Leaving declarations().");
}

// The minted store over the real driver and `cluster_lww_stores.js`'s table.
async function armed() {
  log.debug("Entering armed().");
  const lww = require('./cluster_lww_stores');
  const db = lww.fakeDatabase();
  require('./tools/store_double').install(lww.fakePg(db));
  const config = require('../common/config');
  const keystore = require('../common/keystore');
  const minted = require('../persistence/persistence_minted');
  config.setOverride('global.mode', 'product');
  config.setOverride('persistence.minted', true);
  // Minted rows are sealed, so nothing is saved without a persisted key.
  const kekFile = path.join(path.dirname(process.env.PROBE_OUT), 'kek');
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
  minted.reset();
  const driver = require('../persistence/persistence_postgres').create({
    url: 'postgres://sts_app@localhost:5432/sts', log: QUIET });
  // The double answers only the reads its own sections make.
  driver.readMinted = function (handle, realm, key) {
    return Promise.resolve(db.minted.get(
      handle + '\n' + realm + '\n' + key) || null);
  };
  minted.setDriver(driver, 'postgres');
  const at = function (handle, key) {
    return handle + '\ndefault\n' +
           minted.keyColumnOf(handle, 'default', key);
  };
  log.debug("Leaving armed().");
  return {
    minted: minted,
    body: function (handle, key) {
      const row = db.minted.get(at(handle, key));
      return !row ? null : row.body === TOMBSTONE ? TOMBSTONE
        : JSON.parse(keystore.open(row.body, 'minted-rows'));
    },
    // Another node's write, and the change-log row that tells of it.
    written: function (handle, key, value) {
      db.minted.get(at(handle, key)).body =
        keystore.seal(JSON.stringify(value), 'minted-rows');
      return minted.applyChange({ realm: 'default', origin: 'node-b',
        kind: 'minted', key: Buffer.from(handle).toString('base64url') +
          '.' + Buffer.from(key).toString('base64url') });
    }
  };
}

async function challenges(t, store) {
  log.debug("Entering challenges().");
  const { OpenPgpKeys } = require('../common/openpgp_keys');
  const realms = require('../common/realms');
  const HANDLE = 'openpgp.challenges';
  const HOLDER = 'urn:uuid:11111111-2222-4333-8444-555555555555';
  const keys = Object.create(OpenPgpKeys.prototype);
  keys.deps = { log: QUIET, now: Date.now, realms: realms,
                crypto: require('../common/crypto') };
  keys.person = function () {
    return { username: 'ann', mail: 'ann@example.com' };
  };
  keys.holderOf = function () {
    return HOLDER;
  };
  keys.setting = function () {
    return 600;
  };
  keys.recordAudit = function () {};
  const held = function () {
    const row = realms.handleFor(HANDLE).read('default', HOLDER);
    return row && row.present ? row.value : null;
  };
  const first = keys.issueChallenge('ann', {});
  await store.minted.flush();
  const spent = held();
  OpenPgpKeys.dropChallenge(HOLDER, spent);
  await store.minted.flush();
  const gone = !held();
  const second = keys.issueChallenge('ann', {});
  await store.minted.flush();
  const now = held();
  t.check(first.ok && spent && gone && second.ok && now &&
          now.text === second.challenge.text &&
          (store.body(HANDLE, HOLDER) || {}).text === now.text,
          'B1. a person\'s second OpenPGP challenge, after the first was ' +
          'spent, is there after the save', JSON.stringify(now));
  OpenPgpKeys.dropChallenge(HOLDER, spent);
  t.check(!!held(), 'B2. and spending the first again does not drop it');
  log.debug("Leaving challenges().");
}

async function reminders(t, store) {
  log.debug("Entering reminders().");
  const { CredentialExpiry, store: due } =
    require('../common/credential_expiry');
  const HANDLE = 'credential_expiry.due';
  const clock = { now: Date.now() };
  const r = new CredentialExpiry(Object.assign(
    CredentialExpiry.defaultDeps(), { now: function () {
      return clock.now;
    } }));
  const WHO = { subject: 'urn:uuid:ann', username: 'ann' };
  const CERT = { id: 'thumb-1', kind: 'smime', label: 'CN=ann',
                 notAfter: clock.now + 60 * DAY };
  const KEY = CredentialExpiry.keyOf(WHO.subject, CERT.id);
  await r.file(WHO, [], [CERT]);
  await store.minted.flush();
  const filed = Object.assign({}, due.get(KEY));
  clock.now += 1000;
  const off = await r.file(WHO, [CERT], []);
  await store.minted.flush();
  t.check(off.removed === 1 && due.get(KEY).gone === true &&
          store.body(HANDLE, KEY).gone === true &&
          !(await due.lookupEntriesAsync('p:' + WHO.subject)).length,
          'B3. a certificate taken off leaves a mark filed under no index',
          JSON.stringify(due.get(KEY)));

  // C. The reminder job on node B read the row before the removal, and
  // writes it back as told.
  const told = Object.assign({}, filed, { told: [30] });
  await store.written(HANDLE, KEY, told);
  t.check(due.get(KEY).gone === true,
          'C1. a row written by a node that had not heard of the removal ' +
          'does not bring it back here', JSON.stringify(due.get(KEY)));
  clock.now += 1000;
  const back = await r.file(WHO, [], [CERT]);
  await store.minted.flush();
  const again = store.body(HANDLE, KEY);
  t.check(back.filed === 1 && again && !again.gone && again.next &&
          again.told.length === 0 && due.get(KEY).next === again.next &&
          (await due.lookupEntriesAsync('p:' + WHO.subject)).length === 1,
          'B4. THE SAME CERTIFICATE PUT BACK IS FILED AGAIN, with its steps ' +
          'to tell, and is there after the save', JSON.stringify(again));

  const merge = require('../common/realms').handleFor(HANDLE).mergeRow;
  const mark = { gone: true, since: 20, notAfter: 9 };
  const before = { since: 10, told: [30], next: 'x' };
  const after = { since: 30, told: [], next: 'y' };
  const both = function (a, b, want) {
    return JSON.stringify(merge(a, b)) === JSON.stringify(want) &&
           JSON.stringify(merge(b, a)) === JSON.stringify(want);
  };
  t.check(both(mark, before, mark) && both(mark, after, after) &&
          both(before, { since: 10, told: [] }, before) &&
          both({ cursor: 'b', done: true }, { cursor: 'a', done: false },
               { cursor: 'b', done: true }),
          'C2. whichever node writes last, the later of a filing and a ' +
          'removal stands, the copy told at more steps stands, and a ' +
          'finished backfill stays finished');

  // A removal here while the job here is between its read and its write.
  const read = Object.assign({}, due.get(KEY));
  clock.now += 1000;
  await r.file(WHO, [CERT], []);
  t.check(r.keep(KEY, read, Object.assign({}, read, { told: [30] })) ===
            false && due.get(KEY).gone === true,
          'C3. nor does the job\'s own write of a row removed during its run');
  log.debug("Leaving reminders().");
}

async function childMain() {
  log.debug("Entering childMain().");
  const seen = [];
  const t = { check: function (ok, what, detail) {
    log.debug("Entering check().");
    seen.push({ ok: !!ok, what: what, detail: detail || '' });
    log.debug("Leaving check().");
  } };
  let threw = '';
  try {
    declarations(t);
    const store = await armed();
    await challenges(t, store);
    await reminders(t, store);
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  }
  fs.writeFileSync(process.env.PROBE_OUT,
                   JSON.stringify({ seen: seen, threw: threw }));
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-tombstone-keys-'));
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'fatal',
    PROBE_OUT: path.join(dir, 'out.json') });
  env[CHILD_FLAG] = '1';
  delete env.CONFIG_FILE;
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 120000 });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(env.PROBE_OUT, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.bad('the child process reported nothing', 'status ' + child.status +
          ': ' + String(child.stderr || '').slice(-2000));
    log.debug("Leaving run(). Nothing.");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the child process threw', result.threw);
  }
  t.check(result.seen.length === 9, 'every section ran',
          String(result.seen.length) + ' assertion(s) recorded');
  log.debug("Leaving run().");
}

if (require.main === module && process.env[CHILD_FLAG] === '1') {
  childMain();
}

module.exports = {
  name: 'tombstone_keys',
  describe: '#2787: a store that keeps tombstones never uses a key twice, ' +
            'and the two that did keep the second row',
  run: run
};
