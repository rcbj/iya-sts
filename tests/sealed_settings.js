// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sealed_settings.js
//
// ===========================================================================
// A SECRET SETTING IS SEALED WHERE IT IS WRITTEN DOWN (#222).
//
// `persistence/sealed_settings.js` wraps a driver's four settings methods. In
// a CHILD PROCESS, for `data_key_rotation.js`'s reason: the keystore is the
// process's, and it is started here with a file key-encryption key named in
// the environment, which an in-process test must not touch. Asserted:
//
//   A. a secret setting saved for the service is sealed in what the driver
//      is handed — in the whole map and in the delta — and another setting
//      is not; loading opens it;
//   B. the same for a realm's overrides, under that realm's data key, in the
//      rows and in the delta's upserts; loading opens it;
//   C. a sealed value that does not open is dropped, not handed over;
//   D. where nothing durable seals (no key-encryption key), nothing is sealed;
//   E. the cluster's claim and counter keys are keyed digests once a key is
//      held (#222), and the plain digest where none is;
//   F. the used-assertion history in a database: issuer, id, client and
//      subject sealed, a replay still refused and its row opened, a look
//      opened, and the text search done in memory;
//   H. saveTogether() (#1590 P4a): the settings and the realms written in
//      the directory's transaction are sealed as the two saves are;
//   G. a directory entry (#391 phase 6): one blob under the realm's
//      directory key, opening to its attributes with an inner sealed value
//      still sealed, refused on another entry's row; keyed-digest lookup
//      columns that a lookup keyed the same way finds; attribute names
//      readable; a query's answer opened, an unopenable row left out.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'sealed_settings',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.SS_ROOT;
  const OUT = process.env.SS_OUT;
  const DIR = process.env.SS_DIR;
  const fs = require('fs');
  const nodeCrypto = require('crypto');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  const SEALED = /^\$aes(gcm|siv)\$2\$/;

  // A key store that keeps what it is given.
  const rows = new Map();
  const keyStore = {
    loadKeys: function () {
      return Promise.resolve(Array.from(rows.entries()).map(function (p) {
        return { realm: p[0], material: p[1] };
      }));
    },
    loadKey: function (key) {
      return Promise.resolve(rows.has(key) ? rows.get(key) : null);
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
        return { material: rows.get(key) };
      });
    }
  };

  // A settings driver that keeps exactly what it is handed.
  function settingsDriver() {
    const held = { overrides: null, overridesDelta: null, realms: null,
                   realmsDelta: null };
    return {
      held: held,
      saveOverrides: function (map, delta) {
        held.overrides = map;
        held.overridesDelta = delta;
        return Promise.resolve();
      },
      loadOverrides: function () {
        return Promise.resolve(held.overrides);
      },
      saveRealms: function (rowsIn, delta) {
        held.realms = rowsIn;
        held.realmsDelta = delta;
        return Promise.resolve();
      },
      loadRealms: function () {
        return Promise.resolve(held.realms);
      },
      saveTogether: function (plan) {
        held.together = plan;
        return Promise.resolve({ outcomes: [] });
      }
    };
  }

  const kekFile = DIR + '/kek';
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { mode: 0o600 });
  process.env.STS_MODE = 'product';
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_KEK_FILE = kekFile;

  (async function () {
    const keystore = require(ROOT + '/common/keystore');
    const crypto = require(ROOT + '/common/crypto');
    const sealedSettings = require(ROOT + '/persistence/sealed_settings');
    keystore.setStore(keyStore);
    await keystore.start();
    note(sealedSettings.secretSettingKeys().has('scim.digestPassword'),
         'scim.digestPassword is a secret setting that is saved');

    // ------------------------------------------------------------------ A
    const d = sealedSettings.wrap(settingsDriver());
    const live = { 'scim.digestPassword': 'hunter2', 'scim.maxResults': 50 };
    await d.saveOverrides(live, { set: live, cleared: [], live: live });
    const map = d.held.overrides;
    const set = d.held.overridesDelta.set;
    note(SEALED.test(map['scim.digestPassword']) &&
         SEALED.test(set['scim.digestPassword']) &&
         map['scim.digestPassword'].indexOf('hunter2') < 0,
         'A1. the secret setting is sealed in the map and in the delta',
         String(map['scim.digestPassword']).slice(0, 30));
    note(map['scim.maxResults'] === 50 && set['scim.maxResults'] === 50,
         'A2. another setting is written as it was');
    note(live['scim.digestPassword'] === 'hunter2',
         'A3. the caller\'s own map is not changed');
    const loaded = await d.loadOverrides();
    note(loaded['scim.digestPassword'] === 'hunter2' &&
         loaded['scim.maxResults'] === 50,
         'A4. loading opens it', JSON.stringify(loaded));

    // ----------------------------------------------------------------- A5
    // A REFUSED SEAL (ASVS 5.0.0 11.3.4: no encryptions held under the data
    // key) REFUSES THE WRITE: the null it answers was written over the
    // secret, erasing it in the store for every node.
    const realSeal = keystore.seal;
    const realRefused = keystore.sealWasRefused;
    keystore.seal = function () { return null; };
    keystore.sealWasRefused = function () { return true; };
    let refusal = null;
    const before = JSON.stringify(d.held.overrides);
    const changed = { 'scim.digestPassword': 'changed-pw' };
    try {
      await d.saveOverrides(changed, { set: changed, cleared: [],
                                       live: changed });
    } catch (e) {
      refusal = e;
    } finally {
      keystore.seal = realSeal;
      keystore.sealWasRefused = realRefused;
    }
    note(refusal && /STS-KEYS-0245/.test(String(refusal.message)),
         'A5a. a refused seal refuses the save with STS-KEYS-0245',
         refusal ? refusal.message : 'saved');
    const kept = await d.loadOverrides();
    note(JSON.stringify(d.held.overrides) === before &&
         kept['scim.digestPassword'] === 'hunter2',
         'A5b. and the stored secret is unchanged, not erased',
         JSON.stringify(kept));

    // ------------------------------------------------------------------ B
    const row = { id: 'acme', name: 'Acme',
                  overrides: { 'scim.digestPassword': 'acme-pw' } };
    await d.saveRealms([row], { upserts: [{ row: row, name: true,
      description: false, set: { 'scim.digestPassword': 'acme-pw' },
      cleared: [] }], removed: [] });
    const savedRow = d.held.realms[0];
    const savedSet = d.held.realmsDelta.upserts[0].set;
    note(SEALED.test(savedRow.overrides['scim.digestPassword']) &&
         SEALED.test(savedSet['scim.digestPassword']) &&
         SEALED.test(d.held.realmsDelta.upserts[0].row.overrides[
           'scim.digestPassword']),
         'B1. a realm\'s secret override is sealed in the rows and the delta');
    const realmDek = crypto.dekIdOf(savedRow.overrides['scim.digestPassword']);
    const serviceDek = crypto.dekIdOf(map['scim.digestPassword']);
    note(realmDek && serviceDek && realmDek !== serviceDek,
         'B2. under the realm\'s own data key, not the service\'s');
    // The delta's `set` is sealed apart from the row (the review of #2912):
    // each is checked, since a `set` under the service's key loses nothing
    // another check would see.
    note(crypto.dekIdOf(savedSet['scim.digestPassword']) === realmDek &&
         crypto.dekIdOf(d.held.realmsDelta.upserts[0].row.overrides[
           'scim.digestPassword']) === realmDek,
         'B2b. the delta\'s `set` and row under the realm\'s data key too',
         String(crypto.dekIdOf(savedSet['scim.digestPassword'])));
    const realmsBack = await d.loadRealms();
    note(realmsBack[0].overrides['scim.digestPassword'] === 'acme-pw' &&
         row.overrides['scim.digestPassword'] === 'acme-pw',
         'B3. loading opens it, and the caller\'s row is not changed');

    // ------------------------------------------------------------------ H
    // THE TOGETHER PATH (#1590 P4a review): the realms, the settings and the
    // directory written in one transaction are sealed as the two saves are.
    const tLive = { 'scim.digestPassword': 'together-pw',
                    'scim.maxResults': 9 };
    const tRow = { id: 'acme', name: 'Acme',
                   overrides: { 'scim.digestPassword': 'acme-together' } };
    const directoryPart = { marker: true };
    await d.saveTogether({
      realms: { rows: [tRow], delta: { upserts: [{ row: tRow, name: true,
        description: false, set: { 'scim.digestPassword': 'acme-together' },
        cleared: [] }], removed: [] } },
      overrides: { map: tLive, delta: { set: tLive, cleared: [],
                                        live: tLive } },
      directory: directoryPart });
    const tp = d.held.together;
    const tValues = [tp.overrides.map['scim.digestPassword'],
                     tp.overrides.delta.set['scim.digestPassword'],
                     tp.overrides.delta.live['scim.digestPassword'],
                     tp.realms.rows[0].overrides['scim.digestPassword'],
                     tp.realms.delta.upserts[0].set['scim.digestPassword'],
                     tp.realms.delta.upserts[0].row.overrides[
                       'scim.digestPassword']];
    note(tValues.every(function (v) {
      return SEALED.test(v) && String(v).indexOf('together') < 0;
    }) && tp.overrides.map['scim.maxResults'] === 9 &&
         tp.directory === directoryPart,
         'H1. saveTogether(): every secret in the settings and the realms is ' +
         'sealed, the rest and the directory part handed on as they were',
         JSON.stringify(tValues.map(function (v) {
           return String(v).slice(0, 12);
         })));
    const tRealmValues = [tp.realms.rows[0].overrides['scim.digestPassword'],
                          tp.realms.delta.upserts[0].set['scim.digestPassword'],
                          tp.realms.delta.upserts[0].row.overrides[
                            'scim.digestPassword']];
    note(tRealmValues.every(function (v) {
      return crypto.dekIdOf(v) === realmDek;
    }),
         'H2. a realm\'s secret under that realm\'s data key, in the rows, ' +
         'the delta\'s `set` and its row',
         JSON.stringify(tRealmValues.map(function (v) {
           return crypto.dekIdOf(v);
         })));
    note(tLive['scim.digestPassword'] === 'together-pw' &&
         tRow.overrides['scim.digestPassword'] === 'acme-together',
         'H3. the caller\'s plan is not changed');

    // ------------------------------------------------------------------ C
    d.held.overrides = { 'scim.digestPassword':
      '$aesgcm$2$nosuchkey0000000$AAAA$AAAA$AAAA', 'scim.maxResults': 7 };
    const broken = await d.loadOverrides();
    note(!Object.prototype.hasOwnProperty.call(broken,
                                               'scim.digestPassword') &&
         broken['scim.maxResults'] === 7,
         'C1. a sealed value that does not open is dropped, not handed over',
         JSON.stringify(broken));

    // ----------------------------------------------------------------- C2
    // A VALUE SEALED UNDER A DATA KEY ANOTHER PROCESS MADE A MOMENT AGO
    // (2026-11-10, run 14's cluster mode). B is a second keystore over the
    // same store, started before A makes the "late" realm's setting-secret
    // key, so B does not hold it when it reads A's row.
    const ksPath = require.resolve(ROOT + '/common/keystore');
    const keystoreA = require.cache[ksPath];
    delete require.cache[ksPath];
    const keystoreB = require(ROOT + '/common/keystore');
    const moduleB = require.cache[ksPath];
    keystoreB.setStore(keyStore);
    await keystoreB.start();
    require.cache[ksPath] = keystoreA;
    const late = sealedSettings.sealMap({ 'scim.digestPassword': 'late-pw' },
                                        'late');
    await keystore.settleDeks();
    const lateCipher = late['scim.digestPassword'];
    note(SEALED.test(lateCipher) && !keystore.namesUnheldDek(lateCipher),
         'C2a. A seals the late realm\'s value under a key it made');
    require.cache[ksPath] = moduleB;
    note(keystoreB.namesUnheldDek(lateCipher),
         'C2b. B, started before, does not hold that key');
    const dB = sealedSettings.wrap(settingsDriver());
    dB.held.realms = [{ id: 'late', name: 'Late', overrides: late }];
    const lateBack = await dB.loadRealms();
    note(lateBack[0].overrides['scim.digestPassword'] === 'late-pw',
         'C2c. B reads the data keys again and opens it, rather than ' +
         'dropping it (STS-STORE-0071)', JSON.stringify(lateBack[0].overrides));
    dB.held.overrides = { 'scim.digestPassword': lateCipher };
    const lateOverrides = await dB.loadOverrides();
    note(lateOverrides['scim.digestPassword'] === 'late-pw',
         'C2d. and so does the service settings\' load');
    require.cache[ksPath] = keystoreA;

    // ------------------------------------------------------------------ E
    // The claim and counter keys are KEYED digests once a key is held, so a
    // username or an address in them is not recovered by hashing guesses.
    const claims = require(ROOT + '/cluster/cluster_claims');
    const counters = require(ROOT + '/cluster/cluster_counters');
    const unkeyed = nodeCrypto.createHash('sha256')
      .update('login\nalice').digest('base64url');
    const keyedClaim = claims.digestOf('login', 'alice');
    const keyedCounter = counters.digestOf('login', 'alice');
    note(keyedClaim !== unkeyed && keyedCounter !== unkeyed &&
         keyedClaim === claims.digestOf('login', 'alice') &&
         keyedClaim !== keyedCounter,
         'E1. claim and counter keys are keyed digests, stable, and ' +
         'different for the two stores');

    // ------------------------------------------------------------------ F
    // THE USED-ASSERTION HISTORY IN A DATABASE: the four text columns are
    // written sealed, opened when read, and searched here.
    const used = require(ROOT + '/common/used_assertions');
    const uaRows = new Map();
    const uaDriver = {
      claimUsedAssertion: function (row) {
        const held = uaRows.get(row.key);
        if (held) {
          return Promise.resolve({ claimed: false, live: uaRows.size,
                                   existing: Object.assign({}, held) });
        }
        uaRows.set(row.key, Object.assign({}, row));
        return Promise.resolve({ claimed: true });
      },
      settleUsedAssertion: function () { return Promise.resolve(1); },
      findUsedAssertion: function (realm, key) {
        return Promise.resolve(uaRows.has(key)
          ? Object.assign({}, uaRows.get(key)) : null);
      },
      listUsedAssertions: function (realm, o) {
        const all = Array.from(uaRows.values()).map(function (r) {
          return Object.assign({}, r);
        });
        return Promise.resolve({
          rows: all.slice(o.offset || 0, (o.offset || 0) + (o.limit || 50)),
          total: all.length, live: all.length, q: o.q });
      },
      purgeUsedAssertions: function () { return Promise.resolve(0); },
      removeUsedAssertions: function () { return Promise.resolve(0); }
    };
    await used.setStore(uaDriver, 'postgres');
    const format = Object.keys(used.FORMATS)[0];
    const use = Object.keys(used.USES)[0];
    const asked = { format: format, use: use,
                    issuer: 'https://issuer.example', identifier: 'jti-123',
                    clientId: 'client-a', subject: 'alice' };
    const first = await used.claim(asked);
    const stored = Array.from(uaRows.values())[0] || {};
    note(first.ok && SEALED.test(stored.issuer) &&
         SEALED.test(stored.identifier) && SEALED.test(stored.clientId) &&
         SEALED.test(stored.subject) &&
         JSON.stringify(stored).indexOf('alice') < 0 &&
         JSON.stringify(stored).indexOf('jti-123') < 0,
         'F1. a claimed row\'s issuer, id, client and subject are sealed ' +
         'in the database', JSON.stringify(stored).slice(0, 200));
    const replay = await used.claim(asked);
    note(!replay.ok && replay.reason === 'replay' &&
         replay.existing.issuer === 'https://issuer.example' &&
         replay.existing.subject === 'alice',
         'F2. a replay is still refused, and the row it names is opened');
    const looked = await used.peek(asked);
    note(looked.used && looked.existing.identifier === 'jti-123',
         'F3. a look opens it too');
    const found = await used.list({ q: 'ALICE' });
    const missed = await used.list({ q: 'nobody' });
    note(found.rows.length === 1 && found.rows[0].clientId === 'client-a' &&
         missed.rows.length === 0 && found.searchedAll === true,
         'F4. the text search is done in memory over the opened rows',
         JSON.stringify({ found: found.matched, missed: missed.matched }));
    used.clearStore();

    // ------------------------------------------------------------------ G
    // A DIRECTORY ENTRY, SEALED (#391 phase 6): the codec the postgres driver
    // writes and reads every entry through.
    const codecModule = require(ROOT + '/persistence/directory_codec');
    const codec = codecModule.create('cell');
    const dnKey = 'uid=alice,ou=users,dc=example,dc=com';
    const attrs = { uid: ['Alice'], mail: ['Alice@Example.com'],
                    objectClass: ['inetOrgPerson'],
                    entryUUID: ['ABCD-1'], didSubject: ['did:key:z6Mk'],
                    stsTotpCredential: [keystore.seal('{"secret":"S"}',
                                                      'totp-secret')] };
    const blob = codec.sealAttributes('acme', dnKey, attrs);
    note(typeof blob === 'string' && SEALED.test(blob) &&
         blob.indexOf('Alice') < 0 && blob.indexOf('alice') < 0 &&
         crypto.dekIdOf(blob) !== crypto.dekIdOf(attrs.stsTotpCredential[0]),
         'G1. an entry is ONE blob under the realm\'s directory key, with ' +
         'nothing of it readable', String(blob).slice(0, 30));
    const back = codec.openAttributes(dnKey, blob);
    note(back && back.uid[0] === 'Alice' &&
         back.stsTotpCredential[0] === attrs.stsTotpCredential[0],
         'G2. it opens to the attributes, an inner sealed value still sealed');
    note(codec.openAttributes('uid=mallory,ou=users,dc=example,dc=com',
                              blob) === null,
         'G3. a blob copied onto another entry\'s row does not open as it');
    const index = codec.index(attrs);
    const byName = codecModule.keyArgs('byName', ['acme', 'ou=users',
                                                  '  ALICE ']);
    const byMail = codecModule.keyArgs('byMail', ['acme',
                                                  'alice@example.COM']);
    const byDid = codecModule.keyArgs('byAttribute', ['acme', 'DIDSubject',
                                                      'did:key:z6Mk']);
    note(index.nameKeys.length === 1 &&
         index.nameKeys[0] === byName[2].key &&
         byName[2].rdn === 'alice' && index.nameKeys[0].indexOf('alice') < 0 &&
         index.mailKeys[0] === byMail[1].key &&
         index.valueKeys.indexOf(byDid[2].key) >= 0,
         'G4. the lookup columns are keyed digests, and a lookup keyed the ' +
         'same way finds them', JSON.stringify(index.nameKeys));
    note(index.attrNames.indexOf('ststotpcredential') >= 0 &&
         index.attrNames.indexOf('mail') >= 0,
         'G5. the attribute NAMES stay readable, for "who holds one"');
    const answered = codecModule.openAnswer(codec, 'byKeys', [
      { realm: 'acme', key: dnKey, entry: { dn: dnKey, attributes: blob } },
      { realm: 'acme', key: 'uid=bob,ou=users', entry: {
        dn: 'uid=bob,ou=users', attributes: blob } }]);
    note(answered.length === 1 && answered[0].entry.attributes.uid[0] ===
         'Alice',
         'G6. a query\'s answer is opened on this thread, and a row that ' +
         'does not open as its entry is left out');
    const names = codecModule.openAnswer(codec, 'namesUnder', [
      { key: dnKey, dn: dnKey, origin: '', uid: '', attrs: blob }]);
    note(names[0].uid === 'Alice' && names[0].attrs === undefined,
         'G7. a name row\'s uid is read out of the blob');

    // ------------------------------------------------------------------ D
    keystore.reset();
    const plain = sealedSettings.sealMap({ 'scim.digestPassword': 'x' }, '');
    note(plain['scim.digestPassword'] === 'x',
         'D1. with no key-encryption key held, nothing is sealed');
    note(claims.digestOf('login', 'alice') === unkeyed,
         'D2. and a claim key is the plain digest, as every process ' +
         'without a key computes it');
    const plainCodec = codecModule.create('cell');
    const plainAttrs = plainCodec.sealAttributes('acme', 'uid=x', { uid: ['X'] });
    note(plainAttrs && plainAttrs.uid[0] === 'X' &&
         plainCodec.index({ uid: ['X'] }).nameKeys[0] === 'name\nx',
         'D3. and a directory entry is written as it is, its lookups in the ' +
         'keyless form');
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-ss-'));
  const out = path.join(dir, 'findings.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', SS_ROOT: ROOT,
                                  SS_OUT: out, SS_DIR: dir }),
      encoding: 'utf8', timeout: 120000, cwd: ROOT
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
  name: 'sealed_settings',
  describe: 'a secret setting sealed where it is saved, for the service and ' +
            'for a realm, opened when loaded, dropped when it does not open, ' +
            'and left alone where nothing durable seals',
  run: run
};
