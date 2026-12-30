// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pki_key_text_memory.js
//
// ===========================================================================
// WHAT IS REACHABLE IN MEMORY OF A CERTIFICATE AUTHORITY ROW'S PRIVATE KEYS
// (ASVS 5.0.0 11.7.2). `ca_key_memory.js` and `pki_row_key_memory.js` ask how
// each key is HELD; this reads the HEAP, because a key sealed in its place is
// no protection while something else still points at the text it came from.
//
//   A. A heap snapshot holds the text of no key of a held row: a probe row
//      with every kind of key, and a real branch, after they are attached
//      and after a restart from the store. A string held on purpose is found,
//      so the search works.
//   B. Nor while the store refuses the row: the write waiting for its retry
//      holds sealed keys, and the retry stores every one exactly.
//   C. Writing the row out is not a use of its keys: a save opens no key's
//      idle window and extends none.
//   D. A row that arrives without the private key of an authority this
//      process holds: the key is kept and the row written again with it. Not
//      for an authority over another key, and one nobody has the key of is
//      named.
//   E. A row that arrives again keeps the sealed records already held.
//
// The keys looked for are kept as BYTES, which are outside the JavaScript
// heap, so the test does not find itself.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const v8 = require('v8');
const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'pki_key_text_memory',
  level: process.env.LOG_LEVEL || 'info' });

const REALM = 'pki-key-text-memory';
const PROBE = 'pki-key-text-memory-probe';
const KEY_NAMES = ['privateKeyPem', 'altPrivateKeyPem', 'privateSeedB64'];
const CANARY = ['pki-key-text', 'canary-held-on-purpose'];

// Every member of a row that may hold a key, by name.
function holdersOf(row) {
  log.debug("Entering holdersOf().");
  const out = {};
  ['root', 'intermediate', 'sshUserCa', 'sshUserCaPqc']
    .forEach(function (name) {
      if (row && row[name]) {
        out[name] = row[name];
      }
    });
  ['issuing', 'certs'].forEach(function (member) {
    Object.keys((row && row[member]) || {}).forEach(function (key) {
      out[member + ':' + key] = row[member][key];
    });
  });
  ((row && row.objects) || []).forEach(function (one) {
    out['object:' + one.id] = one;
  });
  log.debug("Leaving holdersOf().");
  return out;
}

// What to look for: from each key, a run of its base64 as bytes. A PEM's
// second line and not its first, which every key of one kind shares.
function needlesOf(row) {
  log.debug("Entering needlesOf().");
  const out = [];
  const holders = holdersOf(row);
  Object.keys(holders).forEach(function (where) {
    KEY_NAMES.forEach(function (name) {
      const value = holders[where][name];
      if (typeof value !== 'string' || !value) {
        return;
      }
      const bytes = Buffer.from(value, 'utf8');
      let from = 0;
      for (let line = 0; line < 2 && name !== 'privateSeedB64'; line += 1) {
        from = bytes.indexOf(10, from) + 1;
      }
      out.push({ where: where + '.' + name,
                 bytes: Buffer.from(bytes.subarray(from, from + 40)) });
    });
  });
  log.debug("Leaving needlesOf(). " + out.length);
  return out;
}

// The names of the needles a snapshot of this process's heap holds. The
// snapshot collects garbage first, so what it holds is reachable.
async function foundInHeap(needles) {
  log.debug("Entering foundInHeap().");
  // The engine keeps the last string an expression was matched against.
  /x/.test('x');
  const canary = Buffer.from(CANARY.join(':'), 'utf8');
  const wanted = needles.concat([{ where: 'canary', bytes: canary }]);
  const held = { text: CANARY.join(':') };
  const found = new Set();
  let tail = Buffer.alloc(0);
  for await (const chunk of v8.getHeapSnapshot()) {
    const here = Buffer.concat([tail, Buffer.from(chunk)]);
    wanted.forEach(function (one) {
      if (!found.has(one.where) && here.indexOf(one.bytes) >= 0) {
        found.add(one.where);
      }
    });
    tail = Buffer.from(here.subarray(Math.max(0, here.length - 64)));
  }
  log.debug("Leaving foundInHeap(). " + found.size + held.text.length);
  return { works: found.delete('canary'), found: Array.from(found) };
}

async function noText(t, needles, label) {
  log.debug("Entering noText().");
  const answer = await foundInHeap(needles);
  t.check(answer.works, label + ': a string held on purpose is found');
  t.equal(answer.found.join(', '), '', label + ': the text of none of ' +
          needles.length + ' key(s) is in the heap');
  log.debug("Leaving noText().");
}

function pair(type, options) {
  log.debug("Entering pair().");
  log.debug("Leaving pair().");
  return nodeCrypto.generateKeyPairSync(type, Object.assign({
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } }, options));
}

function ec() {
  log.debug("Entering ec().");
  log.debug("Leaving ec().");
  return pair('ec', { namedCurve: 'P-256' });
}

function tier(more) {
  log.debug("Entering tier().");
  const keys = ec();
  log.debug("Leaving tier().");
  return Object.assign({ certificatePem: 'a certificate',
    privateKeyPem: keys.privateKey, publicKeyPem: keys.publicKey,
    altPrivateKeyPem: null, altPublicKeyPem: null }, more || {});
}

function probeRow() {
  log.debug("Entering probeRow().");
  const alt = ec();
  log.debug("Leaving probeRow().");
  return {
    version: 2, scope: PROBE,
    root: tier({ altPrivateKeyPem: alt.privateKey,
                 altPublicKeyPem: alt.publicKey }),
    intermediate: tier(),
    issuing: { jose: tier(), tls: tier() },
    sshUserCa: { algorithm: 'ecdsa-sha2-nistp256',
                 privateKeyPem: ec().privateKey },
    sshUserCaPqc: { algorithm: 'ssh-mldsa-65',
                    privateSeedB64: nodeCrypto.randomBytes(32)
                      .toString('base64') },
    certs: { 'jose:RS256~pin': { slot: 'RS256', pinned: true, kid: 'pin',
      privateKeyPem: pair('rsa', { modulusLength: 2048 }).privateKey } },
    objects: [{ id: 'kept', ca: true, privateKeyPem: ec().privateKey }]
  };
}

// A digest of each key, so a row can be compared without keeping its text.
function digestsOf(row) {
  log.debug("Entering digestsOf().");
  const holders = holdersOf(row);
  const out = [];
  Object.keys(holders).sort().forEach(function (where) {
    KEY_NAMES.forEach(function (name) {
      if (holders[where][name]) {
        out.push(where + '.' + name + '=' + nodeCrypto.createHash('sha256')
          .update(holders[where][name]).digest('hex'));
      }
    });
  });
  log.debug("Leaving digestsOf().");
  return out.join(' ');
}

// A store that merges under its row, and refuses writes while `down`.
function memoryStore(rows, state) {
  log.debug("Entering memoryStore().");
  const refuse = function () {
    if (state.down) {
      throw new Error('the store is down');
    }
  };
  log.debug("Leaving memoryStore().");
  return {
    loadKeys: async function () {
      return Array.from(rows.entries()).map(function (one) {
        return { realm: one[0], material: one[1] };
      });
    },
    loadKey: async function (realm) {
      return rows.has(realm) ? rows.get(realm) : null;
    },
    saveKeys: async function (realm, material) {
      refuse();
      rows.set(realm, material);
    },
    mergeKeys: async function (realm, material, merge) {
      refuse();
      const current = rows.has(realm) ? rows.get(realm) : null;
      const next = merge(current) || current;
      rows.set(realm, next);
      return { material: next };
    },
    deleteKeys: async function (realm) {
      refuse();
      rows.delete(realm);
    }
  };
}

async function restart(keystore, store) {
  log.debug("Entering restart().");
  await keystore.settleAll();
  keystore.reset();
  keystore.setStore(store);
  await keystore.start();
  log.debug("Leaving restart().");
}

// Attaches a new probe row and answers what to look for, with nothing of
// the row's text left in this function's caller.
function attachProbe(keystore) {
  log.debug("Entering attachProbe().");
  const row = probeRow();
  const out = { needles: needlesOf(row), digests: digestsOf(row) };
  keystore.attachPki(PROBE, row);
  log.debug("Leaving attachProbe().");
  return out;
}

async function checkHeap(t, keystore, store, pki) {
  log.debug("Entering checkHeap().");
  t.log.info('=== A. the heap ===');
  const probe = attachProbe(keystore);
  t.equal(probe.needles.length, 9, 'A1. the probe row has nine keys');
  await keystore.settleAll();
  await noText(t, probe.needles, 'A2. attached');
  const started = await pki.start({ realmIds: [REALM] });
  t.check(started.ok, 'A3. a real branch is built',
          JSON.stringify(started.errors || []));
  await keystore.settleAll();
  const real = needlesOf(keystore.pkiFor(REALM));
  t.check(real.length >= 3, 'A4. it has keys', String(real.length));
  await noText(t, real, 'A5. built here');
  await restart(keystore, store);
  await noText(t, probe.needles.concat(real), 'A6. read from the store');
  t.equal(digestsOf(keystore.pkiFor(PROBE)), probe.digests,
          'A7. and every key is the one attached');
  log.debug("Leaving checkHeap().");
}

async function checkFailedWrite(t, keystore, store, state) {
  log.debug("Entering checkFailedWrite().");
  t.log.info('=== B. a store that refuses ===');
  state.down = true;
  const probe = attachProbe(keystore);
  await keystore.settleAll();
  t.check(keystore.failing(), 'B1. the write waits for its retry');
  await noText(t, probe.needles, 'B2. waiting');
  state.down = false;
  t.check(keystore.retryFailed() >= 1, 'B3. it is tried again');
  await restart(keystore, store);
  t.equal(digestsOf(keystore.pkiFor(PROBE)), probe.digests,
          'B4. and every key was stored exactly');
  log.debug("Leaving checkFailedWrite().");
}

async function checkWindow(t, keystore) {
  log.debug("Entering checkWindow().");
  t.log.info('=== C. a save is not a use ===');
  keystore.evictIdleCaKeys(Date.now() + 3600 * 1000);
  const save = async function () {
    keystore.attachPki(PROBE, Object.assign({}, keystore.pkiFor(PROBE),
                                            { note: String(Date.now()) }));
    await keystore.settleAll();
  };
  await save();
  t.equal(keystore.caKeyResidency().unsealed, 0,
          'C1. a save leaves no key unsealed');
  keystore.leaseTierKey(keystore.pkiFor(PROBE).sshUserCaPqc,
                        'privateSeedB64').release();
  const used = Date.now();
  t.equal(keystore.caKeyResidency().unsealed, 1, 'C2. a use does');
  await new Promise(function (resolve) {
    setTimeout(resolve, 1100);
  });
  await save();
  const idle = Number(keystore.caKeyResidency().idleS) * 1000;
  keystore.evictIdleCaKeys(used + idle + 500);
  t.equal(keystore.caKeyResidency().unsealed, 0,
          'C3. and a save after it does not extend its window');
  log.debug("Leaving checkWindow().");
}

// The stored probe row, edited as another node's save would.
async function storeAs(keystore, hooks, edit) {
  log.debug("Entering storeAs().");
  await keystore.settleAll();
  hooks.edit = edit;
  hooks.only = true;
  keystore.attachPki(PROBE, Object.assign({}, keystore.pkiFor(PROBE),
                                          { note: nodeCrypto.randomUUID() }));
  await keystore.settleAll();
  hooks.only = false;
  log.debug("Leaving storeAs().");
}

async function checkKeyless(t, keystore, store, rows, hooks) {
  log.debug("Entering checkKeyless().");
  t.log.info('=== D. an authority that arrives without its key ===');
  const pkiMerge = require('../common/pki_merge');
  const before = digestsOf(keystore.pkiFor(PROBE));
  const rowKey = 'pki:' + PROBE;
  // Another node's row: sealed here under the shared data key, and put in
  // the store after this process's own write so it is not this one's base.
  const mine = rows.get(rowKey);
  await storeAs(keystore, hooks, function (row) {
    delete row.issuing.jose.privateKeyPem;
    delete row.root.privateKeyPem;
    delete row.root.altPrivateKeyPem;
    row.other = 'another node';
  });
  const theirs = rows.get(rowKey);
  rows.set(rowKey, mine);
  await restart(keystore, store);
  t.equal(digestsOf(keystore.pkiFor(PROBE)), before,
          'D1. this process holds the row with its keys');
  rows.set(rowKey, theirs);
  const applied = await keystore.applyStoredChange(rowKey);
  t.check(applied.adopted, 'D2. the other row is adopted',
          JSON.stringify(applied));
  const held = keystore.pkiFor(PROBE);
  t.check(held.other === 'another node' && digestsOf(held) === before &&
          keystore.tierKeySealed(held.issuing.jose, 'privateKeyPem'),
          'D3. with every key kept, sealed');
  await restart(keystore, store);
  t.equal(digestsOf(keystore.pkiFor(PROBE)), before,
          'D4. and the row was written again with them');

  // The same, met by a write of this process's own: a merge.
  rows.set(rowKey, theirs);
  keystore.attachPki(PROBE, Object.assign({}, keystore.pkiFor(PROBE),
                                          { note: 'mine' }));
  await restart(keystore, store);
  t.equal(digestsOf(keystore.pkiFor(PROBE)), before,
          'D5. a merge with it keeps them too');

  // The other node renewed an authority over its key and stored it without
  // the key, while this process issued the same one anew: only the row both
  // started from still has the key.
  const start = rows.get(rowKey);
  await storeAs(keystore, hooks, function (row) {
    row.issuing.jose.certificatePem = 'renewed';
    delete row.issuing.jose.privateKeyPem;
  });
  const renewed = rows.get(rowKey);
  rows.set(rowKey, start);
  await restart(keystore, store);
  rows.set(rowKey, renewed);
  const own = keystore.pkiFor(PROBE);
  keystore.attachPki(PROBE, Object.assign({}, own, {
    issuing: Object.assign({}, own.issuing, { jose: tier() }) }));
  await restart(keystore, store);
  const merged = keystore.pkiFor(PROBE);
  t.check(merged.issuing.jose.certificatePem === 'renewed' &&
          digestsOf(merged) === before,
          'D5a. and one renewed there while issued anew here');

  const a = tier();
  const b = tier();
  delete b.privateKeyPem;
  const other = pkiMerge.keepTierKeys({ intermediate: b },
                                      { intermediate: a });
  t.check(!other.kept.length && other.row.intermediate === b,
          'D6. an authority over another key is given none');
  const none = Object.assign({}, a, { privateKeyPem: null });
  t.check(!pkiMerge.keepTierKeys({ root: none }, { root: a }).kept.length,
          'D7. nor one that says it has none');
  t.equal(pkiMerge.keylessTiers({ root: a, intermediate: b,
    issuing: { jose: none, tls: a } }, function (one) {
      return !!one.privateKeyPem;
    }).join(' '), 'intermediate issuing:jose',
          'D8. those without one are named');
  log.debug("Leaving checkKeyless().");
}

async function checkAgain(t, keystore, rows, hooks) {
  log.debug("Entering checkAgain().");
  t.log.info('=== E. the same keys again ===');
  const rowKey = 'pki:' + PROBE;
  await storeAs(keystore, hooks, function (row) {
    row.other = 'again';
  });
  keystore.evictIdleCaKeys(Date.now() + 3600 * 1000);
  keystore.leaseTierKey(keystore.pkiFor(PROBE).sshUserCaPqc,
                        'privateSeedB64').release();
  const before = digestsOf(keystore.pkiFor(PROBE));
  const cipher = rows.get(rowKey);
  // Read as another process's row: not the base this process wrote.
  keystore.attachPki(PROBE, Object.assign({}, keystore.pkiFor(PROBE),
                                          { note: 'newer' }));
  await keystore.settleAll();
  rows.set(rowKey, cipher);
  const applied = await keystore.applyStoredChange(rowKey);
  t.check(applied.adopted && keystore.pkiFor(PROBE).other === 'again',
          'E1. the row is adopted', JSON.stringify(applied));
  t.equal(digestsOf(keystore.pkiFor(PROBE)), before, 'E2. with its keys');
  t.equal(keystore.caKeyResidency().unsealed, 1,
          'E3. under the sealed records already held: the key in use is ' +
          'still within its window');
  log.debug("Leaving checkAgain().");
}

async function run(t) {
  log.debug("Entering run().");
  const keystore = require('../common/keystore');
  const stsCrypto = require('../common/crypto');
  const pki = require('../common/pki');
  const realms = require('../common/realms');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-pkitext-'));
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { mode: 0o600 });
  const rows = new Map();
  const state = { down: false };
  const store = memoryStore(rows, state);
  // A way to have one save sealed with another node's edit in it.
  const hooks = { edit: null, only: false };
  const realEncrypt = stsCrypto.encryptWithDek;
  stsCrypto.encryptWithDek = function (dekId, key, plaintext, label) {
    const args = Array.prototype.slice.call(arguments);
    if (hooks.edit && hooks.only && label === 'pki-hierarchy') {
      const row = JSON.parse(Buffer.from(plaintext).toString('utf8'));
      if (row.scope === PROBE) {
        hooks.edit(row);
        hooks.edit = null;
        args[2] = Buffer.from(JSON.stringify(row), 'utf8');
      }
    }
    return realEncrypt.apply(this, args);
  };
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_KEK_FILE = kekFile;
  try {
    keystore.reset();
    keystore.setStore(store);
    await keystore.start();
    realms.create({ id: REALM, name: REALM,
                    description: 'Created by ' + __filename });
    await checkHeap(t, keystore, store, pki);
    await checkFailedWrite(t, keystore, store, state);
    await checkWindow(t, keystore);
    await checkKeyless(t, keystore, store, rows, hooks);
    await checkAgain(t, keystore, rows, hooks);
  } catch (e) {
    t.bad('the test could not run', (e && e.stack) || String(e));
  } finally {
    state.down = false;
    await keystore.settleAll();
    stsCrypto.encryptWithDek = realEncrypt;
    delete process.env.STS_KEYS_SOURCE;
    delete process.env.STS_KEYS_KEK_PROVIDER;
    delete process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS;
    delete process.env.STS_KEYS_KEK_FILE;
    keystore.reset();
    realms.remove(REALM);
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'pki key text memory',
  describe: 'no text of a certificate authority row\'s private keys is ' +
            'reachable in memory, a save is not a use of them, and a row ' +
            'that arrives without one keeps the one held',
  run: run
};
