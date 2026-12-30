// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pki_row_key_memory.js
//
// ===========================================================================
// EVERY PRIVATE KEY OF A CERTIFICATE AUTHORITY ROW IS SEALED BETWEEN USES
// (ASVS 5.0.0 11.7.2). `ca_key_memory.js` holds the X.509 tiers to it; this
// holds the row's other keys to it: the two SSH user authorities (the ML-DSA
// one a raw seed), a pinned signer's imported key, and the Certificate
// Workbench's stored objects.
//
//   A. A probe row with all four, attached: each held sealed and absent from
//      `JSON.stringify()`; the getter gives the stored text back; what the
//      store is handed parses to exactly the row a release before this wrote;
//      a channel message carries the same text as bytes, zeroed by
//      `wipePkiPlain()`; a rollback's merge keeps them.
//   B. A row written as an earlier release wrote it is read at start: the
//      same keys, held sealed.
//   C. In use, on a real realm, with no read of any of their getters: an SSH
//      certificate signed by each authority and verified, a Workbench CA
//      signing a leaf (hybrid too), a pinned key signing. The Workbench's
//      "use key" and "export", which exist to hand the key out, still do.
//   D. Rotation: a pin re-certified, an X.509 tier renewed and a pin retired
//      all keep their key, sealed, with no PEM made.
//   E. A restart reads all of it back and every key still signs.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'pki_row_key_memory',
  level: process.env.LOG_LEVEL || 'info' });

const REALM = 'pki-row-key-memory';
const PROBE = 'pki-row-key-memory-probe';
const KEY_NAMES = ['privateKeyPem', 'altPrivateKeyPem', 'privateSeedB64'];

// The members of a row this file is about, by the name
// `pkiKeyHolding()` gives each.
function holdersOf(row) {
  log.debug("Entering holdersOf().");
  const out = {};
  ['sshUserCa', 'sshUserCaPqc'].forEach(function (name) {
    if (row && row[name]) {
      out[name] = row[name];
    }
  });
  Object.keys((row && row.certs) || {}).forEach(function (key) {
    if (row.certs[key].pinned) {
      out['certs:' + key] = row.certs[key];
    }
  });
  ((row && row.objects) || []).forEach(function (one) {
    out['object:' + one.id] = one;
  });
  log.debug("Leaving holdersOf().");
  return out;
}

// The names of holders whose key is there and is not sealed.
function unsealedIn(keystore, row) {
  log.debug("Entering unsealedIn().");
  const out = [];
  const holders = holdersOf(row);
  Object.keys(holders).forEach(function (where) {
    KEY_NAMES.forEach(function (name) {
      if (holders[where][name] &&
          !keystore.tierKeySealed(holders[where], name)) {
        out.push(where + '.' + name);
      }
    });
  });
  log.debug("Leaving unsealedIn().");
  return out;
}

// Runs `fn` and answers every read of a key getter made meanwhile.
async function readsDuring(row, fn) {
  log.debug("Entering readsDuring().");
  const reads = [];
  const undo = [];
  const holders = holdersOf(row);
  Object.keys(holders).forEach(function (where) {
    KEY_NAMES.forEach(function (name) {
      const d = Object.getOwnPropertyDescriptor(holders[where], name);
      if (!d) {
        return;
      }
      const real = d.get || function () {
        return d.value;
      };
      Object.defineProperty(holders[where], name, {
        enumerable: d.enumerable, configurable: true,
        get: function () {
          reads.push(where + '.' + name);
          return real.call(holders[where]);
        }
      });
      undo.push(function () {
        Object.defineProperty(holders[where], name, d);
      });
    });
  });
  try {
    await fn();
  } finally {
    undo.forEach(function (one) {
      one();
    });
  }
  log.debug("Leaving readsDuring(). " + reads.length);
  return reads;
}

// A store of rows in memory, as `ca_key_memory.js` section F has it.
function memoryStore(rows) {
  log.debug("Entering memoryStore().");
  log.debug("Leaving memoryStore().");
  return {
    loadKeys: function () {
      log.debug("Entering loadKeys().");
      log.debug("Leaving loadKeys().");
      return Promise.resolve(Array.from(rows.entries()).map(function (one) {
        return { realm: one[0], material: one[1] };
      }));
    },
    saveKeys: function (realm, material) {
      log.debug("Entering saveKeys().");
      rows.set(realm, material);
      log.debug("Leaving saveKeys().");
      return Promise.resolve();
    },
    deleteKeys: function (realm) {
      log.debug("Entering deleteKeys().");
      rows.delete(realm);
      log.debug("Leaving deleteKeys().");
      return Promise.resolve();
    }
  };
}

function ecPair() {
  log.debug("Entering ecPair().");
  log.debug("Leaving ecPair().");
  return nodeCrypto.generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
}

// The row as a release before this wrote it: plain members, keys as text.
function probeRow() {
  log.debug("Entering probeRow().");
  log.debug("Leaving probeRow().");
  return {
    version: 2, scope: PROBE,
    sshUserCa: { algorithm: 'ecdsa-sha2-nistp256', publicLine: 'line',
                 fingerprint: 'f1', privateKeyPem: ecPair().privateKey },
    sshUserCaPqc: { algorithm: 'ssh-mldsa-65', fingerprint: 'f2',
                    privateSeedB64: nodeCrypto.randomBytes(32)
                      .toString('base64') },
    certs: {
      'jose:ES256~pin': { slot: 'ES256', useCase: 'jose', kid: 'pin',
                          pinned: true, privateKeyPem: ecPair().privateKey,
                          publicKeyPem: 'public' },
      'jose:RS256': { slot: 'RS256', useCase: 'jose', subject: 'no key' }
    },
    objects: [
      { id: 'kept', ca: true, privateKeyPem: ecPair().privateKey,
        altPrivateKeyPem: null },
      { id: 'unkept', ca: false, privateKeyPem: '', altPrivateKeyPem: null }
    ]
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

async function checkProbe(t, keystore, store, saved) {
  log.debug("Entering checkProbe().");
  t.log.info('=== A. a row with every kind of key ===');
  const pkiMerge = require('../common/pki_merge');
  const plain = probeRow();
  const asWritten = JSON.parse(JSON.stringify(plain));
  keystore.attachPki(PROBE, plain);
  const held = keystore.pkiFor(PROBE);
  t.equal(unsealedIn(keystore, held).join(', '), '',
          'A1. the SSH authorities\', the pinned and the Workbench keys are ' +
          'held sealed');
  const holding = keystore.pkiKeyHolding().filter(function (one) {
    return one.scope === PROBE;
  });
  t.equal(holding.map(function (one) {
            return one.tier + '=' + one.sealed;
          }).sort().join(' '),
          'certs:jose:ES256~pin=true object:kept=true sshUserCa=true ' +
          'sshUserCaPqc=true',
          'A2. and pkiKeyHolding() names each of them');
  const json = JSON.stringify(held);
  t.check(json.indexOf('PRIVATE KEY') < 0 &&
          json.indexOf(asWritten.sshUserCaPqc.privateSeedB64) < 0,
          'A3. none is in JSON.stringify() of the held row');
  t.check(held.sshUserCa.privateKeyPem === asWritten.sshUserCa.privateKeyPem &&
          held.sshUserCaPqc.privateSeedB64 ===
            asWritten.sshUserCaPqc.privateSeedB64 &&
          held.objects[0].privateKeyPem === asWritten.objects[0].privateKeyPem,
          'A4. each getter gives the stored text back');
  t.check(held.certs['jose:RS256'] === plain.certs['jose:RS256'] &&
          held.objects[1] === plain.objects[1],
          'A5. a member with no key is the object it was');
  t.equal(pkiMerge.canonical(keystore.pkiPlain(held)),
          pkiMerge.canonical(asWritten),
          'A6. pkiPlain() is the row as it was attached');

  const message = keystore.pkiPlain(held, { bytes: true });
  t.check(message.sshUserCaPqc.privateSeedB64 instanceof Uint8Array &&
          Buffer.from(message.sshUserCaPqc.privateSeedB64)
            .toString('utf8') === asWritten.sshUserCaPqc.privateSeedB64 &&
          message.objects[0].privateKeyPem instanceof Uint8Array,
          'A7. a message to another thread carries them as bytes');
  const delivered = structuredClone(message);
  const wiped = keystore.wipePkiPlain(message);
  t.check(wiped === 4 && message.objects[0].privateKeyPem
            .every(function (b) {
              return b === 0;
            }), 'A8. which wipePkiPlain() zeroes', String(wiped));
  keystore.adoptPki(PROBE + '-2', delivered);
  const adopted = keystore.pkiFor(PROBE + '-2');
  t.check(!unsealedIn(keystore, adopted).length &&
          adopted.sshUserCaPqc.privateSeedB64 ===
            asWritten.sshUserCaPqc.privateSeedB64 &&
          adopted.certs['jose:ES256~pin'].privateKeyPem ===
            asWritten.certs['jose:ES256~pin'].privateKeyPem,
          'A9. and the receiver holds the same keys, sealed');
  keystore.wipePkiPlain(delivered);
  keystore.attachPki(PROBE + '-2', null);

  const merged = pkiMerge.merge(held, held, held).row;
  t.check(merged.sshUserCa === held.sshUserCa &&
          merged.objects[0] === held.objects[0] &&
          merged.certs['jose:ES256~pin'] === held.certs['jose:ES256~pin'],
          'A10. a rollback\'s merge of held rows keeps the held members');

  await keystore.settleAll();
  const written = saved.filter(function (one) {
    return one.scope === PROBE;
  }).pop();
  t.equal(written && pkiMerge.canonical(JSON.parse(written.text)),
          pkiMerge.canonical(asWritten),
          'A11. what the store seals is the row an earlier release wrote, ' +
          'member for member, so a node running one reads it');
  log.debug("Leaving checkProbe().");
  return asWritten;
}

async function checkOldStore(t, keystore, store, hooks, asWritten) {
  log.debug("Entering checkOldStore().");
  t.log.info('=== B. a store an earlier release wrote ===');
  // The next save of the probe is written as that release wrote it:
  // `JSON.stringify()` of the row with its keys as text.
  hooks.writeAs = Buffer.from(JSON.stringify(asWritten), 'utf8');
  keystore.attachPki(PROBE, JSON.parse(JSON.stringify(asWritten)));
  await keystore.settleAll();
  t.check(hooks.writeAs === null, 'B1. the row was written in that form');
  await restart(keystore, store);
  const back = keystore.pkiFor(PROBE);
  t.check(!!back && !unsealedIn(keystore, back).length &&
          back.sshUserCa.privateKeyPem ===
            asWritten.sshUserCa.privateKeyPem &&
          back.sshUserCaPqc.privateSeedB64 ===
            asWritten.sshUserCaPqc.privateSeedB64 &&
          back.certs['jose:ES256~pin'].privateKeyPem ===
            asWritten.certs['jose:ES256~pin'].privateKeyPem &&
          back.objects[0].privateKeyPem === asWritten.objects[0].privateKeyPem,
          'B2. it opens unchanged, and every key is held sealed');
  keystore.attachPki(PROBE, null);
  log.debug("Leaving checkOldStore().");
}

// One SSH certificate from each authority the realm has, verified against
// that authority's own public blob.
async function sshIssues(t, pki, keystore, label) {
  log.debug("Entering sshIssues().");
  const stsCrypto = require('../common/crypto');
  const subject = await pki.generateSshCaKey('ssh-ed25519');
  const issued = await pki.issueSshUserCertificateAsync(REALM, {
    subjectBlob: subject.publicBlob, principals: ['alice'],
    ownerSubject: 'urn:uuid:alice', lifetimeS: 300 });
  const row = keystore.pkiFor(REALM) || {};
  const wanted = stsCrypto.mlDsaAvailable() ? 2 : 1;
  const lines = [issued.line, issued.pqcLine].filter(Boolean);
  t.equal(lines.length, wanted, label + ': an SSH certificate is issued by ' +
          'each authority', JSON.stringify(issued.errors || ''));
  const cas = [row.sshUserCa, row.sshUserCaPqc];
  for (let i = 0; i < lines.length; i += 1) {
    const cert = pki.parseSshPublicKey(
      Buffer.from(String(lines[i]).split(' ')[1], 'base64'));
    const authority = pki.parseSshPublicKey(
      Buffer.from(cas[i].publicBlobB64, 'base64'));
    // `verifySshSignature()` judges what stock OpenSSH does, so the ML-DSA
    // authority's is checked on its raw key.
    t.check(cas[i].algorithm === 'ssh-mldsa-65'
              ? await stsCrypto.verifyRawSignature(
                { family: 'pq', alg: 'ML-DSA-65' }, authority.raw,
                cert.signed, cert.signature.blob)
              : await pki.verifySshSignature(authority, cert.signed,
                                             cert.signature),
            label + ': and it verifies under ' + cas[i].algorithm);
  }
  log.debug("Leaving sshIssues().");
}

function pinSigns(pki, publicKey, kid) {
  log.debug("Entering pinSigns().");
  const data = Buffer.from('pki-row-key-memory');
  const key = pki.pinnedSigningKey(REALM, 'jose', 'ES256:P-256', kid);
  log.debug("Leaving pinSigns().");
  return !!key && nodeCrypto.verify('sha256', data, publicKey,
                                    nodeCrypto.sign('sha256', data, key));
}

function pinRecord(keystore, kid) {
  log.debug("Entering pinRecord().");
  const certs = (keystore.pkiFor(REALM) || {}).certs || {};
  log.debug("Leaving pinRecord().");
  return Object.keys(certs).map(function (key) {
    return certs[key];
  }).filter(function (one) {
    return one.kid === kid && !!one.pinnedSigner;
  })[0] || null;
}

function leafIssuedBy(leafPem, caPem) {
  log.debug("Entering leafIssuedBy().");
  const leaf = new nodeCrypto.X509Certificate(leafPem);
  const ca = new nodeCrypto.X509Certificate(caPem);
  log.debug("Leaving leafIssuedBy().");
  return leaf.checkIssued(ca) && leaf.verify(ca.publicKey);
}

async function checkUse(t, keystore, pki, authoring, store) {
  log.debug("Entering checkUse().");
  t.log.info('=== C. in use, on a real realm ===');
  const realms = require('../common/realms');
  const config = require('../common/config');
  const inRealm = function (fn) {
    return realms.run(realms.get(REALM), fn);
  };
  const draft = function (profile, more) {
    log.debug("Entering draft().");
    log.debug("Leaving draft().");
    return Object.assign({}, authoring.applyProfile(
      authoring.defaultDraft(REALM), profile),
      { pki_key_alg: 'ec-p256', pki_dn_cn: profile + '.test' }, more || {});
  };
  // The keys are made first, then used with every getter watched.
  const ca = await authoring.issue(REALM, draft('root-ca',
    { pki_pq_mode: 'hybrid', pki_alt_key_alg: 'ml-dsa-44' }));
  t.check(ca.ok && /PRIVATE KEY/.test(String(ca.object.altPrivateKeyPem)),
          'C1. the Workbench issues a hybrid CA and keeps its keys',
          (ca.errors || []).join(' '));
  const pin = ecPair();
  const pinned = await inRealm(function () {
    return pki.pinKeyPair(REALM, 'jose', 'ES256:P-256',
                          { privateKeyPem: pin.privateKey }, {});
  });
  t.check(pinned.ok && pinned.signer, 'C2. an EC key is pinned as a signer',
          (pinned.errors || []).join(' '));
  const kid = pinned.signer.kid;
  config.setOverride('pki.sshUserCaPqcAlongsideClassical', true);
  await sshIssues(t, pki, keystore, 'C3');
  const row = keystore.pkiFor(REALM);
  t.equal(unsealedIn(keystore, row).join(', '), '',
          'C4. every one of those keys is held sealed');

  let leaf = null;
  let signs = false;
  const reads = await readsDuring(row, async function () {
    await sshIssues(t, pki, keystore, 'C5');
    leaf = await authoring.issue(REALM, draft('tls-server',
      { pki_pq_mode: 'hybrid', pki_alt_key_alg: 'ml-dsa-44',
        pki_issuer: ca.object.id }));
    signs = pinSigns(pki, pin.publicKey, kid);
    authoring.view(REALM, authoring.defaultDraft(REALM));
  });
  t.check(leaf.ok && leaf.object.altSigned &&
          leafIssuedBy(leaf.object.certificatePem, ca.object.certificatePem),
          'C6. the Workbench CA signs a leaf, with both its keys',
          ((leaf || {}).errors || []).join(' '));
  t.check(signs, 'C7. the pinned key signs');
  t.equal(reads.join(', '), '', 'C8. and no key\'s text was made for any of ' +
          'it, nor for drawing the page');
  t.check(keystore.evictIdleCaKeys(Date.now() + 3600 * 1000) >= 3 &&
          keystore.pkiKeyHolding().every(function (one) {
            return !one.unsealed;
          }), 'C9. past the idle window each is sealed again');

  const used = await authoring.useStoredKey(REALM,
    authoring.defaultDraft(REALM), ca.object.id);
  t.equal(used.ok && String(used.draft.pki_private_key).trim(),
          String(ca.object.privateKeyPem).trim(),
          'C10. "use key" puts the stored key in the form');
  const exported = await authoring.exportKeys(REALM,
    Object.assign(authoring.defaultDraft(REALM), { pki_ks_format: 'pem' }),
    ca.object.id);
  t.check(exported.ok, 'C11. and "export" writes it out',
          (exported.errors || []).join(' '));

  t.log.info('=== D. rotation ===');
  const before = pinRecord(keystore, kid);
  const again = await readsDuring(keystore.pkiFor(REALM), async function () {
    const done = await pki.recertifyUseCase(REALM, 'jose');
    t.check(done.ok && done.recertified >= 1, 'D1. the use case is ' +
            're-certified', JSON.stringify(done));
  });
  const after = pinRecord(keystore, kid);
  t.check(after && after.serialHex !== before.serialHex &&
          keystore.tierKeySealed(after, 'privateKeyPem') &&
          pinSigns(pki, pin.publicKey, kid) && !again.length,
          'D2. the pin has a new certificate and its sealed key, and no ' +
          'text of it was made', again.join(', '));

  const tier = keystore.pkiFor(REALM).issuing.jose;
  const tierPem = tier.privateKeyPem;
  const renewed = await pki.renewCaCertificate(REALM, 'issuing', 'jose',
    new Date(tier.notAfter).getTime() - 24 * 3600 * 1000);
  t.check(renewed.ok && renewed.renewed === true,
          'D3. an Issuing CA is renewed over its key',
          JSON.stringify(renewed));

  await restart(keystore, store);
  t.log.info('=== E. after a restart ===');
  const back = keystore.pkiFor(REALM);
  t.equal(unsealedIn(keystore, back).join(', '), '',
          'E1. every key read back is held sealed');
  t.equal(back.issuing.jose.privateKeyPem, tierPem,
          'E2. the renewed Issuing CA was stored with its key');
  t.equal(back.sshUserCa.fingerprint, row.sshUserCa.fingerprint,
          'E3. the SSH user authority is the same one');
  await sshIssues(t, pki, keystore, 'E4');
  t.check(pinSigns(pki, pin.publicKey, kid), 'E5. the pinned key signs');
  const next = await authoring.issue(REALM, draft('tls-server',
    { pki_issuer: ca.object.id }));
  t.check(next.ok && leafIssuedBy(next.object.certificatePem,
                                  ca.object.certificatePem),
          'E6. the Workbench CA signs', (next.errors || []).join(' '));

  const unpinned = await inRealm(function () {
    return pki.unpinKeyPair(REALM, 'jose', 'ES256:P-256',
                            { graceMs: 3600 * 1000 });
  });
  const retired = pinRecord(keystore, kid);
  t.check(unpinned.ok && retired && retired.pinnedSigner.retiredAt > 0 &&
          keystore.tierKeySealed(retired, 'privateKeyPem') &&
          retired.privateKeyPem === pin.privateKey,
          'E7. a retired pin keeps its key through its grace, sealed',
          JSON.stringify(unpinned));
  await restart(keystore, store);
  t.equal((pinRecord(keystore, kid) || {}).privateKeyPem, pin.privateKey,
          'E8. and it is in the store');
  config.clearOverride('pki.sshUserCaPqcAlongsideClassical');
  log.debug("Leaving checkUse().");
}

async function run(t) {
  log.debug("Entering run().");
  const keystore = require('../common/keystore');
  const stsCrypto = require('../common/crypto');
  const pki = require('../common/pki');
  const realms = require('../common/realms');
  const authoring = require('../common/pki_authoring');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-pkirow-'));
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { mode: 0o600 });
  const rows = new Map();
  const store = memoryStore(rows);
  // What each save of a hierarchy hands the sealer, and a way to have one
  // save written in the form an earlier release wrote.
  const saved = [];
  const hooks = { writeAs: null };
  const realEncrypt = stsCrypto.encryptWithDek;
  stsCrypto.encryptWithDek = function (dekId, key, plaintext, label) {
    const args = Array.prototype.slice.call(arguments);
    if (label === 'pki-hierarchy') {
      const text = Buffer.from(plaintext).toString('utf8');
      const scope = JSON.parse(text).scope;
      saved.push({ scope: scope, text: text });
      if (hooks.writeAs && scope === PROBE) {
        args[2] = hooks.writeAs;
        hooks.writeAs = null;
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
    const asWritten = await checkProbe(t, keystore, store, saved);
    await checkOldStore(t, keystore, store, hooks, asWritten);
    realms.create({ id: REALM, name: REALM,
                    description: 'Created by ' + __filename,
                    overrides: { 'pki.pinnedSigners': true,
                                 'pki.pinnedSignerLeadMinutes': 0 } });
    const started = await pki.start({ realmIds: [REALM] });
    t.check(started.ok, 'the hierarchy is built',
            JSON.stringify(started.errors || []));
    await checkUse(t, keystore, pki, authoring, store);
  } catch (e) {
    t.bad('the test could not run', (e && e.stack) || String(e));
  } finally {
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
  name: 'pki row key memory',
  describe: 'the SSH user authorities\', the pinned signers\' and the ' +
            'Certificate Workbench\'s keys are held sealed between uses, ' +
            'and stored as before',
  run: run
};
