// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_key_memory.js
//
// ===========================================================================
// THE CERTIFICATE AUTHORITY'S TIER KEYS, A DESERIALISED KEY SET AND A
// SIBLING'S KEY SET HOLD NO PRIVATE-KEY PEM TEXT (#2361, ASVS 5.0.0 11.7.2).
//
//   A. Every tier the keystore holds after `pki.start()` — the service Root,
//      each Intermediate and each Issuing CA — carries `privateKeyPem` as a
//      non-enumerable getter over a KeyObject: not an own enumerable member,
//      not in `JSON.stringify()`, `pkiKeyHolding()` reporting no `text`; the
//      PEM read from it parses and matches the tier's certificate.
//   B. After use — a key pair issued, a CRL and an OCSP answer signed — the
//      same holds, and what was signed verifies against the CA certificate;
//      the saved row carries no composed `tiers`, and the CRL and the OCSP
//      answer are signed without reading the tier's PEM getter.
//   C. The PEM made at each read is the stored text exactly, for every
//      encoding a tier may hold: RSA PKCS#1 with CRLF line ends (forge's),
//      SEC 1, PKCS#8 Ed25519, an ML-DSA alternative key (KeyObject or
//      bytes, never text), and as bytes a composite key, a hyphenated label,
//      CRLF ML-DSA and RSA at 76 columns, every one ending in "\n"; an old
//      row's `tiers` held too — and an HSM key's reference is kept; the
//      copy the store and the channels are handed (`pkiPlain()`) carries the
//      same text; a certificate signed with a getter's PEM is byte for byte
//      the one signed with the original text (RSA PKCS#1 v1.5 and Ed25519
//      are deterministic); a hybrid tier's alternative key still signs.
//   D. `keystore.deserialise()` and the set `helpers.plainKeySet()` builds
//      from a sibling's blob hold no PEM string as a data member, and their
//      `privateKeyPem` is still the key.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'ca_key_memory',
  level: process.env.LOG_LEVEL || 'info' });

const REALM = 'ca-key-memory';
const PROBE = 'ca-key-memory-probe';

// Every data member, to a depth, whose value is a private key's PEM.
function pemStringsIn(node, depth) {
  log.debug("Entering pemStringsIn().");
  let found = 0;
  const walk = function (value, d) {
    if (!value || typeof value !== 'object' || d > 6 ||
        Buffer.isBuffer(value) || value instanceof Uint8Array) {
      return;
    }
    if (value instanceof Map) {
      value.forEach(function (one) {
        walk(one, d + 1);
      });
      return;
    }
    Object.getOwnPropertyNames(value).forEach(function (k) {
      const desc = Object.getOwnPropertyDescriptor(value, k);
      if (!desc || !('value' in desc)) {
        return;
      }
      if (typeof desc.value === 'string' &&
          desc.value.indexOf('PRIVATE KEY-----') >= 0) {
        found += 1;
      } else {
        walk(desc.value, d + 1);
      }
    });
  };
  walk(node, depth || 0);
  log.debug("Leaving pemStringsIn(). " + found);
  return found;
}

function tiersOf(row) {
  log.debug("Entering tiersOf().");
  const out = [];
  if (row && row.root) {
    out.push(row.root);
  }
  if (row && row.intermediate) {
    out.push(row.intermediate);
  }
  Object.keys((row && row.issuing) || {}).forEach(function (k) {
    out.push(row.issuing[k]);
  });
  log.debug("Leaving tiersOf().");
  return out;
}

function sameKey(pem, certPem) {
  log.debug("Entering sameKey().");
  const fromKey = nodeCrypto.createPublicKey(nodeCrypto.createPrivateKey(pem))
    .export({ type: 'spki', format: 'der' });
  const fromCert = new nodeCrypto.X509Certificate(certPem).publicKey
    .export({ type: 'spki', format: 'der' });
  log.debug("Leaving sameKey().");
  return Buffer.compare(fromKey, fromCert) === 0;
}

function checkHeldRows(t, keystore, when) {
  log.debug("Entering checkHeldRows().");
  const rows = keystore.pkiAll();
  let tiers = 0;
  let enumerable = 0;
  let getters = 0;
  let matching = 0;
  let inJson = 0;
  rows.forEach(function (one) {
    if (JSON.stringify(one.chain || {}).indexOf('PRIVATE KEY') >= 0) {
      inJson += 1;
    }
    tiersOf(one.chain).forEach(function (tier) {
      tiers += 1;
      ['privateKeyPem', 'altPrivateKeyPem'].forEach(function (name) {
        if (Object.keys(tier).indexOf(name) >= 0 &&
            /PRIVATE KEY/.test(String(tier[name]))) {
          enumerable += 1;
        }
      });
      const d = Object.getOwnPropertyDescriptor(tier, 'privateKeyPem');
      if (d && typeof d.get === 'function') {
        getters += 1;
        if (sameKey(tier.privateKeyPem, tier.certificatePem)) {
          matching += 1;
        }
      }
    });
  });
  t.check(tiers >= 3, when + ': the keystore holds the tiers', tiers + '');
  t.equal(enumerable, 0, when + ': no tier has its private key as an own ' +
          'enumerable member');
  t.equal(inJson, 0, when + ': no held hierarchy carries a PRIVATE KEY ' +
          'block in JSON.stringify()');
  t.equal(getters, tiers, when + ': every tier\'s privateKeyPem is a ' +
          'getter (none is a data member)');
  t.equal(matching, tiers, when + ': and the PEM each getter makes is the ' +
          'key of that tier\'s certificate');
  const holding = keystore.pkiKeyHolding();
  t.check(holding.length >= tiers && holding.every(function (one) {
            return one.held === 'KeyObject' || one.held === 'bytes' ||
                   one.held === 'reference';
          }),
          when + ': pkiKeyHolding() reports every tier key a KeyObject, ' +
          'bytes or an HSM reference, never text',
          JSON.stringify(holding.filter(function (one) {
            return one.held !== 'KeyObject';
          })));
  log.debug("Leaving checkHeldRows().");
}

async function checkUse(t, pki, revocation, keystore) {
  log.debug("Entering checkUse().");
  t.log.info('=== B. after use: issuance, a CRL, an OCSP answer ===');
  const issued = await pki.issueSigningKeyPair(REALM,
                                               { identifier: 'ca-key-app' });
  t.check(issued.ok, 'a key pair is issued under the held Issuing CA',
          (issued.errors || []).join(' '));
  const issuer = pki.issuerFor(REALM, 'tier:issuing');
  if (issued.ok && issuer) {
    const leaf = new nodeCrypto.X509Certificate(issued.issued.certificatePem);
    const ca = new nodeCrypto.X509Certificate(issuer.certificatePem);
    t.check(leaf.verify(ca.publicKey) && leaf.checkIssued(ca),
            'and the leaf verifies against that CA\'s certificate');
  }
  t.check(issuer && Object.keys(issuer).indexOf('privateKeyPem') < 0 &&
          JSON.stringify(issuer).indexOf('PRIVATE KEY') < 0 &&
          /PRIVATE KEY/.test(String(issuer.privateKeyPem)),
          'an issuer view lends the key (a getter) and copies no PEM');
  // THE ROW SAVED HOLDS NO `tiers` (the review of #2369): issuing a key pair
  // saves the three-tier view `rawChainFor()` composed, Root and all.
  t.check(keystore.pkiFor(REALM).tiers === undefined,
          'the row a key pair\'s issue saved carries no composed tiers ' +
          '(the service Root\'s key is not copied into a realm\'s row)');
  // THE CRL AND THE OCSP ANSWER SIGN FROM THE KeyObject: no read of the
  // tier's PEM getter from the signing path (the review of #2369).
  const joseTier = keystore.pkiFor(REALM).issuing.jose;
  t.check(joseTier && joseTier.privateKeyObject &&
          joseTier.privateKeyObject.type === 'private' &&
          Object.keys(joseTier).indexOf('privateKeyObject') < 0,
          'the held tier carries its KeyObject, not enumerable');
  const pemDesc = Object.getOwnPropertyDescriptor(joseTier, 'privateKeyPem');
  const signingReads = [];
  Object.defineProperty(joseTier, 'privateKeyPem', {
    enumerable: false, configurable: true,
    get: function () {
      const stack = String(new Error().stack);
      if (/signCrl|signOcspResponse|importSigningKey|engineSignature/
        .test(stack)) {
        signingReads.push(stack.split('\n').slice(1, 4).join(' | '));
      }
      return pemDesc.get.call(joseTier);
    },
    set: pemDesc.set
  });
  try {
    await checkSigning(t, issued, revocation, keystore);
  } finally {
    Object.defineProperty(joseTier, 'privateKeyPem', pemDesc);
  }
  t.check(signingReads.length === 0, 'the CRL and the OCSP answer were ' +
          'signed without reading the tier\'s PEM (the KeyObject passed ' +
          'through)', signingReads.join('\n'));
  checkHeldRows(t, keystore, 'after use');
  log.debug("Leaving checkUse().");
}

async function checkSigning(t, issued, revocation, keystore) {
  log.debug("Entering checkSigning().");
  const crl = await revocation.buildCrl(REALM, 'jose');
  t.check(crl.ok && Buffer.isBuffer(crl.der), 'a CRL is signed',
          (crl.errors || []).join(' '));
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-cakeymem-'));
  try {
    const jose = keystore.pkiFor(REALM).issuing.jose;
    const caFile = path.join(scratch, 'ca.pem');
    fs.writeFileSync(caFile, jose.certificatePem);
    let openssl = true;
    try {
      childProcess.execFileSync('openssl', ['version'], { stdio: 'pipe' });
    } catch (e) {
      log.debug("Caught in checkSigning(): " + ((e && e.message) || e));
      openssl = false;
    }
    if (openssl && crl.ok) {
      const crlFile = path.join(scratch, 'crl.der');
      fs.writeFileSync(crlFile, crl.der);
      const out = childProcess.spawnSync('openssl',
        ['crl', '-inform', 'DER', '-in', crlFile, '-CAfile', caFile,
         '-noout'], { encoding: 'utf8' });
      t.check(/verify OK/.test(String(out.stderr) + String(out.stdout)),
              'and it verifies against the jose Issuing CA\'s certificate',
              String(out.stderr).trim());
      const reqFile = path.join(scratch, 'req.der');
      childProcess.execFileSync('openssl',
        ['ocsp', '-no_nonce', '-issuer', caFile, '-serial',
         '0x' + issued.issued.serialHex, '-reqout', reqFile],
        { stdio: 'pipe' });
      const answer = await revocation.answerOcsp(REALM, 'jose',
                                                 fs.readFileSync(reqFile));
      const respFile = path.join(scratch, 'resp.der');
      fs.writeFileSync(respFile, answer.der || Buffer.alloc(0));
      t.check(answer.status === 'successful',
              'an OCSP answer is signed', answer.status);
      const checked = childProcess.spawnSync('openssl',
        ['ocsp', '-respin', respFile, '-VAfile', caFile, '-no_nonce',
         '-noverify', '-resp_text'], { encoding: 'utf8' });
      t.check(checked.status === 0,
              'and OpenSSL reads it', String(checked.stderr).trim());
    } else {
      t.check(true, 'OpenSSL is not here; the CRL and OCSP checks are ' +
              'the signing alone');
    }
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
  log.debug("Leaving checkSigning().");
}

async function checkEncodings(t, keystore, x509, keyMaterial) {
  log.debug("Entering checkEncodings().");
  t.log.info('=== C. the stored text, exactly, in every encoding ===');
  const rsa = nodeCrypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
  const rsaPem = rsa.privateKey.replace(/\n/g, '\r\n');
  // PKCS#8, as `x509.js` (Web Crypto) takes a key to sign with, and CRLF.
  const rsa8Pem = nodeCrypto.createPrivateKey(rsa.privateKey)
    .export({ type: 'pkcs8', format: 'pem' }).replace(/\n/g, '\r\n');
  const ec = nodeCrypto.generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    privateKeyEncoding: { type: 'sec1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
  const ed = nodeCrypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
  const alt = await keyMaterial.generateKeyPair('ml-dsa-44');
  // THE KEYS THE BYTES ARM EXISTS FOR (the review of #2369), each ending in
  // the "\n" every PEM this service writes ends in: the first cut lost it,
  // so none of these rebuilt and every one was kept as text.
  const composite = await keyMaterial.generateKeyPair(
    'mldsa44-ecdsa-p256-sha256');
  const altCrlf = alt.privatePem.replace(/\n/g, '\r\n');
  // RFC 7468 section 3: a label may carry hyphens.
  const hyphenated = alt.privatePem.replace(/PRIVATE KEY/g,
                                            'ML-DSA-44 PRIVATE KEY');
  // An RSA key in PKCS#8 at 76 columns: OpenSSL parses it and exports it at
  // 64, so its KeyObject does not give this text back and its bytes do.
  const rsa76Body = nodeCrypto.createPrivateKey(rsa.privateKey)
    .export({ type: 'pkcs8', format: 'der' }).toString('base64');
  const rsa76 = '-----BEGIN PRIVATE KEY-----\n' +
    rsa76Body.match(/.{1,76}/g).join('\n') + '\n-----END PRIVATE KEY-----\n';
  const hsm = 'pkcs11-key:v1:probe';
  const row = {
    version: 2, scope: PROBE,
    intermediate: { tier: 'intermediate', privateKeyPem: rsaPem,
                    altKeyAlg: 'ml-dsa-44',
                    altPrivateKeyPem: alt.privatePem },
    issuing: {
      ec: { tier: 'issuing', privateKeyPem: ec.privateKey },
      ed: { tier: 'issuing', privateKeyPem: ed.privateKey },
      rsa8: { tier: 'issuing', privateKeyPem: rsa8Pem },
      hsm: { tier: 'issuing', privateKeyPem: hsm },
      composite: { tier: 'issuing', privateKeyPem: composite.privatePem },
      mldsaCrlf: { tier: 'issuing', privateKeyPem: altCrlf },
      hyphen: { tier: 'issuing', privateKeyPem: hyphenated },
      rsa76: { tier: 'issuing', privateKeyPem: rsa76 }
    },
    // A row stored before `saveRow()` dropped the composed view: its tiers
    // are held like the others when it is read.
    tiers: [{ tier: 'root', privateKeyPem: ed.privateKey },
            { tier: 'intermediate', privateKeyPem: alt.privatePem }]
  };
  keystore.attachPki(PROBE, row);
  try {
    const held = keystore.pkiFor(PROBE);
    t.check(held !== row && held.intermediate !== row.intermediate,
            'the keystore holds a copy; the caller\'s row is its own');
    t.equal(held.intermediate.privateKeyPem, rsaPem,
            'RSA PKCS#1 with CRLF line ends comes back as stored');
    t.equal(held.intermediate.privateKeyPemHeld, 'KeyObject',
            'held as a KeyObject');
    t.equal(held.issuing.ec.privateKeyPem, ec.privateKey,
            'SEC 1 comes back as stored, from a KeyObject');
    t.equal(held.issuing.ed.privateKeyPem, ed.privateKey,
            'PKCS#8 Ed25519 comes back as stored, from a KeyObject');
    t.check(held.issuing.rsa8.privateKeyPem === rsa8Pem &&
            held.issuing.rsa8.privateKeyPemHeld === 'KeyObject',
            'PKCS#8 RSA with CRLF line ends comes back as stored, from a ' +
            'KeyObject');
    t.equal(held.intermediate.altPrivateKeyPem, alt.privatePem,
            'the ML-DSA alternative key comes back as stored');
    // An ML-DSA key is a KeyObject only where this runtime's OpenSSL
    // exports it in the very form it was stored in; otherwise its bytes.
    // Never text.
    const pqHeld = ['KeyObject', 'bytes'];
    t.check(/\n$/.test(alt.privatePem) &&
            pqHeld.indexOf(held.intermediate.altPrivateKeyPemHeld) >= 0,
            'it ends in a line feed and is held as a KeyObject or bytes, ' +
            'never text', held.intermediate.altPrivateKeyPemHeld);
    const nonText = [
      ['composite', composite.privatePem,
       'a composite ML-DSA-44 + ECDSA P-256 key', ['bytes']],
      ['mldsaCrlf', altCrlf, 'an ML-DSA key with CRLF line ends', pqHeld],
      ['hyphen', hyphenated, 'an ML-DSA key under a hyphenated label',
       ['bytes']],
      ['rsa76', rsa76, 'an RSA key at 76 columns', ['bytes']]
    ];
    nonText.forEach(function (one) {
      const tier = held.issuing[one[0]];
      const how = tier.privateKeyPemHeld;
      t.check(tier.privateKeyPem === one[1] && one[3].indexOf(how) >= 0 &&
              !!Object.getOwnPropertyDescriptor(tier, 'privateKeyPem').get &&
              (how === 'KeyObject') === !!tier.privateKeyObject,
              one[2] + ' comes back byte for byte, held as ' +
              one[3].join(' or '), how);
    });
    t.check(held.issuing.ec.privateKeyObject &&
            held.issuing.ec.privateKeyObject.type === 'private' &&
            Object.keys(held.issuing.ec).indexOf('privateKeyObject') < 0 &&
            !held.issuing.hsm.privateKeyObject,
            'a KeyObject-held tier carries the KeyObject, not enumerable; ' +
            'an HSM reference carries none');
    t.check(Array.isArray(held.tiers) &&
            held.tiers[0].privateKeyPem === ed.privateKey &&
            held.tiers[0].privateKeyPemHeld === 'KeyObject' &&
            held.tiers[1].privateKeyPem === alt.privatePem &&
            pqHeld.indexOf(held.tiers[1].privateKeyPemHeld) >= 0,
            'a stored row\'s composed tiers are held too (an old row)');
    t.check(keystore.pkiKeyHolding().filter(function (one) {
              return one.scope === PROBE && one.held === 'text';
            }).length === 0,
            'pkiKeyHolding() reports no probe key as text');
    const hsmDesc = Object.getOwnPropertyDescriptor(held.issuing.hsm,
                                                    'privateKeyPem');
    t.check(hsmDesc && hsmDesc.value === hsm && hsmDesc.enumerable,
            'an HSM key\'s reference is kept as it is: it is no key');
    t.equal(pemStringsIn(held, 0), 0,
            'no member of the held row is a private key\'s PEM');
    const plain = keystore.pkiPlain(held);
    t.check(plain.intermediate.privateKeyPem === rsaPem &&
            plain.intermediate.altPrivateKeyPem === alt.privatePem &&
            plain.issuing.ec.privateKeyPem === ec.privateKey &&
            plain.issuing.hsm.privateKeyPem === hsm &&
            JSON.parse(JSON.stringify(plain)).issuing.ed.privateKeyPem ===
              ed.privateKey,
            'the copy the store and the channels are handed carries the ' +
            'stored text, through JSON');
    t.check(keystore.pkiFor(PROBE).intermediate === held.intermediate,
            'and making it changed nothing held');
    // Byte for byte: RSA PKCS#1 v1.5 and Ed25519 are deterministic.
    const spec = function (pem) {
      return {
        subject: [{ name: 'CN', value: 'ca-key-memory' }],
        subjectPublicKey: rsa.publicKey,
        signatureAlg: x509.defaultSignatureAlgorithm(
          keyMaterial.keyAlg('rsa-2048')),
        profile: 'digital-signature',
        serial: '0a0b0c',
        notBefore: '2026-11-30T00:00:00.000Z',
        notAfter: '2027-11-30T00:00:00.000Z',
        issuer: { privateKeyPem: pem, keyAlg: 'rsa-2048' },
        extensions: {
          basicConstraints: { present: true, critical: true, ca: false },
          keyUsage: { present: true, critical: true,
                      usages: ['digitalSignature'] }
        }
      };
    };
    const fromText = await x509.issueCertificate(spec(rsa8Pem));
    const fromHeld = await x509.issueCertificate(
      spec(held.issuing.rsa8.privateKeyPem));
    t.equal(fromHeld.pem, fromText.pem, 'a certificate signed with the ' +
            'held key is byte for byte the one signed with the stored text');
    const edData = Buffer.from('ca-key-memory');
    t.equal(nodeCrypto.sign(null, edData, held.issuing.ed.privateKeyPem)
              .toString('hex'),
            nodeCrypto.sign(null, edData, ed.privateKey).toString('hex'),
            'an Ed25519 signature is the same bytes');
    const altSig = await x509.issueCertificate(Object.assign(spec(rsa8Pem), {
      altSignature: { signatureAlg: 'ml-dsa-44',
                      privateKeyPem: held.intermediate.altPrivateKeyPem,
                      keyAlg: 'ml-dsa-44' },
      subjectAltPublicKey: alt.publicPem
    }));
    t.check(!!(altSig && altSig.pem), 'the held alternative key still signs ' +
            'an alternative signature');
  } catch (e) {
    t.bad('section C could not run', (e && e.stack) || String(e));
  } finally {
    keystore.attachPki(PROBE, null);
  }
  log.debug("Leaving checkEncodings().");
}

function checkKeySets(t) {
  log.debug("Entering checkKeySets().");
  t.log.info('=== D. a deserialised set and a sibling\'s set ===');
  const helpers = require('../common/helpers');
  const realms = require('../common/realms');
  const keystore = require('../common/keystore');
  const id = 'ca-key-memory-chan';
  const r = realms.create({ id: id, name: id,
                            description: 'Created by ' + __filename });
  if (!r.ok) {
    t.bad('could not create the channel realm', (r.errors || []).join(' '));
    log.debug("Leaving checkKeySets().");
    return;
  }
  const published = [];
  try {
    keystore.setKeyPublisher(function (realmId, blob) {
      published.push({ realm: realmId, blob: blob });
    });
    const generated = helpers.stsKeysFor.of(id);
    t.check(!!generated.privateKey, 'a set is generated here');
    t.equal(pemStringsIn(generated, 0), 0,
            'the GENERATED set holds no PEM string as a data member');
    const offer = published.filter(function (one) {
      return one.realm === id;
    })[0];
    t.check(!!(offer && /PRIVATE KEY/.test(offer.blob.privateKeyPem)),
            'the blob it offers carries the PEM, for the channel');
    if (!offer) {
      log.debug("Leaving checkKeySets(). Nothing offered.");
      return;
    }
    const blob = JSON.parse(JSON.stringify(offer.blob));
    const parsed = keystore.deserialise(blob);
    t.check(Object.keys(parsed).indexOf('privateKeyPem') < 0 &&
            pemStringsIn(parsed, 0) === 0,
            'keystore.deserialise() keeps no PEM string as a data member');
    t.equal(parsed.privateKeyPem, blob.privateKeyPem,
            'and its privateKeyPem is the stored text, made at the read');
    t.check(JSON.stringify(parsed).indexOf('PRIVATE KEY-----') < 0,
            'nor is one in JSON.stringify() of it');
    t.equal(JSON.stringify(keystore.serialise(parsed)),
            JSON.stringify(keystore.serialise(keystore.deserialise(blob))),
            'serialising it again writes the same blob');
    // THE FIDELITY CHECK (the review of #2369): a stored PEM the KeyObject
    // would export differently — here at 76 columns — is still given back
    // byte for byte, from its bytes, and is not kept as a string.
    const der = nodeCrypto.createPrivateKey(blob.privateKeyPem)
      .export({ type: 'pkcs8', format: 'der' }).toString('base64');
    const wide = '-----BEGIN PRIVATE KEY-----\n' +
      der.match(/.{1,76}/g).join('\n') + '\n-----END PRIVATE KEY-----\n';
    const rewrapped = keystore.deserialise(Object.assign({}, blob,
      { privateKeyPem: wide }));
    t.check(rewrapped.privateKeyPem === wide &&
            Object.keys(rewrapped).indexOf('privateKeyPem') < 0 &&
            pemStringsIn(rewrapped, 0) === 0 &&
            JSON.stringify(keystore.serialise(rewrapped)).indexOf(
              JSON.stringify(wide).slice(1, -1)) >= 0,
            'a PEM its KeyObject would not export alike comes back byte ' +
            'for byte, with no PEM string kept, and is written back as ' +
            'stored');
    keystore.reset();
    helpers.resetStsKeys();
    keystore.adoptShared(id, offer.blob);
    const adopted = helpers.stsKeysFor.of(id);
    t.equal(adopted.kid, generated.kid,
            'a sibling\'s blob builds the same key set (plainKeySet())');
    t.equal(pemStringsIn(adopted, 0), 0,
            'plainKeySet()\'s set holds no PEM string as a data member');
    t.check(Object.keys(adopted).indexOf('privateKeyPem') < 0 &&
            adopted.privateKeyPem === blob.privateKeyPem,
            'its privateKeyPem is a getter making the stored text');
    t.check(!!(adopted.xmlKey && adopted.xmlKey.privateKeyPem ===
               blob.xmlKey.privateKeyPem),
            'and its XML key\'s the same');
  } finally {
    keystore.setKeyPublisher(null);
    keystore.reset();
    helpers.resetStsKeys();
    realms.remove(id);
  }
  log.debug("Leaving checkKeySets().");
}

async function run(t) {
  log.debug("Entering run().");
  const keystore = require('../common/keystore');
  const pki = require('../common/pki');
  const revocation = require('../common/pki_revocation');
  const x509 = require('../common/crypto_impl/x509');
  const keyMaterial = require('../common/crypto_impl/key_material');
  await keystore.start();
  t.log.info('=== A. the held hierarchy holds no PEM text ===');
  const started = await pki.start({ realmIds: [REALM] });
  t.check(started.ok, 'the hierarchy is built',
          JSON.stringify(started.errors || []));
  try {
    checkHeldRows(t, keystore, 'after load');
    await checkUse(t, pki, revocation, keystore);
    await checkEncodings(t, keystore, x509, keyMaterial);
  } finally {
    pki.clearChain(REALM);
  }
  checkKeySets(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'ca key memory',
  describe: 'the CA tier keys, a deserialised key set and a sibling\'s set ' +
            'hold no private-key PEM text (#2361, ASVS 5.0.0 11.7.2)',
  run: run
};
