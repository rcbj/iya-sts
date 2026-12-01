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
//   E. SEALED BETWEEN USES (#2361's follow-up): every tier key sealed; a
//      key pair issued and a CRL signed with no read of any tier's PEM
//      getter; the keys used unsealed within `keys.caKeyIdleS` and sealed
//      again by the sweep past it; a stale key never handed out at use;
//      window 0 unsealing every use and keeping nothing; a post-quantum key
//      leased as DER that `release()` zeroes, a classical one as a
//      KeyObject, an HSM reference as it is; twelve classical and ML-DSA
//      signatures in flight beside evictions all verifying; the store's
//      row built from bytes equal to `JSON.stringify(pkiPlain())`; a
//      message's bytes held sealed and zeroed; a renewed tier carrying the
//      sealed key; and the measured cost of an unseal.
//   F. A hierarchy saved to a store under a KEK from a file is sealed from a
//      Buffer (`encryptWithDek()` never handed a string), the buffer is all
//      zeros afterwards, the store holds no PEM, and a restart reads the same
//      key back, held sealed.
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
      // Sealed (#2361's follow-up) and unsealed into a KeyObject: OpenSSL
      // reads its DER as RSA, whatever width its PEM was written at.
      ['rsa76', rsa76, 'an RSA key at 76 columns', ['KeyObject']]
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

// Every key read through a tier's PEM getter while `fn` runs, on every tier
// the keystore holds for these scopes: the getter is wrapped and put back.
async function pemReadsDuring(keystore, scopes, fn) {
  log.debug("Entering pemReadsDuring().");
  const reads = [];
  const restore = [];
  scopes.forEach(function (scope) {
    tiersOf(keystore.pkiFor(scope)).forEach(function (tier) {
      ['privateKeyPem', 'altPrivateKeyPem'].forEach(function (name) {
        const d = Object.getOwnPropertyDescriptor(tier, name);
        if (!d || typeof d.get !== 'function') {
          return;
        }
        restore.push([tier, name, d]);
        Object.defineProperty(tier, name, {
          enumerable: false, configurable: true,
          get: function () {
            reads.push(scope + ' ' + (tier.useCase || tier.tier) + ' ' +
                       name + ': ' + String(new Error().stack)
                         .split('\n').slice(2, 5).join(' | '));
            return d.get.call(tier);
          },
          set: d.set
        });
      });
    });
  });
  try {
    await fn();
  } finally {
    restore.forEach(function (one) {
      Object.defineProperty(one[0], one[1], one[2]);
    });
  }
  log.debug("Leaving pemReadsDuring(). " + reads.length);
  return reads;
}

async function checkSealed(t, pki, revocation, keystore, x509, keyMaterial) {
  log.debug("Entering checkSealed().");
  t.log.info('=== E. sealed between uses, unsealed per use (#2361 ' +
             'follow-up) ===');
  const config = require('../common/config');
  const realDateNow = Date.now;
  try {
    config.setOverride('keys.caKeyIdleS', '60');
    // E1. Every software key of the held hierarchy is SEALED.
    keystore.evictIdleCaKeys(Date.now() + 3600 * 1000);
    const holding = keystore.pkiKeyHolding().filter(function (one) {
      return one.scope === REALM || one.scope === '*service' ||
             one.scope === pki.PROCESS_SCOPE;
    });
    t.check(holding.length >= 3 && holding.every(function (one) {
      return one.sealed && !one.unsealed;
    }), 'E1. every tier key is held sealed, and none is unsealed once its ' +
        'window has passed', JSON.stringify(holding));

    // E2. No CA PEM is made on the issuance, CRL and OCSP paths: not one
    // read of any tier's getter, on any tier the realm or the Root holds.
    const scopes = keystore.pkiAll().map(function (one) {
      return one.realm;
    });
    let issued = null;
    let crl = null;
    const reads = await pemReadsDuring(keystore, scopes, async function () {
      issued = await pki.issueSigningKeyPair(REALM,
                                             { identifier: 'ca-key-sealed' });
      crl = await revocation.buildCrl(REALM, 'jose');
    });
    t.check(issued && issued.ok && crl && crl.ok,
            'E2a. a key pair is issued and a CRL signed from sealed keys',
            JSON.stringify([(issued || {}).errors, (crl || {}).errors]));
    t.check(reads.length === 0, 'E2b. and no tier key\'s PEM was made on ' +
            'either path (no read of any tier\'s getter)', reads.join('\n'));
    const before = keystore.caKeyResidency();
    t.check(before.unsealed >= 1 && before.sealed >= 3,
            'E2c. the keys used are unsealed within their window, the rest ' +
            'stay sealed', JSON.stringify(before));

    // E3. The window ends: the sweep seals them again.
    const swept = keystore.evictIdleCaKeys(Date.now() + 61 * 1000);
    const after = keystore.caKeyResidency();
    t.check(swept >= 1 && after.unsealed === 0 &&
            after.evictions >= before.evictions + swept,
            'E3. past keys.caKeyIdleS the sweep seals every unsealed key ' +
            'again', JSON.stringify(after));

    // E4. At use: a key unsealed and then left past its window is not
    // handed out stale; the next use unseals afresh.
    const jose = keystore.pkiFor(REALM).issuing.jose;
    keystore.leaseTierKey(jose, 'privateKeyPem').release();
    const u1 = keystore.caKeyResidency().unseals;
    keystore.leaseTierKey(jose, 'privateKeyPem').release();
    const u2 = keystore.caKeyResidency().unseals;
    const base = realDateNow();
    Date.now = function () {
      return base + 61 * 1000;
    };
    keystore.leaseTierKey(jose, 'privateKeyPem').release();
    Date.now = realDateNow;
    const u3 = keystore.caKeyResidency().unseals;
    t.check(u2 === u1 && u3 === u2 + 1,
            'E4. within the window a use unseals nothing; past it, the use ' +
            'unseals again', [u1, u2, u3].join(' '));

    // E5. keys.caKeyIdleS 0: every use unseals and nothing stays unsealed.
    config.setOverride('keys.caKeyIdleS', '0');
    keystore.evictIdleCaKeys();
    const z0 = keystore.caKeyResidency().unseals;
    let made = 0;
    for (let i = 0; i < 3; i += 1) {
      const lease = keystore.leaseTierKey(jose, 'privateKeyPem');
      made += lease.key ? 1 : 0;
      lease.release();
    }
    const zero = keystore.caKeyResidency();
    const answer0 = await revocation.buildCrl(REALM, 'jose');
    t.check(made === 3 && zero.unseals === z0 + 3 && zero.unsealed === 0 &&
            answer0.ok && keystore.caKeyResidency().unsealed === 0,
            'E5. with keys.caKeyIdleS 0 every use unseals, nothing is kept ' +
            'unsealed, and a CRL is still signed', JSON.stringify(zero));
    config.setOverride('keys.caKeyIdleS', '60');

    await checkSealedProbe(t, keystore, x509, keyMaterial);
  } catch (e) {
    t.bad('section E could not run', (e && e.stack) || String(e));
  } finally {
    Date.now = realDateNow;
    config.clearOverride('keys.caKeyIdleS');
  }
  log.debug("Leaving checkSealed().");
}

// The probe row's keys: bytes leased and zeroed, concurrent signing beside
// evictions, the store's bytes and the channel's, and the measured cost.
async function checkSealedProbe(t, keystore, x509, keyMaterial) {
  log.debug("Entering checkSealedProbe().");
  const rsa = nodeCrypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
  const ec = nodeCrypto.generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    privateKeyEncoding: { type: 'sec1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
  const alt = await keyMaterial.generateKeyPair('ml-dsa-44');
  const composite = await keyMaterial.generateKeyPair(
    'mldsa44-ecdsa-p256-sha256');
  const row = {
    version: 2, scope: PROBE,
    // Text around the block a JSON writer must escape, and CRLF.
    intermediate: { tier: 'intermediate', label: 'a "quoted" é label',
                    privateKeyPem: rsa.privateKey.replace(/\n/g, '\r\n'),
                    altKeyAlg: 'ml-dsa-44', altPrivateKeyPem: alt.privatePem },
    issuing: {
      ec: { tier: 'issuing', privateKeyPem: ec.privateKey },
      composite: { tier: 'issuing', privateKeyPem: composite.privatePem },
      hsm: { tier: 'issuing', privateKeyPem: 'pkcs11-key:v1:probe' }
    }
  };
  keystore.attachPki(PROBE, row);
  try {
    const held = keystore.pkiFor(PROBE);
    // E6. A post-quantum key is leased as DER bytes the caller owns, and
    // `release()` zeroes them; a classical one as a KeyObject.
    const pq = keystore.leaseTierKey(held.intermediate, 'altPrivateKeyPem');
    const pqBytes = pq.key;
    const pqLooked = pq.form === 'bytes' && pqBytes instanceof Uint8Array &&
      pqBytes.some(function (b) {
        return b !== 0;
      });
    pq.release();
    const cl = keystore.leaseTierKey(held.issuing.ec, 'privateKeyPem');
    t.check(pqLooked && pqBytes.every(function (b) {
      return b === 0;
    }) && cl.form === 'KeyObject' && cl.key.type === 'private',
            'E6. a post-quantum key is leased as DER that release() zeroes, ' +
            'a classical one as a KeyObject');
    cl.release();
    const hsm = keystore.leaseTierKey(held.issuing.hsm, 'privateKeyPem');
    t.check(hsm.form === 'as-is' && hsm.key === 'pkcs11-key:v1:probe' &&
            !keystore.tierKeySealed(held.issuing.hsm, 'privateKeyPem'),
            'E6b. an HSM key\'s reference is leased as it is, never sealed');

    // E7. CONCURRENT SIGNING BESIDE EVICTIONS: classical and post-quantum
    // signatures in flight while the window is swept between them; each
    // signature verifies, and no lease's bytes were zeroed under it.
    const data = Buffer.from('ca-key-memory concurrency');
    const mldsa = x509.sigAlg('ml-dsa-44');
    const jobs = [];
    for (let i = 0; i < 12; i += 1) {
      jobs.push((async function (n) {
        const which = n % 2 ? 'alt' : 'ec';
        const lease = which === 'alt'
          ? keystore.leaseTierKey(held.intermediate, 'altPrivateKeyPem')
          : keystore.leaseTierKey(held.issuing.ec, 'privateKeyPem');
        try {
          await new Promise(function (resolve) {
            setImmediate(resolve);
          });
          keystore.evictIdleCaKeys(Date.now() + 3600 * 1000);
          if (which === 'alt') {
            const sig = await x509.signBytes(mldsa, lease.key, null, data);
            return x509.verifyBytes(mldsa, alt.publicPem, sig, data);
          }
          const sig = nodeCrypto.sign('sha256', data, lease.key);
          return nodeCrypto.verify('sha256', data, ec.publicKey, sig);
        } finally {
          lease.release();
        }
      }(i)));
    }
    const verdicts = await Promise.all(jobs);
    t.check(verdicts.length === 12 && verdicts.every(function (one) {
      return one === true;
    }), 'E7. twelve signatures in flight beside evictions all verify',
            JSON.stringify(verdicts));

    // E8. THE STORE'S ROW AS BYTES is the JSON `pkiPlain()` would write,
    // byte for byte, quotes and CRLF and the composite's text included.
    const bytes = keystore.pkiJsonBytes(held);
    t.check(bytes.toString('utf8') ===
              JSON.stringify(keystore.pkiPlain(held)),
            'E8. the row sealed for the store is built from bytes and is ' +
            'the JSON the plain copy would make, byte for byte');
    bytes.fill(0);

    // E9. A MESSAGE'S COPY carries the keys as bytes; a thread holding it
    // seals them (the same PEM back), and both ends' bytes are zeroed.
    const message = keystore.pkiPlain(held, { bytes: true });
    t.check(Buffer.isBuffer(message.intermediate.privateKeyPem) &&
            Buffer.isBuffer(message.issuing.composite.privateKeyPem) &&
            message.issuing.hsm.privateKeyPem === 'pkcs11-key:v1:probe',
            'E9a. a message carries each sealed key as PEM bytes, an HSM ' +
            'reference as it is');
    const PROBE2 = PROBE + '-adopted';
    const delivered = Buffer.from(message.issuing.composite.privateKeyPem);
    keystore.attachPki(PROBE2, message);
    const adopted = keystore.pkiFor(PROBE2);
    const wiped = keystore.wipePkiPlain(message);
    t.check(adopted.issuing.composite.privateKeyPem ===
              composite.privatePem &&
            adopted.intermediate.privateKeyPem ===
              row.intermediate.privateKeyPem &&
            keystore.tierKeySealed(adopted.issuing.composite,
                                   'privateKeyPem') &&
            wiped >= 4 &&
            message.issuing.composite.privateKeyPem.every(function (b) {
              return b === 0;
            }) && delivered.length > 0,
            'E9b. held from the bytes (sealed, the same text back) and the ' +
            'message\'s bytes zeroed');
    delivered.fill(0);
    keystore.attachPki(PROBE2, null);

    // E10. A renewed tier made from a held one carries the SEALED key, so
    // the copy is held with no PEM made.
    const renewed = {};
    const carried = keystore.carryTierKey(renewed, held.issuing.ec,
                                          'privateKeyPem');
    Object.assign(renewed, { tier: 'issuing', useCase: 'ec2' });
    keystore.attachPki(PROBE2, { version: 2, issuing: { ec2: renewed } });
    const ec2 = keystore.pkiFor(PROBE2).issuing.ec2;
    t.check(carried && ec2.privateKeyPem === ec.privateKey &&
            keystore.tierKeySealed(ec2, 'privateKeyPem'),
            'E10. a renewed tier carries the sealed key and gives the same ' +
            'PEM back');
    keystore.attachPki(PROBE2, null);

    // E11. THE COST OF AN UNSEAL, measured: a key unsealed for every use
    // (the window 0), against one within its window.
    const config = require('../common/config');
    const measure = function (tier, name, rounds) {
      const t0 = process.hrtime.bigint();
      for (let i = 0; i < rounds; i += 1) {
        keystore.leaseTierKey(tier, name).release();
      }
      return Number(process.hrtime.bigint() - t0) / 1000 / rounds;
    };
    config.setOverride('keys.caKeyIdleS', '0');
    const rsaEach = measure(held.intermediate, 'privateKeyPem', 500);
    const ecEach = measure(held.issuing.ec, 'privateKeyPem', 500);
    const pqEach = measure(held.intermediate, 'altPrivateKeyPem', 500);
    config.setOverride('keys.caKeyIdleS', '60');
    const rsaKept = measure(held.intermediate, 'privateKeyPem', 500);
    const t0 = process.hrtime.bigint();
    for (let i = 0; i < 100; i += 1) {
      nodeCrypto.sign('sha256', data, keystore.leaseTierKey(
        held.intermediate, 'privateKeyPem').key);
    }
    const rsaSign = Number(process.hrtime.bigint() - t0) / 1000 / 100;
    t.log.info('E11. unseal per use, microseconds: RSA-2048 ' +
               rsaEach.toFixed(1) + ', P-256 ' + ecEach.toFixed(1) +
               ', ML-DSA-44 (bytes) ' + pqEach.toFixed(1) +
               '; RSA-2048 within the window ' + rsaKept.toFixed(1) +
               '; an RSA-2048 signature ' + rsaSign.toFixed(1));
    t.check(rsaEach > 0 && rsaKept < rsaEach,
            'E11. an unseal costs more than a use within the window ' +
            '(measured: RSA ' + rsaEach.toFixed(1) + ' us against ' +
            rsaKept.toFixed(1) + ' us)');
  } finally {
    keystore.attachPki(PROBE, null);
  }
  log.debug("Leaving checkSealedProbe().");
}

// F. A HIERARCHY SAVED TO THE STORE IS SEALED FROM BYTES, AND THE BYTES ARE
// ZEROED (#2361's follow-up, the review of #2386): `sealRow()` once ended in
// `String(text)`, so every save made the whole row — every CA key's PEM —
// a string after all. With a KEK read from a file and a store that records
// what it is given, a save hands `encryptWithDek()` a Buffer, the buffer
// is all zeros afterwards, and the stored row opens back to the same key.
async function checkSealedSave(t) {
  log.debug("Entering checkSealedSave().");
  t.log.info('=== F. a saved hierarchy is sealed from bytes that are ' +
             'zeroed ===');
  const keystore = require('../common/keystore');
  const stsCrypto = require('../common/crypto');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-cakeysave-'));
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { mode: 0o600 });
  const rows = new Map();
  const store = {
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
  const realEncrypt = stsCrypto.encryptWithDek;
  const sealedKinds = [];
  stsCrypto.encryptWithDek = function (dekId, key, plaintext, label) {
    if (label === 'pki-hierarchy') {
      sealedKinds.push(Buffer.isBuffer(plaintext) ? 'Buffer'
                                                  : typeof plaintext);
    }
    return realEncrypt.apply(this, arguments);
  };
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_KEK_FILE = kekFile;
  const ec = nodeCrypto.generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } });
  const scope = PROBE + '-saved';
  try {
    keystore.reset();
    keystore.setStore(store);
    await keystore.start();
    keystore.attachPki(scope, { version: 2, scope: scope,
      issuing: { ec: { tier: 'issuing', privateKeyPem: ec.privateKey } } });
    await keystore.settleAll();
    const bytes = keystore.lastSealedPkiRow();
    const stored = rows.get('pki:' + scope);
    t.check(sealedKinds.length >= 1 && sealedKinds.every(function (kind) {
      return kind === 'Buffer';
    }), 'F1. the hierarchy\'s save hands encryptWithDek() a Buffer, never ' +
        'a string', JSON.stringify(sealedKinds));
    t.check(Buffer.isBuffer(bytes) && bytes.length > 100 &&
            bytes.every(function (b) {
              return b === 0;
            }), 'F2. and that buffer is all zeros once the row is sealed',
            bytes ? bytes.length + ' bytes' : 'none');
    t.check(typeof stored === 'string' && stored.length > 0 &&
            stored.indexOf('PRIVATE KEY') < 0,
            'F3. what the store was handed is the sealed row, with no PEM ' +
            'in it');
    // A restart reads it back: the same key, held sealed again.
    keystore.reset();
    keystore.setStore(store);
    await keystore.start();
    const back = keystore.pkiFor(scope);
    t.check(!!(back && back.issuing && back.issuing.ec &&
               back.issuing.ec.privateKeyPem === ec.privateKey &&
               keystore.tierKeySealed(back.issuing.ec, 'privateKeyPem')),
            'F4. and the row read back gives the same key, held sealed');
  } catch (e) {
    t.bad('section F could not run', (e && e.stack) || String(e));
  } finally {
    stsCrypto.encryptWithDek = realEncrypt;
    delete process.env.STS_KEYS_SOURCE;
    delete process.env.STS_KEYS_KEK_PROVIDER;
    delete process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS;
    delete process.env.STS_KEYS_KEK_FILE;
    keystore.reset();
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving checkSealedSave().");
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
    await checkSealed(t, pki, revocation, keystore, x509, keyMaterial);
  } finally {
    pki.clearChain(REALM);
  }
  checkKeySets(t);
  await checkSealedSave(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'ca key memory',
  describe: 'the CA tier keys, a deserialised key set and a sibling\'s set ' +
            'hold no private-key PEM text, and the CA keys are sealed ' +
            'between uses (#2361, ASVS 5.0.0 11.7.2)',
  run: run
};
