// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: secret_ops_openssl.js
//
// ===========================================================================
// EVERY OPERATION ON A SECRET KEY IS OPENSSL'S, AND THE BYTES DID NOT MOVE
// (ASVS 5.0.0 11.2.4, 2026-11-30).
//
// Four places computed with a private key in JavaScript (@noble/curves'
// BigInt arithmetic or @noble/post-quantum's lattice code), whose time is
// not guaranteed constant. Each now hands the key to node's OpenSSL. This
// file holds every one of them to the library it replaced, as the
// independent answer, with keys made at test time:
//
//   A. OPENPGP: `openpgp_pqc.js`'s ephemeral X25519 / X448. The recipient's
//      key is noble's; noble, decapsulating, reaches the share ours
//      encapsulated to, and the ECDH ciphertext is a raw public key of the
//      curve's length. A small-order recipient key is refused.
//   B. ML-DSA AND ML-KEM IN `pq_native.js`: no expansion on the path. The
//      public key OpenSSL derives from a seed is noble's; noble verifies a
//      signature OpenSSL made from the seed and from a key stored EXPANDED
//      (noble's, the pre-#363 form), and decapsulation from the seed or
//      that expanded key reaches noble's shared secret. Through `crypto.js`
//      too: HPKE's ML-KEM decapsulation from the stored seed.
//   C. `pqc.js`'s COMPOSITE SIGNATURES: a key generated here verifies under
//      noble; a key made by noble (the old keygen) gives the same public
//      key and signs as before — the EdDSA half byte for byte (EdDSA is
//      deterministic), the ECDSA half low-s, which noble's verify asks for.
//   D. `pqc.js`'s COMPOSITE KEMs: decapsulation reaches the secret noble's
//      arithmetic reaches from the same key and ciphertext, for every
//      curve, with a key laid out by noble (the old keygen).
//   E. X-WING: the public key from a seed is the draft's construction
//      computed with noble (SHAKE256, ML-KEM keygen, X25519), and noble's
//      decapsulation reaches the secret ours encapsulated to.
//   F. AS SOURCE: the secret-key calls are gone from the four files, and
//      `pq_native.js` reaches @noble/post-quantum only inside
//      `expandSecretKey()`.
//   G. THE INVENTORY'S `IN_JAVASCRIPT` TABLE: every row public-data-only or
//      naming why a secret stays (BBS the decided one), every place it
//      names a function in the source, and the generated page carrying it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const pq = require('../common/pq_native');
const pqc = require('../common/crypto_impl/pqc');
const openpgpPqc = require('../common/crypto_impl/openpgp_pqc');
const stsCrypto = require('../common/crypto');
const nobleDsa = require('@noble/post-quantum/ml-dsa.js');
const nobleKem = require('@noble/post-quantum/ml-kem.js');
const { p256 } = require('@noble/curves/p256');
const { p384 } = require('@noble/curves/p384');
const { p521 } = require('@noble/curves/p521');
const { ed25519, x25519 } = require('@noble/curves/ed25519');
const { ed448, x448 } = require('@noble/curves/ed448');
const { shake256 } = require('@noble/hashes/sha3');
const { sha3_256 } = require('@noble/hashes/sha3');

const log = require('bunyan').createLogger({ name: 'secret_ops_openssl',
  level: process.env.LOG_LEVEL || 'info' });

const NOBLE_DSA = { ml_dsa44: nobleDsa.ml_dsa44, ml_dsa65: nobleDsa.ml_dsa65,
                    ml_dsa87: nobleDsa.ml_dsa87 };
const NOBLE_KEM = { ml_kem512: nobleKem.ml_kem512,
                    ml_kem768: nobleKem.ml_kem768,
                    ml_kem1024: nobleKem.ml_kem1024 };
const NOBLE_TRAD = { 'ES256': p256, 'ES384': p384, 'Ed25519': ed25519,
                     'Ed448': ed448 };
const NOBLE_KEM_CURVE = { 'P-256': p256, 'P-384': p384, 'P-521': p521,
                          'X25519': x25519, 'X448': x448 };

function same(a, b) {
  log.debug('Entering same().');
  log.debug('Leaving same().');
  return Buffer.from(a).equals(Buffer.from(b));
}

function u8(b) {
  log.debug('Entering u8().');
  log.debug('Leaving u8().');
  return new Uint8Array(Buffer.from(b));
}

function openpgpShares(t) {
  log.debug('Entering openpgpShares().');
  t.log.info('=== A. OpenPGP: the ephemeral X25519 / X448 on OpenSSL ===');
  [{ ecc: 'x25519', eccPub: 32, noble: x25519 },
   { ecc: 'x448', eccPub: 56, noble: x448 }].forEach(function (row) {
    const recipientPriv = nodeCrypto.randomBytes(row.eccPub);
    const recipientPub = row.noble.getPublicKey(u8(recipientPriv));
    const out = openpgpPqc.ephemeralShare(row, recipientPub);
    const theirs = row.noble.getSharedSecret(u8(recipientPriv),
                                             u8(out.cipherText));
    t.check(out.cipherText.length === row.eccPub &&
            out.share.length === row.eccPub && same(theirs, out.share),
            'A1. ' + row.ecc + ': noble decapsulating with the recipient\'s ' +
            'key reaches the share, and the ciphertext is a raw key');
    const twice = openpgpPqc.ephemeralShare(row, recipientPub);
    t.check(!same(twice.cipherText, out.cipherText),
            'A2. ' + row.ecc + ': each message has its own ephemeral key');
    let refused = false;
    try {
      openpgpPqc.ephemeralShare(row, Buffer.alloc(row.eccPub));
    } catch (e) {
      log.debug('Caught in openpgpShares(): ' + ((e && e.message) || e));
      refused = true;
    }
    t.check(refused, 'A3. ' + row.ecc + ': a small-order (all-zero) ' +
            'recipient key is refused');
  });
  log.debug('Leaving openpgpShares().');
}

function latticeKeys(t) {
  log.debug('Entering latticeKeys().');
  t.log.info('=== B. ML-DSA and ML-KEM: OpenSSL from the seed ===');
  const msg = Buffer.from('ASVS 11.2.4');
  const ctx = Buffer.from('COMPSIG-TEST-LABEL');
  Object.keys(NOBLE_DSA).forEach(function (name) {
    const seed = nodeCrypto.randomBytes(32);
    const ours = pq[name].keygen(seed);
    const theirs = NOBLE_DSA[name].keygen(u8(seed));
    t.check(same(ours.publicKey, theirs.publicKey) &&
            same(pq[name].publicFromSeed(seed), theirs.publicKey),
            'B1. ' + name + ': OpenSSL derives noble\'s public key from ' +
            'the seed');
    const fromSeed = pq[name].sign(seed, msg, ctx);
    const fromStored = pq[name].sign(theirs.secretKey, msg, ctx);
    t.check(NOBLE_DSA[name].verify(theirs.publicKey, u8(msg),
                                   u8(fromSeed), u8(ctx)) &&
            NOBLE_DSA[name].verify(theirs.publicKey, u8(msg),
                                   u8(fromStored), u8(ctx)),
            'B2. ' + name + ': noble verifies OpenSSL\'s signature from the ' +
            'seed and from a key stored expanded');
    const old = NOBLE_DSA[name].sign(theirs.secretKey, u8(msg), u8(ctx));
    t.check(pq[name].verify(ours.publicKey, msg, old, ctx),
            'B3. ' + name + ': a signature the old code made verifies');
  });
  Object.keys(NOBLE_KEM).forEach(function (name) {
    const seed = nodeCrypto.randomBytes(64);
    const theirs = NOBLE_KEM[name].keygen(u8(seed));
    t.check(same(pq[name].keygen(seed).publicKey, theirs.publicKey),
            'B4. ' + name + ': OpenSSL derives noble\'s ek from d || z');
    const toUs = NOBLE_KEM[name].encapsulate(theirs.publicKey);
    t.check(same(pq[name].decapsulate(toUs.cipherText, seed),
                 toUs.sharedSecret) &&
            same(pq[name].decapsulate(toUs.cipherText, theirs.secretKey),
                 toUs.sharedSecret),
            'B5. ' + name + ': decapsulation from the seed and from a key ' +
            'stored expanded reaches noble\'s secret');
  });
  // crypto.js: HPKE's ML-KEM-768 (0x0041) decapsulates from the stored seed.
  const pair = stsCrypto.hpke.generateKeyPair(0x0041);
  const sent = stsCrypto.hpke.encap(0x0041, pair.pk);
  const expanded = nobleKem.ml_kem768.keygen(u8(pair.sk)).secretKey;
  t.check(same(stsCrypto.hpke.decap(0x0041, sent.enc, pair.sk), sent.ss) &&
          same(nobleKem.ml_kem768.decapsulate(u8(sent.enc), expanded),
               sent.ss),
          'B6. crypto.js: HPKE ML-KEM-768 decapsulates from the seed, and ' +
          'noble reaches the same secret');
  log.debug('Leaving latticeKeys().');
}

// The old keygen, as it was: noble's private scalar or seed, noble's public
// key, the ML-DSA seed in front.
function oldCompositeKey(cfg) {
  log.debug('Entering oldCompositeKey().');
  const curve = NOBLE_TRAD[cfg.trad];
  const seed = nodeCrypto.randomBytes(32);
  const tradPriv = Buffer.from(curve.utils.randomPrivateKey());
  const ec = cfg.trad === 'ES256' || cfg.trad === 'ES384';
  const tradPub = ec
    ? Buffer.from(curve.getPublicKey(tradPriv, false)).subarray(1)
    : Buffer.from(curve.getPublicKey(tradPriv));
  const mlPub = NOBLE_DSA['ml_dsa' + cfg.mldsa.slice(7)]
    .keygen(u8(seed)).publicKey;
  log.debug('Leaving oldCompositeKey().');
  return { seed: seed, tradPriv: tradPriv, tradPub: tradPub,
           publicKey: Buffer.concat([Buffer.from(mlPub), tradPub]),
           secretKey: Buffer.concat([seed, tradPriv]) };
}

function compositeSignatures(t) {
  log.debug('Entering compositeSignatures().');
  t.log.info('=== C. pqc.js composite signatures: OpenSSL halves ===');
  const msg = Buffer.from('composite under OpenSSL');
  Object.keys(pqc.COMPOSITE_ALGS).forEach(function (alg) {
    const cfg = pqc.COMPOSITE_ALGS[alg];
    const entry = pqc.signatureAlg(alg);
    const curve = NOBLE_TRAD[cfg.trad];
    const ec = cfg.trad === 'ES256' || cfg.trad === 'ES384';
    const mlLen = pqc.SIGNATURE_ALGS[cfg.mldsa].lengths.signature;
    const made = entry.keygen();
    let allLow = true;
    let verifies = true;
    for (let i = 0; i < 8; i++) {
      const sig = entry.sign(msg, made.secretKey);
      verifies = verifies && entry.verify(sig, msg, made.publicKey);
      if (ec) {
        const s = BigInt('0x' + Buffer.from(sig.subarray(mlLen +
          (sig.length - mlLen) / 2)).toString('hex'));
        allLow = allLow && s <= curve.CURVE.n / BigInt(2);
      }
    }
    t.check(verifies && allLow,
            'C1. ' + alg + ': a key made here signs, noble\'s verify of ' +
            'the classical half accepts all eight' +
            (ec ? ', every s in the lower half' : ''));
    const old = oldCompositeKey(cfg);
    const sig = entry.sign(msg, old.secretKey);
    t.check(entry.verify(sig, msg, old.publicKey),
            'C2. ' + alg + ': a key the old keygen made signs as before');
    if (!ec) {
      const mPrime = pqc.compositeMessage(cfg, msg);
      t.check(same(sig.subarray(mlLen), curve.sign(mPrime, old.tradPriv)),
              'C3. ' + alg + ': the EdDSA half is noble\'s byte for byte');
    }
  });
  log.debug('Leaving compositeSignatures().');
}

function compositeKems(t) {
  log.debug('Entering compositeKems().');
  t.log.info('=== D. pqc.js composite KEMs: OpenSSL halves ===');
  Object.keys(pqc.COMPOSITE_KEMS).forEach(function (name) {
    const cfg = pqc.COMPOSITE_KEMS[name];
    const kem = pqc.kemAlg(name);
    const curve = NOBLE_KEM_CURVE[cfg.curve];
    const ec = cfg.curve.indexOf('P-') === 0;
    const nk = NOBLE_KEM[cfg.mlkemName === 'ML-KEM-768' ? 'ml_kem768'
      : 'ml_kem1024'];
    // The old keygen: noble's expanded ML-KEM key and noble's scalar.
    const mlOld = nk.keygen(u8(nodeCrypto.randomBytes(64)));
    const tradPriv = ec ? Buffer.from(curve.utils.randomPrivateKey())
      : nodeCrypto.randomBytes(cfg.curve === 'X25519' ? 32 : 56);
    const tradPub = Buffer.from(ec ? curve.getPublicKey(tradPriv, false)
      : curve.getPublicKey(tradPriv));
    const pk = Buffer.concat([Buffer.from(mlOld.publicKey), tradPub]);
    const sk = Buffer.concat([Buffer.from(mlOld.secretKey), tradPriv]);
    const sent = kem.encapsulate(pk);
    const mlCt = sent.cipherText.subarray(0, kem.lengths.cipherText -
                                          tradPub.length);
    const tradCt = sent.cipherText.subarray(mlCt.length);
    const point = Buffer.from(curve.getSharedSecret(tradPriv, tradCt));
    const tradSs = ec ? point.subarray(1, point.length) : point;
    const expected = pqc.kemCombiner(nk.decapsulate(mlCt, mlOld.secretKey),
                                     ec ? tradSs.subarray(0,
                                       (tradPub.length - 1) / 2)
                                       : tradSs,
                                     tradCt, tradPub, cfg.label);
    t.check(same(kem.decapsulate(sent.cipherText, sk), sent.sharedSecret) &&
            same(sent.sharedSecret, expected),
            'D1. ' + name + ': an old key decapsulates, and noble\'s ' +
            'arithmetic reaches the same secret');
    const fresh = kem.keygen();
    const again = kem.encapsulate(fresh.publicKey);
    t.check(fresh.secretKey.length === kem.lengths.secretKey &&
            same(kem.decapsulate(again.cipherText, fresh.secretKey),
                 again.sharedSecret),
            'D2. ' + name + ': a key made here keeps the stored layout and ' +
            'round-trips');
  });
  log.debug('Leaving compositeKems().');
}

function xwing(t) {
  log.debug('Entering xwing().');
  t.log.info('=== E. X-Wing: SHAKE256 and ML-KEM from the seed ===');
  const x = pqc.KEM_ALGS['X-Wing'];
  const seed = nodeCrypto.randomBytes(32);
  const expanded = shake256(u8(seed), { dkLen: 96 });
  const ml = nobleKem.ml_kem768.keygen(expanded.slice(0, 64));
  const pkX = x25519.getPublicKey(expanded.slice(64, 96));
  t.check(same(x.keygen(seed).publicKey,
               Buffer.concat([Buffer.from(ml.publicKey),
                              Buffer.from(pkX)])),
          'E1. the public key is the draft\'s, computed with noble');
  const sent = x.encapsulate(x.keygen(seed).publicKey);
  const ct = Buffer.from(sent.cipherText);
  const ctM = ct.subarray(0, 1088);
  const ctX = ct.subarray(1088);
  const theirs = sha3_256(Buffer.concat([
    Buffer.from(nobleKem.ml_kem768.decapsulate(ctM, ml.secretKey)),
    Buffer.from(x25519.getSharedSecret(expanded.slice(64, 96), ctX)),
    ctX, Buffer.from(pkX), Buffer.from([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c])
  ]));
  t.check(same(x.decapsulate(ct, seed), sent.sharedSecret) &&
          same(theirs, sent.sharedSecret),
          'E2. decapsulation agrees with noble\'s construction');
  log.debug('Leaving xwing().');
}

// A function's body, by name, read as text.
function bodyOf(text, name) {
  log.debug('Entering bodyOf(). ' + name);
  const at = text.indexOf('function ' + name + '(');
  const next = text.indexOf('\nfunction ', at + 1);
  log.debug('Leaving bodyOf().');
  return at < 0 ? '' : text.slice(at, next < 0 ? text.length : next);
}

function source(t) {
  log.debug('Entering source().');
  t.log.info('=== F. as source ===');
  const root = path.join(__dirname, '..');
  const read = function (rel) {
    return fs.readFileSync(path.join(root, rel), 'utf8');
  };
  const pqcText = read('common/crypto_impl/pqc.js');
  const secretBodies = ['tradSign', 'tradPublicKey', 'tradKemEncap',
    'tradKemDecap', 'tradKemPublic', 'xwingExpand']
    .map(function (n) { return bodyOf(pqcText, n); }).join('\n');
  t.check(secretBodies.length > 0 &&
          !/\.curve\.(getSharedSecret|getPublicKey|sign)|randomPrivateKey/
            .test(secretBodies) && !/nobleShake/.test(secretBodies),
          'F1. pqc.js: no noble call in the functions that hold a secret');
  t.check(!/require\(["']@noble\/curves\/(ed25519|ed448)["']\)\.x(25519|448)/
            .test(pqcText) && !/utils\.randomPrivateKey/.test(pqcText),
          'F2. pqc.js: no noble X25519/X448 and no noble key generation');
  const pgp = read('common/crypto_impl/openpgp_pqc.js');
  t.check(!/getSharedSecret/.test(pgp) &&
          !/x25519|x448\b/.test(bodyOf(pgp, 'encryptTo')
            .replace(/ephemeralShare/g, '')),
          'F3. openpgp_pqc.js: the encryption\'s X25519/X448 is OpenSSL\'s');
  const nat = read('common/pq_native.js');
  const uses = (nat.match(/nobleDsa\.|nobleKem\.|found\.impl\./g) || [])
    .length;
  // The definition and the two `expandSecretKey` members' returns are the
  // only places it is applied to arguments: no keygen, sign or decapsulate
  // calls it.
  const calls = (nat.match(/expandSecretKey\(\w+, \w+\)/g) || []).length;
  t.check(uses === 7 && calls === 3 &&
          /found\.impl\.keygen/.test(bodyOf(nat, 'expandSecretKey')),
          'F4. pq_native.js: noble is reached only inside ' +
          'expandSecretKey(), which nothing on the path calls (' + uses +
          ' references, ' + calls + ' calls)');
  log.debug('Leaving source().');
}

function inventory(t) {
  log.debug('Entering inventory().');
  t.log.info('=== G. the inventory says what stays in JavaScript ===');
  const inv = require('../common/crypto_impl/crypto_inventory');
  const root = path.join(__dirname, '..');
  const rows = inv.IN_JAVASCRIPT || [];
  const bad = rows.filter(function (row) {
    const known = inv.IN_JAVASCRIPT_STANDINGS.indexOf(row.standing) >= 0;
    // `public` is a claim about the input; every other standing is a
    // reason a SECRET stays.
    const coherent = (row.standing === 'public') === (row.input === 'public');
    return !known || !coherent || !row.why;
  });
  t.check(rows.length > 0 && bad.length === 0,
          'G1. every row is public-data-only or names why a secret stays',
          bad.map(function (r) { return r.operation; }).join('; '));
  const missing = [];
  rows.forEach(function (row) {
    row.where.forEach(function (w) {
      const parts = w.split('#');
      const text = fs.readFileSync(path.join(root, parts[0]), 'utf8');
      if (parts[1] && !new RegExp('function ' + parts[1] + '\\(')
        .test(text)) {
        missing.push(w);
      }
    });
  });
  t.check(missing.length === 0,
          'G2. every place a row names is a function in the source',
          missing.join(', '));
  const secretLibs = rows.filter(function (r) {
    return r.input === 'secret';
  }).map(function (r) { return r.standing; });
  t.check(secretLibs.indexOf('decided') >= 0 &&
          rows.some(function (r) {
            return r.library === '@digitalbazaar/bbs-signatures' &&
              r.standing === 'decided';
          }),
          'G3. BBS is the decided row');
  const page = fs.readFileSync(inv.DOC_FILE, 'utf8');
  t.check(page.indexOf('## What is still computed in JavaScript') >= 0 &&
          rows.every(function (r) {
            return page.indexOf(r.where[0]) >= 0;
          }),
          'G4. the generated page carries the table');
  log.debug('Leaving inventory().');
}

function run(t) {
  log.debug('Entering run().');
  openpgpShares(t);
  latticeKeys(t);
  compositeSignatures(t);
  compositeKems(t);
  xwing(t);
  source(t);
  inventory(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'secret_ops_openssl',
  describe: 'ASVS 11.2.4: every secret-key X25519/X448, ECDSA/EdDSA, ' +
    'ML-DSA and ML-KEM operation on node\'s OpenSSL, byte-compatible with ' +
    'the noble code it replaced and with keys it made',
  run: run
};
