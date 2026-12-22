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
//   H. OPENPGP MAIL TO A CLASSICAL X448 KEY (rcbj, 2026-11-30): a v4 and a
//      v6 key, each with and without SEIPD v2 advertised; openpgp.js
//      decrypts every message, and its PKESK and data packet are the ones
//      openpgp.js writes for the key but for the random octets; the wrap
//      against noble's X448 and RFC 9580's HKDF; X25519 left as it was.
//   I. A v2 SEIPD UNDER OCB, whose AES openpgp.js computes with table-
//      driven JavaScript, is sealed on node: keys whose only or default
//      suite is OCB (X25519, X448, RSA; AES-128 and AES-256) are counted
//      through createCipheriv('aes-*-ocb'), openpgp.js decrypts each, and
//      the packets are the ones it writes for the key; a GCM key and a
//      key without SEIPD v2 are the library's as they were.
//   J. THE OCB PATH'S EDGES: a message of several chunks at the engine's
//      own chunk size, a key that lists only AES-192 falling back to
//      AES-128, RSA with AES-256, a compression preference on the
//      library's global config ignored, a runtime without OCB (FIPS
//      mode) refused on both OCB paths (STS-OPENPGP-0041), and every
//      session key and copy zeroed. The engine does not read
//      openpgp.config (#2437).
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
        // A key made since #2545 is a draft -07 key, whose ECDSA half is a
        // DER Ecdsa-Sig-Value (RFC 10073's encoding), so s is read out of
        // the DER; it is still brought into the lower half.
        const s = curve.Signature.fromDER(sig.subarray(mlLen)).s;
        allLow = allLow && s <= curve.CURVE.n / BigInt(2);
      }
    }
    t.check(verifies && allLow,
            'C1. ' + alg + ': a key made here signs, noble\'s verify of ' +
            'the classical half accepts all eight' +
            (ec ? ', every s in the lower half' : ''));
    const old = oldCompositeKey(cfg);
    const sig = entry.sign(msg, old.secretKey);
    // The old key is draft -03's (the bare scalar, x || y), and signs as
    // -03 did: an ECDSA half of exactly r || s.
    const oldTradLen = sig.length - mlLen;
    t.check(entry.verify(sig, msg, old.publicKey) &&
            (!ec || oldTradLen === (cfg.trad === 'ES256' ? 64 : 96)),
            'C2. ' + alg + ': a key the old keygen made signs as before' +
            (ec ? ', its ECDSA half still r || s' : ''));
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
  // Robust to the file growing: take out the one table of noble's sets and
  // expandSecretKey()'s body, and nothing else may name the library. Then
  // every member a path runs (keygen, sign, verify, encapsulate,
  // decapsulate, their async twins and publicFromSeed) must not call
  // expandSecretKey(): only its own two `expandSecretKey` members do.
  const tableAt = nat.indexOf('const NOBLE = {');
  const tableEnd = nat.indexOf('\n};', tableAt);
  const expand = bodyOf(nat, 'expandSecretKey');
  const rest = nat.slice(0, tableAt) + nat.slice(tableEnd)
    .replace(expand, '');
  const named = rest.replace(/\/\/[^\n]*/g, '')
    .match(/nobleDsa\.|nobleKem\.|NOBLE\[|\.impl\./g) || [];
  const members = rest.match(
    /\n    (keygen|keygenAsync|publicFromSeed|sign|signAsync|verify|verifyAsync|encapsulate|decapsulate): function[\s\S]*?\n    \}/g) || [];
  const calling = members.filter(function (m) {
    return /expandSecretKey|noble/i.test(m.replace(/\/\/[^\n]*/g, ''));
  });
  t.check(tableAt > 0 && /found\.impl\.keygen/.test(expand) &&
          named.length === 0 && members.length >= 10 &&
          calling.length === 0,
          'F4. pq_native.js: noble is named only by its table and ' +
          'expandSecretKey(), and no keygen, sign, verify, encapsulate or ' +
          'decapsulate member calls either (' + members.length +
          ' members read)', JSON.stringify({ named: named,
            calling: calling.map(function (m) { return m.slice(0, 40); }) }));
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

// The fields of a message's PKESK that its layout is, never its random
// ephemeral key or wrapped session key: what ours and openpgp.js's must
// share.
function pkeskShape(pkesk) {
  log.debug('Entering pkeskShape().');
  const enc = pkesk.encrypted || {};
  const out = {
    version: pkesk.version,
    algorithm: pkesk.publicKeyAlgorithm,
    keyId: pkesk.publicKeyID ? pkesk.publicKeyID.toHex() : null,
    keyVersion: pkesk.publicKeyVersion,
    fingerprint: pkesk.publicKeyFingerprint
      ? Buffer.from(pkesk.publicKeyFingerprint).toString('hex') : null,
    ephemeral: enc.ephemeralPublicKey ? enc.ephemeralPublicKey.length : 0,
    wrapped: enc.C && enc.C.wrappedKey ? enc.C.wrappedKey.length : 0,
    clearAlgorithm: enc.C ? enc.C.algorithm : null
  };
  log.debug('Leaving pkeskShape().');
  return out;
}

async function classicalX448(t) {
  log.debug('Entering classicalX448().');
  t.log.info('=== H. OpenPGP mail to a classical X448 key ===');
  const openpgp = require('openpgp');
  const engine = require('../common/crypto_impl/openpgp_engine');
  // A v4 key and a v6 key, each with and without SEIPD v2 advertised:
  // the four PKESK / data packet pairings openpgp.js writes.
  const cases = [
    { v6Keys: false, aeadProtect: false },
    { v6Keys: false, aeadProtect: true },
    { v6Keys: true, aeadProtect: false },
    { v6Keys: true, aeadProtect: true }
  ];
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i];
    const made = await openpgp.generateKey({
      type: 'curve448', userIDs: [{ email: 'x448-' + i + '@example.test' }],
      format: 'object', config: c });
    const read = await engine.readPublicKey(made.publicKey.armor());
    const label = 'v' + (c.v6Keys ? 6 : 4) + ' key, SEIPD v' +
      (c.aeadProtect ? 2 : 1);
    const plain = nodeCrypto.randomBytes(300);
    const ours = await engine.encryptTo(plain, read.key, new Date());
    // Read twice: decrypting a message drops what its PKESK carried.
    const msg = await openpgp.readMessage({ armoredMessage: ours });
    const opened = await openpgp.decrypt({
      message: await openpgp.readMessage({ armoredMessage: ours }),
      format: 'binary', decryptionKeys: made.privateKey });
    t.check(same(opened.data, plain),
            'H1. ' + label + ': openpgp.js decrypts the message');
    const theirs = await openpgp.readMessage({ armoredMessage:
      await openpgp.encrypt({ message: await openpgp.createMessage({
        binary: new Uint8Array(plain) }), encryptionKeys: read.key }) });
    const a = pkeskShape(msg.packets[0]);
    const b = pkeskShape(theirs.packets[0]);
    t.check(JSON.stringify(a) === JSON.stringify(b) && a.algorithm === 26 &&
            a.version === (c.aeadProtect ? 6 : 3) &&
            msg.packets.length === theirs.packets.length &&
            msg.packets[1].version === theirs.packets[1].version &&
            /=[A-Za-z0-9+/]{4}\n-----END/.test(ours) ===
              /=[A-Za-z0-9+/]{4}\n-----END/.test(await openpgp.encrypt({
                message: await openpgp.createMessage({ text: 'x' }),
                encryptionKeys: read.key })),
            'H2. ' + label + ': the PKESK and data packet are the ones ' +
            'openpgp.js writes for the key (all but the random octets)',
            JSON.stringify({ ours: a, theirs: b }));
  }
  // The key agreement and wrap, against noble and the RFC's derivation.
  const recipientPriv = nodeCrypto.randomBytes(56);
  const recipientPub = Buffer.from(x448.getPublicKey(u8(recipientPriv)));
  const sessionKey = nodeCrypto.randomBytes(32);
  const got = openpgpPqc.x448SessionKey(recipientPub, sessionKey);
  const shared = Buffer.from(x448.getSharedSecret(u8(recipientPriv),
                                                  u8(got.ephemeral)));
  const kek = Buffer.from(nodeCrypto.hkdfSync('sha512', Buffer.concat([
    got.ephemeral, recipientPub, shared]), Buffer.alloc(0),
  Buffer.from('OpenPGP X448'), 32));
  const unwrap = nodeCrypto.createDecipheriv('id-aes256-wrap', kek,
                                             Buffer.alloc(8, 0xa6));
  const back = Buffer.concat([unwrap.update(got.wrapped), unwrap.final()]);
  t.check(got.ephemeral.length === 56 && got.wrapped.length === 40 &&
          same(back, sessionKey),
          'H3. x448SessionKey(): noble\'s X448 from the recipient\'s side ' +
          'and RFC 9580\'s HKDF-SHA512 unwrap the session key');
  // A classical X25519 key is left to openpgp.js, whose X25519 is Web
  // Crypto, and still round-trips.
  const x25519Key = await openpgp.generateKey({ type: 'curve25519',
    userIDs: [{ email: 'x25519@example.test' }], format: 'object' });
  const read25519 = await engine.readPublicKey(x25519Key.publicKey.armor());
  const sent = await engine.encryptTo(Buffer.from('x25519'), read25519.key,
                                      new Date());
  const opened25519 = await openpgp.decrypt({
    message: await openpgp.readMessage({ armoredMessage: sent }),
    format: 'binary', decryptionKeys: x25519Key.privateKey });
  t.check(Buffer.from(opened25519.data).toString() === 'x25519',
          'H4. an X25519 key still encrypts through openpgp.js');
  const text = fs.readFileSync(path.join(__dirname, '..', 'common',
    'crypto_impl', 'openpgp_engine.js'), 'utf8');
  t.check(/publicKey\.x448\)/.test(bodyOf(text, 'encryptTo')) &&
          /x448SessionKey\(/.test(bodyOf(text, 'x448Pkesk')),
          'H5. as source: encryptTo() sends an X448 key to x448Pkesk(), ' +
          'which wraps with x448SessionKey()');
  log.debug('Leaving classicalX448().');
}

// The fields of a v2 or v1 SEIPD a reader branches on.
function seipdShape(packet) {
  log.debug('Entering seipdShape().');
  const out = { version: packet.version,
                cipher: packet.cipherAlgorithm === undefined ? null
                  : packet.cipherAlgorithm,
                aead: packet.aeadAlgorithm === undefined ? null
                  : packet.aeadAlgorithm,
                chunk: packet.chunkSizeByte === undefined ? null
                  : packet.chunkSizeByte };
  log.debug('Leaving seipdShape().');
  return out;
}

// Runs `fn` counting node's createCipheriv by algorithm name.
async function countingCiphers(fn) {
  log.debug('Entering countingCiphers().');
  const counts = {};
  const real = nodeCrypto.createCipheriv;
  nodeCrypto.createCipheriv = function (alg) {
    counts[alg] = (counts[alg] || 0) + 1;
    return real.apply(this, arguments);
  };
  let out;
  try {
    out = await fn();
  } finally {
    nodeCrypto.createCipheriv = real;
  }
  log.debug('Leaving countingCiphers().');
  return { out: out, counts: counts };
}

async function ocbOnNode(t) {
  log.debug('Entering ocbOnNode().');
  t.log.info('=== I. SEIPD v2 under OCB sealed on node ===');
  const openpgp = require('openpgp');
  const engine = require('../common/crypto_impl/openpgp_engine');
  const sym = openpgp.enums.symmetric;
  const aead = openpgp.enums.aead;
  // openpgp.js's own keys list every suite, GCM first, so a key listing
  // only OCB, or no suite, is a self-signature whose preference is set
  // here in memory (its verification is the library's, done at read).
  const cases = [
    { label: 'X25519 key listing AES-256/OCB only', type: 'curve25519',
      suites: [[sym.aes256, aead.ocb]], want: ['aes256', 'ocb'] },
    { label: 'X25519 key listing no suite (the default AES-128/OCB)',
      type: 'curve25519', suites: null, want: ['aes128', 'ocb'] },
    { label: 'X448 key listing AES-256/OCB only', type: 'curve448',
      suites: [[sym.aes256, aead.ocb]], want: ['aes256', 'ocb'] },
    { label: 'RSA key listing AES-128/OCB only', type: 'rsa',
      suites: [[sym.aes128, aead.ocb]], want: ['aes128', 'ocb'] },
    { label: 'X25519 key as generated (AES-256/GCM)', type: 'curve25519',
      suites: undefined, want: ['aes256', 'gcm'] }
  ];
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i];
    const made = await openpgp.generateKey({
      type: c.type, rsaBits: 3072,
      userIDs: [{ email: 'ocb-' + i + '@example.test' }],
      format: 'object', config: { v6Keys: true, aeadProtect: true } });
    const read = await engine.readPublicKey(made.publicKey.armor());
    if (c.suites !== undefined) {
      const sig = await read.key.getPrimarySelfSignature();
      sig.preferredCipherSuites = c.suites;
    }
    const chosen = await openpgp.generateSessionKey({
      encryptionKeys: read.key });
    const plain = nodeCrypto.randomBytes(300000);
    const run = await countingCiphers(function () {
      return engine.encryptTo(plain, read.key, new Date());
    });
    const ocbCalls = Object.keys(run.counts).filter(function (k) {
      return /-ocb$/.test(k);
    }).reduce(function (n, k) { return n + run.counts[k]; }, 0);
    const opened = await openpgp.decrypt({
      message: await openpgp.readMessage({ armoredMessage: run.out }),
      format: 'binary', decryptionKeys: made.privateKey });
    const ours = await openpgp.readMessage({ armoredMessage: run.out });
    const theirs = await openpgp.readMessage({ armoredMessage:
      await openpgp.encrypt({ message: await openpgp.createMessage({
        binary: new Uint8Array(plain) }), encryptionKeys: read.key }) });
    const a = { pkesk: pkeskShape(ours.packets[0]).version,
                algorithm: ours.packets[0].publicKeyAlgorithm,
                seipd: seipdShape(ours.packets[1]) };
    const b = { pkesk: pkeskShape(theirs.packets[0]).version,
                algorithm: theirs.packets[0].publicKeyAlgorithm,
                seipd: seipdShape(theirs.packets[1]) };
    const isOcb = c.want[1] === 'ocb';
    t.check(chosen.algorithm === c.want[0] &&
            chosen.aeadAlgorithm === c.want[1] && same(opened.data, plain),
            'I1. ' + c.label + ': openpgp.js chooses ' + c.want.join('/') +
            ' and decrypts the message');
    t.check(JSON.stringify(a) === JSON.stringify(b),
            'I2. ' + c.label + ': the packets are the ones openpgp.js ' +
            'writes (PKESK version and algorithm; SEIPD version, cipher, ' +
            'AEAD and chunk size)', JSON.stringify({ ours: a, theirs: b }));
    t.check(isOcb ? ocbCalls > 0 && run.counts['aes-' +
              (c.want[0] === 'aes128' ? 128 : 256) + '-ocb'] === ocbCalls
                  : ocbCalls === 0 && run.counts['aes-256-gcm'] > 0,
            'I3. ' + c.label + ': ' + (isOcb
              ? 'the OCB is node\'s (createCipheriv aes-*-ocb)'
              : 'GCM stays the library\'s, on node already'),
            JSON.stringify(run.counts));
  }
  // A v1 key (no SEIPD v2) is the library's message as it was: CFB on
  // node, no OCB.
  const v1 = await openpgp.generateKey({ type: 'curve25519',
    userIDs: [{ email: 'v1@example.test' }], format: 'object' });
  const readV1 = await engine.readPublicKey(v1.publicKey.armor());
  const runV1 = await countingCiphers(function () {
    return engine.encryptTo(Buffer.from('v1'), readV1.key, new Date());
  });
  const msgV1 = await openpgp.readMessage({ armoredMessage: runV1.out });
  t.check(msgV1.packets[1].version === 1 &&
          !Object.keys(runV1.counts).some(function (k) {
            return /-ocb$/.test(k);
          }),
          'I4. a key without SEIPD v2 gets the library\'s v1 message',
          JSON.stringify(runV1.counts));
  log.debug('Leaving ocbOnNode().');
}

// A key read back through the engine, whose self-signature lists `suites`
// (null: none), and its private half.
// `extra` is more of the generating configuration: the AES-192 key is
// made preferring AES-192, or openpgp.js refuses to decrypt to it with a
// cipher its own signed preferences do not list.
async function ocbKey(openpgp, engine, type, suites, tag, extra) {
  log.debug('Entering ocbKey().');
  const made = await openpgp.generateKey({
    type: type, rsaBits: 3072,
    userIDs: [{ email: 'ocb-' + tag + '@example.test' }],
    format: 'object', config: Object.assign({ v6Keys: true,
                                              aeadProtect: true },
                                            extra || {}) });
  const read = await engine.readPublicKey(made.publicKey.armor());
  const sig = await read.key.getPrimarySelfSignature();
  sig.preferredCipherSuites = suites;
  log.debug('Leaving ocbKey().');
  return { key: read.key, privateKey: made.privateKey };
}

// Runs `fn` with openpgp.js's configuration changed, putting it back.
async function withConfig(openpgp, changes, fn) {
  log.debug('Entering withConfig().');
  const before = {};
  Object.keys(changes).forEach(function (k) {
    before[k] = openpgp.config[k];
    openpgp.config[k] = changes[k];
  });
  try {
    const out = await fn();
    log.debug('Leaving withConfig().');
    return out;
  } finally {
    Object.keys(before).forEach(function (k) {
      openpgp.config[k] = before[k];
    });
  }
}

// What a rejected promise was rejected with, or null.
async function rejection(fn) {
  log.debug('Entering rejection().');
  try {
    await fn();
  } catch (e) {
    log.debug('Caught in rejection(): ' + ((e && e.message) || e));
    log.debug('Leaving rejection(). Rejected.');
    return e;
  }
  log.debug('Leaving rejection(). Resolved.');
  return null;
}

async function ocbFollowUps(t) {
  log.debug('Entering ocbFollowUps().');
  t.log.info('=== J. OCB: chunks, sizes, RSA, compression, FIPS, zeroing ===');
  const openpgp = require('openpgp');
  const engine = require('../common/crypto_impl/openpgp_engine');
  const errorCodes = require('../common/error_codes');
  const sym = openpgp.enums.symmetric;
  const aead = openpgp.enums.aead;
  const decrypts = async function (armored, privateKey, plain) {
    const opened = await openpgp.decrypt({
      message: await openpgp.readMessage({ armoredMessage: armored }),
      format: 'binary', decryptionKeys: privateKey });
    return same(opened.data, plain);
  };
  const ocbCount = function (counts, name) {
    return Object.keys(counts).filter(function (k) {
      return name ? k === name : /-ocb$/.test(k);
    }).reduce(function (n, k) { return n + counts[k]; }, 0);
  };

  // J1. More than one chunk: 600 KiB at the engine's chunk size
  // (exponent 12 is 256 KiB: three chunks and the final tag). J2 is the
  // same size for a short message, and a change to the library's global
  // chunk size does not move it.
  const chunk = engine.config().aeadChunkSizeByte;
  const k256 = await ocbKey(openpgp, engine, 'curve25519',
                            [[sym.aes256, aead.ocb]], 'chunks');
  const big = nodeCrypto.randomBytes(600 * 1024);
  const runBig = await countingCiphers(function () {
    return engine.encryptTo(big, k256.key, new Date());
  });
  const bigMsg = await openpgp.readMessage({ armoredMessage: runBig.out });
  t.check(await decrypts(runBig.out, k256.privateKey, big) &&
          bigMsg.packets[1].chunkSizeByte === chunk &&
          ocbCount(runBig.counts, 'aes-256-ocb') === 4,
          'J1. 600 KiB in 256 KiB chunks: three chunk ciphers and the ' +
          'final tag on node, and openpgp.js decrypts it',
          JSON.stringify(runBig.counts));
  const small = nodeCrypto.randomBytes(1000);
  const runSmall = await withConfig(openpgp, { aeadChunkSizeByte: 0 },
    function () {
      return countingCiphers(function () {
        return engine.encryptTo(small, k256.key, new Date());
      });
    });
  const smallMsg = await openpgp.readMessage({
    armoredMessage: runSmall.out });
  t.check(await decrypts(runSmall.out, k256.privateKey, small) &&
          smallMsg.packets[1].chunkSizeByte === chunk &&
          ocbCount(runSmall.counts, 'aes-256-ocb') === 2,
          'J2. 1000 octets stay one chunk of the engine\'s size, not ' +
          'openpgp.config.aeadChunkSizeByte, and openpgp.js decrypts it',
          JSON.stringify(runSmall.counts));

  // J3. A key that lists only AES-192. The engine's preference is
  // AES-256, which that key does not list, so OpenPGP's selection falls
  // back to AES-128. The library's global preference is not consulted.
  const k192 = await ocbKey(openpgp, engine, 'curve25519',
                            [[sym.aes192, aead.ocb]], 'aes192',
                            { preferredSymmetricAlgorithm: sym.aes192 });
  const plain192 = nodeCrypto.randomBytes(5000);
  const run192 = await withConfig(openpgp,
    { preferredSymmetricAlgorithm: sym.aes192 }, function () {
      return countingCiphers(function () {
        return engine.encryptTo(plain192, k192.key, new Date());
      });
    });
  const msg192 = await openpgp.readMessage({ armoredMessage: run192.out });
  t.check(await decrypts(run192.out, k192.privateKey, plain192) &&
          msg192.packets[1].cipherAlgorithm === sym.aes128 &&
          ocbCount(run192.counts, 'aes-128-ocb') > 0 &&
          ocbCount(run192.counts) === ocbCount(run192.counts, 'aes-128-ocb'),
          'J3. a key listing only AES-192 is sealed as AES-128/OCB and ' +
          'decrypts',
          JSON.stringify(run192.counts));

  // J4. RSA with AES-256/OCB (I has RSA with AES-128/OCB).
  const kRsa = await ocbKey(openpgp, engine, 'rsa',
                            [[sym.aes256, aead.ocb]], 'rsa256');
  const plainRsa = nodeCrypto.randomBytes(3000);
  const runRsa = await countingCiphers(function () {
    return engine.encryptTo(plainRsa, kRsa.key, new Date());
  });
  const msgRsa = await openpgp.readMessage({ armoredMessage: runRsa.out });
  t.check(await decrypts(runRsa.out, kRsa.privateKey, plainRsa) &&
          msgRsa.packets[0].publicKeyAlgorithm ===
            openpgp.enums.publicKey.rsaEncryptSign &&
          ocbCount(runRsa.counts, 'aes-256-ocb') > 0,
          'J4. an RSA key with AES-256/OCB: openpgp.js\'s PKESK, node\'s ' +
          'OCB, and it decrypts', JSON.stringify(runRsa.counts));

  // J5. Compression on the library's global config is not this engine's
  // config. The message is written uncompressed. STS-OPENPGP-0040 is the
  // refusal if the engine's own config ever asks for compression.
  const plainZip = Buffer.from('x');
  const zipped = await withConfig(openpgp,
    { preferredCompressionAlgorithm: openpgp.enums.compression.zlib },
    function () {
      return engine.encryptTo(plainZip, k256.key, new Date());
    });
  t.check(typeof zipped === 'string' &&
          await decrypts(zipped, k256.privateKey, plainZip) &&
          engine.config().preferredCompressionAlgorithm ===
            openpgp.enums.compression.uncompressed,
          'J5. a compression preference on openpgp.config is ignored ' +
          'and the message is written',
          engine.config().preferredCompressionAlgorithm);

  // J6. A runtime without OCB (FIPS mode): refused, coded, on both the
  // classical OCB path and the composite one, with no fall back.
  const real = nodeCrypto.createCipheriv;
  nodeCrypto.createCipheriv = function (alg) {
    if (/-ocb$/.test(String(alg))) {
      throw new Error('error:0308010C:digital envelope routines::' +
                      'unsupported');
    }
    return real.apply(this, arguments);
  };
  let classical = null;
  let composite = null;
  try {
    classical = await rejection(function () {
      return engine.encryptTo(Buffer.from('x'), k256.key, new Date());
    });
    composite = await rejection(async function () {
      return openpgpPqc.encryptSeipd(Buffer.from('x'),
                                     nodeCrypto.randomBytes(32));
    });
  } finally {
    nodeCrypto.createCipheriv = real;
  }
  t.check(classical !== null && composite !== null &&
          errorCodes.codeOf(classical) === 'STS-OPENPGP-0041' &&
          errorCodes.codeOf(composite) === 'STS-OPENPGP-0041' &&
          /FIPS/.test(classical.message),
          'J6. without aes-*-ocb (FIPS mode) both OCB paths refuse with ' +
          'STS-OPENPGP-0041 and write nothing',
          (classical && classical.message) + ' | ' +
          (composite && composite.message));

  // J7. The session key openpgp.js chose is zeroed on both paths: the OCB
  // one, and the GCM one where it was asked for only to read the suite.
  const realGenerate = openpgp.generateSessionKey;
  const seen = [];
  openpgp.generateSessionKey = async function () {
    const out = await realGenerate.apply(this, arguments);
    seen.push(out);
    return out;
  };
  try {
    await engine.encryptTo(Buffer.from('zero'), k256.key, new Date());
    const gcm = await openpgp.generateKey({ type: 'curve25519',
      userIDs: [{ email: 'gcm-zero@example.test' }], format: 'object',
      config: { v6Keys: true, aeadProtect: true } });
    const readGcm = await engine.readPublicKey(gcm.publicKey.armor());
    await engine.encryptTo(Buffer.from('zero'), readGcm.key, new Date());
  } finally {
    openpgp.generateSessionKey = realGenerate;
  }
  t.check(seen.length === 2 && seen[0].aeadAlgorithm === 'ocb' &&
          seen[1].aeadAlgorithm === 'gcm' && seen.every(function (k) {
            return k.data.every(function (b) { return b === 0; });
          }),
          'J7. the session key generateSessionKey() answered is zeroed on ' +
          'the OCB path and on the library\'s (GCM) path');
  const pqcText = fs.readFileSync(path.join(__dirname, '..', 'common',
    'crypto_impl', 'openpgp_pqc.js'), 'utf8');
  const wrapBody = bodyOf(pqcText, 'x448SessionKey');
  t.check(/finally \{[\s\S]*copy\.fill\(0\)/.test(wrapBody) &&
          !/wrap\.update\(Buffer\.from\(/.test(wrapBody),
          'J8. as source: x448SessionKey() wraps a copy of the session key ' +
          'and zeroes it in a finally');
  log.debug('Leaving ocbFollowUps().');
}

async function run(t) {
  log.debug('Entering run().');
  openpgpShares(t);
  latticeKeys(t);
  compositeSignatures(t);
  compositeKems(t);
  xwing(t);
  source(t);
  inventory(t);
  await classicalX448(t);
  await ocbOnNode(t);
  await ocbFollowUps(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'secret_ops_openssl',
  describe: 'ASVS 11.2.4: every secret-key X25519/X448, ECDSA/EdDSA, ' +
    'ML-DSA and ML-KEM operation on node\'s OpenSSL, byte-compatible with ' +
    'the noble code it replaced and with keys it made',
  run: run
};
