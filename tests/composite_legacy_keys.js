// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: composite_legacy_keys.js
//
// ===========================================================================
// A COMPOSITE KEY MADE BEFORE THE CLASSICAL HALF MOVED TO OPENSSL STILL
// WORKS (#2321, ASVS 5.0.0 11.2.4).
//
// Until 2026-11-30 `common/crypto_impl/pqc_x509.js` generated, derived and
// signed the ECDSA (P-256/384/521) and EdDSA (Ed25519, Ed448) half of a
// composite ML-DSA key with @noble/curves 1.4.0. Since then node's OpenSSL
// does all three. The stored forms did not change, so a key the old code
// made, kept in a realm or exported from the workbench, must still sign,
// verify and give back its own public key.
//
// THE OLD CODE'S KEYS ARE MADE HERE, AT RUN TIME, BY THE OLD CODE'S OWN
// STEPS, and are not committed as vectors: rcbj's rule is that no key
// material goes into git (2026-09-23), a test vector included. So this file
// does what the removed branch did, with the same library and version
// (`@noble/curves` 1.4.0, the exact pin) — `utils.randomPrivateKey()`,
// `getPublicKey(scalar, false)`, `sign(hash(M'), scalar)` for ECDSA and
// `sign(M', key)` for EdDSA, and an ECPrivateKey with its NamedCurve and no
// publicKey — and splices that half into a composite whose ML-DSA half is
// the module's, exactly as the old code laid it out. Then, for each of the
// five algorithms:
//
//   1. the module derives, from the stored private key, the public key the
//      old code stored;
//   2. the module verifies the signature the old code made;
//   3. the module signs with the old key, and @noble/curves (the old
//      verifier, and the module's current one) and OpenSSL both accept it.
//
// And for ECDSA, an ECPrivateKey with NO NamedCurve — which another
// producer may write and the old reader never asked about — still signs
// (the curve is the algorithm's), and one naming the WRONG curve is
// refused, which the old reader did not notice.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const asn1js = require('asn1js');
const nobleDsa = require('@noble/post-quantum/ml-dsa.js');
const { p256 } = require('@noble/curves/p256');
const { p384 } = require('@noble/curves/p384');
const { p521 } = require('@noble/curves/p521');
const { ed25519 } = require('@noble/curves/ed25519');
const { ed448 } = require('@noble/curves/ed448');
const pqc = require('../common/crypto_impl/pqc');
const pqx = require('../common/crypto_impl/pqc_x509');

const log = require('bunyan').createLogger({
  name: 'composite_legacy_keys',
  level: process.env.LOG_LEVEL || 'info'
});

// The curves as the old code held them: the library, the curve OID and the
// field width.
const EC = {
  'P-256': { curve: p256, oid: '1.2.840.10045.3.1.7', fieldLen: 32,
             hash: 'sha256' },
  'P-384': { curve: p384, oid: '1.3.132.0.34', fieldLen: 48,
             hash: 'sha384' },
  'P-521': { curve: p521, oid: '1.3.132.0.35', fieldLen: 66,
             hash: 'sha512' }
};

const ED_SPKI_PREFIX = {
  Ed25519: Buffer.from('302a300506032b6570032100', 'hex'),
  Ed448: Buffer.from('3043300506032b6571033a00', 'hex')
};

const CASES = ['mldsa65-ecdsa-p256-sha512', 'mldsa87-ecdsa-p384-sha512',
               'mldsa87-ecdsa-p521-sha512', 'mldsa44-ed25519-sha512',
               'mldsa87-ed448-shake256'];

// ML-DSA stays on the registry's primitive; a build whose OpenSSL exports
// the ML-DSA key as a seed only falls back to @noble/post-quantum, as
// tests/composite_ecdsa_der.js does. This file is about the classical half.
const NOBLE_ML_DSA = {
  'ML-DSA-44': nobleDsa.ml_dsa44,
  'ML-DSA-65': nobleDsa.ml_dsa65,
  'ML-DSA-87': nobleDsa.ml_dsa87
};

async function moduleKeyPair(alg) {
  log.debug("Entering moduleKeyPair(). alg=" + alg);
  const cfg = pqx.COMPOSITE_ALGS[alg];
  let pair;
  try {
    pair = await pqx.generateKeyPair(alg);
  } catch (e) {
    log.debug("Caught in moduleKeyPair(): " + ((e && e.message) || e));
    if (!e || !/seed only/.test(e.message)) {
      log.debug("Leaving moduleKeyPair(). Unexpected keygen failure.");
      throw e;
    }
    pqc.signatureAlg(cfg.mldsa).prim = NOBLE_ML_DSA[cfg.mldsa];
    pair = await pqx.generateKeyPair(alg);
  }
  log.debug("Leaving moduleKeyPair().");
  return pair;
}

function derOf(node) {
  log.debug("Entering derOf().");
  log.debug("Leaving derOf().");
  return Buffer.from(node.toBER(false));
}

// The old code's ecPrivateKeyDer(): version 1, the scalar, and the
// NamedCurve as [0]; `curveOid` null leaves [0] out, an OID other than the
// algorithm's names the wrong curve.
function ecPrivateKeyDer(scalar, curveOid) {
  log.debug("Entering ecPrivateKeyDer().");
  const value = [new asn1js.Integer({ value: 1 }),
                 new asn1js.OctetString({ valueHex: scalar })];
  if (curveOid) {
    value.push(new asn1js.Constructed({
      idBlock: { tagClass: 3, tagNumber: 0 },
      value: [new asn1js.ObjectIdentifier({ value: curveOid })]
    }));
  }
  log.debug("Leaving ecPrivateKeyDer().");
  return derOf(new asn1js.Sequence({ value: value }));
}

function bigIntBytes(value) {
  log.debug("Entering bigIntBytes().");
  let hex = value.toString(16);
  if (hex.length % 2) {
    hex = '0' + hex;
  }
  let out = Buffer.from(hex, 'hex');
  if (out[0] & 0x80) {
    out = Buffer.concat([Buffer.from([0]), out]);
  }
  log.debug("Leaving bigIntBytes().");
  return out;
}

// The old code's Ecdsa-Sig-Value: minimal INTEGERs in a DER SEQUENCE.
function ecdsaDer(r, s) {
  log.debug("Entering ecdsaDer().");
  log.debug("Leaving ecdsaDer().");
  return derOf(new asn1js.Sequence({ value: [
    new asn1js.Integer({ valueHex: bigIntBytes(r) }),
    new asn1js.Integer({ valueHex: bigIntBytes(s) })] }));
}

// The classical half exactly as the removed branch made it: the private
// half in its stored form, the public half, and a signer over M'.
function legacyHalf(cfg) {
  log.debug("Entering legacyHalf(). kind=" + cfg.trad.kind);
  let out;
  if (cfg.trad.kind === 'ec') {
    const info = EC[cfg.trad.curve];
    const scalar = Buffer.from(info.curve.utils.randomPrivateKey());
    out = {
      scalar: scalar,
      sk: ecPrivateKeyDer(scalar, info.oid),
      pub: Buffer.from(info.curve.getPublicKey(scalar, false)),
      sign: function (mPrime) {
        const digest = nodeCrypto.createHash(info.hash).update(mPrime)
          .digest();
        const signed = info.curve.sign(digest, scalar);
        return ecdsaDer(signed.r, signed.s);
      }
    };
  } else {
    const curve = cfg.trad.name === 'Ed448' ? ed448 : ed25519;
    const key = Buffer.from(curve.utils.randomPrivateKey());
    out = {
      sk: key,
      pub: Buffer.from(curve.getPublicKey(key)),
      sign: function (mPrime) {
        return Buffer.from(curve.sign(mPrime, key));
      }
    };
  }
  log.debug("Leaving legacyHalf().");
  return out;
}

// OpenSSL's verdict on a classical half, against the composite's public key.
function opensslAccepts(cfg, tradPub, mPrime, tradSig) {
  log.debug("Entering opensslAccepts().");
  let key;
  if (cfg.trad.kind === 'ec') {
    const info = EC[cfg.trad.curve];
    const point = Buffer.from(tradPub);
    key = nodeCrypto.createPublicKey({ format: 'jwk', key: {
      kty: 'EC', crv: cfg.trad.curve,
      x: point.subarray(1, 1 + info.fieldLen).toString('base64url'),
      y: point.subarray(1 + info.fieldLen).toString('base64url') } });
    log.debug("Leaving opensslAccepts(). ECDSA.");
    return nodeCrypto.verify(info.hash, mPrime,
                             { key: key, dsaEncoding: 'der' }, tradSig);
  }
  key = nodeCrypto.createPublicKey({
    key: Buffer.concat([ED_SPKI_PREFIX[cfg.trad.name], Buffer.from(tradPub)]),
    format: 'der', type: 'spki' });
  log.debug("Leaving opensslAccepts(). EdDSA.");
  return nodeCrypto.verify(null, mPrime, key, tradSig);
}

async function oneAlgorithm(t, alg) {
  log.debug("Entering oneAlgorithm(). alg=" + alg);
  const cfg = pqx.COMPOSITE_ALGS[alg];
  const modern = await moduleKeyPair(alg);
  const seed = Buffer.from(modern.priv).subarray(0, 32);
  const mldsaPub = Buffer.from(pqx.splitCompositePublic(cfg, modern.pub)
    .mldsa);
  const half = legacyHalf(cfg);
  // The old layout: seed || classical private, ML-DSA public || classical.
  const priv = Buffer.concat([seed, half.sk]);
  const pub = Buffer.concat([mldsaPub, half.pub]);
  const message = Buffer.from('a key the old code made, ' + alg);
  const mPrime = Buffer.from(pqx.compositeMessage(cfg, message));
  // The old signature: the module's ML-DSA half (that path did not change)
  // and the classical half the old code made over the same M'.
  const current = Buffer.from(await pqx.sign(alg, message, priv));
  const parts = pqx.splitCompositeSignature(cfg, current);
  const legacySignature = Buffer.concat([Buffer.from(parts.mldsa),
                                         half.sign(mPrime)]);

  t.check(Buffer.from(pqx.publicFromPrivate(alg, priv)).equals(pub),
          alg + ': the public key derived from an old stored private key ' +
          'is the one the old code stored');
  t.check(await pqx.verify(alg, legacySignature, message, pub),
          alg + ': a signature the old code made still verifies');
  t.check(await pqx.verify(alg, current, message, pub),
          alg + ': the module signs with the old key, and the composite ' +
          'verifies');
  t.check(opensslAccepts(cfg, half.pub, mPrime, Buffer.from(parts.trad)),
          alg + ': OpenSSL accepts the classical half signed with the ' +
          'old key');
  t.check(!(await pqx.verify(alg, current, Buffer.from('other'), pub)),
          alg + ': and a different message does not verify');

  if (cfg.trad.kind === 'ec') {
    const info = EC[cfg.trad.curve];
    const bare = Buffer.concat([seed, ecPrivateKeyDer(half.scalar, null)]);
    const bareSig = Buffer.from(await pqx.sign(alg, message, bare));
    t.check(await pqx.verify(alg, bareSig, message, pub) &&
            Buffer.from(pqx.publicFromPrivate(alg, bare)).equals(pub),
            alg + ': an ECPrivateKey with no NamedCurve still signs and ' +
            'derives its public key (the curve is the algorithm\'s)');
    const otherOid = info.oid === EC['P-256'].oid ? EC['P-384'].oid
      : EC['P-256'].oid;
    const wrong = Buffer.concat([seed,
                                 ecPrivateKeyDer(half.scalar, otherOid)]);
    const refused = await pqx.sign(alg, message, wrong).then(function () {
      return null;
    }, function (e) {
      return e;
    });
    t.check(!!refused && /could not be read|is not on/.test(refused.message),
            alg + ': an ECPrivateKey naming another curve is refused',
            refused && refused.message);
  }
  log.debug("Leaving oneAlgorithm().");
}

async function run(t) {
  log.debug("Entering run().");
  t.log.info('=== composite keys the @noble/curves code made, on ' +
             'OpenSSL ===');
  let i;
  for (i = 0; i < CASES.length; i++) {
    await oneAlgorithm(t, CASES[i]);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'composite_legacy_keys',
  describe: 'pqc_x509.js: a composite ML-DSA key whose classical half the ' +
            'old @noble/curves code made still derives, verifies and signs ' +
            'now that OpenSSL does (#2321, ASVS 5.0.0 11.2.4)',
  run: run
};
