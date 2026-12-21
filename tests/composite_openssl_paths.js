// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: composite_openssl_paths.js
//
// ===========================================================================
// THE COMPOSITE ML-DSA CLASSICAL HALF AND PRE-HASH, ON OPENSSL AND ON THE
// CODE THEY REPLACED, HELD AGAINST EACH OTHER (#3042, ASVS 5.0.0 11.2.1).
//
// Until #3042 `common/crypto_impl/pqc.js` (JOSE and COSE) and
// `common/crypto_impl/pqc_x509.js` (X.509, CMS, XML) verified a composite
// signature's ECDSA or EdDSA half with @noble/curves 1.4.0 and computed the
// composite pre-hash of the message with @noble/hashes 1.4.0. Both are
// node's OpenSSL now. This file keeps the old code as the reference — the
// exact pins, the same calls the removed branches made — and asks, for
// every composite each module's table lists, on keys generated fresh:
//
//   1. the pre-hash and M' are the same bytes either way, for messages of
//      several lengths;
//   2. what the module signs (OpenSSL) the old verifier accepts;
//   3. what the old signer writes (@noble/curves: RFC 6979 ECDSA, EdDSA)
//      the module now verifies, in each encoding the module accepts;
//   4. an EdDSA half, being deterministic, is the same bytes from both;
//   5. the two verifiers give the same verdict on what neither should
//      accept (a flipped byte, another message, a non-minimal DER) and on
//      the one thing both accept that a strict verifier might not (a high
//      s, since 1.4.0 sets `lowS: false` for P-256 and P-384);
//   6. the curve order the module now holds for the low-s rule is
//      @noble/curves' `CURVE.n`.
//
// The brainpool composites have no @noble curve and the RSA composites'
// half is Web Crypto, as before; for those only (1) and the module's own
// round trip are asserted. OpenPGP's composite EdDSA half is held to a
// @noble/curves signer by tests/openpgp_pqc.js.
//
// WHY IN PROCESS: the assertion is byte-level against a second
// implementation, on the module's own split of a key and a signature;
// nothing about it is visible over HTTP.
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
const { sha256 } = require('@noble/hashes/sha256');
const { sha384, sha512 } = require('@noble/hashes/sha512');
const { shake256 } = require('@noble/hashes/sha3');
const pqc = require('../common/crypto_impl/pqc');
const pqx = require('../common/crypto_impl/pqc_x509');

const log = require('bunyan').createLogger({
  name: 'composite_openssl_paths',
  level: process.env.LOG_LEVEL || 'info'
});

// The old pre-hashes, by each module's name for them.
const OLD_HASH = {
  'SHA-256': sha256,
  'SHA-384': sha384,
  'SHA-512': sha512,
  'SHAKE256/64': function (m) {
    return shake256(m, { dkLen: 64 });
  }
};

// pqc.js's TRAD rows, by the names the removed code gave their curves.
const JOSE_CURVE = { ES256: p256, ES384: p384, Ed25519: ed25519,
                     Ed448: ed448 };
const JOSE_DIGEST = { ES256: sha256, ES384: sha384 };

// pqc_x509.js's ECDSA curves that have a @noble implementation.
const X509_CURVE = { 'P-256': p256, 'P-384': p384, 'P-521': p521 };
const X509_DIGEST = { 'SHA-256': sha256, 'SHA-384': sha384,
                      'SHA-512': sha512 };

const MESSAGES = [Buffer.alloc(0), Buffer.from([0x61]),
                  nodeCrypto.randomBytes(1000)];

function joseOldPrehash(name) {
  log.debug("Entering joseOldPrehash(). " + name);
  // The removed table: ML-DSA-44-ES256 SHA-256, ML-DSA-87-Ed448 SHAKE256
  // at 64 bytes, every other one SHA-512.
  let out = OLD_HASH['SHA-512'];
  if (name === 'ML-DSA-44-ES256') {
    out = OLD_HASH['SHA-256'];
  } else if (name === 'ML-DSA-87-Ed448') {
    out = OLD_HASH['SHAKE256/64'];
  }
  log.debug("Leaving joseOldPrehash().");
  return out;
}

function oldMPrime(prefix, label, ph, msg) {
  log.debug("Entering oldMPrime().");
  log.debug("Leaving oldMPrime().");
  return Buffer.concat([Buffer.from(prefix), Buffer.from(label, 'ascii'),
                        Buffer.from([0x00]), Buffer.from(ph(msg))]);
}

// The removed pqc.js tradVerify(), verbatim in what it called: a minimal
// DER Ecdsa-Sig-Value (re-encoding to the same bytes), then r || s at
// `sigLen`, against an uncompressed point; EdDSA under noble's default.
function joseOldVerify(trad, t, pub, mPrime, sig) {
  log.debug("Entering joseOldVerify(). " + trad);
  const curve = JOSE_CURVE[trad];
  if (t.kind !== 'ec') {
    let ok = false;
    try {
      ok = curve.verify(sig, mPrime, pub);
    } catch (e) {
      log.debug("Caught in joseOldVerify(): " + ((e && e.message) || e));
      ok = false;
    }
    log.debug("Leaving joseOldVerify(). EdDSA.");
    return ok;
  }
  const point = pub.length === t.pubLen
    ? Buffer.concat([Buffer.from([0x04]), pub]) : pub;
  const digest = JOSE_DIGEST[trad](mPrime);
  let ok = false;
  try {
    const parsed = curve.Signature.fromDER(sig);
    if (Buffer.from(parsed.toDERRawBytes()).equals(Buffer.from(sig))) {
      ok = curve.verify(parsed, digest, point);
    }
  } catch (e) {
    log.debug("Caught in joseOldVerify(): " + ((e && e.message) || e));
    ok = false;
  }
  if (!ok && sig.length === t.sigLen) {
    try {
      ok = curve.verify(curve.Signature.fromCompact(sig), digest, point);
    } catch (e) {
      // The removed code let this one throw out of verify(); the module
      // answers false. Either way the signature is not accepted.
      log.debug("Caught in joseOldVerify(): " + ((e && e.message) || e));
      ok = false;
    }
  }
  log.debug("Leaving joseOldVerify(). EC.");
  return ok;
}

// The same (r, s) with s replaced by n - s.
function highS(curve, der) {
  log.debug("Entering highS().");
  const parsed = curve.Signature.fromDER(der);
  const flipped = new curve.Signature(parsed.r, curve.CURVE.n - parsed.s);
  log.debug("Leaving highS().");
  return Buffer.from(flipped.toDERRawBytes());
}

// A DER Ecdsa-Sig-Value whose r carries a redundant leading zero: the same
// (r, s), a second encoding of it.
function nonMinimalDer(der) {
  log.debug("Entering nonMinimalDer().");
  const b = Buffer.from(der);
  const rLen = b[3];
  const r = b.subarray(4, 4 + rLen);
  const rest = b.subarray(4 + rLen);
  const body = Buffer.concat([Buffer.from([0x02, rLen + 1, 0x00]), r, rest]);
  log.debug("Leaving nonMinimalDer().");
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

function flip(buf, at) {
  log.debug("Entering flip().");
  const out = Buffer.from(buf);
  out[at] ^= 0x01;
  log.debug("Leaving flip().");
  return out;
}

async function joseOne(t, name) {
  log.debug("Entering joseOne(). " + name);
  const cfg = pqc.COMPOSITE_ALGS[name];
  const entry = pqc.signatureAlg(name);
  const tt = pqc.TRAD[cfg.trad];
  const curve = JOSE_CURVE[cfg.trad];
  const mlSig = pqc.signatureAlg(cfg.mldsa).lengths.signature;
  const mlPub = pqc.signatureAlg(cfg.mldsa).lengths.publicKey;

  const prehashSame = MESSAGES.every(function (m) {
    return Buffer.from(pqc.compositeMessage(cfg, m)).equals(
      oldMPrime(pqc.COMPOSITE_PREFIX, cfg.label, joseOldPrehash(name), m));
  });
  t.check(prehashSame, name + ': 1. M\' (the pre-hash on OpenSSL) is the ' +
          'bytes @noble/hashes made, at 0, 1 and 1000 bytes');

  const kp = entry.keygen();
  const pk = Buffer.from(kp.publicKey);
  const sk = Buffer.from(kp.secretKey);
  const message = Buffer.from('composite paths, ' + name);
  const mPrime = Buffer.from(pqc.compositeMessage(cfg, message));
  const sig = Buffer.from(entry.sign(message, sk));
  const tradPub = pk.subarray(mlPub);
  const tradSig = sig.subarray(mlSig);
  t.check(entry.verify(sig, message, pk) === true,
          name + ': the module verifies what it signed');
  t.check(joseOldVerify(cfg.trad, tt, tradPub, mPrime, tradSig) === true,
          name + ': 2. the old @noble/curves verifier accepts the ' +
          'classical half OpenSSL signed');

  // The classical private key out of the composite's stored form: a -07
  // ECPrivateKey (the scalar at offset 7) or the EdDSA seed.
  const tradPriv = sk.subarray(32);
  let scalar = tradPriv;
  if (tt.kind === 'ec') {
    scalar = Buffer.from(tradPriv.subarray(7, 7 + tradPriv[6]));
    scalar = Buffer.concat([Buffer.alloc(tt.privLen - scalar.length),
                            scalar]);
  }
  const mlHalf = sig.subarray(0, mlSig);
  if (tt.kind === 'ec') {
    const old = curve.sign(JOSE_DIGEST[cfg.trad](mPrime), scalar);
    const asDer = Buffer.concat([mlHalf, Buffer.from(old.toDERRawBytes())]);
    const asCompact = Buffer.concat([mlHalf,
                                     Buffer.from(old.toCompactRawBytes())]);
    t.check(entry.verify(asDer, message, pk) === true &&
            entry.verify(asCompact, message, pk) === true,
            name + ': 3. OpenSSL verifies the half the old signer wrote ' +
            '(RFC 6979), as DER and as r || s');
    const parsed = curve.Signature.fromDER(tradSig);
    t.check(tt.n === curve.CURVE.n && parsed.s <= curve.CURVE.n >> 1n,
            name + ': 6. the module\'s n is @noble/curves\' CURVE.n, and ' +
            'its s is the low one');
    const high = highS(curve, tradSig);
    t.check(entry.verify(Buffer.concat([mlHalf, high]), message, pk) ===
              joseOldVerify(cfg.trad, tt, tradPub, mPrime, high) &&
            joseOldVerify(cfg.trad, tt, tradPub, mPrime, high) === true,
            name + ': 5. a high s: both accept, as 1.4.0 did');
    const loose = nonMinimalDer(tradSig);
    t.check(entry.verify(Buffer.concat([mlHalf, loose]), message, pk) ===
              false &&
            joseOldVerify(cfg.trad, tt, tradPub, mPrime, loose) === false,
            name + ': 5. a non-minimal DER: both refuse');
    // A -03 key (the bare scalar, x || y) signs r || s, and verifies.
    const legacySk = Buffer.concat([sk.subarray(0, 32), scalar]);
    const legacyPk = Buffer.concat([pk.subarray(0, mlPub),
                                    tradPub.subarray(1)]);
    const legacySig = Buffer.from(entry.sign(message, legacySk));
    t.check(legacySig.length === mlSig + tt.sigLen &&
            entry.verify(legacySig, message, legacyPk) === true &&
            joseOldVerify(cfg.trad, tt, legacyPk.subarray(mlPub), mPrime,
                          legacySig.subarray(mlSig)) === true,
            name + ': a -03 key signs r || s, and both verifiers accept it');
  } else {
    const old = Buffer.from(curve.sign(mPrime, scalar));
    t.check(old.equals(tradSig),
            name + ': 4. the EdDSA half is the bytes @noble/curves writes');
    t.check(entry.verify(Buffer.concat([mlHalf, old]), message, pk) === true,
            name + ': 3. OpenSSL verifies the half the old signer wrote');
  }
  const bad = flip(sig, sig.length - 2);
  t.check(entry.verify(bad, message, pk) === false &&
          joseOldVerify(cfg.trad, tt, tradPub, mPrime,
                        bad.subarray(mlSig)) === false,
          name + ': 5. a flipped byte in the classical half: both refuse');
  t.check(entry.verify(sig, Buffer.from('another'), pk) === false,
          name + ': 5. another message does not verify');
  log.debug("Leaving joseOne().");
}

// The ML-DSA half of an X.509 composite falls back to @noble/post-quantum
// on a runtime whose OpenSSL keygen answers a seed only, as
// tests/composite_legacy_keys.js does; this file is about the classical
// half.
const NOBLE_ML_DSA = { 'ML-DSA-44': nobleDsa.ml_dsa44,
                       'ML-DSA-65': nobleDsa.ml_dsa65,
                       'ML-DSA-87': nobleDsa.ml_dsa87 };

async function x509KeyPair(alg) {
  log.debug("Entering x509KeyPair(). " + alg);
  const cfg = pqx.COMPOSITE_ALGS[alg];
  let pair;
  try {
    pair = await pqx.generateKeyPair(alg);
  } catch (e) {
    log.debug("Caught in x509KeyPair(): " + ((e && e.message) || e));
    if (!e || !/seed only/.test(e.message)) {
      log.debug("Leaving x509KeyPair(). Unexpected keygen failure.");
      throw e;
    }
    pqc.signatureAlg(cfg.mldsa).prim = NOBLE_ML_DSA[cfg.mldsa];
    pair = await pqx.generateKeyPair(alg);
  }
  log.debug("Leaving x509KeyPair().");
  return pair;
}

function ecScalar(sec1) {
  log.debug("Entering ecScalar().");
  const parsed = asn1js.fromBER(new Uint8Array(sec1).buffer);
  const octets = parsed.result.valueBlock.value[1].valueBlock.valueHexView;
  log.debug("Leaving ecScalar().");
  return Buffer.from(octets);
}

// The removed pqc_x509.js branch: ECDSA over trad.sigHash of M' against
// the point, with (r, s) read out of the DER first (noble 1.4.0 cannot
// read P-521's long form, #445) and only a minimal encoding accepted;
// EdDSA pure.
function x509OldVerify(cfg, tradPub, mPrime, tradSig) {
  log.debug("Entering x509OldVerify(). " + cfg.name);
  let ok = false;
  try {
    if (cfg.trad.kind === 'ec') {
      const curve = X509_CURVE[cfg.trad.curve];
      const seq = asn1js.fromBER(new Uint8Array(tradSig).buffer).result;
      const r = BigInt('0x' + Buffer.from(
        seq.valueBlock.value[0].valueBlock.valueHexView).toString('hex'));
      const s = BigInt('0x' + Buffer.from(
        seq.valueBlock.value[1].valueBlock.valueHexView).toString('hex'));
      ok = ecdsaDer(r, s).equals(Buffer.from(tradSig)) &&
        curve.verify({ r: r, s: s },
                     X509_DIGEST[cfg.trad.sigHash](mPrime), tradPub);
    } else {
      ok = (cfg.trad.name === 'Ed448' ? ed448 : ed25519)
        .verify(tradSig, mPrime, tradPub);
    }
  } catch (e) {
    log.debug("Caught in x509OldVerify(): " + ((e && e.message) || e));
    ok = false;
  }
  log.debug("Leaving x509OldVerify().");
  return ok;
}

async function x509One(t, alg) {
  log.debug("Entering x509One(). " + alg);
  const cfg = pqx.COMPOSITE_ALGS[alg];
  const prehashSame = MESSAGES.every(function (m) {
    return Buffer.from(pqx.compositeMessage(cfg, m)).equals(
      oldMPrime(pqx.COMPOSITE_PREFIX, cfg.label, OLD_HASH[cfg.ph], m));
  });
  t.check(prehashSame, alg + ': 1. M\' (the pre-hash on OpenSSL) is the ' +
          'bytes @noble/hashes made, at 0, 1 and 1000 bytes');

  const pair = await x509KeyPair(alg);
  const message = Buffer.from('composite paths, ' + alg);
  const sig = Buffer.from(await pqx.sign(alg, message, pair.priv));
  t.check(await pqx.verify(alg, sig, message, pair.pub) === true,
          alg + ': the module verifies what it signed');
  t.check(await pqx.verify(alg, sig, Buffer.from('another'), pair.pub) ===
            false &&
          await pqx.verify(alg, flip(sig, sig.length - 2), message,
                           pair.pub) === false,
          alg + ': 5. another message, or a flipped byte in the classical ' +
          'half, does not verify');
  const oldCurve = cfg.trad.kind === 'ed' ||
    (cfg.trad.kind === 'ec' && !!X509_CURVE[cfg.trad.curve]);
  if (!oldCurve) {
    log.debug("Leaving x509One(). No @noble reading for this half.");
    return;
  }
  const mPrime = Buffer.from(pqx.compositeMessage(cfg, message));
  const pubs = pqx.splitCompositePublic(cfg, pair.pub);
  const sigs = pqx.splitCompositeSignature(cfg, sig);
  const privs = pqx.splitCompositePrivate(cfg, pair.priv);
  const tradPub = Buffer.from(pubs.trad);
  const tradSig = Buffer.from(sigs.trad);
  const mlHalf = Buffer.from(sigs.mldsa);
  t.check(x509OldVerify(cfg, tradPub, mPrime, tradSig) === true,
          alg + ': 2. the old @noble/curves verifier accepts the classical ' +
          'half OpenSSL signed');
  if (cfg.trad.kind === 'ec') {
    const curve = X509_CURVE[cfg.trad.curve];
    const old = curve.sign(X509_DIGEST[cfg.trad.sigHash](mPrime),
                           ecScalar(privs.trad));
    // 1.4.0 writes a one-byte SEQUENCE length (#445), wrong for P-521;
    // the old module wrote its own DER from (r, s), as this does.
    const der = ecdsaDer(old.r, old.s);
    t.check(await pqx.verify(alg, Buffer.concat([mlHalf, der]), message,
                             pair.pub) === true,
            alg + ': 3. OpenSSL verifies the half the old signer wrote ' +
            '(RFC 6979)');
    const loose = nonMinimalDerAny(tradSig);
    t.check(await pqx.verify(alg, Buffer.concat([mlHalf, loose]), message,
                             pair.pub) === false &&
            x509OldVerify(cfg, tradPub, mPrime, loose) === false,
            alg + ': 5. a non-minimal DER: both refuse');
  } else {
    const curve = cfg.trad.name === 'Ed448' ? ed448 : ed25519;
    const old = Buffer.from(curve.sign(mPrime, Buffer.from(privs.trad)));
    t.check(old.equals(tradSig),
            alg + ': 4. the EdDSA half is the bytes @noble/curves writes');
    t.check(await pqx.verify(alg, Buffer.concat([mlHalf, old]), message,
                             pair.pub) === true,
            alg + ': 3. OpenSSL verifies the half the old signer wrote');
  }
  log.debug("Leaving x509One().");
}

function derOf(node) {
  log.debug("Entering derOf().");
  log.debug("Leaving derOf().");
  return Buffer.from(node.toBER(false));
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

function ecdsaDer(r, s) {
  log.debug("Entering ecdsaDer().");
  log.debug("Leaving ecdsaDer().");
  return derOf(new asn1js.Sequence({ value: [
    new asn1js.Integer({ valueHex: bigIntBytes(r) }),
    new asn1js.Integer({ valueHex: bigIntBytes(s) })] }));
}

// The same (r, s) with a redundant leading zero on r, through asn1js so a
// P-521 value's long-form length is right.
function nonMinimalDerAny(der) {
  log.debug("Entering nonMinimalDerAny().");
  const parsed = asn1js.fromBER(new Uint8Array(der).buffer).result;
  const r = Buffer.from(parsed.valueBlock.value[0].valueBlock.valueHexView);
  const s = Buffer.from(parsed.valueBlock.value[1].valueBlock.valueHexView);
  const out = derOf(new asn1js.Sequence({ value: [
    new asn1js.Integer({ valueHex: Buffer.concat([Buffer.from([0]), r]) }),
    new asn1js.Integer({ valueHex: s })] }));
  log.debug("Leaving nonMinimalDerAny().");
  return out;
}

async function run(t) {
  log.debug("Entering run().");
  t.log.info('=== composite ML-DSA, JOSE and COSE (pqc.js): OpenSSL ' +
             'against the @noble code it replaced ===');
  const jose = Object.keys(pqc.COMPOSITE_ALGS);
  t.check(jose.length === 7, 'every JOSE composite the table lists is ' +
          'driven (' + jose.length + ')');
  for (const name of jose) {
    await joseOne(t, name);
  }
  t.log.info('=== composite ML-DSA, X.509 (pqc_x509.js) ===');
  const x509 = Object.keys(pqx.COMPOSITE_ALGS);
  t.check(x509.length === 18, 'every X.509 composite the table lists is ' +
          'driven (' + x509.length + ')');
  for (const alg of x509) {
    await x509One(t, alg);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'composite_openssl_paths',
  describe: 'composite ML-DSA: the classical half and the pre-hash on ' +
            'node\'s OpenSSL give what @noble/curves and @noble/hashes ' +
            'gave, both ways, on fresh keys for every composite (#3042, ' +
            'ASVS 5.0.0 11.2.1)',
  run: run
};
