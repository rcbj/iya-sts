// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pq_jose.js
//
// ---------------------------------------------------------------------------
// POST-QUANTUM AND COMPOSITE JWS FOR THIS SERVICE — ML-DSA (FIPS 204, RFC
// 9964), SLH-DSA (FIPS 205) and seven composite ML-DSA + traditional
// algorithms: the five of draft-ietf-jose-pq-composite-sigs-07, and the two
// that -03 defined and -07 dropped (ML-DSA-65-Ed25519, ML-DSA-87-Ed448).
//
// TWO REVISIONS OF ONE DRAFT, AND WHAT EACH KEY SIGNS IN (#2545, 2026-12-08).
// Until #2545 this file implemented -03. -07 keeps every Label, pre-hash and
// M' of -03 and changes how an ECDSA half is WRITTEN, to RFC 10073's form:
//
//                 -03 (raw)                 -07 (RFC 10073's encodings)
//   public key    x || y                    0x04 || x || y
//   private key   the scalar                ECPrivateKey (RFC 5915) with its
//                                           NamedCurve and no publicKey
//   signature     r || s                    DER Ecdsa-Sig-Value
//
// EdDSA halves are raw in both. A key made since #2545 is a -07 key and
// signs -07. A key made before it, kept in a realm or a signer group, is
// recognised by its private key's length (the bare scalar) and GOES ON
// SIGNING -03 — its published `pub` and its `kid` were fixed when it was
// made, and a relying party holding that JWKS must not see the signature
// form change under the same key. It leaves when it rotates. `verify()`
// accepts either form of public key and either form of signature, so a
// client's -03 DPoP proof or client assertion still verifies. And since a
// -07 ECDSA composite IS RFC 10073's byte for byte (empty application
// context), a JWS signature from a -07 key verifies under `pqc_x509.js`
// against the certificate of the same key with no translation at all.
//
// WHY THIS IS WRITTEN OUT HERE RATHER THAN VENDORED FROM THE DEBUGGER.
//
// This service exists to be the far end of the debugger's own JOSE code, and
// the value of that arrangement is INDEPENDENCE: the mock signs, the debugger
// reads, and a misunderstanding that both share is one neither can see. Every
// other cross-check in this project has that property — the mock's RSA and
// ECDSA go through node's OpenSSL while the debugger's go through Web Crypto
// and @noble, so a disagreement surfaces as a failure rather than as agreement.
//
// Copying `client/src/pqc.js` in here would have thrown that away. The two
// sides would then share one reading of the composite construction, agree with
// each other perfectly, and interoperate with nothing — which is precisely the
// class of defect this whole area keeps producing (a CEK split the wrong way
// round, an AL in bytes, a DER signature where R||S was meant).
//
// So the split is deliberate:
//
//   * THE PRIMITIVE is node's OpenSSL, through `common/pq_native.js` (#363;
//     it was @noble/post-quantum until then, which is also what the debugger
//     uses — so since #363 the lattice itself is cross-checked too).
//   * EVERYTHING AROUND IT is written here from the specifications: the AKP
//     JWK, the composite message, the key and signature layouts, and the
//     traditional half of every composite — which runs on **node's OpenSSL**
//     and not on the curve library the debugger uses.
//
// That is where the value is. The framing is what has been wrong every time.
//
// THE TRADITIONAL HALF NEEDS NO CURVE LIBRARY, and that is worth knowing
// because it looks impossible at first: a composite private key holds the raw
// EC SCALAR, and node will not build a key from a scalar alone — a JWK needs
// `x` and `y` as well. It will, however, read an RFC 5915 ECPrivateKey whose
// public key is OMITTED, and derive the point itself. `ecPrivateFromScalar()`
// below builds exactly that, which is how this file signs P-256 and P-384
// without importing anything.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');
const { ml_dsa44, ml_dsa65, ml_dsa87, slh_dsa_sha2_128s,
        slh_dsa_shake_128s } = require('./pq_native');
const bunyan = require('bunyan');
const config = require('./config');

// The module's own logger, made the way common/crypto.js makes its own — NOT
// taken from helpers.js, which requires crypto.js, which requires this file.
let logLevelProblem = null;
const log = bunyan.createLogger({
  name: 'pq_jose',
  level: (function () {
    try {
      return config.value('global.logLevel') || 'info';
    } catch (e) {
      logLevelProblem = e;
      return 'info';
    }
  })()
});
if (logLevelProblem) {
  log.debug('No log level could be read, so info: ' +
            logLevelProblem.message);
}

// ---------------------------------------------------------------------------
// The traditional halves. `pubLen`, `privLen` and `sigLen` are the lengths
// in -03's raw form (`x || y`, the scalar, `r || s`), which is how a key made
// before #2545 is recognised; a -07 ECDSA public key is one byte longer
// (0x04), its private key an ECPrivateKey and its signature DER of varying
// length.
// ---------------------------------------------------------------------------
/**
 * The traditional halves of the composites, by JOSE `alg`: curve, hash,
 * encoding prefixes and the lengths of the key and signature in
 * draft -03's raw form (`x || y`, the scalar, `r || s` for the EC curves).
 */
const TRAD = {
  ES256: { kind: 'ec', curve: 'prime256v1', hash: 'sha256',
           oid: [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
           pubLen: 64, privLen: 32, sigLen: 64 },
  ES384: { kind: 'ec', curve: 'secp384r1', hash: 'sha384',
           oid: [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22],
           pubLen: 96, privLen: 48, sigLen: 96 },
  Ed25519: { kind: 'eddsa', curve: 'ed25519',
             pkcs8Prefix: '302e020100300506032b657004220420',
             spkiPrefix: '302a300506032b6570032100',
             pubLen: 32, privLen: 32, sigLen: 64 },
  Ed448: { kind: 'eddsa', curve: 'ed448',
           pkcs8Prefix: '3047020100300506032b6571043b0439',
           spkiPrefix: '3043300506032b6571033a00',
           pubLen: 57, privLen: 57, sigLen: 114 }
};

// draft-ietf-jose-pq-composite-sigs. The label is the domain separator that
// goes into the composite message AND into the ML-DSA context string, which is
// what stops a signature made for one composite being replayed as another.
// `draft` is the revision that defines the algorithm: -07 for five, and -03
// for the two -07 dropped, which stay because a realm may sign with them and
// a client may hold one (#2545). ML-DSA-65-ES384 arrived with -07; it is RFC
// 10073's id-MLDSA65-ECDSA-P384-SHA512 under its JOSE name, Label and all.
/**
 * The seven composite ML-DSA + traditional algorithms, by JOSE `alg`: the
 * ML-DSA parameter set, the traditional half, the prehash, the
 * domain-separation label and the draft revision that defines it.
 */
const COMPOSITES = {
  'ML-DSA-44-ES256': { ml: 'ML-DSA-44', trad: 'ES256', ph: 'sha256',
                       label: 'COMPSIG-MLDSA44-ECDSA-P256-SHA256',
                       draft: '07' },
  'ML-DSA-65-ES256': { ml: 'ML-DSA-65', trad: 'ES256', ph: 'sha512',
                       label: 'COMPSIG-MLDSA65-ECDSA-P256-SHA512',
                       draft: '07' },
  'ML-DSA-65-ES384': { ml: 'ML-DSA-65', trad: 'ES384', ph: 'sha512',
                       label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512',
                       draft: '07' },
  'ML-DSA-87-ES384': { ml: 'ML-DSA-87', trad: 'ES384', ph: 'sha512',
                       label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512',
                       draft: '07' },
  'ML-DSA-44-Ed25519': { ml: 'ML-DSA-44', trad: 'Ed25519', ph: 'sha512',
                         label: 'COMPSIG-MLDSA44-Ed25519-SHA512',
                         draft: '07' },
  'ML-DSA-65-Ed25519': { ml: 'ML-DSA-65', trad: 'Ed25519', ph: 'sha512',
                         label: 'COMPSIG-MLDSA65-Ed25519-SHA512',
                         draft: '03' },
  'ML-DSA-87-Ed448': { ml: 'ML-DSA-87', trad: 'Ed448', ph: 'shake256-64',
                       label: 'COMPSIG-MLDSA87-Ed448-SHAKE256',
                       draft: '03' }
};

const COMPOSITE_PREFIX = Buffer.from('CompositeAlgorithmSignatures2025',
                                     'utf8');

const ML = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65,
             'ML-DSA-87': ml_dsa87 };
const ML_SIZES = { 'ML-DSA-44': { pub: 1312, sig: 2420 },
                   'ML-DSA-65': { pub: 1952, sig: 3309 },
                   'ML-DSA-87': { pub: 2592, sig: 4627 } };
const SLH = { 'SLH-DSA-SHA2-128s': slh_dsa_sha2_128s,
              'SLH-DSA-SHAKE-128s': slh_dsa_shake_128s };

// Every algorithm this file speaks, in the order they are offered.
/**
 * Every JOSE `alg` this module speaks, in the order they are offered: the
 * three ML-DSA sets, the two SLH-DSA sets, then the seven composites.
 */
const PQ_ALGS = Object.keys(ML)
  .concat(Object.keys(SLH))
  .concat(Object.keys(COMPOSITES));

// THE LENGTHS AN AKP `pub` MAY HAVE, by algorithm (#2685). A key of the wrong
// length cannot verify anything, and `verify()` answers false for it — which
// a verifier reports as "the signature does not verify", naming the wrong
// thing. `crypto.js` asks this first and refuses the KEY, with its code. An
// ECDSA composite has two: -03's `x || y` and -07's `0x04 || x || y`, both
// of which `verify()` reads. SLH-DSA-128s's public key is 32 bytes (FIPS 205
// table 2: 2n, n = 16).
const CommonProperties = require('./properties');
const SLH_PUB_BYTES = CommonProperties.SLH_PUB_BYTES;

/**
 * Returns the lengths, in bytes, an AKP `pub` for an algorithm may have.
 *
 * @param alg - a JOSE algorithm name
 * @returns the lengths; empty for an algorithm this module does not speak
 */
function publicKeyLengths(alg) {
  log.debug('Entering publicKeyLengths(). alg=' + alg);
  if (ML_SIZES[alg]) {
    log.debug('Leaving publicKeyLengths(). ML-DSA.');
    return [ML_SIZES[alg].pub];
  }
  if (SLH[alg]) {
    log.debug('Leaving publicKeyLengths(). SLH-DSA.');
    return [SLH_PUB_BYTES];
  }
  const cfg = COMPOSITES[alg];
  if (!cfg) {
    log.debug('Leaving publicKeyLengths(). Not spoken here.');
    return [];
  }
  const base = ML_SIZES[cfg.ml].pub + TRAD[cfg.trad].pubLen;
  log.debug('Leaving publicKeyLengths(). Composite.');
  return TRAD[cfg.trad].kind === 'ec' ? [base, base + 1] : [base];
}

/**
 * Tells whether a JOSE `alg` is one of the post-quantum or composite
 * algorithms this module speaks.
 *
 * @param alg - a JOSE algorithm name
 * @returns true when `alg` is in `PQ_ALGS`
 */
function isPqAlg(alg) {
  log.debug('Entering isPqAlg(). alg=' + alg);
  log.debug('Leaving isPqAlg().');
  return PQ_ALGS.indexOf(alg) !== -1;
}

// ---------------------------------------------------------------------------
// The prehash a composite applies to the message before either half signs it.
// SHAKE256 with a 64-byte output for the Ed448 composite, a plain digest
// otherwise. Node has SHAKE256 as a hash whose length is given in options.
// ---------------------------------------------------------------------------
function prehash(name, message) {
  log.debug('Entering prehash(). ' + name);
  if (name === 'shake256-64') {
    log.debug('Leaving prehash(). SHAKE256/64.');
    return nodeCrypto.createHash('shake256', { outputLength: 64 })
      .update(message).digest();
  }
  log.debug('Leaving prehash().');
  return nodeCrypto.createHash(name).update(message).digest();
}

// M' = "CompositeAlgorithmSignatures2025" || label || 0x00 || PH(message)
/**
 * Builds a composite's message M' = "CompositeAlgorithmSignatures2025" ||
 * label || 0x00 || PH(message), which both halves sign.
 *
 * @param cfg - a row of `COMPOSITES`
 * @param message - the bytes being signed
 * @returns M' as a Buffer
 */
function compositeMessage(cfg, message) {
  log.debug('Entering compositeMessage().');
  const out = Buffer.concat([COMPOSITE_PREFIX,
                             Buffer.from(cfg.label, 'utf8'),
                             Buffer.from([0x00]),
                             prehash(cfg.ph, message)]);
  log.debug('Leaving compositeMessage(). ' + out.length + ' bytes.');
  return out;
}

// ---------------------------------------------------------------------------
// An EC private key from the raw scalar alone, with no curve library.
//
// RFC 5915's ECPrivateKey makes the public key OPTIONAL, and OpenSSL will
// derive it. So this hand-builds:
//
//   PKCS#8 ::= SEQUENCE { version 0, AlgorithmIdentifier, privateKey OCTET
//                         STRING containing ECPrivateKey }
//   ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING }
//
// Every length here is short-form, which is correct because none of these
// structures reaches 128 bytes for P-256 or P-384.
// ---------------------------------------------------------------------------
function der(tag, contents) {
  log.debug('Entering der().');
  if (contents.length > 127) {
    log.debug('Leaving der(). Long form needed.');
    throw new Error('pq_jose: a DER element of ' + contents.length +
      ' bytes needs the long length form, which this builder does not write ' +
      '— it is only ever used for EC key structures, which are shorter.');
  }
  log.debug('Leaving der().');
  return Buffer.concat([Buffer.from([tag, contents.length]), contents]);
}

function ecPrivateFromScalar(spec, scalar) {
  log.debug('Entering ecPrivateFromScalar().');
  const ecPrivateKey = der(0x30, Buffer.concat([
    der(0x02, Buffer.from([0x01])),
    der(0x04, Buffer.from(scalar))
  ]));
  const algId = der(0x30, Buffer.concat([
    Buffer.from([0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
    Buffer.from(spec.oid)
  ]));
  const pkcs8 = der(0x30, Buffer.concat([
    der(0x02, Buffer.from([0x00])), algId, der(0x04, ecPrivateKey)
  ]));
  log.debug('Leaving ecPrivateFromScalar().');
  return nodeCrypto.createPrivateKey({ key: pkcs8, format: 'der',
                                       type: 'pkcs8' });
}

// -07's ECDSA private key: RFC 5915's ECPrivateKey with the curve's
// NamedCurve in [0] and NO publicKey — RFC 10073 section 5.1's form, which
// -07 adopts. Built by hand like the PKCS#8 above (every length short-form).
function ecPrivateKeyDer(spec, scalar) {
  log.debug('Entering ecPrivateKeyDer().');
  const out = der(0x30, Buffer.concat([
    der(0x02, Buffer.from([0x01])),
    der(0x04, Buffer.from(scalar)),
    der(0xa0, Buffer.from(spec.oid))
  ]));
  log.debug('Leaving ecPrivateKeyDer().');
  return out;
}

// The traditional private half of a composite as a node key, from either
// form: -03's bare scalar (exactly `privLen` bytes) or -07's ECPrivateKey,
// which OpenSSL reads as SEC 1 and whose curve must be the algorithm's. An
// ECPrivateKey with no NamedCurve, which another producer may write, is
// read with the algorithm's curve rather than refused.
function ecPrivateKeyOf(spec, half) {
  log.debug('Entering ecPrivateKeyOf().');
  if (half.length === spec.privLen) {
    log.debug('Leaving ecPrivateKeyOf(). -03 scalar.');
    return ecPrivateFromScalar(spec, half);
  }
  let key;
  try {
    key = nodeCrypto.createPrivateKey({ key: Buffer.from(half),
                                        format: 'der', type: 'sec1' });
  } catch (e) {
    log.debug('Caught in ecPrivateKeyOf(): ' + ((e && e.message) || e));
    // OpenSSL will not load an ECPrivateKey without its curve; read the
    // scalar (the second element, an OCTET STRING right after `02 01 01`)
    // and give it the algorithm's.
    const scalar = scalarOfEcPrivateKey(half);
    if (!scalar) {
      log.debug('Leaving ecPrivateKeyOf(). Not an ECPrivateKey.');
      throw new Error('the ECDSA half of this composite private key is ' +
        'neither a ' + spec.privLen + '-byte scalar nor an ECPrivateKey: ' +
        ((e && e.message) || e));
    }
    log.debug('Leaving ecPrivateKeyOf(). No curve named; the algorithm\'s.');
    return ecPrivateFromScalar(spec, fieldWidth(scalar, spec.privLen));
  }
  if (key.asymmetricKeyDetails.namedCurve !== spec.curve) {
    log.debug('Leaving ecPrivateKeyOf(). Wrong curve.');
    throw new Error('the ECDSA half of this composite private key is on ' +
      key.asymmetricKeyDetails.namedCurve + ', not ' + spec.curve + '.');
  }
  log.debug('Leaving ecPrivateKeyOf(). -07 ECPrivateKey.');
  return key;
}

// The privateKey OCTET STRING of an ECPrivateKey, padded to the field, or
// null when the bytes are not one. Short-form lengths only, which is every
// P-256 and P-384 ECPrivateKey without a publicKey.
function scalarOfEcPrivateKey(bytes) {
  log.debug('Entering scalarOfEcPrivateKey().');
  const b = Buffer.from(bytes);
  if (b.length < 7 || b[0] !== 0x30 || b[1] !== b.length - 2 ||
      b[2] !== 0x02 || b[3] !== 0x01 || b[4] !== 0x01 || b[5] !== 0x04 ||
      b[6] > b.length - 7) {
    log.debug('Leaving scalarOfEcPrivateKey(). Not one.');
    return null;
  }
  log.debug('Leaving scalarOfEcPrivateKey().');
  return b.subarray(7, 7 + b[6]);
}

// The traditional ECDSA public key from either form: -03's `x || y`
// (`pubLen` bytes) or -07's `0x04 || x || y`. Anything else is null, which
// `verify()` answers as a failed verification.
function ecPublicFromPoint(spec, point) {
  log.debug('Entering ecPublicFromPoint().');
  let xy;
  if (point.length === spec.pubLen) {
    xy = point;
  } else if (point.length === spec.pubLen + 1 && point[0] === 0x04) {
    xy = point.subarray(1);
  } else {
    log.debug('Leaving ecPublicFromPoint(). Neither form.');
    return null;
  }
  const half = spec.pubLen / 2;
  const jwk = { kty: 'EC',
                crv: spec.curve === 'prime256v1' ? 'P-256' : 'P-384',
                x: Buffer.from(xy.subarray(0, half)).toString('base64url'),
                y: Buffer.from(xy.subarray(half)).toString('base64url') };
  log.debug('Leaving ecPublicFromPoint().');
  return nodeCrypto.createPublicKey({ key: jwk, format: 'jwk' });
}

function edPrivateFromSeed(spec, seed) {
  log.debug('Entering edPrivateFromSeed().');
  const key = nodeCrypto.createPrivateKey({
    key: Buffer.concat([Buffer.from(spec.pkcs8Prefix, 'hex'),
                        Buffer.from(seed)]),
    format: 'der', type: 'pkcs8' });
  log.debug('Leaving edPrivateFromSeed().');
  return key;
}

function edPublicFromRaw(spec, raw) {
  log.debug('Entering edPublicFromRaw().');
  const key = nodeCrypto.createPublicKey({
    key: Buffer.concat([Buffer.from(spec.spkiPrefix, 'hex'),
                        Buffer.from(raw)]),
    format: 'der', type: 'spki' });
  log.debug('Leaving edPublicFromRaw().');
  return key;
}

// The traditional half's public key AS THE COMPOSITE CARRIES IT, in the
// form of the private key it is derived from: `x || y` for a -03 scalar,
// `0x04 || x || y` for a -07 ECPrivateKey.
function tradPublicKey(spec, priv) {
  log.debug('Entering tradPublicKey(). ' + spec.kind);
  if (spec.kind === 'ec') {
    const jwk = nodeCrypto.createPublicKey(ecPrivateKeyOf(spec, priv))
      .export({ format: 'jwk' });
    const half = spec.pubLen / 2;
    const xy = Buffer.concat([fieldWidth(Buffer.from(jwk.x, 'base64url'), half),
                              fieldWidth(Buffer.from(jwk.y, 'base64url'),
                                         half)]);
    log.debug('Leaving tradPublicKey(). EC.');
    return priv.length === spec.privLen ? xy
      : Buffer.concat([Buffer.from([0x04]), xy]);
  }
  const raw = nodeCrypto.createPublicKey(edPrivateFromSeed(spec, priv))
    .export({ format: 'jwk' });
  log.debug('Leaving tradPublicKey(). EdDSA.');
  return Buffer.from(raw.x, 'base64url');
}

// A JWK coordinate is the field's width (RFC 7518 section 6.2.1.2); the
// padding is for a producer that dropped a leading zero.
function fieldWidth(raw, length) {
  log.debug('Entering fieldWidth().');
  if (raw.length >= length) {
    log.debug('Leaving fieldWidth().');
    return raw;
  }
  log.debug('Leaving fieldWidth(). Padded.');
  return Buffer.concat([Buffer.alloc(length - raw.length), raw]);
}

function tradSign(spec, priv, mPrime) {
  log.debug('Entering tradSign(). ' + spec.kind);
  if (spec.kind === 'ec') {
    // In the key's own form: a -03 key (the bare scalar) signs r || s, as
    // it always did; a -07 key signs a DER Ecdsa-Sig-Value.
    const legacy = priv.length === spec.privLen;
    log.debug('Leaving tradSign(). ECDSA, ' + (legacy ? '-03' : '-07') + '.');
    return nodeCrypto.sign(spec.hash, mPrime,
      { key: ecPrivateKeyOf(spec, priv),
        dsaEncoding: legacy ? 'ieee-p1363' : 'der' });
  }
  log.debug('Leaving tradSign(). EdDSA.');
  return nodeCrypto.sign(null, mPrime, edPrivateFromSeed(spec, priv));
}

// An ECDSA half in either form. DER first, which OpenSSL reads strictly (a
// non-minimal or trailing-byte encoding is refused); then, only for a value
// exactly `sigLen` long, -03's r || s. Both are tried because a DER
// signature can itself be `sigLen` bytes long, and neither reading of one
// value can make a signature valid that is not: each is a check of the same
// (r, s) against the same key.
function tradVerify(spec, pub, mPrime, signature) {
  log.debug('Entering tradVerify(). ' + spec.kind);
  if (spec.kind === 'ec') {
    const key = ecPublicFromPoint(spec, pub);
    if (!key) {
      log.debug('Leaving tradVerify(). Not a point.');
      return false;
    }
    let ok = false;
    try {
      ok = nodeCrypto.verify(spec.hash, mPrime,
        { key: key, dsaEncoding: 'der' }, signature);
    } catch (e) {
      log.debug('Caught in tradVerify(): ' + ((e && e.message) || e));
      ok = false;
    }
    if (!ok && signature.length === spec.sigLen) {
      ok = nodeCrypto.verify(spec.hash, mPrime,
        { key: key, dsaEncoding: 'ieee-p1363' }, signature);
    }
    log.debug('Leaving tradVerify(). ECDSA ' + ok + '.');
    return ok;
  }
  log.debug('Leaving tradVerify(). EdDSA.');
  return nodeCrypto.verify(null, mPrime, edPublicFromRaw(spec, pub),
                           signature);
}

// ---------------------------------------------------------------------------
// Key generation, signing and verification, by JOSE `alg`.
//
// AN ML-DSA PRIVATE KEY IS THE 32-BYTE SEED and not the expanded secret key —
// RFC 9964 section 3.2 says so, and it is why `priv` on one of these JWKs is
// so much smaller than a reader expects. The expanded key is derived from it
// every time, which costs nothing and keeps the JWK to the size the RFC
// defines. SLH-DSA's `priv` is its own secret key, which has no seed form.
// ---------------------------------------------------------------------------
/**
 * Generates a key pair for a post-quantum or composite algorithm.
 *
 * An ML-DSA private key is its 32-byte seed (RFC 9964 section 3.2); an
 * SLH-DSA one is its secret key; a composite's is the ML-DSA seed followed by
 * the traditional private key, and its public key the two public keys
 * concatenated.
 * @param alg - one of `PQ_ALGS`
 * @returns `{ pub, priv }`, both Buffers
 * @throws Error when `alg` is not one of `PQ_ALGS`
 */
function generate(alg) {
  log.debug('Entering generate(). alg=' + alg);
  if (ML[alg]) {
    const seed = nodeCrypto.randomBytes(32);
    const kp = ML[alg].keygen(seed);
    log.debug('Leaving generate(). ML-DSA.');
    return { pub: Buffer.from(kp.publicKey), priv: seed };
  }
  if (SLH[alg]) {
    const kp = SLH[alg].keygen();
    log.debug('Leaving generate(). SLH-DSA.');
    return { pub: Buffer.from(kp.publicKey),
             priv: Buffer.from(kp.secretKey) };
  }
  const cfg = COMPOSITES[alg];
  if (!cfg) {
    log.debug('Leaving generate(). Unknown algorithm.');
    throw new Error('pq_jose: ' + alg + ' is not one of ' +
      PQ_ALGS.join(', ') + '.');
  }
  const spec = TRAD[cfg.trad];
  const seed = nodeCrypto.randomBytes(32);
  const mlKp = ML[cfg.ml].keygen(seed);
  // The traditional scalar. For EC it must be a valid one, and generating it
  // through node rather than from random bytes is what guarantees that — a
  // scalar at or above the group order is rejected by OpenSSL, rarely and
  // unreproducibly. An EC key is written in -07's form, the ECPrivateKey
  // (#2545); `tradPublicKey()` answers the matching 0x04 point.
  const tradPriv = spec.kind === 'ec'
    ? ecPrivateKeyDer(spec, fieldWidth(Buffer.from(
        nodeCrypto.generateKeyPairSync('ec', { namedCurve: spec.curve })
          .privateKey.export({ format: 'jwk' }).d, 'base64url'),
        spec.privLen))
    : Buffer.from(nodeCrypto.generateKeyPairSync(spec.curve)
        .privateKey.export({ format: 'jwk' }).d, 'base64url');
  log.debug('Leaving generate(). Composite ' + alg + '.');
  return {
    // pub = mldsaPK || tradPK, priv = 32-byte seed || tradSK.
    pub: Buffer.concat([Buffer.from(mlKp.publicKey),
                        tradPublicKey(spec, tradPriv)]),
    priv: Buffer.concat([seed, tradPriv])
  };
}

// ---------------------------------------------------------------------------
// A COMPOSITE KEY FROM SECRET BYTES THE CALLER ALREADY HOLDS (#2635).
//
// `generate()`'s key pair, for a composite or (#2686) an ML-DSA one, made
// from 96 bytes instead of from the random generator: the first 32 are the
// ML-DSA seed (FIPS 204 KeyGen_internal's
// xi, RFC 9964 section 3.2's private key), and the other 64 make the
// traditional half — for ECDSA a scalar reduced into [1, n - 1], whose bias
// with 64 bytes against a 384-bit order is below 2^-128; for EdDSA the
// private key is the first `privLen` bytes as they stand (RFC 8032 section
// 5.1.5 takes any bytes).
//
// It exists so that a key every process of a realm must agree on can be
// DERIVED from one that is already sealed, stored and agreed, rather than
// made a second time and arbitrated (`helpers.js`, vcApiCompositeKeyFor()).
// The bytes are a key-derivation function's output, never a constant: the
// same bytes always give the same key, which is the whole point and the
// whole danger. A pure ML-DSA key is made from the first 32 the same way
// (#2685), its private key that seed as RFC 9964 writes it; SLH-DSA is not,
// because node's OpenSSL offers no FIPS 205 KeyGen_internal from given
// seeds (`pq_native.js`).
// ---------------------------------------------------------------------------
// The group orders of the two ECDSA curves a composite uses (SEC 2, 2.4.2 and
// 2.5.1), for reducing derived bytes to a scalar.
const EC_ORDERS = {
  prime256v1: BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84' +
                     'f3b9cac2fc632551'),
  secp384r1: BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffff' +
                    'c7634d81f4372ddf581a0db248b0a77aecec196accc52973')
};

/**
 * Makes a composite key pair from 96 secret bytes: the ML-DSA seed, then 64
 * bytes for the traditional half; or an ML-DSA key pair from the first 32.
 * Deterministic.
 *
 * @param alg - one of the composites in `COMPOSITES`, or an ML-DSA set
 * @param material - 96 bytes of a key-derivation function's output
 * @returns `{ pub, priv }`, as `generate()` answers them
 * @throws Error for an algorithm that is neither, or too few bytes
 */
function generateFromSeed(alg, material) {
  log.debug('Entering generateFromSeed(). alg=' + alg);
  const cfg = COMPOSITES[alg];
  const bytes = Buffer.from(material || []);
  if (ML[alg] && bytes.length >= 32) {
    const mlSeed = Buffer.from(bytes.subarray(0, 32));
    const mlOnly = ML[alg].keygen(Buffer.from(mlSeed));
    log.debug('Leaving generateFromSeed(). ML-DSA ' + alg + '.');
    return { pub: Buffer.from(mlOnly.publicKey), priv: mlSeed };
  }
  if (!cfg) {
    log.debug('Leaving generateFromSeed(). Not a composite.');
    // error-code: none — a programming error; the callers name a composite
    // or an ML-DSA set
    throw new Error('pq_jose: ' + alg + ' is not a composite or ML-DSA ' +
                    'algorithm.');
  }
  if (bytes.length < 96) {
    log.debug('Leaving generateFromSeed(). Too few bytes.');
    // error-code: none — a programming error; the callers derive 96 bytes
    throw new Error('pq_jose: a composite key is made from 96 bytes, not ' +
                    bytes.length + '.');
  }
  const seed = Buffer.from(bytes.subarray(0, 32));
  const spec = TRAD[cfg.trad];
  const rest = bytes.subarray(32, 96);
  const mlKp = ML[cfg.ml].keygen(seed);
  let tradPriv;
  if (spec.kind === 'ec') {
    const order = EC_ORDERS[spec.curve];
    const scalar = (BigInt('0x' + rest.toString('hex')) % (order - 1n)) + 1n;
    tradPriv = ecPrivateKeyDer(spec, Buffer.from(
      scalar.toString(16).padStart(spec.privLen * 2, '0'), 'hex'));
  } else {
    tradPriv = Buffer.from(rest.subarray(0, spec.privLen));
  }
  log.debug('Leaving generateFromSeed(). Composite ' + alg + '.');
  return {
    pub: Buffer.concat([Buffer.from(mlKp.publicKey),
                        tradPublicKey(spec, tradPriv)]),
    priv: Buffer.concat([seed, tradPriv])
  };
}

// ---------------------------------------------------------------------------
// HEDGED, ALWAYS (#203, 2026-09-24; #363, 2026-09-30).
//
// FIPS 204 section 3.4 and FIPS 205 section 9.2 define a deterministic and a
// hedged signing variant and RECOMMEND the hedged one: deterministic signing
// turns a fault or side channel in one signature into a key-recovery oracle
// over repeated messages. #203 made this file hedge and kept a
// `deterministic` option for `tests/acvp_pqc.js`'s comparison with NIST's
// deterministic vectors. Since #363 the primitive is node's OpenSSL, which
// signs hedged and offers no switch, so the option is gone and that test
// verifies NIST's signatures instead of reproducing them.
// ---------------------------------------------------------------------------
/**
 * Signs a message, hedged (FIPS 204 section 3.4, FIPS 205 section 9.2).
 *
 * A composite's ML-DSA half signs M' with the label as its context string,
 * and the two signatures are concatenated.
 * @param alg - one of `PQ_ALGS`
 * @param priv - the private key as `generate()` returns it
 * @param message - the bytes to sign
 * @returns the signature as a Buffer
 * @throws Error for an unknown algorithm or a private key of the wrong length
 */
function sign(alg, priv, message) {
  log.debug('Entering sign(). alg=' + alg);
  const msg = Buffer.from(message);
  if (ML[alg]) {
    if (priv.length !== 32) {
      log.debug('Leaving sign(). Wrong seed length.');
      throw new Error('an ML-DSA "priv" is the 32-byte seed of RFC 9964 ' +
        'section 3.2; this one is ' + priv.length + ' bytes.');
    }
    log.debug('Leaving sign(). ML-DSA.');
    return Buffer.from(ML[alg].sign(Buffer.from(priv), msg));
  }
  if (SLH[alg]) {
    log.debug('Leaving sign(). SLH-DSA.');
    return Buffer.from(SLH[alg].sign(Buffer.from(priv), msg));
  }
  const cfg = COMPOSITES[alg];
  if (!cfg) {
    throw new Error('pq_jose: cannot sign with ' + alg + '.');
  }
  const spec = TRAD[cfg.trad];
  // An EdDSA half is exactly `privLen` in both revisions. An ECDSA half is
  // the -03 scalar (`privLen`) or a -07 ECPrivateKey, which
  // `ecPrivateKeyOf()` reads and refuses when it is not one.
  if (spec.kind === 'ec' ? priv.length < 32 + spec.privLen
    : priv.length !== 32 + spec.privLen) {
    log.debug('Leaving sign(). Wrong composite key length.');
    throw new Error('a ' + alg + ' private key is a 32-byte ML-DSA seed ' +
      'followed by the ' + cfg.trad + ' key (' + spec.privLen + ' bytes' +
      (spec.kind === 'ec' ? ', or an ECPrivateKey' : '') + '); this one is ' +
      priv.length + ' bytes in total.');
  }
  const seed = Buffer.from(priv.subarray(0, 32));
  const tradPriv = Buffer.from(priv.subarray(32));
  const mPrime = compositeMessage(cfg, msg);
  // The ML-DSA half signs M' WITH THE LABEL AS ITS CONTEXT STRING. Omitting
  // the context produces a signature that verifies against an implementation
  // that also omits it and against nothing else.
  const mlSig = ML[cfg.ml].sign(seed, mPrime,
                                Buffer.from(cfg.label, 'utf8'));
  log.debug('Leaving sign(). Composite ' + alg + '.');
  return Buffer.concat([Buffer.from(mlSig), tradSign(spec, tradPriv, mPrime)]);
}

/**
 * Verifies a signature; a composite verifies only when both halves do.
 *
 * @param alg - one of `PQ_ALGS`
 * @param pub - the public key as `generate()` returns it
 * @param message - the signed bytes
 * @param signature - the signature to check
 * @returns true when the signature verifies; false for a composite of the
 *   wrong length
 * @throws Error when `alg` is not one this module can verify
 */
function verify(alg, pub, message, signature) {
  log.debug('Entering verify(). alg=' + alg);
  const msg = Buffer.from(message);
  const sig = Buffer.from(signature);
  if (ML[alg]) {
    log.debug('Leaving verify(). ML-DSA.');
    return ML[alg].verify(Buffer.from(pub), msg, sig);
  }
  if (SLH[alg]) {
    log.debug('Leaving verify(). SLH-DSA.');
    return SLH[alg].verify(Buffer.from(pub), msg, sig);
  }
  const cfg = COMPOSITES[alg];
  if (!cfg) {
    throw new Error('pq_jose: cannot verify ' + alg + '.');
  }
  const spec = TRAD[cfg.trad];
  const sizes = ML_SIZES[cfg.ml];
  // The ML-DSA halves are fixed; the traditional half is what follows. For
  // EdDSA that is exactly `sigLen` and `pubLen`. For ECDSA the public key is
  // `pubLen` (-03) or one more (-07), and the signature at most a DER
  // Ecdsa-Sig-Value's longest (two INTEGERs of the field plus a sign byte
  // each, and three headers): `tradVerify()` decides which form it is.
  const tradSigMax = spec.kind === 'ec' ? spec.sigLen + 8 : spec.sigLen;
  const tradSigMin = spec.kind === 'ec' ? 8 : spec.sigLen;
  const tradPubOk = spec.kind === 'ec'
    ? (pub.length === sizes.pub + spec.pubLen ||
       pub.length === sizes.pub + spec.pubLen + 1)
    : pub.length === sizes.pub + spec.pubLen;
  if (sig.length < sizes.sig + tradSigMin ||
      sig.length > sizes.sig + tradSigMax || !tradPubOk) {
    log.debug('Leaving verify(). Wrong length.');
    return false;
  }
  const mPrime = compositeMessage(cfg, msg);
  // BOTH HALVES MUST VERIFY. A composite where either alone were enough would
  // be weaker than its weaker half, which is the opposite of the point.
  const mlOk = ML[cfg.ml].verify(Buffer.from(pub.subarray(0, sizes.pub)),
    mPrime, Buffer.from(sig.subarray(0, sizes.sig)),
    Buffer.from(cfg.label, 'utf8'));
  const tradOk = tradVerify(spec, Buffer.from(pub.subarray(sizes.pub)),
    mPrime, Buffer.from(sig.subarray(sizes.sig)));
  log.debug('Leaving verify(). ml=' + mlOk + ', trad=' + tradOk);
  return mlOk && tradOk;
}

// ---------------------------------------------------------------------------
// A COMPOSITE SIGNATURE FROM TWO HALVES SIGNED ELSEWHERE (#2637).
//
// A composite key in a hardware security module is two token keys, and each
// signs its half there: the ML-DSA key M' with the Label as its context
// (CKM_ML_DSA), the P-384 key SHA-384 of M' (CKM_ECDSA, answering r || s,
// as every PKCS#11 module does). What leaves the token is two signatures,
// and this is where they become ONE, in -07's form, which is RFC 10073's
// byte for byte: the ML-DSA signature, then the DER Ecdsa-Sig-Value. Each
// half is held to its length first, so a token that answered a signature of
// the wrong parameter set or curve is refused rather than assembled.
// M' is `compositeMessage()` above, the same function `sign()` uses.
// ---------------------------------------------------------------------------
// A DER INTEGER, minimal: leading zero octets dropped, one put back where
// the high bit would make the value negative.
function derUnsigned(raw) {
  log.debug('Entering derUnsigned().');
  let v = Buffer.from(raw);
  while (v.length > 1 && v[0] === 0 && (v[1] & 0x80) === 0) {
    v = v.subarray(1);
  }
  if (v[0] & 0x80) {
    v = Buffer.concat([Buffer.from([0x00]), v]);
  }
  log.debug('Leaving derUnsigned().');
  return der(0x02, v);
}

/**
 * Assembles a composite signature from its two halves: the raw ML-DSA
 * signature, and the ECDSA signature as r || s (what CKM_ECDSA answers).
 *
 * @param alg - an ECDSA composite of `COMPOSITES` (`ML-DSA-87-ES384`,
 *   `ML-DSA-65-ES384`)
 * @param mlSig - the ML-DSA half
 * @param ecdsaRaw - the ECDSA half as r || s
 * @returns the composite signature, ML-DSA || DER Ecdsa-Sig-Value
 * @throws Error when either half is not the length its algorithm makes
 */
function compositeFromHalves(alg, mlSig, ecdsaRaw) {
  log.debug('Entering compositeFromHalves(). alg=' + alg);
  const cfg = COMPOSITES[alg];
  const spec = cfg ? TRAD[cfg.trad] : null;
  if (!cfg || spec.kind !== 'ec') {
    log.debug('Leaving compositeFromHalves(). Not an ECDSA composite.');
    throw new Error('pq_jose: ' + alg + ' is not a composite with an ' +
      'ECDSA half.');
  }
  const ml = Buffer.from(mlSig || []);
  const ec = Buffer.from(ecdsaRaw || []);
  if (ml.length !== ML_SIZES[cfg.ml].sig || ec.length !== spec.sigLen) {
    log.debug('Leaving compositeFromHalves(). Wrong half length.');
    throw new Error('a ' + alg + ' signature is ' + ML_SIZES[cfg.ml].sig +
      ' octets of ' + cfg.ml + ' and an ECDSA signature of ' + spec.sigLen +
      ' octets (r || s); the halves were ' + ml.length + ' and ' +
      ec.length + ' octets.');
  }
  const half = spec.sigLen / 2;
  const sequence = der(0x30, Buffer.concat([
    derUnsigned(ec.subarray(0, half)), derUnsigned(ec.subarray(half))]));
  log.debug('Leaving compositeFromHalves().');
  return Buffer.concat([ml, sequence]);
}

// ---------------------------------------------------------------------------
// THE SAME THREE OPERATIONS, OFF THIS PROCESS'S THREAD.
//
// Everything above is synchronous and stays that way. What is below is where
// the work RUNS: this service is one node process owning every listener on
// one thread, and an SLH-DSA signature takes hundreds of milliseconds even in
// C (234 ms for SHA2-128s and 637 ms for SHAKE-128s, measured), during which
// a synchronous call would answer nobody, the KDC on port 88 included.
//
// Until #363 these three handed the work to `common/worker_pool.js`, a pool
// of forked node processes of ~90 MB each. Since #363 they run on LIBUV'S
// THREAD POOL through node's own asynchronous crypto (`pq_native.js`'s
// `*Async` forms): native threads, no second V8 heap, no process hop and no
// serialisation of keys and signatures across a channel. A composite's
// ML-DSA half and its traditional half each take about a millisecond, so a
// composite is computed in place and handed back settled — the same answer,
// and why every caller can still be written one way.
// ---------------------------------------------------------------------------
function settled(compute) {
  log.debug('Entering settled().');
  try {
    const value = compute();
    log.debug('Leaving settled(). Computed in place.');
    return Promise.resolve(value);
  } catch (e) {
    log.debug('Leaving settled(). It threw: ' + ((e && e.message) || e));
    return Promise.reject(e);
  }
}

/**
 * Signs as `sign()` does; ML-DSA and SLH-DSA on libuv's thread pool, a
 * composite in place.
 *
 * @param alg - one of `PQ_ALGS`
 * @param priv - the private key
 * @param message - the bytes to sign
 * @returns a promise of the signature as a Buffer
 */
function signAsync(alg, priv, message) {
  log.debug('Entering signAsync(). alg=' + alg);
  const prim = ML[alg] || SLH[alg];
  if (!prim) {
    log.debug('Leaving signAsync(). Composite or unknown, in place.');
    return settled(function () { return sign(alg, priv, message); });
  }
  if (ML[alg] && priv.length !== 32) {
    log.debug('Leaving signAsync(). Wrong seed length.');
    return settled(function () { return sign(alg, priv, message); });
  }
  log.debug('Leaving signAsync(). On libuv.');
  return prim.signAsync(Buffer.from(priv), Buffer.from(message))
    .then(function (signature) {
      return Buffer.from(signature);
    });
}

/**
 * Verifies as `verify()` does; ML-DSA and SLH-DSA on libuv's thread pool, a
 * composite in place.
 *
 * @param alg - one of `PQ_ALGS`
 * @param pub - the public key
 * @param message - the signed bytes
 * @param signature - the signature to check
 * @returns a promise of true or false
 */
function verifyAsync(alg, pub, message, signature) {
  log.debug('Entering verifyAsync(). alg=' + alg);
  const prim = ML[alg] || SLH[alg];
  if (!prim) {
    log.debug('Leaving verifyAsync(). Composite or unknown, in place.');
    return settled(function () {
      return verify(alg, pub, message, signature);
    });
  }
  log.debug('Leaving verifyAsync(). On libuv.');
  return prim.verifyAsync(Buffer.from(pub), Buffer.from(message),
                          Buffer.from(signature));
}

/**
 * Generates a key pair as `generate()` does; SLH-DSA, whose key generation
 * costs as much as a signature, on libuv's thread pool.
 *
 * @param alg - one of `PQ_ALGS`
 * @returns a promise of `{ pub, priv }`
 */
function generateAsync(alg) {
  log.debug('Entering generateAsync(). alg=' + alg);
  if (!SLH[alg]) {
    log.debug('Leaving generateAsync(). In place.');
    return settled(function () { return generate(alg); });
  }
  log.debug('Leaving generateAsync(). On libuv.');
  return SLH[alg].keygenAsync().then(function (kp) {
    return { pub: Buffer.from(kp.publicKey),
             priv: Buffer.from(kp.secretKey) };
  });
}

// RFC 9964 section 3: the key type is AKP, the parameters are `pub` and
// `priv`, and `alg` is REQUIRED — an AKP JWK without it names no algorithm
// and there is no way to guess one from the key material.
/**
 * Builds the public AKP JWK of RFC 9964 section 3 for a key: `kty`, `alg`
 * (which is required), `use: sig`, `pub` and the `kid` when given.
 *
 * @param alg - one of `PQ_ALGS`
 * @param pub - the public key bytes
 * @param kid - optional key identifier
 * @returns the JWK object
 */
function akpPublicJwk(alg, pub, kid) {
  log.debug('Entering akpPublicJwk(). alg=' + alg);
  const jwk = { kty: 'AKP', alg: alg, use: 'sig',
                pub: Buffer.from(pub).toString('base64url') };
  if (kid) {
    jwk.kid = kid;
  }
  log.debug('Leaving akpPublicJwk().');
  return jwk;
}

/**
 * Post-quantum and composite JWS: ML-DSA (FIPS 204, RFC 9964), SLH-DSA
 * (FIPS 205) and the seven composite algorithms of
 * draft-ietf-jose-pq-composite-sigs (-07, and -03 for two).
 *
 * Written from the specifications rather than shared with the debugger, so
 * that the two remain an independent cross-check; the traditional half of a
 * composite runs on node's OpenSSL.
 * @namespace
 */
module.exports = {
  PQ_ALGS: PQ_ALGS,
  COMPOSITES: COMPOSITES,
  TRAD: TRAD,
  isPqAlg: isPqAlg,
  publicKeyLengths: publicKeyLengths,
  generate: generate,
  generateFromSeed: generateFromSeed,
  sign: sign,
  verify: verify,
  akpPublicJwk: akpPublicJwk,
  compositeMessage: compositeMessage,
  compositeFromHalves: compositeFromHalves,
  ML_SIZES: ML_SIZES,
  signAsync: signAsync,
  verifyAsync: verifyAsync,
  generateAsync: generateAsync
};
