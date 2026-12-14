// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cose_hybrid_signing.js
//
// ===========================================================================
// HYBRID POST-QUANTUM COSE_Sign1 SIGNING (#2635, part of #2632), in process.
//
// ML-DSA-87-ES384 and ML-DSA-65-ES384 under draft-ietf-jose-pq-composite-
// sigs-07's PROVISIONAL COSE identifiers, read from the registry and never
// written here. The independent side is written from the draft with noble's
// ML-DSA and node's ECDSA (`tests/webauthn_attestation_kit.js`'s table);
// the service signs and verifies with `pq_jose.js` over node's OpenSSL.
//
//   A. THE DOOR, BOTH WAYS: a Sig_structure the independent signer signed
//      verifies at `coseSign1Verify()`; one the service signed verifies
//      under the independent verifier, both halves; either half changed, or
//      the other composite's label, is refused.
//   B. OFF BY DEFAULT: an empty `cose.algorithms` signs with no hybrid
//      (STS-KEYS-0186), nor does a list that leaves it out; a list that
//      names it signs; `keys.postQuantumSigning` off refuses it whatever the
//      list says (STS-KEYS-0282); ES256 is untouched.
//   C. EXEMPT: a Status List Token is never signed with a hybrid, and
//      neither the status list's nor mdoc's COSE list names one.
//   D. THE VC API'S HYBRID ISSUERS: the key is derived, the same on every
//      derivation and from nothing but the agreed P-384 key; off, the
//      issuers are unlisted and an issue is refused before anything is
//      allocated; on, a `vc+cose` credential is issued and verifies by its
//      did:jwk, an independently signed one verifies, and post-quantum off
//      refuses to verify one.
//   E. CONCURRENCY: many credentials issued at once by one hybrid issuer all
//      name one issuer and all verify, and parallel derivations agree.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const nobleDsa = require('@noble/post-quantum/ml-dsa.js');

const log = require('bunyan').createLogger({ name: 'cose_hybrid_signing',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const V2 = 'https://www.w3.org/ns/credentials/v2';
const COMPOSITES = ['ML-DSA-87-ES384', 'ML-DSA-65-ES384'];
// The independent side's reading of the draft (section 4, RFC 10073).
const NOBLE = { 'ML-DSA-87-ES384': nobleDsa.ml_dsa87,
                'ML-DSA-65-ES384': nobleDsa.ml_dsa65 };
const TOUCHED = ['cose.algorithms', 'cose.acceptedAlgorithms',
                 'keys.postQuantumSigning'];

// A CBOR head (RFC 8949 section 3), written here rather than borrowed.
function head(major, length) {
  log.debug("Entering head().");
  let out;
  if (length < 24) {
    out = Buffer.from([(major << 5) | length]);
  } else if (length < 256) {
    out = Buffer.from([(major << 5) | 24, length]);
  } else if (length < 65536) {
    out = Buffer.alloc(3);
    out[0] = (major << 5) | 25;
    out.writeUInt16BE(length, 1);
  } else {
    out = Buffer.alloc(5);
    out[0] = (major << 5) | 26;
    out.writeUInt32BE(length, 1);
  }
  log.debug("Leaving head().");
  return out;
}

// RFC 9052 section 4.4: [ "Signature1", protected, h'', payload ].
function sigStructure(protectedBytes, payload) {
  log.debug("Entering sigStructure().");
  const bstr = function bstr(bytes) {
    log.debug("Entering bstr().");
    log.debug("Leaving bstr().");
    return Buffer.concat([head(2, bytes.length), bytes]);
  };
  const context = Buffer.from('Signature1', 'ascii');
  log.debug("Leaving sigStructure().");
  return Buffer.concat([head(4, 4), head(3, context.length), context,
                        bstr(protectedBytes), bstr(Buffer.alloc(0)),
                        bstr(payload)]);
}

// M' = "CompositeAlgorithmSignatures2025" || label || 0x00 || SHA-512(M).
function mPrimeOf(label, message) {
  log.debug("Entering mPrimeOf().");
  log.debug("Leaving mPrimeOf().");
  return Buffer.concat([
    Buffer.from('CompositeAlgorithmSignatures2025', 'ascii'),
    Buffer.from(label, 'ascii'), Buffer.from([0x00]),
    nodeCrypto.createHash('sha512').update(message).digest()]);
}

// An independent composite signer: noble's ML-DSA and node's ECDSA P-384.
// `label` may be another composite's, for the refusal.
function independentSigner(name) {
  log.debug("Entering independentSigner(). " + name);
  const kit = require('./webauthn_attestation_kit');
  const cfg = kit.COMPOSITE_PASSKEYS[name];
  const ml = NOBLE[name].keygen(nodeCrypto.randomBytes(32));
  const ec = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const jwk = ec.publicKey.export({ format: 'jwk' });
  const pub = Buffer.concat([Buffer.from(ml.publicKey), Buffer.from([0x04]),
                             Buffer.from(jwk.x, 'base64url'),
                             Buffer.from(jwk.y, 'base64url')]);
  const out = {
    pub: pub,
    jwk: { kty: 'AKP', alg: name, pub: pub.toString('base64url') },
    sign: function (data, label) {
      log.debug("Entering independentSigner().sign().");
      const use = label || cfg.label;
      const mPrime = mPrimeOf(use, data);
      const mlSig = Buffer.from(NOBLE[name].sign(ml.secretKey, mPrime,
                                                 Buffer.from(use, 'ascii')));
      const ecSig = nodeCrypto.sign('sha384', mPrime,
                                    { key: ec.privateKey, dsaEncoding: 'der' });
      log.debug("Leaving independentSigner().sign().");
      return Buffer.concat([mlSig, ecSig]);
    }
  };
  log.debug("Leaving independentSigner().");
  return out;
}

// The independent verifier: both halves, or false.
function independentVerify(name, pub, data, signature) {
  log.debug("Entering independentVerify(). " + name);
  const kit = require('./webauthn_attestation_kit');
  const cfg = kit.COMPOSITE_PASSKEYS[name];
  const mlPub = pub.subarray(0, cfg.mlPub);
  const point = pub.subarray(cfg.mlPub);
  const mlSig = signature.subarray(0, cfg.mlSig);
  const ecSig = signature.subarray(cfg.mlSig);
  const mPrime = mPrimeOf(cfg.label, data);
  let ok = false;
  try {
    // The uncompressed P-384 point: 0x04, then x and y of 48 bytes each.
    const half = 48;
    const ecKey = nodeCrypto.createPublicKey({ format: 'jwk', key: {
      kty: 'EC', crv: 'P-384',
      x: point.subarray(1, 1 + half).toString('base64url'),
      y: point.subarray(1 + half).toString('base64url') } });
    ok = NOBLE[name].verify(mlPub, mPrime, mlSig,
                            Buffer.from(cfg.label, 'ascii')) &&
      nodeCrypto.verify('sha384', mPrime,
                        { key: ecKey, dsaEncoding: 'der' }, ecSig);
  } catch (e) {
    log.debug("Caught in independentVerify(): " + ((e && e.message) || e));
    ok = false;
  }
  log.debug("Leaving independentVerify(). " + ok);
  return !!ok;
}

function fakeRes() {
  log.debug("Entering fakeRes().");
  const res = { statusCode: HttpStatus.OK, headers: {}, body: '', headersSent:
    false };
  res.status = function (code) {
    res.statusCode = code;
    return res;
  };
  res.set = function (name, value) {
    res.headers[String(name).toLowerCase()] = value;
    return res;
  };
  res.type = function () {
    return res;
  };
  res.send = function (body) {
    res.body = String(body);
    res.headersSent = true;
    return res;
  };
  res.end = function () {
    res.headersSent = true;
    return res;
  };
  log.debug("Leaving fakeRes().");
  return res;
}

function flip(buffer, at) {
  log.debug("Entering flip(). " + at);
  const out = Buffer.from(buffer);
  out[at] ^= 0x01;
  log.debug("Leaving flip().");
  return out;
}

async function run(t) {
  log.debug("Entering run().");
  const config = require('../common/config');
  const errorCodes = require('../common/error_codes');
  const stsCrypto = require('../common/crypto');
  const helpers = require('../common/helpers');
  const pqJose = require('../common/pq_jose');
  const registry = require('../common/crypto_impl/algorithm_registry');
  const policy = require('../common/signature_policy');
  const codec = require('../oid4vc/vc_status_codec');
  const jose = require('../oid4vc/vc_jose_cose');
  const di = require('../oid4vc/vc_data_integrity');
  const vcApi = require('../oid4vc/vc_api');
  const kit = require('./webauthn_attestation_kit');
  const ids = registry.provisionalCoseIds().ids;

  const set = function set(key, value) {
    log.debug("Entering set(). " + key);
    const done = config.setOverride(key, value);
    if (!done.ok) {
      log.debug("Leaving set(). Refused.");
      throw new Error('setting ' + key + ' was refused: ' +
                      done.errors.join('; '));
    }
    log.debug("Leaving set().");
  };
  const clear = function clear() {
    log.debug("Entering clear().");
    TOUCHED.forEach(function (key) {
      config.clearOverride(key);
    });
    log.debug("Leaving clear().");
  };
  const codeThrownBy = function codeThrownBy(f) {
    log.debug("Entering codeThrownBy().");
    try {
      f();
    } catch (e) {
      log.debug("Caught in codeThrownBy(): " + ((e && e.message) || e));
      log.debug("Leaving codeThrownBy(). Threw.");
      return errorCodes.codeOf(e) || ('threw: ' + e.message);
    }
    log.debug("Leaving codeThrownBy().");
    return null;
  };
  const payload = Buffer.from('{"hello":"hybrid"}', 'utf8');

  try {
    clear();

    // =======================================================================
    t.log.info('=== A. the door, both ways ===');
    // =======================================================================
    set('cose.algorithms', COMPOSITES.join(',') + ',ES256');
    for (const name of COMPOSITES) {
      const id = ids[name];
      const prot = codec.cborEncode(new Map([[1, id]]));
      const toBeSigned = sigStructure(prot, payload);
      const theirs = independentSigner(name);
      const theirSig = theirs.sign(toBeSigned);
      t.check(stsCrypto.coseSign1Verify(id, theirs.jwk, prot, payload,
                                        theirSig) === true,
        'A1. ' + name + ': an independently signed COSE_Sign1 verifies at ' +
        'the door');
      const cfg = kit.COMPOSITE_PASSKEYS[name];
      t.check(stsCrypto.coseSign1Verify(id, theirs.jwk, prot, payload,
                                        flip(theirSig, 10)) === false &&
              stsCrypto.coseSign1Verify(id, theirs.jwk, prot, payload,
                                        flip(theirSig, cfg.mlSig + 10)) ===
                false,
        'A2. ' + name + ': either half changed is refused');
      const other = COMPOSITES.filter(function (n) {
        return n !== name;
      })[0];
      t.check(stsCrypto.coseSign1Verify(id, theirs.jwk, prot, payload,
        theirs.sign(toBeSigned, kit.COMPOSITE_PASSKEYS[other].label)) ===
          false,
        'A3. ' + name + ': a signature under the other composite\'s label ' +
        'is refused');
      const ours = pqJose.generate(name);
      const ourSig = await stsCrypto.coseSign1SignAsync(id, ours.priv, prot,
                                                        payload);
      t.check(independentVerify(name, ours.pub, toBeSigned, ourSig),
        'A4. ' + name + ': a COSE_Sign1 the service signed verifies under ' +
        'the independent verifier, both halves');
      t.check(ourSig.length > cfg.mlSig &&
              ourSig[cfg.mlSig] === 0x30,
        'A5. ' + name + ': the signature is the ML-DSA signature, then a ' +
        'DER Ecdsa-Sig-Value');
      const syncSig = stsCrypto.coseSign1Sign(id, ours.priv, prot, payload);
      t.check(independentVerify(name, ours.pub, toBeSigned, syncSig) &&
              !independentVerify(name, ours.pub, toBeSigned,
                                 flip(syncSig, syncSig.length - 3)),
        'A6. ' + name + ': the synchronous door signs the same way, and a ' +
        'changed ECDSA half fails the independent verifier');
    }
    clear();

    // =======================================================================
    t.log.info('=== B. off by default ===');
    // =======================================================================
    const id87 = ids['ML-DSA-87-ES384'];
    const prot87 = codec.cborEncode(new Map([[1, id87]]));
    const key87 = pqJose.generate('ML-DSA-87-ES384');
    const ec = nodeCrypto.generateKeyPairSync('ec',
      { namedCurve: 'prime256v1' });
    const protEs = Buffer.from([0xa1, 0x01, 0x26]);
    t.check(codeThrownBy(function () {
      return stsCrypto.coseSign1Sign(id87, key87.priv, prot87, payload);
    }) === 'STS-KEYS-0186',
    'B1. with cose.algorithms empty, no hybrid is signed with (STS-KEYS-0186)');
    t.check(codeThrownBy(function () {
      return stsCrypto.coseSign1Sign(-7, ec.privateKey, protEs, payload);
    }) === null, 'B2. and ES256 still is');
    t.check(policy.effective('cose', 'sign').every(function (alg) {
      return COMPOSITES.indexOf(alg) < 0 &&
        Object.values(ids).indexOf(Number(alg)) < 0;
    }), 'B3. the effective COSE signing list names no hybrid by default',
    policy.effective('cose', 'sign').join(','));
    set('cose.algorithms', 'ML-DSA-65-ES384,ES256');
    t.check(codeThrownBy(function () {
      return stsCrypto.coseSign1Sign(id87, key87.priv, prot87, payload);
    }) === 'STS-KEYS-0186',
    'B4. a list naming the other hybrid does not admit this one');
    set('cose.algorithms', 'ML-DSA-87-ES384,ES256');
    t.check(codeThrownBy(function () {
      return stsCrypto.coseSign1Sign(id87, key87.priv, prot87, payload);
    }) === null, 'B5. a list naming it signs with it');
    set('keys.postQuantumSigning', false);
    t.check(codeThrownBy(function () {
      return stsCrypto.coseSign1Sign(id87, key87.priv, prot87, payload);
    }) === 'STS-KEYS-0282',
    'B6. keys.postQuantumSigning off refuses it whatever the list says ' +
    '(STS-KEYS-0282)');
    t.check(policy.signCause('cose', 'ES256') === null,
      'B7. and leaves ES256 alone');
    clear();
    t.check(config.SETTINGS.filter(function (row) {
      return row.key === 'cose.algorithms';
    })[0].dflt === '', 'B8. cose.algorithms is empty by default');

    // =======================================================================
    t.log.info('=== C. exempt: status lists and mdoc ===');
    // =======================================================================
    set('cose.algorithms', COMPOSITES.join(',') + ',ES256');
    let statusRefusal = '';
    try {
      codec.statusListCwt({ sub: 'https://example.com/statuslists/1',
                            iat: 1700000000, bits: 1,
                            bytes: Buffer.alloc(16), key: key87.priv,
                            alg: 'ML-DSA-87-ES384' });
    } catch (e) {
      statusRefusal = String((e && e.message) || e);
    }
    t.check(/Status List Token is not signed with ML-DSA-87-ES384/.test(
      statusRefusal),
    'C1. a Status List Token is never signed with a hybrid, even listed',
    statusRefusal);
    t.check(COMPOSITES.every(function (name) {
      return codec.COSE_ALGS[name] === undefined;
    }), 'C2. the status list\'s COSE table names no hybrid');
    t.check(registry.coseIds('cose.mdoc').every(function (id) {
      return Object.values(ids).indexOf(id) < 0;
    }), 'C3. mdoc\'s COSE list names no hybrid (ISO/IEC 18013-5)');
    clear();

    // =======================================================================
    t.log.info('=== D. the VC API\'s hybrid issuers ===');
    // =======================================================================
    const first = helpers.vcApiCompositeKeyFor('ML-DSA-87-ES384');
    const again = helpers.vcApiCompositeKeyFor('ML-DSA-87-ES384');
    const base = helpers.vcApiKeysFor().p384.privateKey;
    const material = stsCrypto.hkdf('sha384',
      Buffer.from(base.export({ format: 'jwk' }).d, 'base64url'),
      Buffer.alloc(0), 'iya-sts vc-api composite key v1 ML-DSA-87-ES384', 96);
    const rederived = pqJose.generateFromSeed('ML-DSA-87-ES384', material);
    t.check(first.publicJwk.pub === again.publicJwk.pub &&
            first.publicJwk.pub === rederived.pub.toString('base64url'),
      'D1. the hybrid key is derived from the agreed P-384 VC-API key alone, ' +
      'so every process derives the same one');
    const p384 = helpers.vcApiKeyFor('P-384');
    const ecHalf = Buffer.from(first.publicJwk.pub, 'base64url').subarray(
      kit.COMPOSITE_PASSKEYS['ML-DSA-87-ES384'].mlPub);
    t.check(ecHalf.subarray(1, 49).toString('base64url') !== p384.publicJwk.x,
      'D2. its ECDSA half is not the P-384 key itself');
    t.check(helpers.vcApiCompositeKeyFor('ML-DSA-65-ES384').publicJwk.pub !==
            first.publicJwk.pub && /^sts-vcapi-/.test(first.publicJwk.kid),
      'D3. each hybrid has a key of its own, named sts-vcapi-');

    const api = new vcApi.VcApi(vcApi.VcApi.defaultDeps());
    const req = { protocol: 'https', headers: { host: 'vc.test' },
                  get: function () {
                    return 'vc.test';
                  } };
    // The vc+cose hybrids: since #2685 a vc+jwt or vc+sd-jwt issuer carries
    // an `alg` too (tests/jose_pq_surfaces.js).
    const hybridNames = Object.keys(vcApi.ISSUERS).filter(function (name) {
      return !!vcApi.ISSUERS[name].alg && vcApi.ISSUERS[name].form === 'cose';
    });
    t.check(hybridNames.length === 2 && api.issuers(req).every(function (one) {
      return hybridNames.indexOf(one.name) < 0;
    }), 'D4. off, the hybrid issuers are not listed');
    const issuer87 = api.issuerFor('cose-ml-dsa-87-es384');
    const credential = { '@context': [V2], type: ['VerifiableCredential'],
                         issuer: issuer87.id,
                         credentialSubject: { id: 'did:example:subject' } };
    const offRes = fakeRes();
    await api.issue({ params: { issuer: 'cose-ml-dsa-87-es384' },
                      body: JSON.stringify({ credential: credential }) },
                    offRes);
    t.check(offRes.statusCode === HttpStatus.BAD_REQUEST &&
            errorCodes.codeOf(offRes) === 'STS-KEYS-0186',
      'D5. off, an issue with a hybrid issuer is 400 STS-KEYS-0186',
      offRes.statusCode + ' ' + offRes.body.slice(0, 200));

    set('cose.algorithms', 'ML-DSA-87-ES384,ML-DSA-65-ES384,ES256');
    const listed = api.issuers(req).filter(function (one) {
      return hybridNames.indexOf(one.name) >= 0;
    });
    t.check(listed.length === 2 && listed.every(function (one) {
      return /^did:jwk:/.test(one.id) && COMPOSITES.indexOf(one.alg) >= 0;
    }), 'D6. on, both are listed, each named by a did:jwk and its algorithm',
    JSON.stringify(listed.map(function (one) {
      return one.name + ' ' + one.alg;
    })));
    const onRes = fakeRes();
    await api.issue({ params: { issuer: 'cose-ml-dsa-87-es384' },
                      body: JSON.stringify({ credential: credential }) },
                    onRes);
    let envelope = null;
    try {
      envelope = JSON.parse(onRes.body).verifiableCredential;
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      envelope = null;
    }
    t.check(onRes.statusCode === HttpStatus.CREATED && envelope &&
            /^data:application\/vc\+cose;base64,/.test(envelope.id),
      'D7. on, the hybrid issuer issues a vc+cose credential',
      onRes.statusCode + ' ' + onRes.body.slice(0, 200));
    const checked = envelope ? await jose.verifyEnvelope(envelope, 'vc', {})
                             : { ok: false, errors: ['no envelope'] };
    t.check(checked.ok && checked.document.issuer === issuer87.id,
      'D8. it verifies by the did:jwk in its kid',
      JSON.stringify(checked.errors));
    const bytes = envelope ? Buffer.from(envelope.id.split(',')[1], 'base64')
                           : Buffer.alloc(0);
    const parsed = envelope ? codec.cborDecode(bytes) : null;
    const header = parsed ? codec.cborDecode(parsed.value[0]) : new Map();
    t.check(header.get(1) === ids['ML-DSA-87-ES384'] &&
            independentVerify('ML-DSA-87-ES384',
              Buffer.from(issuer87.key.publicJwk.pub, 'base64url'),
              sigStructure(parsed.value[0], parsed.value[2]),
              parsed.value[3]),
      'D9. its protected header names the provisional identifier, and the ' +
      'independent verifier accepts its signature');

    const theirs = independentSigner('ML-DSA-65-ES384');
    const theirProt = codec.cborEncode(new Map([[1, ids['ML-DSA-65-ES384']],
      [3, 'application/vc'], [16, 'application/vc+cose']]));
    const theirPayload = Buffer.from(JSON.stringify(credential), 'utf8');
    const theirCose = codec.cborEncode(new codec.Tagged(18, [theirProt,
      new Map(), theirPayload,
      theirs.sign(sigStructure(theirProt, theirPayload))]));
    const theirCheck = await jose.verify('cose', theirCose, 'vc',
      { verificationMethod: { publicKeyJwk: theirs.jwk } });
    t.check(theirCheck.ok, 'D10. an independently signed hybrid vc+cose ' +
            'credential verifies', JSON.stringify(theirCheck.errors));

    set('keys.postQuantumSigning', false);
    const pqOff = await jose.verify('cose', theirCose, 'vc',
      { verificationMethod: { publicKeyJwk: theirs.jwk } });
    const pqOffIssue = fakeRes();
    await api.issue({ params: { issuer: 'cose-ml-dsa-65-es384' },
                      body: JSON.stringify({ credential: credential }) },
                    pqOffIssue);
    t.check(!pqOff.ok && pqOffIssue.statusCode === HttpStatus.BAD_REQUEST &&
            errorCodes.codeOf(pqOffIssue) === 'STS-KEYS-0282' &&
            api.issuers(req).every(function (one) {
              return hybridNames.indexOf(one.name) < 0;
            }),
      'D11. keys.postQuantumSigning off: a hybrid vc+cose is not verified, ' +
      'not issued (STS-KEYS-0282) and not listed',
      JSON.stringify(pqOff.errors) + ' ' + pqOffIssue.statusCode);
    config.clearOverride('keys.postQuantumSigning');

    // =======================================================================
    t.log.info('=== E. concurrency ===');
    // =======================================================================
    const derived = await Promise.all([0, 1, 2, 3, 4, 5, 6, 7].map(
      function () {
        return Promise.resolve().then(function () {
          return helpers.vcApiCompositeKeyFor('ML-DSA-65-ES384');
        });
      }));
    t.check(derived.every(function (one) {
      return one.publicJwk.pub === derived[0].publicJwk.pub;
    }), 'E1. parallel derivations agree');
    const signer = { privateKey: issuer87.key.privateKey,
                     publicJwk: issuer87.key.publicJwk,
                     kid: issuer87.key.verificationMethod };
    const many = await Promise.all([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
      .map(function (n) {
        const doc = Object.assign({}, credential, { id: 'urn:example:' + n });
        return jose.secureCose(doc, 'vc', signer).then(function (secured) {
          return jose.verifyEnvelope(jose.envelope('cose', 'vc', secured),
                                     'vc', {});
        });
      }));
    t.check(many.every(function (one, n) {
      return one.ok && one.document.issuer === issuer87.id &&
        one.document.id === 'urn:example:' + n;
    }), 'E2. twelve hybrid credentials secured at once all verify and all ' +
        'name one issuer',
    JSON.stringify(many.map(function (one) {
      return one.errors;
    })));
  } finally {
    clear();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'cose_hybrid_signing',
  describe: 'Hybrid post-quantum COSE_Sign1 signing (#2635): ML-DSA-87-ES384 ' +
            'and ML-DSA-65-ES384 at the COSE door both ways against an ' +
            'independent signer, off unless cose.algorithms names one, ' +
            'refused with keys.postQuantumSigning off, never for status ' +
            'lists or mdoc, and the VC API\'s hybrid vc+cose issuers',
  run: run
};
