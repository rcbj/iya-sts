// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';

// ---------------------------------------------------------------------------
// File: jose_pq_surfaces.js
// Every JOSE surface and the post-quantum algorithms (#2685, phase 2 of
// #2683): the three ML-DSA sets (RFC 9964) and the seven JOSE composites of
// draft-ietf-jose-pq-composite-sigs (-07's five, -03's two Edwards ones).
//
//   A. THE LISTS: every JOSE surface that names its algorithms names all
//      seven composites — the federation and DID key lists, the pinned
//      signer slots, the policy export, the settings that choose a JOSE
//      algorithm, and federation.jwtAlgorithms.
//   B. THE VERIFIER'S REFUSALS: an AKP key with no `alg` (STS-KEYS-0272), a
//      bare string where a key belongs and a `pub` of the wrong length
//      (STS-KEYS-0295) are refused before the engine sees them.
//   C. AN INDEPENDENT SIGNER: an ML-DSA-65 and an ML-DSA-65-ES384 JWS made
//      with noble's ML-DSA and node's ECDSA, from the specifications, verify
//      — the composite one only under its own label.
//   D. X.509 AND JOSE ARE ONE KEY: a composite key pair made as X.509 PEM
//      converts to an AKP JWK under its JOSE name, back to the same PEM, and
//      its private JWK signs what the public JWK verifies. A composite JOSE
//      has no name for (RSA) is still refused.
//   E. THE VERIFIERS' TABLES: vc_verifier's synchronous list is classical by
//      design and its full list holds every post-quantum name; a federation
//      partner's AKP key admits its own `alg`, and nothing while
//      keys.postQuantumSigning is off.
//   F. THE VC API: an ML-DSA-65 and an ML-DSA-65-ES384 vc+jwt issuer issue a
//      credential that verifies, and with keys.postQuantumSigning off they
//      are refused and not listed.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');
const nobleDsa = require('@noble/post-quantum/ml-dsa.js');

const log = require('bunyan').createLogger({ name: 'jose_pq_surfaces',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const COMPOSITES = ['ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384',
                    'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519',
                    'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448'];
const ML_DSA = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

function b64u(value) {
  log.debug("Entering b64u().");
  log.debug("Leaving b64u().");
  return Buffer.from(typeof value === 'string' ? value
                                               : JSON.stringify(value))
    .toString('base64url');
}

// An independent ML-DSA-65 or ML-DSA-65-ES384 signer, written from RFC 9964
// and draft-ietf-jose-pq-composite-sigs-07 sections 4 and 5:
//   pub = the ML-DSA-65 public key || the uncompressed P-384 point
//   M'  = "CompositeAlgorithmSignatures2025" || label || 0x00 || SHA-512(m)
//   sig = ML-DSA.Sign(M', ctx = label) || a DER ECDSA P-384/SHA-384 over M'
function independentSigner(alg) {
  log.debug("Entering independentSigner(). " + alg);
  const ml = nobleDsa.ml_dsa65.keygen(nodeCrypto.randomBytes(32));
  let out = null;
  if (alg === 'ML-DSA-65') {
    out = {
      jwk: { kty: 'AKP', alg: alg,
             pub: Buffer.from(ml.publicKey).toString('base64url') },
      sign: function (input) {
        log.debug("Entering independentSigner().sign(). ML-DSA-65.");
        log.debug("Leaving independentSigner().sign().");
        return Buffer.from(nobleDsa.ml_dsa65.sign(ml.secretKey, input));
      }
    };
  } else {
    const ec = nodeCrypto.generateKeyPairSync('ec',
      { namedCurve: 'secp384r1' });
    const point = ec.publicKey.export({ format: 'jwk' });
    const pub = Buffer.concat([Buffer.from(ml.publicKey), Buffer.from([4]),
                               Buffer.from(point.x, 'base64url'),
                               Buffer.from(point.y, 'base64url')]);
    out = {
      jwk: { kty: 'AKP', alg: alg, pub: pub.toString('base64url') },
      sign: function (input, label) {
        log.debug("Entering independentSigner().sign(). The composite.");
        const use = Buffer.from(label || 'COMPSIG-MLDSA65-ECDSA-P384-SHA512',
                                'ascii');
        const mPrime = Buffer.concat([
          Buffer.from('CompositeAlgorithmSignatures2025', 'ascii'), use,
          Buffer.from([0]),
          nodeCrypto.createHash('sha512').update(input).digest()]);
        log.debug("Leaving independentSigner().sign().");
        return Buffer.concat([
          Buffer.from(nobleDsa.ml_dsa65.sign(ml.secretKey, mPrime, use)),
          nodeCrypto.sign('sha384', mPrime,
                          { key: ec.privateKey, dsaEncoding: 'der' })]);
      }
    };
  }
  log.debug("Leaving independentSigner().");
  return out;
}

// A compact JWS over `claims`, signed by an independent signer.
function compact(signer, alg, claims, label) {
  log.debug("Entering compact(). " + alg);
  const input = b64u({ alg: alg, typ: 'JWT' }) + '.' + b64u(claims);
  const signature = signer.sign(Buffer.from(input, 'ascii'), label);
  log.debug("Leaving compact().");
  return input + '.' + signature.toString('base64url');
}

// The error code a call throws with, or '' when it does not throw.
function thrownCode(errorCodes, fn) {
  log.debug("Entering thrownCode().");
  try {
    fn();
  } catch (e) {
    log.debug("Caught in thrownCode(): " + ((e && e.message) || e));
    log.debug("Leaving thrownCode(). Threw.");
    return errorCodes.codeOf(e) || ('(no code) ' + ((e && e.message) || e));
  }
  log.debug("Leaving thrownCode(). Did not throw.");
  return '';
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
  res.setHeader = res.set;
  res.type = function () {
    return res;
  };
  res.json = function (body) {
    res.body = JSON.stringify(body);
    res.headersSent = true;
    return res;
  };
  res.send = function (body) {
    res.body = typeof body === 'string' ? body : JSON.stringify(body);
    res.headersSent = true;
    return res;
  };
  res.end = function (body) {
    res.body = body === undefined ? res.body : String(body);
    res.headersSent = true;
    return res;
  };
  log.debug("Leaving fakeRes().");
  return res;
}

function checkLists(t, config) {
  log.debug("Entering checkLists().");
  t.log.info('=== A. every JOSE list names the seven composites ===');
  const registry = require('../common/crypto_impl/algorithm_registry');
  const helpers = require('../common/helpers');
  const applications = require('../common/applications');
  const pki = require('../common/pki');
  const policyTransfer = require('../admin-core/policy_transfer');
  t.equal(registry.compositeJoseNames().slice().sort().join(','),
          COMPOSITES.slice().sort().join(','),
          'A1. compositeJoseNames() is the seven JOSE composites');
  const holdsAll = function (list, names) {
    return names.every(function (name) {
      return list.indexOf(name) >= 0;
    });
  };
  const all = ML_DSA.concat(COMPOSITES);
  t.check(holdsAll(helpers.FEDERATION_KEY_ALGS, all),
          'A2. a federation key may be any ML-DSA set or JOSE composite',
          helpers.FEDERATION_KEY_ALGS.join(', '));
  t.check(holdsAll(applications.DID_AKP_ALGS, all),
          'A3. so may an application\'s DID key',
          applications.DID_AKP_ALGS.join(', '));
  t.check(holdsAll(pki.PINNED_PQ_SLOTS, COMPOSITES),
          'A4. and a pinned signer slot', pki.PINNED_PQ_SLOTS.join(', '));
  t.check(holdsAll(Object.keys(policyTransfer.ALGORITHMS), all),
          'A5. and a policy export\'s signature',
          Object.keys(policyTransfer.ALGORITHMS).join(', '));
  const enumOf = function (key) {
    const row = config.SETTINGS.filter(function (one) {
      return one.key === key;
    })[0] || {};
    return row.enumValues || row.csvValues || [];
  };
  ['oauth2.httpSignatureResponseAlg', 'oauth2.accessTokenSigningAlg',
   'pki.policyExportAlgorithm', 'oidfed.signingAlg',
   'federation.jwtAlgorithms'].forEach(function (key) {
    t.check(holdsAll(enumOf(key), all),
            'A6. ' + key + ' offers every ML-DSA set and JOSE composite',
            enumOf(key).join(', '));
  });
  t.equal(config.value('oauth2.httpSignatureResponseAlg'), 'ES384',
          'A7. what is SENT is ES384 (#3753); ES256 stays selectable');
  t.equal(config.value('oauth2.accessTokenSigningAlg'), 'ES384',
          'A8. and access tokens ES384 (offer off)');
  t.check(enumOf('oauth2.httpSignatureResponseAlg').every(function (alg) {
    return !/^SLH-DSA/.test(alg);
  }), 'A9. no SLH-DSA response signature: it signs on the event loop');
  log.debug("Leaving checkLists().");
}

function checkRefusals(t, stsCrypto, errorCodes) {
  log.debug("Entering checkRefusals().");
  t.log.info('=== B. the verifier\'s refusals ===');
  const signer = independentSigner('ML-DSA-65');
  const token = compact(signer, 'ML-DSA-65', { sub: 'b' });
  const opts = { algorithms: ['ML-DSA-65'] };
  t.equal(thrownCode(errorCodes, function () {
    stsCrypto.verifyCompactJws(token, signer.jwk, opts);
  }), '', 'B0. the well-formed key verifies');
  t.equal(thrownCode(errorCodes, function () {
    stsCrypto.verifyCompactJws(token, { kty: 'AKP', pub: signer.jwk.pub },
                               opts);
  }), 'STS-KEYS-0272', 'B1. an AKP key with no alg (RFC 9964 section 3 ' +
      'requires one) is refused STS-KEYS-0272');
  t.equal(thrownCode(errorCodes, function () {
    stsCrypto.verifyCompactJws(token, signer.jwk.pub, opts);
  }), 'STS-KEYS-0295', 'B2. a bare pub string is refused STS-KEYS-0295');
  t.equal(thrownCode(errorCodes, function () {
    stsCrypto.verifyCompactJws(token, Object.assign({}, signer.jwk,
      { pub: signer.jwk.pub.slice(16) }), opts);
  }), 'STS-KEYS-0295', 'B3. a pub of the wrong length is refused ' +
      'STS-KEYS-0295');
  t.check(stsCrypto.akpPublicKeyProblem(signer.jwk) === '' &&
          stsCrypto.akpPublicKeyProblem({ kty: 'AKP', alg: 'ES256',
                                          pub: signer.jwk.pub }) !== '',
          'B4. akpPublicKeyProblem() takes the key and refuses a classical ' +
          'alg on an AKP key');
  log.debug("Leaving checkRefusals().");
}

async function checkIndependentSigner(t, stsCrypto) {
  log.debug("Entering checkIndependentSigner().");
  t.log.info('=== C. an independent signer ===');
  for (const alg of ['ML-DSA-65', 'ML-DSA-65-ES384']) {
    const signer = independentSigner(alg);
    const token = compact(signer, alg, { sub: 'c', alg: alg });
    let claims = null;
    try {
      claims = stsCrypto.verifyCompactJws(token, signer.jwk,
                                          { algorithms: [alg] }).claims;
    } catch (e) {
      log.debug("Caught in checkIndependentSigner(): " +
                ((e && e.message) || e));
      claims = null;
    }
    t.check(!!claims && claims.sub === 'c',
            'C1. an ' + alg + ' JWS made with noble and node verifies');
    let async = null;
    try {
      async = await stsCrypto.verifyCompactJwsAsync(token, signer.jwk,
                                                    { algorithms: [alg] });
    } catch (e) {
      log.debug("Caught in checkIndependentSigner(): " +
                ((e && e.message) || e));
      async = null;
    }
    t.check(!!async && async.claims.sub === 'c',
            'C2. and off the event loop too');
  }
  const composite = independentSigner('ML-DSA-65-ES384');
  const relabelled = compact(composite, 'ML-DSA-65-ES384', { sub: 'c' },
                             'COMPSIG-MLDSA87-ECDSA-P384-SHA512');
  let refused = false;
  try {
    stsCrypto.verifyCompactJws(relabelled, composite.jwk,
                               { algorithms: ['ML-DSA-65-ES384'] });
  } catch (e) {
    log.debug("Caught in checkIndependentSigner(): " +
              ((e && e.message) || e));
    refused = true;
  }
  t.check(refused, 'C3. a composite signature made under another ' +
          'composite\'s label does not verify');
  log.debug("Leaving checkIndependentSigner().");
}

async function checkOneKey(t, stsCrypto) {
  log.debug("Entering checkOneKey().");
  t.log.info('=== D. X.509 and JOSE are one composite key ===');
  const pqJose = require('../common/pq_jose');
  for (const pair of [['mldsa65-ecdsa-p384-sha512', 'ML-DSA-65-ES384'],
                      ['mldsa44-ed25519-sha512', 'ML-DSA-44-Ed25519'],
                      ['mldsa87-ed448-shake256', 'ML-DSA-87-Ed448']]) {
    const desc = stsCrypto.keyMaterialKeyAlg(pair[0]);
    const made = await stsCrypto.keyMaterialGenerateKeyPair(desc);
    let jwks = null;
    try {
      jwks = await stsCrypto.keyMaterialKeysToJwk(made.privatePem,
                                                  made.publicPem, desc);
    } catch (e) {
      log.debug("Caught in checkOneKey(): " + ((e && e.message) || e));
      jwks = null;
    }
    t.check(!!jwks && jwks.publicKey.kty === 'AKP' &&
            jwks.publicKey.alg === pair[1] && jwks.privateKey.alg === pair[1],
            'D1. an X.509 ' + pair[0] + ' key pair is an AKP JWK named ' +
            pair[1]);
    if (!jwks) {
      continue;
    }
    const back = await stsCrypto.keyMaterialAsPublicPem(
      JSON.stringify(jwks.publicKey), desc);
    t.equal(String(back).trim(), String(made.publicPem).trim(),
            'D2. and the JWK converts back to the same PEM');
    const input = Buffer.from(b64u({ alg: pair[1] }) + '.' +
                              b64u({ sub: 'd' }), 'ascii');
    const signature = pqJose.sign(pair[1],
      Buffer.from(jwks.privateKey.priv, 'base64url'), input);
    let verified = false;
    try {
      verified = stsCrypto.verifyCompactJws(input.toString('ascii') + '.' +
        Buffer.from(signature).toString('base64url'), jwks.publicKey,
        { algorithms: [pair[1]] }).claims.sub === 'd';
    } catch (e) {
      log.debug("Caught in checkOneKey(): " + ((e && e.message) || e));
      verified = false;
    }
    t.check(verified, 'D3. the X.509 private key, as a JOSE priv, signs ' +
            'what its public JWK verifies');
  }
  const rsaDesc = stsCrypto.keyMaterialKeyAlg('mldsa44-rsa2048-pss-sha256');
  const rsaMade = await stsCrypto.keyMaterialGenerateKeyPair(rsaDesc);
  let rsaRefused = false;
  try {
    await stsCrypto.keyMaterialPubToJwk(rsaMade.publicPem, rsaDesc);
  } catch (e) {
    log.debug("Caught in checkOneKey(): " + ((e && e.message) || e));
    rsaRefused = /JOSE defines no algorithm/.test(String(e && e.message));
  }
  t.check(rsaRefused, 'D4. an RSA composite, which JOSE has no name for, ' +
          'is still refused a JWK');
  log.debug("Leaving checkOneKey().");
}

function checkVerifierTables(t, config) {
  log.debug("Entering checkVerifierTables().");
  t.log.info('=== E. the verifiers\' tables ===');
  const registry = require('../common/crypto_impl/algorithm_registry');
  const verifier = require('../oid4vc/vc_verifier');
  const fedSp = require('../federation/federation_sp');
  const pqNames = registry.postQuantumJoseNames();
  t.check(verifier.ISSUER_ALGORITHMS.classical.every(function (alg) {
    return pqNames.indexOf(alg) < 0;
  }) && pqNames.every(function (alg) {
    return verifier.ISSUER_ALGORITHMS.all.indexOf(alg) >= 0;
  }), 'E1. vc_verifier\'s synchronous list is classical, and the list its ' +
      'asynchronous check takes holds every post-quantum name');
  // #3753: federation.jwtAlgorithms no longer names a composite whose
  // classical half is P-256 or Ed25519. Naming one admits it again.
  const small = {
    'ML-DSA-44-ES256': true, 'ML-DSA-65-ES256': true,
    'ML-DSA-44-Ed25519': true, 'ML-DSA-65-Ed25519': true
  };
  t.check(pqNames.every(function (alg) {
    const admitted = fedSp.familyAlgorithms('AKP', alg).join(',') === alg;
    return small[alg] ? !admitted : admitted;
  }), 'E2. a federation partner\'s AKP key admits its own alg when the ' +
      'default list names it, and not a P-256 or Ed25519 composite');
  config.setOverride('federation.jwtAlgorithms', 'ML-DSA-44-ES256');
  try {
    t.equal(fedSp.familyAlgorithms('AKP', 'ML-DSA-44-ES256').join(','),
            'ML-DSA-44-ES256',
            'E2b. naming that composite admits it');
  } finally {
    config.clearOverride('federation.jwtAlgorithms');
  }
  t.equal(fedSp.familyAlgorithms('AKP').length, 0,
          'E3. and an AKP key naming no alg admits nothing');
  t.equal(fedSp.familyAlgorithms('AKP', 'RS256').length, 0,
          'E4. nor one naming a classical alg');
  config.setOverride('keys.postQuantumSigning', false);
  try {
    t.equal(fedSp.familyAlgorithms('AKP', 'ML-DSA-65').length, 0,
            'E5. with keys.postQuantumSigning off, nothing at all');
  } finally {
    config.clearOverride('keys.postQuantumSigning');
  }
  log.debug("Leaving checkVerifierTables().");
}

async function checkVcApi(t, config, errorCodes) {
  log.debug("Entering checkVcApi().");
  t.log.info('=== F. the VC API\'s post-quantum vc+jwt issuers ===');
  const vcApi = require('../oid4vc/vc_api');
  const jose = require('../oid4vc/vc_jose_cose');
  const api = new vcApi.VcApi(vcApi.VcApi.defaultDeps());
  const req = { protocol: 'https', headers: { host: 'vc.test' },
                get: function () {
                  return 'vc.test';
                } };
  const expected = ML_DSA.concat(COMPOSITES);
  t.check(expected.every(function (alg) {
    const row = vcApi.ISSUERS['jose-' + alg.toLowerCase()];
    const sd = vcApi.ISSUERS['sd-jwt-' + alg.toLowerCase()];
    return row && row.alg === alg && row.form === 'jwt' && sd &&
           sd.form === 'sdjwt';
  }), 'F1. a vc+jwt and a vc+sd-jwt issuer for each ML-DSA set and JOSE ' +
      'composite');
  t.check(!Object.keys(vcApi.ISSUERS).some(function (name) {
    return /slh-dsa/.test(name);
  }), 'F2. and none for SLH-DSA, whose key cannot be derived');
  const listed = api.issuers(req).map(function (one) {
    return one.name;
  });
  t.check(listed.indexOf('jose-ml-dsa-65-es384') >= 0,
          'F3. listed while keys.postQuantumSigning is on');
  for (const alg of ['ML-DSA-65', 'ML-DSA-65-ES384']) {
    const name = 'jose-' + alg.toLowerCase();
    const issuer = api.issuerFor(name);
    const credential = { '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential'], issuer: issuer.id,
      credentialSubject: { id: 'did:example:subject' } };
    const res = fakeRes();
    await api.issue({ params: { issuer: name },
                      body: JSON.stringify({ credential: credential }) }, res);
    let envelope = null;
    try {
      envelope = JSON.parse(res.body).verifiableCredential;
    } catch (e) {
      log.debug("Caught in checkVcApi(): " + ((e && e.message) || e));
      envelope = null;
    }
    t.check(res.statusCode === HttpStatus.CREATED && envelope &&
            /^data:application\/vc\+jwt,/.test(envelope.id),
            'F4. the ' + alg + ' issuer issues a vc+jwt credential',
            res.statusCode + ' ' + res.body.slice(0, 300));
    const jws = envelope ? String(envelope.id).split(',')[1] : '';
    const header = jws ? JSON.parse(Buffer.from(jws.split('.')[0],
                                                'base64url')) : {};
    t.equal(header.alg, alg, 'F5. its JWS names ' + alg);
    const checked = envelope ? await jose.verifyEnvelope(envelope, 'vc', {})
                             : { ok: false, errors: ['no envelope'] };
    t.check(checked.ok && checked.document.issuer === issuer.id,
            'F6. and it verifies', JSON.stringify(checked.errors));
  }
  config.setOverride('keys.postQuantumSigning', false);
  try {
    t.check(api.issuers(req).every(function (one) {
      return !/^(jose|sd-jwt)-ml-dsa/.test(one.name);
    }), 'F7. with keys.postQuantumSigning off, none is listed');
    const off = fakeRes();
    const issuer = api.issuerFor('jose-ml-dsa-65');
    await api.issue({ params: { issuer: 'jose-ml-dsa-65' },
      body: JSON.stringify({ credential: {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['VerifiableCredential'], issuer: issuer.id,
        credentialSubject: { id: 'did:example:subject' } } }) }, off);
    t.check(off.statusCode === HttpStatus.BAD_REQUEST &&
            errorCodes.codeOf(off) === 'STS-KEYS-0158',
            'F8. and an issue with one is 400 STS-KEYS-0158',
            off.statusCode + ' ' + errorCodes.codeOf(off) + ' ' +
            off.body.slice(0, 200));
  } finally {
    config.clearOverride('keys.postQuantumSigning');
  }
  log.debug("Leaving checkVcApi().");
}

async function run(t) {
  log.debug("Entering run().");
  const config = require('../common/config');
  const stsCrypto = require('../common/crypto');
  const errorCodes = require('../common/error_codes');
  checkLists(t, config);
  checkRefusals(t, stsCrypto, errorCodes);
  await checkIndependentSigner(t, stsCrypto);
  await checkOneKey(t, stsCrypto);
  checkVerifierTables(t, config);
  await checkVcApi(t, config, errorCodes);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'jose_pq_surfaces',
  describe: 'every JOSE surface takes the three ML-DSA sets and the seven ' +
            'JOSE composites (#2685): the lists, the verifier\'s refusals, ' +
            'an independent signer, one key in X.509 and JOSE, the ' +
            'verifiers\' tables and the VC API\'s vc+jwt issuers',
  run: run
};
