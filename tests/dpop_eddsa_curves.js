// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: dpop_eddsa_curves.js
//
// ===========================================================================
// A DPoP PROOF UNDER EdDSA, ON EITHER EDWARDS CURVE (#2708), in process.
//
// RFC 8037 section 3.1 lets an OKP key's `crv` choose the curve EdDSA signs
// on, and `dpop_signing_alg_values_supported` advertises EdDSA. The proof's
// key/alg check compared the key with the JOSE table's EdDSA row, which
// names Ed25519 alone, so an Ed448 proof was refused STS-OAUTH-0102 here
// while the same key and alg passed as a private_key_jwt assertion. The
// check is now common/crypto.js's `jwsAlgorithmsForKey()`:
//
//   1. an Ed25519 and an Ed448 proof under EdDSA verify, and each binds to
//      its own RFC 7638 thumbprint;
//   2. what the check still refuses (STS-OAUTH-0102): an Ed448 key under
//      ES256, a P-256 key under EdDSA, an X25519 key (an OKP key that
//      cannot sign) under EdDSA, and a P-384 key under ES256;
//   3. an Ed448 proof whose signature was made by another Ed448 key is
//      refused STS-OAUTH-0104, and the fully specified `Ed448` alg (RFC
//      9864), which is not advertised, STS-OAUTH-0099.
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const stsCrypto = require('../common/crypto');
const dpop = require('../oauth-oidc/dpop');

const log = require('bunyan').createLogger({ name: 'dpop_eddsa_curves',
  level: process.env.LOG_LEVEL || 'info' });

const HTU = 'https://sts.test/oauth2/token';

// The public JWK of a node key pair, with only the public members.
function publicJwk(pair) {
  log.debug("Entering publicJwk().");
  const j = pair.publicKey.export({ format: 'jwk' });
  const out = j.kty === 'EC' ? { kty: 'EC', crv: j.crv, x: j.x, y: j.y }
                             : { kty: j.kty, crv: j.crv, x: j.x };
  log.debug("Leaving publicJwk().");
  return out;
}

// A DPoP proof whose header names `alg` and carries `jwk`, signed by
// `signer` (a private KeyObject) in JOSE's encoding for its key type.
function proof(alg, jwk, signer) {
  log.debug("Entering proof().");
  const header = { typ: 'dpop+jwt', alg: alg, jwk: jwk };
  const payload = { jti: crypto.randomBytes(12).toString('base64url'),
    htm: 'POST', htu: HTU, iat: Math.floor(Date.now() / 1000) };
  const input = Buffer.from(JSON.stringify(header)).toString('base64url') +
    '.' + Buffer.from(JSON.stringify(payload)).toString('base64url');
  const type = signer.asymmetricKeyType;
  const data = Buffer.from(input, 'ascii');
  let sig;
  if (type === 'ec') {
    sig = crypto.sign('sha256', data, { key: signer,
                                        dsaEncoding: 'ieee-p1363' });
  } else {
    sig = crypto.sign(null, data, signer);
  }
  log.debug("Leaving proof().");
  return input + '.' + sig.toString('base64url');
}

// verifyProof() for a proof at the token endpoint.
function check(jwt) {
  log.debug("Entering check().");
  const out = dpop.verifyProof(jwt, { htm: 'POST', htu: HTU });
  log.debug("Leaving check().");
  return out;
}

async function run(t) {
  log.debug("Entering run().");
  const ed25519 = crypto.generateKeyPairSync('ed25519');
  const ed448 = crypto.generateKeyPairSync('ed448');
  const otherEd448 = crypto.generateKeyPairSync('ed448');
  const p256 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const x25519 = crypto.generateKeyPairSync('x25519');

  t.log.info('=== 1. EdDSA on both curves ===');
  t.check(dpop.SIGNING_ALGS.indexOf('EdDSA') >= 0,
          '1a. EdDSA is among the algorithms DPoP advertises');
  const accepted = [['Ed25519', ed25519], ['Ed448', ed448]]
    .map(function (row) {
      const jwk = publicJwk(row[1]);
      const out = check(proof('EdDSA', jwk, row[1].privateKey));
      return { crv: row[0], ok: !!out.ok, code: out.errorCode,
               bound: out.jkt === stsCrypto.jwkThumbprint(jwk) };
    });
  t.check(accepted.every(function (r) {
    return r.ok && r.bound;
  }), '1b. an Ed25519 and an Ed448 proof under EdDSA verify and bind to ' +
      'their own thumbprints', JSON.stringify(accepted));

  t.log.info('=== 2. a key that cannot make the alg ===');
  const mismatched = [
    ['Ed448 under ES256', proof('ES256', publicJwk(ed448),
                                p256.privateKey)],
    ['P-256 under EdDSA', proof('EdDSA', publicJwk(p256),
                                ed25519.privateKey)],
    ['X25519 under EdDSA', proof('EdDSA', publicJwk(x25519),
                                 ed25519.privateKey)],
    ['P-384 under ES256', proof('ES256', publicJwk(p384),
                                p256.privateKey)]
  ].map(function (row) {
    return { what: row[0], code: check(row[1]).errorCode };
  });
  t.check(mismatched.every(function (r) {
    return r.code === 'STS-OAUTH-0102';
  }), '2a. a key whose type or curve cannot make the alg is refused ' +
      'STS-OAUTH-0102', JSON.stringify(mismatched));

  t.log.info('=== 3. the other refusals still hold for Ed448 ===');
  const forged = check(proof('EdDSA', publicJwk(ed448),
                             otherEd448.privateKey));
  t.check(!forged.ok && forged.errorCode === 'STS-OAUTH-0104',
          '3a. an Ed448 proof signed by another Ed448 key is refused ' +
          'STS-OAUTH-0104', JSON.stringify(forged.errorCode));
  const fully = check(proof('Ed448', publicJwk(ed448), ed448.privateKey));
  t.check(!fully.ok && fully.errorCode === 'STS-OAUTH-0099' &&
          dpop.SIGNING_ALGS.indexOf('Ed448') < 0,
          '3b. the fully specified Ed448 alg, which is not advertised, is ' +
          'refused STS-OAUTH-0099', JSON.stringify(fully.errorCode));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'dpop_eddsa_curves',
  describe: 'A DPoP proof under EdDSA on Ed25519 and Ed448 (#2708), and ' +
            'the key/alg mismatches still refused',
  run: run
};
