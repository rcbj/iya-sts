// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: verify_jws_algorithms.js
//
// ---------------------------------------------------------------------------
// THE CALLER NAMES THE ALGORITHMS, ON EVERY PATH OF `verifyJws()` (#2402,
// 2026-12-01).
//
// RFC 8725 section 3.1. `verifyCompactJws()` has always refused a call with
// no list; `verifyJws()` fell back to the token's OWN `alg` on its shared-
// verifier branch (EdDSA, ES256K) and `verifyJwsAsync()` on its post-quantum
// branch, and to RS256 on the library branch. So the one entry point for
// "verify a JWT" took its list from the token for two families of algorithm.
//
// What is held: each branch, sync and async, refuses a call naming no list
// with STS-KEYS-0258 even for a token that WOULD verify; a list of the wrong
// shape is refused the same way; a token whose alg is not in the caller's
// list is refused; the same token verifies once its alg is named; and
// `helpers.verifyOwnJws()` — whose callers name no list — still verifies the
// realm's own token, because it supplies the list from the keys it holds.
// ---------------------------------------------------------------------------

module.exports = {
  name: 'verify_jws_algorithms',
  describe: 'verifyJws() refuses a call that names no algorithm list',
  run: async function run(t) {
    const nodeCrypto = require('crypto');
    const errorCodes = require('../common/error_codes');
    const stsCrypto = require('../common/crypto');
    const helpers = require('../common/helpers');
    const config = require('../common/config');

    const refusal = function (fn) {
      try {
        fn();
        return null;
      } catch (e) {
        t.log.debug('Caught in run(): ' + ((e && e.message) || e));
        return e;
      }
    };
    const asyncRefusal = async function (fn) {
      try {
        await fn();
        return null;
      } catch (e) {
        t.log.debug('Caught in run(): ' + ((e && e.message) || e));
        return e;
      }
    };
    const isListRefusal = function (e) {
      return !!e && errorCodes.codeOf(e) === 'STS-KEYS-0258' &&
        /must name the acceptable algorithms/.test(e.message);
    };

    // ---- the three branches ------------------------------------------------
    const rsa = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const ed = nodeCrypto.generateKeyPairSync('ed25519');
    config.setOverride('keys.eddsaSigning', true);
    let rsToken;
    let edToken;
    try {
      rsToken = stsCrypto.signJws({ sub: 'rs' }, rsa.privateKey,
                                  { algorithm: 'RS256' });
      edToken = stsCrypto.signJws({ sub: 'ed' }, ed.privateKey,
                                  { algorithm: 'EdDSA' });
    } finally {
      config.clearOverride('keys.eddsaSigning');
    }

    t.check(isListRefusal(refusal(function () {
      stsCrypto.verifyJws(rsToken, rsa.publicKey);
    })), 'the library branch (RS256) refuses a call naming no list');
    t.check(isListRefusal(refusal(function () {
      stsCrypto.verifyJws(edToken, ed.publicKey);
    })), 'THE SHARED-VERIFIER BRANCH (EdDSA) REFUSES A CALL NAMING NO LIST — ' +
         'it took the token\'s own alg until #2402');
    t.check(isListRefusal(refusal(function () {
      stsCrypto.verifyJws(edToken, ed.publicKey, {});
    })), 'an options object without `algorithms` is the same refusal');
    t.check(isListRefusal(refusal(function () {
      stsCrypto.verifyJws(edToken, ed.publicKey, { algorithms: [] });
    })), 'an empty list is refused');
    t.check(isListRefusal(refusal(function () {
      stsCrypto.verifyJws(edToken, ed.publicKey, { algorithms: 'EdDSA' });
    })), 'a string where a list belongs is refused');
    t.check(isListRefusal(await asyncRefusal(function () {
      return stsCrypto.verifyJwsAsync(edToken, ed.publicKey);
    })), 'verifyJwsAsync() refuses a call naming no list (EdDSA)');
    t.check(isListRefusal(await asyncRefusal(function () {
      return stsCrypto.verifyJwsAsync(rsToken, rsa.publicKey, {});
    })), 'verifyJwsAsync() refuses a call naming no list (RS256)');

    // The post-quantum branch of verifyJwsAsync(): the list check comes
    // before the token is read, so a token that names an ML-DSA alg in its
    // header is enough to reach that branch's place.
    const pqHeader = Buffer.from(JSON.stringify({ alg: 'ML-DSA-44' }))
      .toString('base64url');
    t.check(isListRefusal(await asyncRefusal(function () {
      return stsCrypto.verifyJwsAsync(pqHeader + '.e30.AA', ed.publicKey);
    })), 'verifyJwsAsync() refuses a post-quantum token naming no list');

    // ---- the list is honoured ---------------------------------------------
    const edClaims = refusal(function () {
      stsCrypto.verifyJws(edToken, ed.publicKey, { algorithms: ['RS256'] });
    });
    t.check(!!edClaims && !isListRefusal(edClaims),
            'an EdDSA token is refused by a list that does not name EdDSA',
            edClaims && edClaims.message);
    t.equal(stsCrypto.verifyJws(edToken, ed.publicKey,
                                { algorithms: ['EdDSA'] }).sub, 'ed',
            'and verifies once the caller names EdDSA');
    t.equal(stsCrypto.verifyJws(rsToken, rsa.publicKey,
                                { algorithms: ['RS256'] }).sub, 'rs',
            'an RS256 token verifies with RS256 named');
    t.equal((await stsCrypto.verifyJwsAsync(edToken, ed.publicKey,
                                            { algorithms: ['EdDSA'] })).sub,
            'ed', 'and asynchronously');

    // ---- the realm's own tokens ---------------------------------------------
    const own = helpers.signJwt({ sub: 'own-probe' });
    let ownClaims = null;
    try {
      ownClaims = helpers.verifyOwnJws(own);
    } catch (e) {
      t.log.debug('Caught in run(): ' + ((e && e.message) || e));
      ownClaims = { error: e.message };
    }
    t.equal(ownClaims && ownClaims.sub, 'own-probe',
            'verifyOwnJws() with no options still verifies the realm\'s own ' +
            'token: it names the list from the keys it holds',
            JSON.stringify(ownClaims));

    // ---- the list read off the key (#2402's follow-up) ---------------------
    // A caller with one key and no list of its own asks the key; the token's
    // `alg` then only picks within that family.
    const forKey = stsCrypto.jwsAlgorithmsForKey;
    const p256 = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const p384 = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
    t.equal(JSON.stringify(forKey(p256.publicKey)), '["ES256"]',
            'K1. a P-256 key verifies ES256 alone');
    t.equal(JSON.stringify(forKey(p384.publicKey.export({ format: 'jwk' }))),
            '["ES384"]', 'K2. a P-384 JWK verifies ES384 alone');
    t.check(forKey(rsa.publicKey).indexOf('RS256') >= 0 &&
            forKey(rsa.publicKey).indexOf('PS256') >= 0 &&
            forKey(rsa.publicKey).every(function (one) {
              return /^(RS|PS)\d+$/.test(one);
            }),
            'K3. an RSA key verifies the RSA algorithms and no other',
            forKey(rsa.publicKey).join(','));
    t.check(forKey(ed.publicKey).indexOf('EdDSA') >= 0 &&
            forKey(ed.publicKey).indexOf('RS256') < 0,
            'K4. an Ed25519 key verifies EdDSA',
            forKey(ed.publicKey).join(','));
    t.equal(JSON.stringify(forKey({ kty: 'AKP', alg: 'ML-DSA-65' })),
            '["ML-DSA-65"]', 'K5. an AKP JWK verifies the one alg it names');
    t.equal(JSON.stringify(forKey(null)), '[]',
            'K6. nothing verifies with no key');
    // An HS256 token signed with an RSA key's public PEM as its secret, the
    // classic confusion: the key-derived list refuses it.
    const pubPem = rsa.publicKey.export({ type: 'spki', format: 'pem' });
    const confused = (function () {
      const b64 = function (o) {
        return Buffer.from(JSON.stringify(o)).toString('base64url');
      };
      const input = b64({ alg: 'HS256', typ: 'JWT' }) + '.' +
        b64({ sub: 'confused', iat: Math.floor(Date.now() / 1000) });
      return input + '.' + nodeCrypto.createHmac('sha256', pubPem)
        .update(input).digest('base64url');
    })();
    t.check(!!refusal(function () {
      stsCrypto.verifyJws(confused, rsa.publicKey,
                          { algorithms: forKey(rsa.publicKey) });
    }), 'K7. an HS256 token keyed by the RSA public key is refused under the ' +
        'key-derived list');
  }
};
