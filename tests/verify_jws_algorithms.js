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
// with STS-KEYS-0254 even for a token that WOULD verify; a list of the wrong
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
      return !!e && errorCodes.codeOf(e) === 'STS-KEYS-0254' &&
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
  }
};
