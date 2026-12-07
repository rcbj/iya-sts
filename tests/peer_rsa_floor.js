// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// tests/peer_rsa_floor.js — THE PEER RSA FLOOR IS A SETTING, AND THREE KINDS
// OF KEY ARE HELD TO 2048 INSTEAD (#2479, the compatibility review of #2461).
//
// What is held:
//   A. keys.peerRsaMinBits is 3072 in product and 2048 in development by
//      default, and keys.peerRsaHonourGrandfathered follows
//      saml.xmlSignatureRsaHonourGrandfathered until it is set;
//   B. a compact JWS by a 2048-bit RSA key is refused in product and
//      verifies in development, with keys.peerRsaMinBits at 2048 (an
//      upgraded store), and with `rfcRsaFloor` (this service's own key);
//      3072 verifies; 1024 is refused even with `rfcRsaFloor`;
//   C. a WebAuthn COSE RS256 and PS256 signature by a 2048-bit key (Windows
//      Hello, a TPM) verifies in product; 1024 does not;
//   D. a certificate's key strength: a 2048-bit leaf fails in product and
//      passes with `rfcRsaFloor` (the 'webauthn-attestation' purpose);
//   E. a token this realm signed with a 2048-bit key verifies through
//      `helpers.verifyOwnCompactJws()` with the realm in product.
//
// Mutants: the floor read from the mode again (A, B3), `rfcRsaFloor`
// ignored in verifyBytes (B4, E1), the COSE door back on the peer floor
// (C1), the certificate's `rfcRsaFloor` ignored (D2), the helper's flag
// dropped (E1).

const nodeCrypto = require('crypto');
const config = require('../common/config');
const stsCrypto = require('../common/crypto');
const kit = require('./tools/saml_signing_kit');

const log = require('bunyan').createLogger({
  name: 'peer_rsa_floor',
  level: process.env.LOG_LEVEL || 'info' });

const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

// Runs `fn` with the settings set, then clears them.
function withSettings(settings, fn) {
  log.debug("Entering withSettings().");
  Object.keys(settings).forEach(function (key) {
    config.setOverride(key, settings[key]);
  });
  try {
    const out = fn();
    log.debug("Leaving withSettings().");
    return out;
  } finally {
    Object.keys(settings).reverse().forEach(function (key) {
      config.clearOverride(key);
    });
  }
}

function rsaPair(bits) {
  log.debug("Entering rsaPair(). " + bits);
  const pair = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: bits });
  log.debug("Leaving rsaPair().");
  return pair;
}

// Does a compact RS256 JWS by `pair` verify under the settings and options?
function jwsVerifies(pair, settings, opts) {
  log.debug("Entering jwsVerifies().");
  // Signed with node's crypto, not the service's signer: jsonwebtoken
  // refuses to sign with a 1024-bit key, and B6 needs one.
  const input = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))
    .toString('base64url') + '.' +
    Buffer.from(JSON.stringify({ sub: 'peer', iat: 1 })).toString('base64url');
  const token = input + '.' +
    nodeCrypto.sign('sha256', Buffer.from(input), pair.privateKey)
      .toString('base64url');
  const ok = withSettings(settings, function () {
    try {
      stsCrypto.verifyCompactJws(token, pair.publicKey,
        Object.assign({ algorithms: ['RS256'] }, opts || {}));
      return true;
    } catch (e) {
      log.debug("Caught in jwsVerifies(): " + ((e && e.message) || e));
      return false;
    }
  });
  log.debug("Leaving jwsVerifies(). " + ok);
  return ok;
}

// Does a COSE signature (RS256 -257 or PS256 -37) verify in product?
function coseVerifies(pair, coseAlg) {
  log.debug("Entering coseVerifies().");
  const data = Buffer.from('authenticatorData||clientDataHash');
  const signature = coseAlg === -37
    ? nodeCrypto.sign('sha256', data, {
      key: pair.privateKey, padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: 32 })
    : nodeCrypto.sign('sha256', data, pair.privateKey);
  const ok = withSettings({ 'global.mode': 'product' }, function () {
    return stsCrypto.verifyCoseSignature(coseAlg, pair.publicKey, data,
                                         signature);
  });
  log.debug("Leaving coseVerifies(). " + ok);
  return ok;
}

// The key-strength problem of a certificate in product, or ''.
function keyStrength(cert, opts) {
  log.debug("Entering keyStrength().");
  const problems = withSettings({ 'global.mode': 'product' }, function () {
    return stsCrypto.certificateFieldProblems(cert.pem,
      Object.assign({ role: 'leaf' }, opts || {}));
  });
  const found = problems.filter(function (one) {
    return one.check === 'key-strength';
  })[0];
  log.debug("Leaving keyStrength().");
  return found ? String(found.why || found.message || 'failed') : '';
}

async function run(t) {
  log.debug("Entering run().");
  t.log.info('=== A. the defaults ===');
  const floors = {
    product: withSettings({ 'global.mode': 'product' }, function () {
      return config.value('keys.peerRsaMinBits');
    }),
    development: withSettings({ 'global.mode': 'development' }, function () {
      return config.value('keys.peerRsaMinBits');
    })
  };
  t.check(Number(floors.product) === 3072 &&
          Number(floors.development) === 2048,
          'A1. keys.peerRsaMinBits is 3072 in product and 2048 in ' +
          'development', JSON.stringify(floors));
  const honour = {
    byDefault: config.value('keys.peerRsaHonourGrandfathered'),
    samlOff: withSettings({ 'saml.xmlSignatureRsaHonourGrandfathered': false },
      function () {
        return config.value('keys.peerRsaHonourGrandfathered');
      }),
    ownOn: withSettings({ 'saml.xmlSignatureRsaHonourGrandfathered': false,
                          'keys.peerRsaHonourGrandfathered': true },
      function () {
        return config.value('keys.peerRsaHonourGrandfathered');
      })
  };
  t.check(honour.byDefault === true && honour.samlOff === false &&
          honour.ownOn === true,
          'A2. keys.peerRsaHonourGrandfathered follows the SAML setting ' +
          'until it is set itself', JSON.stringify(honour));

  t.log.info('=== B. a compact JWS ===');
  const k1024 = rsaPair(1024);
  const k2048 = rsaPair(2048);
  const k3072 = rsaPair(3072);
  const prod = { 'global.mode': 'product' };
  t.check(!jwsVerifies(k2048, prod), 'B1. in product a 2048-bit peer key ' +
          'is refused');
  t.check(jwsVerifies(k2048, { 'global.mode': 'development' }),
          'B2. in development it verifies');
  t.check(jwsVerifies(k2048, { 'global.mode': 'product',
                               'keys.peerRsaMinBits': 2048 }),
          'B3. in product with keys.peerRsaMinBits at 2048 it verifies');
  t.check(jwsVerifies(k2048, prod, { rfcRsaFloor: true }),
          'B4. in product with rfcRsaFloor (this service\'s own key) it ' +
          'verifies');
  t.check(jwsVerifies(k3072, prod), 'B5. a 3072-bit key verifies in product');
  t.check(!jwsVerifies(k1024, prod, { rfcRsaFloor: true }),
          'B6. a 1024-bit key is refused even with rfcRsaFloor');

  t.log.info('=== C. WebAuthn COSE ===');
  t.check(coseVerifies(k2048, -257) && coseVerifies(k2048, -37),
          'C1. a 2048-bit RS256 and PS256 passkey verifies in product ' +
          '(RFC 8230, WebAuthn Level 3)');
  t.check(!coseVerifies(k1024, -257),
          'C2. a 1024-bit RS256 passkey is refused in product');

  t.log.info('=== D. a certificate\'s key strength ===');
  const cert = kit.keyFor(['peer-floor-2048', RSA_SHA256, 'rsa',
                           { modulusLength: 2048 }, { hash: 'sha256' }]).cert;
  const without = keyStrength(cert);
  const withFlag = keyStrength(cert, { rfcRsaFloor: true });
  t.check(without !== '', 'D1. a 2048-bit leaf fails key strength in ' +
          'product', without);
  t.check(withFlag === '', 'D2. with rfcRsaFloor (the webauthn-attestation ' +
          'purpose, a held key) it passes', withFlag);

  t.log.info('=== E. this realm\'s own 2048-bit key ===');
  const helpers = require('../common/helpers');
  const own = withSettings({ 'global.mode': 'development' }, function () {
    return helpers.signJwt({ sub: 'own-floor', aud: 'own-floor' });
  });
  const ownBits = withSettings({ 'global.mode': 'product' }, function () {
    let bits = 0;
    try {
      const header = JSON.parse(Buffer.from(String(own).split('.')[0],
                                            'base64url').toString('utf8'));
      bits = header.alg && /^(RS|PS)/.test(header.alg) ? 1 : 0;
      helpers.verifyOwnCompactJws(own, { algorithms: [header.alg] });
      return { ok: true, rsa: bits };
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      return { ok: false, rsa: bits, why: e && e.message };
    }
  });
  t.check(ownBits.ok, 'E1. a token this realm signed verifies through ' +
          'verifyOwnCompactJws() with the realm in product',
          JSON.stringify(ownBits));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'peer_rsa_floor',
  describe: 'keys.peerRsaMinBits (3072 in product, 2048 in development) ' +
            'holds a peer RSA key; WebAuthn keys and this service\'s own ' +
            'keys are held to 2048 (#2479)',
  run: run
};
