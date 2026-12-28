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
//      Hello, a TPM) is refused in product while webauthn.acceptRsa2048 is
//      off, and verifies when it is on or the mode is development; 1024
//      does not, even with the flag;
//   D. a certificate's key strength: a 2048-bit leaf fails in product and
//      passes with `rfcRsaFloor` (the 'webauthn-attestation' purpose);
//   E. a token this realm signed with a 2048-bit key verifies through
//      `helpers.verifyOwnCompactJws()` with the realm in product;
//   F. `verifyJws()`'s jsonwebtoken path (RS256, PS256) holds the same
//      floor before the library sees the key: 2048 refused in product with
//      STS-KEYS-0274, verifying in development, at keys.peerRsaMinBits 2048,
//      with `rfcRsaFloor`, and when grandfathered (and not once the waiver
//      is off); 3072 verifies; 1024 refused even with `rfcRsaFloor`.
//
// Mutants: the floor read from the mode again (A, B3), `rfcRsaFloor`
// ignored in verifyBytes (B4, E1), the COSE door back on the peer floor
// (C1), the certificate's `rfcRsaFloor` ignored (D2), the helper's flag
// dropped (E1), the library path's floor check removed (F1, F2, F7).

const nodeCrypto = require('crypto');
const config = require('../common/config');
const stsCrypto = require('../common/crypto');
const errorCodes = require('../common/error_codes');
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

// Does an RS256 or PS256 token verify through verifyJws()'s library path?
// Signed with node's crypto (jsonwebtoken will not sign with 1024 bits).
// Answers { ok, code }, the code the refusal was marked with.
function libraryVerifies(pair, alg, settings, opts) {
  log.debug("Entering libraryVerifies(). " + alg);
  const input = Buffer.from(JSON.stringify({ alg: alg, typ: 'JWT' }))
    .toString('base64url') + '.' +
    Buffer.from(JSON.stringify({ sub: 'peer', iat: 1 })).toString('base64url');
  const signature = alg === 'PS256'
    ? nodeCrypto.sign('sha256', Buffer.from(input), {
      key: pair.privateKey, padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: 32 })
    : nodeCrypto.sign('sha256', Buffer.from(input), pair.privateKey);
  const token = input + '.' + signature.toString('base64url');
  const out = withSettings(settings, function () {
    try {
      stsCrypto.verifyJws(token, pair.publicKey,
        Object.assign({ algorithms: [alg] }, opts || {}));
      return { ok: true, code: '' };
    } catch (e) {
      log.debug("Caught in libraryVerifies(): " + ((e && e.message) || e));
      return { ok: false, code: errorCodes.codeOf(e) || '',
               why: e && e.message };
    }
  });
  log.debug("Leaving libraryVerifies(). " + out.ok);
  return out;
}

// Does a COSE signature (RS256 -257 or PS256 -37) verify? Product unless
// `settings` names another mode. A later global.mode wins.
function coseVerifies(pair, coseAlg, settings) {
  log.debug("Entering coseVerifies().");
  const data = Buffer.from('authenticatorData||clientDataHash');
  const signature = coseAlg === -37
    ? nodeCrypto.sign('sha256', data, {
      key: pair.privateKey, padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: 32 })
    : nodeCrypto.sign('sha256', data, pair.privateKey);
  const ok = withSettings(Object.assign({ 'global.mode': 'product' },
                                        settings || {}), function () {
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
  t.check(honour.byDefault === false && honour.samlOff === false &&
          honour.ownOn === true,
          'A2. keys.peerRsaHonourGrandfathered is off by default and ' +
          'follows the SAML setting until it is set itself',
          JSON.stringify(honour));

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
  t.check(!coseVerifies(k2048, -257) && !coseVerifies(k2048, -37),
          'C1. a 2048-bit RS256 and PS256 passkey is refused in product ' +
          'while webauthn.acceptRsa2048 is off');
  t.check(coseVerifies(k2048, -257, { 'webauthn.acceptRsa2048': true }) &&
          coseVerifies(k2048, -37, { 'webauthn.acceptRsa2048': true }),
          'C1b. with webauthn.acceptRsa2048 on, both verify (RFC 8230)');
  t.check(coseVerifies(k2048, -257, { 'global.mode': 'development' }) &&
          coseVerifies(k2048, -37, { 'global.mode': 'development' }),
          'C1c. in development both verify');
  t.check(!coseVerifies(k1024, -257, { 'webauthn.acceptRsa2048': true }),
          'C2. a 1024-bit RS256 passkey is refused in product even with ' +
          'webauthn.acceptRsa2048 on');

  t.log.info('=== D. a certificate\'s key strength ===');
  const cert = kit.keyFor(['peer-floor-2048', RSA_SHA256, 'rsa',
                           { modulusLength: 2048 }, { hash: 'sha256' }]).cert;
  const without = keyStrength(cert);
  const withFlag = keyStrength(cert, { rfcRsaFloor: true });
  t.check(without !== '', 'D1. a 2048-bit leaf fails key strength in ' +
          'product', without);
  t.check(withFlag === '', 'D2. with rfcRsaFloor (a held key) it passes',
          withFlag);
  const CertificateTrust = require('../common/certificate_trust');
  // The packaged appconfig forces pki.paranoid off, so this door does
  // not run until the case turns it on. The setting under test is
  // webauthn.acceptRsa2048.
  const purposeOff = withSettings({ 'global.mode': 'product',
                                    'pki.paranoid': 'on' }, function () {
    return CertificateTrust.fields('webauthn-attestation', cert.pem,
      { only: ['key-strength'] });
  });
  const purposeOn = withSettings({ 'global.mode': 'product',
                                   'pki.paranoid': 'on',
                                   'webauthn.acceptRsa2048': true },
    function () {
      return CertificateTrust.fields('webauthn-attestation', cert.pem,
        { only: ['key-strength'] });
    });
  t.check(purposeOff.ok === false,
          'D3. the webauthn-attestation purpose refuses a 2048-bit leaf ' +
          'in product while webauthn.acceptRsa2048 is off',
          JSON.stringify(purposeOff));
  t.check(purposeOn.ok === true,
          'D4. and passes when webauthn.acceptRsa2048 is on',
          JSON.stringify(purposeOn));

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

  t.log.info('=== F. verifyJws()\'s jsonwebtoken path ===');
  ['RS256', 'PS256'].forEach(function (alg) {
    const refused = libraryVerifies(k2048, alg, prod);
    t.check(!refused.ok && refused.code === 'STS-KEYS-0274',
            'F1. ' + alg + ': in product a 2048-bit peer key is refused ' +
            'before jsonwebtoken, STS-KEYS-0274', JSON.stringify(refused));
    t.check(libraryVerifies(k2048, alg, { 'global.mode': 'development' }).ok,
            'F2. ' + alg + ': in development it verifies');
    t.check(libraryVerifies(k2048, alg, { 'global.mode': 'product',
                                          'keys.peerRsaMinBits': 2048 }).ok,
            'F3. ' + alg + ': at keys.peerRsaMinBits 2048 it verifies');
    t.check(libraryVerifies(k2048, alg, prod, { rfcRsaFloor: true }).ok,
            'F4. ' + alg + ': with rfcRsaFloor (this service\'s own key) ' +
            'it verifies');
    t.check(libraryVerifies(k3072, alg, prod).ok,
            'F5. ' + alg + ': a 3072-bit key verifies in product');
    const tiny = libraryVerifies(k1024, alg, prod, { rfcRsaFloor: true });
    t.check(!tiny.ok, 'F6. ' + alg + ': a 1024-bit key is refused even ' +
            'with rfcRsaFloor', JSON.stringify(tiny));
  });
  // A grandfathered key, through the slot xml_rsa_grandfathered.js fills.
  // The record is keyed by the SHA-256 of the key's SubjectPublicKeyInfo.
  const k2048Print = nodeCrypto.createHash('sha256')
    .update(k2048.publicKey.export({ type: 'spki', format: 'der' }))
    .digest('hex');
  // Put back what was there: under `npm test` every file shares one process,
  // and the grandfather module may already have filled the slot.
  const filler = require.cache[require.resolve(
    '../common/xml_rsa_grandfathered')];
  stsCrypto.setXmlRsaGrandfathered(function (thumbprint) {
    return thumbprint === k2048Print;
  });
  try {
    t.check(libraryVerifies(k2048, 'RS256', {
      'global.mode': 'product',
      'keys.peerRsaHonourGrandfathered': true }).ok,
            'F7. a grandfathered 2048-bit key verifies in product when ' +
            'keys.peerRsaHonourGrandfathered is on');
    const off = libraryVerifies(k2048, 'RS256', {
      'global.mode': 'product', 'keys.peerRsaHonourGrandfathered': false });
    t.check(!off.ok && off.code === 'STS-KEYS-0274',
            'F8. and is refused once keys.peerRsaHonourGrandfathered is off',
            JSON.stringify(off));
  } finally {
    stsCrypto.setXmlRsaGrandfathered(filler && filler.exports
      ? filler.exports.isGrandfathered : null);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'peer_rsa_floor',
  describe: 'keys.peerRsaMinBits (3072 in product, 2048 in development) ' +
            'holds a peer RSA key; a WebAuthn key follows ' +
            'webauthn.acceptRsa2048, and this service\'s own keys stay at ' +
            '2048 (#2479, #3486)',
  run: run
};
