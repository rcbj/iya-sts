// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// tests/signing_key_floor.js — A SIGNING KEY PAIR THE REALM WOULD REFUSE IS
// NOT ISSUED (#2543). `pki.issueSigningKeyPair()` (the console's and
// /admin-api's pki/issue, the portal's signing key) handed out an RSA-2048
// RFC 7523 or RFC 7522 key under product's 3072-bit floors, and every
// assertion signed with it was then refused. What is held:
//   A. a NAMED rsa-2048 is refused STS-PKI-0328 under keys.peerRsaMinBits
//      3072, naming the setting, for an RFC 7523 key;
//   B. an RFC 7522 key is held to saml.xmlSignatureMinRsaBits as well;
//   C. at 2048 (development, an upgraded store) rsa-2048 is issued, and an
//      EC key is never refused by an RSA floor;
//   D. an UNNAMED size (the Issuing CA's) under the floor is raised to the
//      smallest RSA size it admits rather than refused;
//   E. in development, which verifies no key size, nothing is refused.
// Mutants: the refusal removed (A1, B1), the XML floor not read (B1), the
// raise removed (D1).

const config = require('../common/config');
const pki = require('../common/pki');
const keystore = require('../common/keystore');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'signing_key_floor',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = String(Date.now()).slice(-6);

// Runs `fn` with the settings set, then clears them.
async function withSettings(given, fn) {
  log.debug("Entering withSettings().");
  // In product: the floors bind only there, as at verification.
  const settings = Object.assign({ 'global.mode': 'product' }, given);
  Object.keys(settings).forEach(function (key) {
    config.setOverride(key, settings[key]);
  });
  try {
    const out = await fn();
    log.debug("Leaving withSettings().");
    return out;
  } finally {
    Object.keys(settings).forEach(function (key) {
      config.clearOverride(key);
    });
  }
}

// One issue, for an application named for this run.
function issue(name, purpose, keyAlg) {
  log.debug("Entering issue(). " + name);
  log.debug("Leaving issue().");
  return pki.issueSigningKeyPair(undefined, {
    identifier: 'skf-' + name + '-' + RUN, purpose: purpose,
    keyAlg: keyAlg });
}

async function run(t) {
  log.debug("Entering run().");
  await keystore.start();
  const built = pki.hasChain() ? { ok: true } : await pki.start({});
  t.check(built.ok, 'a certificate authority exists to issue from',
          (built.errors || []).join(' '));

  await withSettings({ 'keys.peerRsaMinBits': 3072,
                       'saml.xmlSignatureMinRsaBits': 0 }, async function () {
    const jwt = await issue('a1', 'jwt', 'rsa-2048');
    t.check(!jwt.ok && errorCodes.codeOf(jwt) === 'STS-PKI-0328' &&
            /keys\.peerRsaMinBits/.test((jwt.errors || []).join(' ')),
            'A1. a named rsa-2048 RFC 7523 key is refused STS-PKI-0328 ' +
            'under a 3072-bit floor, naming the setting',
            JSON.stringify(jwt).slice(0, 300));
    const ok3072 = await issue('a2', 'jwt', 'rsa-3072');
    t.check(ok3072.ok && ok3072.issued.keyAlg === 'rsa-3072',
            'A2. rsa-3072 is issued under it', JSON.stringify(
              ok3072.errors || ''));
    const ec = await issue('c2', 'jwt', 'ec-p256');
    t.check(ec.ok, 'C2. an EC key is never refused by an RSA floor',
            JSON.stringify(ec.errors || ''));
  });

  await withSettings({ 'keys.peerRsaMinBits': 2048,
                       'saml.xmlSignatureMinRsaBits': 3072 },
                     async function () {
    const saml = await issue('b1', 'saml', 'rsa-2048');
    t.check(!saml.ok && errorCodes.codeOf(saml) === 'STS-PKI-0328' &&
            /saml\.xmlSignatureMinRsaBits/.test((saml.errors || [])
              .join(' ')),
            'B1. an rsa-2048 RFC 7522 key is refused under the XML ' +
            'signature floor, naming it', JSON.stringify(saml).slice(0, 300));
    const jwt = await issue('b2', 'jwt', 'rsa-2048');
    t.check(jwt.ok, 'B2. while an RFC 7523 key, which signs no XML, is ' +
            'issued at the same size', JSON.stringify(jwt.errors || ''));
  });

  await withSettings({ 'keys.peerRsaMinBits': 2048,
                       'saml.xmlSignatureMinRsaBits': 0 }, async function () {
    const small = await issue('c1', 'jwt', 'rsa-2048');
    t.check(small.ok && small.issued.keyAlg === 'rsa-2048',
            'C1. at a 2048-bit floor rsa-2048 is issued',
            JSON.stringify(small.errors || ''));
  });

  await withSettings({ 'keys.peerRsaMinBits': 4096 }, async function () {
    const unnamed = await issue('d1', 'jwt', undefined);
    const got = String((unnamed.issued || {}).keyAlg || '');
    t.check(unnamed.ok && !/^rsa-(2048|3072)$/.test(got),
            'D1. with no size named, the Issuing CA\'s is used if the floor ' +
            'admits it and otherwise raised to the smallest RSA size it ' +
            'does (rsa-4096 here), not refused',
            got + ' ' + JSON.stringify(unnamed.errors || ''));
  });
  await withSettings({ 'global.mode': 'development',
                       'keys.peerRsaMinBits': 3072 }, async function () {
    const dev = await issue('e1', 'jwt', 'rsa-2048');
    t.check(dev.ok, 'E1. in development, which holds no key to a size, ' +
            'rsa-2048 is issued', JSON.stringify(dev.errors || ''));
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'signing_key_floor',
  describe: 'pki.issueSigningKeyPair() refuses a named RSA size under the ' +
            'realm\'s floors (keys.peerRsaMinBits, and ' +
            'saml.xmlSignatureMinRsaBits for an RFC 7522 key) with ' +
            'STS-PKI-0328, and raises an unnamed one (#2543)',
  run: run
};
